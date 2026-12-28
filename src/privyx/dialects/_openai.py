"""The ``openai`` dialect: OpenAI Chat Completions, and the legacy completions."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from privyx.core import walk_sync
from privyx.dialects._base import CONTENT_KEYS, PREFIX_KEYS, Dialect
from privyx.streaming import (
    SSEEvent,
    StreamDeanonymizer,
    StreamRouter,
    dumps,
    is_valid_json,
    loads,
    reframe,
)
from privyx.streaming._accounting import (
    account_unframed,
    counted_frame,
    remember_frames,
    separate_frames,
)

if TYPE_CHECKING:
    from privyx.token import FormatCodec

#: OpenAI Chat delta fields streamed as text, each on its own deanonymizer.
#: ``reasoning`` is the non-standard field OpenRouter / vLLM / Ollama send.
_OA_TEXT_FIELDS = ("content", "reasoning_content", "reasoning", "refusal")
#: ``_oa_tools`` slot for the legacy single ``delta.function_call``.
_LEGACY_CALL = -1


class OpenAIDialect(Dialect):
    """OpenAI Chat Completions and the legacy completions, also as other servers speak them."""

    name = "openai"
    content_keys = CONTENT_KEYS
    prefix_keys = PREFIX_KEYS

    def ask_usage(self, payload: dict[str, Any]) -> None:
        """A streamed reply carries ``usage`` only when the request asks with ``include_usage``.

        A request that says ``include_usage`` itself is left as it is.
        """
        options = payload.get("stream_options")
        if payload.get("stream") is True and (
            options is None or (isinstance(options, dict) and "include_usage" not in options)
        ):
            payload["stream_options"] = {**(options or {}), "include_usage": True}

    def add_directive(self, payload: dict[str, Any], text: str, path: str) -> None:
        """After the leading system messages, where it stays put turn after turn."""
        messages = payload.get("messages")
        if not isinstance(messages, list):
            return
        at = 0
        while at < len(messages) and _role(messages[at]) in ("system", "developer"):
            at += 1
        messages.insert(at, {"role": "system", "content": text})

    def stream(
        self,
        codec: FormatCodec,
        resolve: Callable[[str], str | None],
        make_processor: Callable[[], StreamDeanonymizer],
    ) -> StreamRouter:
        return OpenAIStream(codec, resolve, make_processor)


def _role(message: Any) -> Any:
    return message.get("role") if isinstance(message, dict) else None


class OpenAIStream(StreamRouter):
    """A Chat Completions stream: text fields, and tool calls buffered until whole.

    ``tool_calls`` and ``function_call`` stream their arguments as partial JSON
    across many chunks.  Forwarding the partials would leak pseudonyms and
    fragment the JSON, so they are accumulated in pseudonym space and emitted,
    restored, in one frame once complete.  The ``[DONE]`` sentinel goes last.
    """

    def __init__(
        self,
        codec: FormatCodec,
        resolve: Callable[[str], str | None],
        make_processor: Callable[[], StreamDeanonymizer] | None = None,
    ) -> None:
        super().__init__(codec, resolve, make_processor)
        # Both text and tool indices are scoped to one completion choice.
        self._oa_fields: dict[tuple[int, str], StreamDeanonymizer] = {}
        self._oa_templates: dict[tuple[int, str], dict[str, Any]] = {}
        self._oa_tools: dict[int, dict[int, dict[str, str]]] = {}
        self._oa_finished: set[int] = set()

    def _event(self, event: SSEEvent) -> list[str]:
        payload = loads(event.data)
        if payload is None:
            return remember_frames(self._passthrough(event))
        return remember_frames(self._json(event, payload))

    def _flush_text_tail(self) -> list[str]:
        frames = super()._flush_text_tail()
        return remember_frames(frames + self._flush_fields())

    def _flush_fields(self, choice_index: int | None = None) -> list[str]:
        frames = []
        for key in list(self._oa_fields):
            if choice_index is None or key[0] == choice_index:
                tail = self._oa_fields.pop(key).flush()
                template = self._oa_templates.pop(key)
                if tail:
                    frames.append(counted_frame(self._openai_field_frame(template, key[1], tail)))
        return frames

    def _flush_held(self) -> list[str]:
        return remember_frames(
            [frame for index in list(self._oa_tools) for frame in self._flush_openai_tools(index)]
        )

    def _json(self, event: SSEEvent, payload: dict[str, Any]) -> list[str]:
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            # Usage and other envelopes do not terminate a choice.
            return self._passthrough(event, drain=False)

        # Hold raw metadata until an event is emitted. Empty placeholders keep
        # field order without sending streamed text through the whole-value walker.
        envelope = {**payload, "choices": []}
        outputs: list[tuple[Any, dict[str, str]]] = []
        has_output = False
        frames: list[str] = []
        for choice in choices:
            if not isinstance(choice, dict):
                outputs.append((choice, {}))
                has_output = True
                continue
            index = choice.get("index", 0)
            if not isinstance(index, int):
                index = 0
            if index in self._oa_finished:
                continue  # even a repeated finish must not reopen a closed choice
            finishing = bool(choice.get("finish_reason"))
            # A choice can carry logprobs even while all its text is held back.
            metadata = any(
                value is not None
                for key, value in choice.items()
                if key not in {"index", "delta", "text", "finish_reason"}
            )
            delta = choice.get("delta")
            if "text" in choice and "delta" not in choice and isinstance(choice["text"], str):
                text = self._feed_field(index, "text", choice["text"], envelope, choice)
                if finishing:
                    text += self._oa_fields[index, "text"].flush()
                outputs.append(({**choice, "text": ""}, {"text": text}))
                has_output = has_output or bool(text) or finishing or metadata
            elif isinstance(delta, dict):
                out_delta = dict(delta)
                text_fields: dict[str, str] = {}
                calls = delta.get("tool_calls")
                function = delta.get("function_call")
                if isinstance(calls, list):
                    self._accumulate_openai_tools(index, calls)
                    del out_delta["tool_calls"]
                if isinstance(function, dict):
                    self._accumulate_openai_tools(
                        index, [{"index": _LEGACY_CALL, "function": function}]
                    )
                    del out_delta["function_call"]
                for field in _OA_TEXT_FIELDS:
                    value = delta.get(field)
                    if not isinstance(value, str) or not value:
                        continue
                    text = self._feed_field(index, field, value, envelope, choice)
                    if finishing:
                        text += self._oa_fields[index, field].flush()
                    if text:
                        out_delta[field] = ""
                        text_fields[field] = text
                    else:
                        del out_delta[field]
                if out_delta or not delta or finishing or metadata:
                    outputs.append(({**choice, "delta": out_delta}, text_fields))
                    has_output = True
            else:
                outputs.append((choice, {}))
                has_output = True
            if finishing:
                # These supplementary frames go out before the main event,
                # whose streamed text may have been restored already.
                with separate_frames():
                    frames.extend(account_unframed(self._flush_fields(index)))
                    frames.extend(account_unframed(self._flush_openai_tools(index)))
                self._oa_finished.add(index)

        if has_output or payload.get("usage") is not None:
            new = walk_sync(envelope, self._restore_full)
            new["choices"] = []
            for choice, text_fields in outputs:
                restored = walk_sync(choice, self._restore_full, "choices")
                if text_fields:
                    fields = restored["delta"] if "delta" in restored else restored
                    fields.update(text_fields)
                new["choices"].append(restored)
            frames.append(counted_frame(event.to_str() if new == payload else reframe(event, new)))
        return frames

    def _feed_field(
        self, index: int, field: str, text: str, payload: dict[str, Any], choice: dict[str, Any]
    ) -> str:
        key = index, field
        if key not in self._oa_fields:
            self._oa_fields[key] = self._make_processor()
        # A flushed tail belongs only to this choice, never replay its siblings or usage.
        self._oa_templates[key] = {**payload, "choices": [choice]}
        return self._oa_fields[key].feed(text)

    def _accumulate_openai_tools(self, choice: int, tool_calls: list[Any]) -> None:
        slots = self._oa_tools.setdefault(choice, {})
        for call in tool_calls:
            if not isinstance(call, dict):
                continue
            index = call.get("index", 0)
            if not isinstance(index, int):
                index = 0
            slot = slots.setdefault(index, {"id": "", "name": "", "args": ""})
            if isinstance(call.get("id"), str):
                slot["id"] = call["id"]
            function = call.get("function")
            if isinstance(function, dict):
                if isinstance(function.get("name"), str):
                    slot["name"] += function["name"]
                if isinstance(function.get("arguments"), str):
                    slot["args"] += function["arguments"]

    def _flush_openai_tools(self, choice: int) -> list[str]:
        """Emit complete, valid-JSON tool calls; drop truncated ones.

        Forwarding a truncated tool call makes clients refuse it ("truncated
        tool call detected"), so args that do not parse are dropped — the client
        sees ``finish_reason`` and retries.
        """
        frames: list[str] = []
        slots = self._oa_tools.pop(choice, {})
        for index, slot in sorted(slots.items()):
            args = slot["args"]
            if not args:
                continue
            # A malformed argument may become valid after restoration. Count
            # replacements only if the restored arguments are actually emitted.
            with self._full.defer_restores() as commit:
                restored = self._restore_arguments(args)
                if not is_valid_json(restored):
                    continue
                frame = self._openai_tool_frame(choice, index, slot["id"], slot["name"], restored)
                commit()
                frames.append(counted_frame(frame))
        return frames

    def _openai_field_frame(self, template: dict[str, Any], field: str, text: str) -> str:
        new = dict(template)
        new.pop("usage", None)
        # Nonempty choice metadata was forwarded with its original event.
        # Keep the index and null-valued shape fields, not the logprobs again.
        choice = {
            key: value
            for key, value in template["choices"][0].items()
            if key == "index" or value is None
        }
        new["choices"] = [choice]
        new = walk_sync(new, self._restore_full)
        choice = new["choices"][0]
        if field == "text":  # legacy Completions
            choice["text"] = text
        else:
            choice["delta"] = {field: text}
        return SSEEvent(data=dumps(new)).to_str()

    @staticmethod
    def _openai_tool_frame(choice: int, index: int, call_id: str, name: str, arguments: str) -> str:
        function = {"name": name, "arguments": arguments}
        delta: dict[str, Any] = (
            {"function_call": function}
            if index == _LEGACY_CALL
            else {
                "tool_calls": [
                    {"index": index, "id": call_id, "type": "function", "function": function}
                ]
            }
        )
        payload = {
            "object": "chat.completion.chunk",
            "choices": [{"index": choice, "delta": delta}],
        }
        return SSEEvent(data=json.dumps(payload, separators=(",", ":"))).to_str()
