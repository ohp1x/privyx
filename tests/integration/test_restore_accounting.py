"""Restoration statistics count the replacements in a delivered response."""

from __future__ import annotations

import io
import json
from collections.abc import AsyncIterator, Callable

import httpx
import pytest

from privyx.core import Exchange
from privyx.detectors import RegexDetector
from privyx.dialects import Dialect, OpenAIDialect
from privyx.engine import PrivacyEngine
from privyx.features import Metrics
from privyx.operators import Operator
from privyx.operators._partial import PartialOperator
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.proxy import Pipeline
from privyx.streaming import SSEEvent, StreamDeanonymizer, StreamRouter
from privyx.testing import audit_to, listening
from privyx.token.codec import FormatCodec
from privyx.vaults import MemoryVault

EMAIL = "alice@example.com"


class Chunks(httpx.AsyncByteStream):
    def __init__(self, body: bytes, size: int) -> None:
        self.body = body
        self.size = size

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for start in range(0, len(self.body), self.size):
            yield self.body[start : start + self.size]


def _batch(dialect: str, text: str) -> dict:
    if dialect == "openai":
        return {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}
    return {"content": [{"type": "text", "text": text}]}


def _events(dialect: str, pieces: list[str]) -> bytes:
    def frame(payload: dict) -> str:
        event = f"event: {payload['type']}\n" if dialect == "anthropic" else ""
        return f"{event}data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    if dialect == "openai":
        events = [frame({"choices": [{"index": 0, "delta": {"content": text}}]}) for text in pieces]
        events.append(frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
        events.append("data: [DONE]\n\n")
    else:
        events = [frame({"type": "message_start"})]
        events.append(
            frame(
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                }
            )
        )
        events += [
            frame(
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": text},
                }
            )
            for text in pieces
        ]
        events.append(frame({"type": "content_block_stop", "index": 0}))
        events.append(frame({"type": "message_stop"}))
    return "".join(events).encode()


def _stream_text(dialect: str, frames: list[str]) -> str:
    out = []
    for frame in frames:
        for line in frame.split("\n"):
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            data = json.loads(line.removeprefix("data: "))
            if dialect == "openai":
                out += [
                    choice.get("delta", {}).get("content", "") for choice in data.get("choices", [])
                ]
            elif data.get("type") == "content_block_delta":
                out.append(data["delta"].get("text", ""))
    return "".join(out)


@pytest.mark.parametrize("dialect", ["openai", "anthropic"])
@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
@pytest.mark.parametrize("repetitions", [0, 1, 3], ids=["absent", "once", "repeated"])
@pytest.mark.parametrize("framing", ["batch", "whole", "split", "whole-chunked", "split-chunked"])
async def test_restoration_totals(
    dialect: str, operator_type: type[Operator], repetitions: int, framing: str
) -> None:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=operator_type(),
        vault=MemoryVault(),
        audit=audit,
    )
    prefix = "Café: "
    expected = prefix + " | ".join([EMAIL] * repetitions) if repetitions else "No substitute here."

    def upstream(request: httpx.Request) -> httpx.Response:
        substitute = json.loads(request.content)["messages"][0]["content"]
        assert EMAIL not in substitute and substitute
        text = prefix + " | ".join([substitute] * repetitions) if repetitions else expected
        if framing == "batch":
            return httpx.Response(200, json=_batch(dialect, text))
        pieces = (
            [text[i : i + 3] for i in range(0, len(text), 3)]
            if framing.startswith("split")
            else [text]
        )
        body = _events(dialect, pieces)
        stream = Chunks(body, 7 if framing.endswith("chunked") else len(body))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    path = "/v1/chat/completions" if dialect == "openai" else "/v1/messages"
    payload = {"messages": [{"role": "user", "content": EMAIL}], "stream": framing != "batch"}
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine, origin="https://upstream.example.test", client=client, audit=audit
        )
        exchange = Exchange("POST", path, {}, body=json.dumps(payload).encode())
        reply = await pipeline.handle(exchange)
        assert reply.status_code == 200
        if framing == "batch":
            assert reply.body is not None
            data = json.loads(reply.body)
            assert data == _batch(dialect, expected)
        else:
            assert reply.stream is not None
            frames = [chunk async for chunk in reply.stream]
            assert _stream_text(dialect, frames) == expected

    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    responses = [row for row in records if row["event"] == "proxy.response"]
    assert len(responses) == 1 and responses[0]["request_id"] == exchange.request_id
    assert responses[0]["restored"] == repetitions
    restored = [row for row in records if row["event"] == "session.restore"]
    assert len(restored) == bool(repetitions)
    if repetitions:
        assert restored[0]["transformations"] == repetitions
        assert restored[0]["request_id"] == responses[0]["request_id"]
        assert restored[0]["session_id"] == responses[0]["session_id"]
    assert metrics.stats.restored == repetitions
    assert EMAIL not in audit_buffer.getvalue()


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
@pytest.mark.parametrize("grouped", [False, True], ids=["split", "grouped"])
@pytest.mark.parametrize("consume", [1, 2, None], ids=["abort-before", "abort-after", "complete"])
async def test_cancelled_stream_counts_only_handed_frames(
    operator_type: type[Operator], grouped: bool, consume: int | None
) -> None:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=operator_type(),
        vault=MemoryVault(),
        audit=audit,
    )

    def upstream(request: httpx.Request) -> httpx.Response:
        substitute = json.loads(request.content)["messages"][0]["content"]
        assert EMAIL not in substitute
        body = _events("openai", ["hello!", f"{substitute} / {substitute}!"])
        first_size = body.index(b"\n\n") + 2
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=Chunks(body, len(body) if grouped else first_size),
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine, origin="https://upstream.example.test", client=client, audit=audit
        )
        payload = {"messages": [{"role": "user", "content": EMAIL}], "stream": True}
        reply = await pipeline.handle(
            Exchange("POST", "/v1/chat/completions", {}, body=json.dumps(payload).encode())
        )
        assert reply.status_code == 200 and reply.stream is not None
        if consume is None:
            frames = [frame async for frame in reply.stream]
            assert frames[-1] == "data: [DONE]\n\n"
        else:
            frames = [await anext(reply.stream) for _ in range(consume)]
            await reply.stream.aclose()
        assert all(type(frame) is str for frame in frames)
        expected = "hello!" if consume == 1 else f"hello!{EMAIL} / {EMAIL}!"
        assert _stream_text("openai", frames) == expected

    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    response = next(row for row in records if row["event"] == "proxy.response")
    assert response["frames"] == len(frames)
    assert response.get("aborted", False) == (consume is not None)
    count = 0 if consume == 1 else 2
    assert response["restored"] == count
    restores = [row for row in records if row["event"] == "session.restore"]
    assert [row["transformations"] for row in restores] == ([count] if count else [])
    assert metrics.stats.restored == count
    assert EMAIL not in audit_buffer.getvalue()


async def _consume_accounted_stream(
    operator_type: type[Operator],
    upstream: Callable[[httpx.Request], httpx.Response],
    consume: int | None,
    *,
    dialect: Dialect | None = None,
) -> tuple[list[str], int]:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=operator_type(),
        vault=MemoryVault(),
        audit=audit,
    )
    path = "/v1/chat/completions"
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine,
            origin="https://upstream.example.test",
            client=client,
            audit=audit,
            dialects={dialect.name: dialect} if dialect else None,
            routes={path: dialect.name} if dialect else None,
        )
        payload = {"messages": [{"role": "user", "content": EMAIL}], "stream": True}
        reply = await pipeline.handle(Exchange("POST", path, {}, body=json.dumps(payload).encode()))
        assert reply.status_code == 200 and reply.stream is not None
        if consume is None:
            frames = [frame async for frame in reply.stream]
        else:
            frames = [await anext(reply.stream) for _ in range(consume)]
            await reply.stream.aclose()
        assert all(type(frame) is str for frame in frames)

    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    response = next(row for row in records if row["event"] == "proxy.response")
    assert response["frames"] == len(frames)
    assert response.get("aborted", False) == (consume is not None)
    count = response["restored"]
    restores = [row for row in records if row["event"] == "session.restore"]
    assert [row["transformations"] for row in restores] == ([count] if count else [])
    assert metrics.stats.restored == count
    assert EMAIL not in audit_buffer.getvalue()
    return frames, count


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
@pytest.mark.parametrize("consume", [1, 2, None])
async def test_openai_terminal_event_counts_its_tool_and_text_frames_separately(
    operator_type: type[Operator], consume: int | None
) -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        substitute = json.loads(request.content)["messages"][0]["content"]
        assert EMAIL not in substitute
        call = {
            "index": 0,
            "function": {"name": "send", "arguments": json.dumps({"to": substitute})},
        }
        body = _openai_frames(
            [
                {"choices": [{"index": 0, "delta": {"tool_calls": [call]}}]},
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": f"{substitute} / {substitute}!"},
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
            ]
        )
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, len(body))
        )

    frames, count = await _consume_accounted_stream(operator_type, upstream, consume)
    first = json.loads(frames[0].removeprefix("data: "))["choices"][0]["delta"]["tool_calls"][0]
    assert json.loads(first["function"]["arguments"]) == {"to": EMAIL}
    assert count == (1 if consume == 1 else 3)
    assert _stream_text("openai", frames) == ("" if consume == 1 else f"{EMAIL} / {EMAIL}!")
    if consume is None:
        assert frames[-1] == "data: [DONE]\n\n"


class _LegacyRouter(StreamRouter):
    def _event(self, event: SSEEvent) -> list[str]:
        token = json.loads(event.data)["token"]
        a, b = self._resolve(token), self._resolve(token)
        return ["data: hello!\n\n", f"data: {a} / {b}!\n\n"]


class _LegacyDialect(OpenAIDialect):
    name = "example-legacy"

    def stream(
        self,
        codec: FormatCodec,
        resolve: Callable[[str], str | None],
        make_processor: Callable[[], StreamDeanonymizer],
    ) -> StreamRouter:
        return _LegacyRouter(codec, resolve, make_processor)


@pytest.mark.parametrize("consume", [1, 2, None])
async def test_custom_dialect_with_plain_frames_keeps_counted_resolver(
    consume: int | None,
) -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        token = json.loads(request.content)["messages"][0]["content"]
        body = _openai_frames([{"token": token}])
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, len(body))
        )

    frames, count = await _consume_accounted_stream(
        PseudonymOperator, upstream, consume, dialect=_LegacyDialect()
    )
    assert frames[0] == "data: hello!\n\n"
    assert count == (0 if consume == 1 else 2)
    if consume != 1:
        assert frames[1] == f"data: {EMAIL} / {EMAIL}!\n\n"


@pytest.mark.parametrize("method", ["feed", "event"])
@pytest.mark.parametrize("filtered", [False, True], ids=["rewrite", "filter"])
@pytest.mark.parametrize("consume", [1, None], ids=["abort", "complete"])
async def test_custom_wrapper_rebuilding_or_filtering_frames(
    method: str, filtered: bool, consume: int | None
) -> None:
    def rewrite(frames: list[str]) -> list[str]:
        return [
            frame.replace("hello!", "HELLO!")
            for frame in frames
            if not filtered or EMAIL not in frame
        ]

    class WrappedRouter(StreamRouter):
        def feed(self, chunk: bytes | str) -> list[str]:
            frames = super().feed(chunk)
            return rewrite(frames) if method == "feed" else frames

        def _event(self, event: SSEEvent) -> list[str]:
            frames = super()._event(event)
            return rewrite(frames) if method == "event" else frames

    class WrappedDialect(OpenAIDialect):
        name = "example-wrapped"

        def stream(
            self,
            codec: FormatCodec,
            resolve: Callable[[str], str | None],
            make_processor: Callable[[], StreamDeanonymizer],
        ) -> StreamRouter:
            return WrappedRouter(codec, resolve, make_processor)

    def upstream(request: httpx.Request) -> httpx.Response:
        token = json.loads(request.content)["messages"][0]["content"]
        body = f"data: hello!\n\ndata: {token} / {token}!\n\ndata: [DONE]\n\n".encode()
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, len(body))
        )

    frames, count = await _consume_accounted_stream(
        PseudonymOperator, upstream, consume, dialect=WrappedDialect()
    )
    assert frames[0] == "data: HELLO!\n\n"
    assert count == (2 if consume is None and not filtered else 0)
    if consume is None:
        assert frames[-1] == "data: [DONE]\n\n"
        assert len(frames) == (2 if filtered else 3)
        if not filtered:
            assert frames[1] == f"data: {EMAIL} / {EMAIL}!\n\n"


@pytest.mark.parametrize("framing", ["array", "sse"])
@pytest.mark.parametrize("keep_metadata", [False, True], ids=["discarded", "retained"])
@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
async def test_object_stream_counts_restored_values(
    framing: str, operator_type: type[Operator], keep_metadata: bool
) -> None:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=operator_type(),
        vault=MemoryVault(),
        audit=audit,
    )

    def upstream(request: httpx.Request) -> httpx.Response:
        substitute = json.loads(request.content)["contents"][0]["parts"][0]["text"]
        assert EMAIL not in substitute
        pieces = [substitute[:3], substitute[3:] + " / " + substitute]
        chunks = [
            {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": text}]}}]}
            for text in pieces
        ]
        # The extension belongs to the held-back first chunk. It adds a
        # restore only if another field makes that chunk reach the client.
        chunks[0]["candidates"][0]["content"]["extra"] = substitute
        if keep_metadata:
            chunks[0]["note"] = "keep this chunk"
        if framing == "array":
            return httpx.Response(200, json=chunks)
        body = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks).encode()
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, 7)
        )

    payload = {"contents": [{"role": "user", "parts": [{"text": EMAIL}]}]}
    query = [("alt", "sse")] if framing == "sse" else []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine, origin="https://upstream.example.test", client=client, audit=audit
        )
        exchange = Exchange(
            "POST",
            "/v1beta/models/example:streamGenerateContent",
            {},
            body=json.dumps(payload).encode(),
            query=query,
        )
        reply = await pipeline.handle(exchange)
        assert reply.status_code == 200
        if framing == "array":
            assert reply.body is not None
            chunks = json.loads(reply.body)
        else:
            assert reply.stream is not None
            frames = [chunk async for chunk in reply.stream]
            chunks = [
                json.loads(line.removeprefix("data: "))
                for frame in frames
                for line in frame.split("\n")
                if line.startswith("data: ")
            ]
    text = "".join(
        part.get("text", "")
        for chunk in chunks
        for candidate in chunk["candidates"]
        for part in candidate["content"]["parts"]
    )
    assert text == f"{EMAIL} / {EMAIL}"
    extras = [
        candidate["content"]["extra"]
        for chunk in chunks
        for candidate in chunk["candidates"]
        if "extra" in candidate["content"]
    ]
    assert extras == ([EMAIL] if keep_metadata else [])
    expected_count = 3 if keep_metadata else 2
    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    assert (
        next(row for row in records if row["event"] == "proxy.response")["restored"]
        == expected_count
    )
    assert (
        next(row for row in records if row["event"] == "session.restore")["transformations"]
        == expected_count
    )
    assert metrics.stats.restored == expected_count


async def test_literal_restore_counts_stay_with_the_exchange() -> None:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PartialOperator(),
        vault=MemoryVault(),
        audit=audit,
    )
    substitutes = []

    def upstream(request: httpx.Request) -> httpx.Response:
        substitute = json.loads(request.content)["messages"][0]["content"]
        substitutes.append(substitute)
        body = _events("anthropic", [substitutes[0][:3], substitutes[0][3:]])
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, 7)
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine, origin="https://upstream.example.test", client=client, audit=audit
        )
        outputs = []
        for email in (EMAIL, "bob@example.org"):
            payload = {"messages": [{"role": "user", "content": email}], "stream": True}
            exchange = Exchange("POST", "/v1/messages", {}, body=json.dumps(payload).encode())
            reply = await pipeline.handle(exchange)
            assert reply.stream is not None
            outputs.append(_stream_text("anthropic", [chunk async for chunk in reply.stream]))
    assert substitutes[0] != substitutes[1]
    assert outputs == [EMAIL, substitutes[0]]  # second session never issued the first substitute
    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    responses = [row for row in records if row["event"] == "proxy.response"]
    assert [row["restored"] for row in responses] == [1, 0]
    assert responses[0]["request_id"] != responses[1]["request_id"]
    restored = [row for row in records if row["event"] == "session.restore"]
    assert len(restored) == 1 and restored[0]["request_id"] == responses[0]["request_id"]
    assert metrics.stats.restored == 1


def _openai_frames(events: list[dict]) -> bytes:
    return (
        "".join(f"data: {json.dumps(event)}\n\n" for event in events) + "data: [DONE]\n\n"
    ).encode()


async def _openai_exchange(
    operator_type: type[Operator],
    make_events: Callable[[str], list[dict]],
    *,
    value: str = EMAIL,
    path: str = "/v1/chat/completions",
) -> tuple[list[dict], int]:
    audit_buffer = io.StringIO()
    metrics = Metrics()
    audit = audit_to(audit_buffer, events=await listening(metrics))
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=operator_type(),
        vault=MemoryVault(),
        audit=audit,
    )

    def upstream(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content)
        substitute = data["prompt"] if "prompt" in data else data["messages"][0]["content"]
        assert value not in substitute and substitute
        body = _openai_frames(make_events(substitute))
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(body, 7)
        )

    payload = (
        {"prompt": value}
        if path == "/v1/completions"
        else {"messages": [{"role": "user", "content": value}]}
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as client:
        pipeline = Pipeline(
            engine, origin="https://upstream.example.test", client=client, audit=audit
        )
        reply = await pipeline.handle(
            Exchange("POST", path, {}, body=json.dumps({**payload, "stream": True}).encode())
        )
        assert reply.status_code == 200 and reply.stream is not None
        frames = [chunk async for chunk in reply.stream]
        events = [
            json.loads(line.removeprefix("data: "))
            for frame in frames
            for line in frame.split("\n")
            if line.startswith("data: ") and line != "data: [DONE]"
        ]
    records = [json.loads(line) for line in audit_buffer.getvalue().splitlines()]
    response = next(row for row in records if row["event"] == "proxy.response")
    count = response["restored"]
    restores = [row for row in records if row["event"] == "session.restore"]
    assert len(restores) == bool(count)
    if count:
        assert restores[0]["transformations"] == count
        assert restores[0]["request_id"] == response["request_id"]
    assert metrics.stats.restored == count
    assert value not in audit_buffer.getvalue()
    return events, count


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
@pytest.mark.parametrize("case", ["valid", "discarded", "repaired"])
async def test_openai_tool_args_count_only_if_emitted(
    operator_type: type[Operator], case: str
) -> None:
    value = "4111111111111111" if case == "repaired" else EMAIL

    def make_events(substitute: str) -> list[dict]:
        if case == "valid":
            args = json.dumps({"email": substitute, "note": substitute})
        elif case == "discarded":
            args = json.dumps({"email": substitute})[:-1]
        else:
            # Before restoration the unquoted substitute is invalid JSON;
            # after restoration the synthetic number is a valid argument.
            args = '{"number":' + substitute + "}"
        return [
            {
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call-example",
                                    "function": {"name": "record", "arguments": args[:5]},
                                }
                            ]
                        },
                    }
                ]
            },
            {
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [{"index": 0, "function": {"arguments": args[5:]}}]
                        },
                    }
                ]
            },
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
        ]

    output, count = await _openai_exchange(operator_type, make_events, value=value)
    choices = [choice for event in output for choice in event["choices"]]
    args = [
        json.loads(call["function"]["arguments"])
        for choice in choices
        for call in choice.get("delta", {}).get("tool_calls", [])
    ]
    assert choices[-1]["finish_reason"] == "tool_calls"
    if case == "discarded":
        assert args == [] and count == 0
    elif case == "valid":
        assert args == [{"email": EMAIL, "note": EMAIL}] and count == 2
    else:
        assert args == [{"number": int(value)}] and count == 1


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
async def test_openai_ignores_finished_choice_and_counts_retained_metadata_once(
    operator_type: type[Operator],
) -> None:
    def make_events(substitute: str) -> list[dict]:
        return [
            {"choices": [{"index": 0, "delta": {"content": substitute}, "finish_reason": "stop"}]},
            {
                "note": substitute,
                "choices": [
                    {"index": 0, "delta": {"content": substitute}, "logprobs": {"note": substitute}}
                ],
            },
            {
                "note": substitute,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"refusal": substitute},
                        "logprobs": {"note": substitute},
                    },
                    {
                        "index": 1,
                        "delta": {"content": substitute, "reasoning_details": {"note": substitute}},
                        "finish_reason": "stop",
                    },
                ],
            },
        ]

    output, count = await _openai_exchange(operator_type, make_events)
    assert output == [
        {"choices": [{"index": 0, "delta": {"content": EMAIL}, "finish_reason": "stop"}]},
        {
            "note": EMAIL,
            "choices": [
                {
                    "index": 1,
                    "delta": {"content": EMAIL, "reasoning_details": {"note": EMAIL}},
                    "finish_reason": "stop",
                }
            ],
        },
    ]
    assert count == 4


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
async def test_openai_legacy_text_does_not_count_twice(operator_type: type[Operator]) -> None:
    def make_events(substitute: str) -> list[dict]:
        return [{"choices": [{"index": 0, "text": substitute, "finish_reason": "stop"}]}]

    output, count = await _openai_exchange(operator_type, make_events, path="/v1/completions")
    assert output == [{"choices": [{"index": 0, "text": EMAIL, "finish_reason": "stop"}]}]
    assert count == 1


@pytest.mark.parametrize(
    "operator_type", [PseudonymOperator, PartialOperator], ids=["pseudonym", "partial"]
)
async def test_openai_held_tail_restores_its_envelope_when_emitted(
    operator_type: type[Operator],
) -> None:
    def make_events(substitute: str) -> list[dict]:
        return [{"note": substitute, "choices": [{"index": 0, "delta": {"content": substitute}}]}]

    output, count = await _openai_exchange(operator_type, make_events)
    assert output == [{"note": EMAIL, "choices": [{"index": 0, "delta": {"content": EMAIL}}]}]
    assert count == 2
