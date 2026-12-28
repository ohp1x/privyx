"""A router's supplementary frames keep their own restoration counts."""

from __future__ import annotations

import json

import pytest

from privyx.dialects import AnthropicDialect, GeminiDialect, OllamaDialect, ResponsesDialect
from privyx.streaming import LineRouter, StreamingDeanonymizer
from privyx.streaming._accounting import FrameAccounting, frame_restorations
from privyx.token.codec import FormatCodec

MASKED = "masked-value"
ORIGINAL = "alice@example.com"
MAPPING = {MASKED: ORIGINAL}


def _make(accounting: FrameAccounting) -> StreamingDeanonymizer:
    return StreamingDeanonymizer(MAPPING, on_restore=accounting.record)


def _sse(payload: dict) -> str:
    return "data: " + json.dumps(payload) + "\n\n"


@pytest.mark.parametrize("line_stream", [False, True], ids=["gemini-sse", "ollama-lines"])
def test_object_error_frame_does_not_include_held_text_count(line_stream: bool) -> None:
    accounting = FrameAccounting()

    def make() -> StreamingDeanonymizer:
        return _make(accounting)

    if line_stream:
        full = make()
        router = LineRouter(
            OllamaDialect().objects(make, lambda text: full.feed(text) + full.flush())
        )
        first = json.dumps({"message": {"content": MASKED}, "done": False}) + "\n"
        error = json.dumps({"error": f"{MASKED} / {MASKED}!"}) + "\n"
    else:
        router = GeminiDialect().stream(FormatCodec.default(), MAPPING.get, make)
        first = _sse({"candidates": [{"content": {"parts": [{"text": MASKED}]}}]})
        error = _sse({"error": {"message": f"{MASKED} / {MASKED}!"}})
    frames = accounting.build(lambda: router.feed(first + error))
    counts = [frame_restorations(frame) for frame in frames]
    assert counts == ([0, 1, 2] if line_stream else [1, 2])
    assert ORIGINAL in frames[-2] and frames[-2].count(ORIGINAL) == 1
    assert frames[-1].count(ORIGINAL) == 2
    assert accounting.build(router.flush) == []


def test_responses_done_counts_buffered_call_separately() -> None:
    accounting = FrameAccounting()
    router = ResponsesDialect().stream(
        FormatCodec.default(), MAPPING.get, lambda: _make(accounting)
    )
    first = _sse(
        {"type": "response.function_call_arguments.delta", "delta": json.dumps({"to": MASKED})}
    )
    done = _sse(
        {
            "type": "response.function_call_arguments.done",
            "arguments": json.dumps({"to": MASKED, "also": MASKED}),
        }
    )
    frames = accounting.build(lambda: router.feed(first + done))
    assert [frame_restorations(frame) for frame in frames] == [1, 2]
    assert [frame.count(ORIGINAL) for frame in frames] == [1, 2]


def test_anthropic_eof_counts_each_buffered_tool_frame() -> None:
    accounting = FrameAccounting()
    router = AnthropicDialect().stream(
        FormatCodec.default(), MAPPING.get, lambda: _make(accounting)
    )
    first = _sse(
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": json.dumps({"to": MASKED})},
        }
    )
    second = _sse(
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {
                "type": "input_json_delta",
                "partial_json": json.dumps({"to": MASKED, "also": MASKED}),
            },
        }
    )
    assert accounting.build(lambda: router.feed(first + second)) == []
    frames = accounting.build(router.flush)
    assert [frame_restorations(frame) for frame in frames] == [1, 2]
    assert [frame.count(ORIGINAL) for frame in frames] == [1, 2]


def test_custom_router_returning_plain_frames_has_conservative_counts() -> None:
    accounting = FrameAccounting()
    resolve = accounting.counting(MAPPING.get)

    def build() -> list[str]:
        return ["hello!", f"{resolve(MASKED)} / {resolve(MASKED)}!"]

    frames = accounting.build(build)
    assert frames == ["hello!", f"{ORIGINAL} / {ORIGINAL}!"]
    assert [frame_restorations(frame) for frame in frames] == [0, 2]
    assert type(build()[0]) is str
