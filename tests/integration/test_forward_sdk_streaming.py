"""Verify incremental text and stream cleanup through the forward listener."""

from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path
from typing import Any

import pytest

from .test_forward_proxy import (
    AUTH,
    HOST,
    PASSWORD,
    PROMPT,
    OriginLab,
    SeenRequest,
    _assert_masked,
    _origin,
    _proxy,
    _rule,
    _settled,
)

httpx2 = pytest.importorskip("httpx2")

MODEL = "fixture"
MESSAGES = [{"role": "user", "content": PROMPT}]
PATHS = {
    "openai": "/v1/chat/completions",
    "responses": "/v1/responses",
    "anthropic": "/v1/messages",
}
FINALS = {
    "openai": [("stop", "")],
    "responses": [("response.output_text.done", PROMPT), ("response.completed", PROMPT)],
    "anthropic": [("content_block_stop", ""), ("message_delta", "end_turn"), ("message_stop", "")],
}


def _event(kind: str, **fields: Any) -> bytes:
    return f"event: {kind}\ndata: {json.dumps(dict(type=kind, **fields))}\n\n".encode()


def _chat_chunk(text: str = "", *, finish: str | None = None) -> bytes:
    chunk = {
        "id": "chatcmpl_fixture",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": MODEL,
        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": finish}],
    }
    return f"data: {json.dumps(chunk)}\n\n".encode()


def _stream_events(dialect: str, request: SeenRequest) -> tuple[list[bytes], list[bytes]]:
    payload = json.loads(request.body)
    assert payload["stream"] is True
    echo = payload["input"] if dialect == "responses" else payload["messages"][0]["content"]
    prefix, token = echo.split("<", 1)
    assert prefix == "Contact " and token.startswith("PRIVYX_EMAIL_") and token.endswith(">")
    # Put the split inside the token, across separate SSE events.
    pieces = (prefix + "<" + token[:8], token[8:])
    if dialect == "openai":
        return [_chat_chunk(piece) for piece in pieces], [
            _chat_chunk(finish="stop"),
            b"data: [DONE]\n\n",
        ]
    if dialect == "responses":
        slot = {"item_id": "msg_fixture", "output_index": 0, "content_index": 0}
        response = {
            "id": "resp_fixture",
            "object": "response",
            "created_at": 0,
            "model": MODEL,
            "status": "completed",
            "output": [
                {
                    "id": "msg_fixture",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": echo, "annotations": []}],
                }
            ],
        }
        return [
            _event("response.output_text.delta", delta=piece, sequence_number=index, **slot)
            for index, piece in enumerate(pieces)
        ], [
            _event("response.output_text.done", text=echo, sequence_number=2, **slot),
            _event("response.completed", response=response, sequence_number=3),
        ]
    return [
        _event(
            "message_start",
            message={
                "id": "msg_fixture",
                "type": "message",
                "model": MODEL,
                "role": "assistant",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 0},
            },
        ),
        _event("content_block_start", index=0, content_block={"type": "text", "text": ""}),
        *[
            _event("content_block_delta", index=0, delta={"type": "text_delta", "text": piece})
            for piece in pieces
        ],
    ], [
        _event("content_block_stop", index=0),
        _event(
            "message_delta",
            delta={"stop_reason": "end_turn", "stop_sequence": None},
            usage={"output_tokens": 2},
        ),
        _event("message_stop"),
    ]


def _create_stream(client: Any, dialect: str) -> Any:
    if dialect == "openai":
        return client.chat.completions.create(model=MODEL, messages=MESSAGES, stream=True)
    if dialect == "responses":
        return client.responses.create(model=MODEL, input=PROMPT, stream=True)
    return client.messages.create(model=MODEL, messages=MESSAGES, max_tokens=64, stream=True)


def _sdk_event(dialect: str, event: Any) -> tuple[str, str]:
    if dialect == "openai":
        choice = event.choices[0]
        return choice.finish_reason or "text", choice.delta.content or ""
    if dialect == "responses":
        if event.type == "response.output_text.delta":
            return "text", event.delta
        if event.type == "response.output_text.done":
            return event.type, event.text
        assert event.type == "response.completed"
        assert event.response.status == "completed"
        return event.type, event.response.output_text
    if event.type == "content_block_delta":
        assert event.delta.type == "text_delta"
        return "text", event.delta.text
    if event.type == "message_delta":
        return event.type, event.delta.stop_reason
    return event.type, ""


def _read_text(dialect: str, event: Any, text: str) -> str:
    kind, delta = _sdk_event(dialect, event)
    if kind in {"message_start", "content_block_start"}:
        assert dialect == "anthropic"
        return text
    assert kind == "text"
    text += delta
    assert PROMPT.startswith(text)
    return text


async def _exercise_sync(client: Any, dialect: str, origin: OriginLab) -> None:
    loop = asyncio.get_running_loop()

    def consume(*, complete: bool) -> None:
        with _create_stream(client, dialect) as stream:
            text = ""
            while text != PROMPT:
                text = _read_text(dialect, next(stream), text)
            if complete:
                loop.call_soon_threadsafe(origin.provider.finish.set)
                assert [_sdk_event(dialect, event) for event in stream] == FINALS[dialect]
        assert stream.response.is_closed

    try:
        await asyncio.to_thread(consume, complete=False)
        await _assert_upstream_cancelled(origin)
        await asyncio.to_thread(consume, complete=True)
    finally:
        await asyncio.to_thread(client.close)


async def _exercise_async(client: Any, dialect: str, origin: OriginLab) -> None:
    restored = asyncio.Event()

    async def consume(stream: Any, *, complete: bool) -> None:
        async with stream:
            text = ""
            while text != PROMPT:
                text = _read_text(dialect, await anext(stream), text)
            if complete:
                origin.provider.finish.set()
                assert [_sdk_event(dialect, event) async for event in stream] == FINALS[dialect]
            else:
                restored.set()
                pytest.fail(f"Unexpected event from held stream: {await anext(stream)}")

    async with client:
        stream = await _create_stream(client, dialect)
        async with asyncio.TaskGroup() as group:
            task = group.create_task(consume(stream, complete=False))
            await restored.wait()
            task.cancel()
        assert task.cancelled() and stream.response.is_closed
        await _assert_upstream_cancelled(origin)
        await consume(await _create_stream(client, dialect), complete=True)


async def _assert_upstream_cancelled(origin: OriginLab) -> None:
    async with asyncio.timeout(2):
        await origin.provider.disconnect.wait()
    await _settled(origin)
    assert origin.provider.stream_sent.is_set()
    assert not origin.provider.finish.is_set()
    assert origin.provider.server.closed == 1


@pytest.mark.parametrize("dialect", PATHS)
@pytest.mark.parametrize("is_async", [False, True], ids=["sync", "async"])
async def test_sdk_restores_held_stream_and_reuses_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dialect: str, is_async: bool
) -> None:
    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    if dialect == "anthropic":
        sdk = pytest.importorskip("anthropic")
        client_type = sdk.AsyncAnthropic if is_async else sdk.Anthropic
        monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS", raising=False)
    else:
        sdk = pytest.importorskip("openai")
        client_type = sdk.AsyncOpenAI if is_async else sdk.OpenAI
        monkeypatch.delenv("OPENAI_ORG_ID", raising=False)
        monkeypatch.delenv("OPENAI_PROJECT_ID", raising=False)

    def stream(request: SeenRequest) -> tuple[list[bytes], list[bytes]]:
        return _stream_events(dialect, request)

    async with (
        _origin(tmp_path / "origin", stream=stream) as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, dialect)]) as lab,
        asyncio.timeout(10),
    ):
        transport_type = httpx2.AsyncClient if is_async else httpx2.Client
        transport = transport_type(
            proxy=httpx2.Proxy(lab.proxy_url, auth=("privyx", PASSWORD)),
            verify=ssl.create_default_context(cafile=lab.ca),
            trust_env=False,
            timeout=4,
        )
        url = origin.origin.url
        client = client_type(
            base_url=url if dialect == "anthropic" else url + "/v1",
            api_key=AUTH.removeprefix("Bearer "),
            http_client=transport,
            max_retries=0,
        )
        if is_async:
            await _exercise_async(client, dialect, origin)
        else:
            await _exercise_sync(client, dialect, origin)
        await _settled(origin)
        assert origin.provider.server.closed == 2
        assert len(origin.provider.seen) == 2
        for request in origin.provider.seen:
            _assert_masked(request)
            assert request.target == PATHS[dialect].encode()
            assert request.headers[b"host"].decode() == url.split("//", 1)[1]
            assert request.headers[b"authorization"] == AUTH.encode()
        assert origin.sni == [HOST, HOST]
