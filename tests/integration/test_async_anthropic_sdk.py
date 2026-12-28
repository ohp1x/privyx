"""The official async Messages SDK, without a listening socket."""

from __future__ import annotations

import asyncio
import functools
import json
import re
import socket
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest

from privyx import Privyx
from privyx.core import Session
from privyx.engine import PrivacyEngine

anthropic = pytest.importorskip("anthropic")
EMAIL = "alice@example.com"
ENDPOINT = "https://upstream.invalid/v1/messages"
OPTIONS = {"base_url": "https://privyx.invalid", "api_key": "unused", "max_retries": 0}
MESSAGES = [{"role": "user", "content": EMAIL}]


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("The in-process SDK attempted to use the network")

    for method in ("bind", "connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, method, unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)


@pytest.fixture
def app(tmp_path: Path) -> Privyx:
    config = tmp_path / "config.yaml"
    config.write_text("{}\n", encoding="utf-8")
    return Privyx(
        config,
        provider={"type": "anthropic", "base_url": ENDPOINT, "api_key": "mock-key"},
        vault={"type": "memory"},
        anchor={"secret": ""},
        features={"audit": False, "tracing": False, "directive": False},
    )


def masked(request: httpx.Request) -> str:
    assert request.method == "POST" and request.url == ENDPOINT
    assert request.headers["x-api-key"] == "mock-key"
    assert request.headers["anthropic-version"] == "2023-06-01"
    assert EMAIL.encode() not in request.content
    token = json.loads(request.content)["messages"][0]["content"]
    assert re.fullmatch(r"<PRIVYX_EMAIL_[0-9A-F]+>", token)
    return token


def message(text: str) -> dict[str, Any]:
    return {
        "id": "msg_fixture",
        "type": "message",
        "role": "assistant",
        "model": "fixture",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 8, "output_tokens": 4},
    }


@pytest.mark.parametrize("wrapped", [False, True], ids=["class", "partial-subclass"])
async def test_official_anthropic_batch_and_error_status(app: Privyx, wrapped: bool) -> None:
    class Client(anthropic.AsyncAnthropic):
        pass

    client_type = functools.partial(Client) if wrapped else anthropic.AsyncAnthropic
    calls: list[str] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(204)
        token = masked(request)
        calls.append(token)
        if json.loads(request.content)["model"] == "error":
            return httpx.Response(
                429,
                headers={"request-id": "req-limit"},
                json={"type": "error", "error": {"type": "rate_limit_error", "message": "retry"}},
            )
        return httpx.Response(200, headers={"request-id": "req-fixture"}, json=message(token))

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as borrowed:
        async with app.sdk_client(client_type, upstream_client=borrowed, **OPTIONS) as sdk:
            reply = await sdk.messages.create(model="fixture", max_tokens=10, messages=MESSAGES)
            assert reply.content[0].text == EMAIL
            assert reply._request_id == "req-fixture"
            with pytest.raises(anthropic.RateLimitError) as error:
                await sdk.messages.create(model="error", max_tokens=10, messages=MESSAGES)
            assert error.value.status_code == 429
            assert error.value.response.headers["request-id"] == "req-limit"
        assert not borrowed.is_closed
        assert (await borrowed.get(ENDPOINT)).status_code == 204
    assert len(calls) == 2


def event(name: str, **payload: Any) -> bytes:
    return f"event: {name}\ndata: {json.dumps({'type': name, **payload})}\n\n".encode()


class SplitStream(httpx.AsyncByteStream):
    def __init__(self, token: str, *, hold: bool = False) -> None:
        self.token = token
        self.hold = hold
        self.stalled = asyncio.Event()
        self.closed = asyncio.Event()
        self.closes = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        start = {**message(""), "content": [], "stop_reason": None}
        frames = [
            event("message_start", message=start),
            event("content_block_start", index=0, content_block={"type": "text", "text": ""}),
            event("content_block_delta", index=0, delta={"type": "text_delta", "text": "Mail "}),
            event(
                "content_block_delta",
                index=0,
                delta={"type": "text_delta", "text": self.token[:6]},
            ),
            event(
                "content_block_delta",
                index=0,
                delta={"type": "text_delta", "text": self.token[6:]},
            ),
        ]
        for raw in frames:
            # Split the SSE framing itself, not just the placeholder.
            for byte in raw:
                yield bytes([byte])
        if self.hold:
            self.stalled.set()
            await asyncio.Event().wait()
        yield event("content_block_stop", index=0)
        yield event(
            "message_delta",
            delta={"stop_reason": "end_turn", "stop_sequence": None},
            usage={"output_tokens": 4},
        )
        yield event("message_stop")

    async def aclose(self) -> None:
        self.closes += 1
        self.closed.set()


@pytest.mark.parametrize("mode", ["complete", "unread", "early", "cancel", "scope-cancel"])
async def test_official_anthropic_stream_restoration_and_borrowed_ownership(
    app: Privyx, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    streams: list[SplitStream] = []
    ended: list[str] = []
    finish = PrivacyEngine.end_ephemeral_session

    def end(engine: PrivacyEngine, session: Session, *, request_id: str | None = None) -> None:
        finish(engine, session, request_id=request_id)
        ended.append(session.session_id)

    def upstream(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(204)
        stream = SplitStream(masked(request), hold=mode != "complete")
        streams.append(stream)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    monkeypatch.setattr(PrivacyEngine, "end_ephemeral_session", end)
    async with (
        asyncio.timeout(10),
        httpx.AsyncClient(transport=httpx.MockTransport(upstream), trust_env=False) as borrowed,
    ):
        async with app.sdk_client(
            anthropic.AsyncAnthropic, upstream_client=borrowed, **OPTIONS
        ) as sdk:
            stream = await sdk.messages.create(
                model="fixture", max_tokens=10, messages=MESSAGES, stream=True
            )
            text: list[str] = []
            scope = anyio.CancelScope()

            async def consume() -> None:
                with scope:
                    async with stream:
                        if mode == "unread":
                            return
                        async for item in stream:
                            if (
                                item.type == "content_block_delta"
                                and item.delta.type == "text_delta"
                            ):
                                text.append(item.delta.text)
                                if mode == "early" and EMAIL in "".join(text):
                                    return

            if mode in {"cancel", "scope-cancel"}:
                task = asyncio.create_task(consume())
                try:
                    await streams[0].stalled.wait()
                    assert "".join(text) == f"Mail {EMAIL}"
                    assert not ended and not streams[0].closed.is_set()
                finally:
                    if mode == "scope-cancel":
                        scope.cancel()
                        await task
                    else:
                        task.cancel()
                        with pytest.raises(asyncio.CancelledError):
                            await task
            else:
                await consume()
            assert "".join(text) == ("" if mode == "unread" else f"Mail {EMAIL}")
            assert stream.response.is_closed and streams[0].closed.is_set()
            assert streams[0].closes == 1 and len(ended) == 1
        assert sdk.is_closed()
        assert not borrowed.is_closed
        assert (await borrowed.get(ENDPOINT)).status_code == 204
    assert len(ended) == 1


@pytest.mark.parametrize("cancel", [False, True])
async def test_official_anthropic_closes_owned_upstream(
    app: Privyx, monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    stream = None

    def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal stream
        stream = SplitStream(masked(request), hold=True)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    owned = httpx.AsyncClient(transport=httpx.MockTransport(upstream), trust_env=False)
    monkeypatch.setattr("privyx.proxy._pipeline.upstream_client", lambda **_: owned)
    async with asyncio.timeout(10), app.sdk_client(anthropic.AsyncAnthropic, **OPTIONS) as sdk:
        reply = await sdk.messages.create(
            model="fixture", max_tokens=10, messages=MESSAGES, stream=True
        )
        if cancel:

            async def consume() -> None:
                async with reply:
                    async for _ in reply:
                        pass

            task = asyncio.create_task(consume())
            try:
                assert stream is not None
                await stream.stalled.wait()
            finally:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
        else:
            async with reply:
                pass
        assert stream is not None and stream.closed.is_set()
        assert not owned.is_closed
    assert owned.is_closed
