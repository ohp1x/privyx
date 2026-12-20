from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest

from privyx import Privyx
from privyx.core import ConfigError, Session
from privyx.engine import PrivacyEngine
from privyx.policies import DefaultPolicy
from privyx.providers import GenericProvider
from privyx.proxy._cleanup import run_isolated
from privyx.vaults import MemoryVault

ENDPOINT = "https://upstream.invalid/custom/chat/completions"
CHAT = "https://privyx.invalid/v1/chat/completions"
EMAIL = "ana@example.com"


@pytest.fixture
def app(tmp_path: Path) -> Privyx:
    config = tmp_path / "privyx.yaml"
    config.write_text(
        f"""
provider:
  type: generic
  base_url: {ENDPOINT}
  api_key: mock-key
vault:
  type: memory
anchor:
  secret: ""
session:
  strategy: client
""",
        encoding="utf-8",
    )
    return Privyx(config=config)


def content(request: httpx.Request) -> str:
    assert request.method == "POST" and request.url == ENDPOINT
    assert request.headers["authorization"] == "Bearer mock-key"
    assert EMAIL.encode() not in request.content
    token = json.loads(request.content)["messages"][0]["content"]
    assert re.fullmatch(r"<PRIVYX_EMAIL_[0-9A-F]+>", token)
    return token


def payload(*, stream: bool = False) -> dict[str, Any]:
    return {"model": "mock", "messages": [{"role": "user", "content": EMAIL}], "stream": stream}


@pytest.mark.parametrize(
    "mode",
    [
        "unread",
        "task-cancel",
        "scope-unread",
        "scope-cancel",
        "scope-eof",
        "task-unread",
        "task-eof",
    ],
)
async def test_stream_cleanup_with_borrowed_client(
    app: Privyx, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    read = mode in {"task-cancel", "scope-cancel", "scope-eof", "task-eof"}
    scope = anyio.CancelScope()
    stalled = asyncio.Event()
    closing = asyncio.Event()
    allow_close = asyncio.Event()
    closed = 0
    ended: list[str] = []
    original_end = PrivacyEngine.end_ephemeral_session

    def end(engine: PrivacyEngine, session: Session, *, request_id: str | None = None) -> None:
        original_end(engine, session, request_id=request_id)
        ended.append(session.session_id)

    class Stream(httpx.AsyncByteStream):
        def __init__(self, token: str) -> None:
            self.token = token

        async def __aiter__(self) -> AsyncIterator[bytes]:
            split = len(self.token) // 2
            for part in (self.token[:split], self.token[split:]):
                chunk = {"choices": [{"index": 0, "delta": {"content": part}}]}
                yield f"data: {json.dumps(chunk)}\n\n".encode()
            if mode == "scope-eof":
                scope.cancel()
            if mode in {"scope-eof", "task-eof"}:
                return
            stalled.set()
            await asyncio.Future()

        async def aclose(self) -> None:
            nonlocal closed
            closing.set()
            if mode in {"task-unread", "task-eof"}:
                await allow_close.wait()
            await anyio.lowlevel.checkpoint()
            closed += 1

    def upstream(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(204)
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Stream(content(request))
        )

    monkeypatch.setattr(PrivacyEngine, "end_ephemeral_session", end)
    async with (
        asyncio.timeout(10),
        httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as borrowed,
    ):
        async with app.chat_transport(upstream_client=borrowed) as transport:
            async with httpx.AsyncClient(transport=transport) as client:
                opened = asyncio.Event()
                restored = asyncio.Event()

                async def consume() -> None:
                    with scope:
                        async with client.stream(
                            "POST",
                            CHAT,
                            json=payload(stream=True),
                            headers={"x-privyx-session": "sdk"},
                        ) as response:
                            assert response.status_code == 200
                            opened.set()
                            if not read:
                                if mode == "scope-unread":
                                    scope.cancel()
                                return
                            async for line in response.aiter_lines():
                                if EMAIL in line:
                                    restored.set()

                if mode in {"task-cancel", "scope-cancel"}:
                    task = asyncio.create_task(consume())
                    try:
                        await opened.wait()
                        await restored.wait()
                        await stalled.wait()
                        assert not ended and not closed
                    finally:
                        if mode == "scope-cancel":
                            scope.cancel()
                            await task
                        else:
                            task.cancel()
                            with pytest.raises(asyncio.CancelledError):
                                await task
                elif mode in {"task-unread", "task-eof"}:
                    task = asyncio.create_task(consume())
                    try:
                        await closing.wait()
                        assert not closed and not ended
                    finally:
                        task.cancel("during upstream close")
                        allow_close.set()
                        with pytest.raises(asyncio.CancelledError, match="during upstream close"):
                            await task
                else:
                    await consume()
                    assert not stalled.is_set()
                assert closed == 1 and len(ended) == 1
        assert len(ended) == 1
        assert (await borrowed.get(ENDPOINT)).status_code == 204


@pytest.mark.parametrize("mode", ["normal-exit", "scope-cancel", "task-client"])
async def test_owned_resources_and_route_guard(
    app: Privyx, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    calls: list[str] = []
    closing = asyncio.Event()
    allow_close = asyncio.Event()

    def upstream(request: httpx.Request) -> httpx.Response:
        assert request.url == ENDPOINT  # The SDK query and host stay in process.
        token = content(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": token}}]})

    class OwnedClient(httpx.AsyncClient):
        async def aclose(self) -> None:
            closing.set()
            if mode == "task-client":
                await allow_close.wait()
            await anyio.lowlevel.checkpoint()
            await super().aclose()
            calls.append("http")

    async def close_provider(provider: GenericProvider) -> None:
        await anyio.lowlevel.checkpoint()
        calls.append("provider")

    async def close_vault(vault: MemoryVault) -> None:
        await anyio.lowlevel.checkpoint()
        calls.append("vault")

    owned = OwnedClient(transport=httpx.MockTransport(upstream))
    monkeypatch.setattr("privyx.proxy._pipeline.upstream_client", lambda **kwargs: owned)
    monkeypatch.setattr(GenericProvider, "close", close_provider)
    monkeypatch.setattr(MemoryVault, "close", close_vault)

    scope = anyio.CancelScope()
    transport: httpx.AsyncBaseTransport

    async def run() -> None:
        nonlocal transport
        async with app.chat_transport() as transport:
            async with httpx.AsyncClient(transport=transport) as client:
                if mode == "normal-exit":
                    assert (
                        await client.post("https://privyx.invalid/v1/responses", json=payload())
                    ).status_code == 404
                    assert (await client.get(CHAT)).status_code == 405
                    assert (await client.post(CHAT, content=EMAIL)).status_code == 400
                reply = await client.post(CHAT + "?sdk=local", json=payload())
                assert reply.json()["choices"][0]["message"]["content"] == EMAIL
            assert not calls and not owned.is_closed
            if mode == "scope-cancel":
                scope.cancel()
                await anyio.lowlevel.checkpoint()

    with anyio.fail_after(10):
        if mode == "task-client":
            task = asyncio.create_task(run())
            try:
                await closing.wait()
                assert not calls
            finally:
                task.cancel("during client close")
                allow_close.set()
                with pytest.raises(asyncio.CancelledError, match="during client close"):
                    await task
        else:
            with scope:
                await run()
    assert owned.is_closed and calls == ["http", "provider", "vault"]

    if mode == "normal-exit":
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(RuntimeError, match="transport is closed"):
                await client.post(CHAT, json=payload())


async def test_cancelled_engine_setup_closes_vault(
    app: Privyx, monkeypatch: pytest.MonkeyPatch
) -> None:
    opening = asyncio.Event()
    closed: list[MemoryVault] = []
    scope = anyio.CancelScope()
    group = anyio.create_task_group()

    async def open_vault(vault: MemoryVault, services: object) -> None:
        await group.__aenter__()

    async def open_policy(policy: DefaultPolicy, services: object) -> None:
        opening.set()
        await asyncio.Future()

    async def close_vault(vault: MemoryVault) -> None:
        await anyio.lowlevel.checkpoint()
        await group.__aexit__(None, None, None)
        closed.append(vault)

    async def setup() -> None:
        with scope:
            async with app.chat_transport():
                pytest.fail("Cancelled setup opened a transport")

    monkeypatch.setattr(DefaultPolicy, "open", open_policy)
    monkeypatch.setattr(MemoryVault, "open", open_vault)
    monkeypatch.setattr(MemoryVault, "close", close_vault)
    with anyio.fail_after(10):
        task = asyncio.create_task(setup())
        try:
            await opening.wait()
        finally:
            scope.cancel()
            await task
    assert len(closed) == 1


@pytest.mark.parametrize("mode", ["scope", "task"])
async def test_cancellation_during_engine_rollback(
    app: Privyx, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    scope = anyio.CancelScope()
    closing = asyncio.Event()
    release = asyncio.Event()
    closed = False
    failure = RuntimeError("policy setup failed")

    async def fail_policy(policy: DefaultPolicy, services: object) -> None:
        raise failure

    async def close_vault(vault: MemoryVault) -> None:
        nonlocal closed
        closing.set()
        await release.wait()
        closed = True

    async def setup() -> None:
        with scope:
            async with app.chat_transport():
                pytest.fail("A failed policy opened a transport")

    monkeypatch.setattr(DefaultPolicy, "open", fail_policy)
    monkeypatch.setattr(MemoryVault, "close", close_vault)
    async with asyncio.timeout(10):
        task = asyncio.create_task(setup())
        await closing.wait()
        if mode == "scope":
            scope.cancel()
        else:
            task.cancel()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        release.set()
        with pytest.raises(RuntimeError) as raised:
            await task
    assert raised.value is failure and closed


async def test_cleanup_error_reaches_cancelled_caller() -> None:
    closing = asyncio.Event()
    allow_close = asyncio.Event()

    async def close() -> None:
        closing.set()
        await allow_close.wait()
        raise RuntimeError("close failed")

    with anyio.fail_after(10):
        task = asyncio.create_task(run_isolated(close()))
        try:
            await closing.wait()
        finally:
            task.cancel()
            allow_close.set()
            with pytest.raises(RuntimeError, match="close failed"):
                await task


async def test_concurrent_requests_use_independent_sessions(app: Privyx) -> None:
    emails = [EMAIL, "bob@example.com"]
    both_arrived = asyncio.Event()
    tokens: list[str] = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        assert all(email.encode() not in request.content for email in emails)
        masked = json.loads(request.content)["messages"][0]["content"]
        tokens.append(masked)
        if len(tokens) == 2:
            both_arrived.set()
        await both_arrived.wait()
        return httpx.Response(200, json={"choices": [{"message": {"content": masked}}]})

    async with (
        asyncio.timeout(10),
        httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as borrowed,
        app.chat_transport(upstream_client=borrowed) as transport,
        httpx.AsyncClient(transport=transport) as client,
    ):

        async def round_trip(email: str) -> str:
            body = {"model": "mock", "messages": [{"role": "user", "content": email}]}
            reply = await client.post(CHAT, json=body)
            return reply.json()["choices"][0]["message"]["content"]

        assert await asyncio.gather(*(round_trip(email) for email in emails)) == emails
    assert len(tokens) == 2 and tokens[0] == tokens[1]


@pytest.mark.parametrize(
    ("kind", "endpoint"),
    [
        ("google", "https://upstream.invalid/v1"),
    ],
)
async def test_provider_must_be_supported(kind: str, endpoint: str) -> None:
    app = Privyx(provider={"type": kind, "base_url": endpoint})
    async with (
        asyncio.timeout(10),
        httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _: pytest.fail("Upstream called during setup"))
        ) as borrowed,
    ):
        with pytest.raises(ConfigError, match="openai, anthropic, and generic"):
            async with app.chat_transport(upstream_client=borrowed):
                pytest.fail("An unsupported provider opened")
        assert not borrowed.is_closed


@pytest.mark.parametrize(
    ("kind", "path", "request_body", "reply_body"),
    [
        (
            "openai",
            "/v1/responses",
            {"model": "mock", "input": EMAIL},
            {"output": [{"type": "message", "content": [{"type": "output_text", "text": EMAIL}]}]},
        ),
        (
            "anthropic",
            "/v1/messages",
            {"model": "mock", "max_tokens": 20, "messages": [{"role": "user", "content": EMAIL}]},
            {"content": [{"type": "text", "text": EMAIL}]},
        ),
    ],
)
async def test_sdk_dialects_restore_structured_replies(
    kind: str, path: str, request_body: dict[str, Any], reply_body: dict[str, Any]
) -> None:
    seen: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.path == path
        assert EMAIL.encode() not in request.content
        return httpx.Response(200, json=reply_body)

    app = Privyx(provider={"type": kind, "base_url": "https://upstream.invalid/v1/chat/completions"})
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as borrowed,
        app.chat_transport(upstream_client=borrowed) as transport,
        httpx.AsyncClient(transport=transport) as client,
    ):
        response = await client.post(f"https://privyx.invalid{path}", json=request_body)
        assert response.status_code == 200
        assert EMAIL in response.text
    assert len(seen) == 1


async def test_responses_stream_restores_split_placeholder() -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        assert EMAIL.encode() not in request.content
        masked = json.loads(request.content)["input"]
        events = [
            {"type": "response.output_text.delta", "delta": masked[: len(masked) // 2]},
            {"type": "response.output_text.delta", "delta": masked[len(masked) // 2 :]},
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=httpx.ByteStream(
                b"".join(
                    f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode()
                    for e in events
                )
            ),
        )

    app = Privyx(provider={"type": "openai", "base_url": "https://upstream.invalid/v1"})
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as borrowed,
        app.chat_transport(upstream_client=borrowed) as transport,
        httpx.AsyncClient(transport=transport) as client,
    ):
        async with client.stream(
            "POST", "https://privyx.invalid/v1/responses", json={"model": "m", "input": EMAIL}
        ) as response:
            body = "".join([line async for line in response.aiter_lines()])
        assert EMAIL in body


async def test_setup_failure_closes_provider_and_engine(
    app: Privyx, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    async def fail_open(provider: GenericProvider, services: object) -> None:
        calls.append("open")
        raise ConfigError("provider setup failed")

    async def close_provider(provider: GenericProvider) -> None:
        calls.append("provider")

    async def close_vault(vault: MemoryVault) -> None:
        calls.append("vault")

    monkeypatch.setattr(GenericProvider, "open", fail_open)
    monkeypatch.setattr(GenericProvider, "close", close_provider)
    monkeypatch.setattr(MemoryVault, "close", close_vault)

    async with asyncio.timeout(10), httpx.AsyncClient() as borrowed:
        with pytest.raises(ConfigError, match="provider setup failed"):
            async with app.chat_transport(upstream_client=borrowed):
                pytest.fail("A failed provider opened")
        assert not borrowed.is_closed
    assert calls == ["open", "provider", "vault"]
