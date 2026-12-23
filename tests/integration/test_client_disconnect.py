"""A client that drops a stream must not leave its ephemeral session behind.

Each app runs under a real uvicorn server: only there does Starlette cancel the
stream when the client disconnects (uvicorn reports ASGI 2.3), which httpx's
ASGITransport never does.  The vault is SQLite, so a session that reached it
would still be there after the streams are gone.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import socket
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import uvicorn

pytest.importorskip("aiosqlite")

from privyx.config.schema import Settings  # noqa: E402
from privyx.detectors import RegexDetector  # noqa: E402
from privyx.engine import PrivacyEngine  # noqa: E402
from privyx.observability.audit import AuditLogger  # noqa: E402
from privyx.operators._pseudonym import PseudonymOperator  # noqa: E402
from privyx.policies import DefaultPolicy  # noqa: E402
from privyx.providers import GenericProvider  # noqa: E402
from privyx.proxy import Pipeline  # noqa: E402
from privyx.proxy._asgi import create_app  # noqa: E402
from privyx.testing import audit_to, services
from privyx.vaults._sqlite import SQLiteVault  # noqa: E402

STREAMS = 80
BODY = {"stream": True, "messages": [{"role": "user", "content": "mail alice@example.com"}]}
FRAME = (
    b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
    b'"delta":{"type":"text_delta","text":"hi"}}\n\n'
)


def _upstream(headers_sent: asyncio.Event) -> httpx.AsyncClient:
    """Answer once ``headers_sent`` is set with one frame, then never finish.

    Any path but ``/v1/messages`` gets a download, which is relayed unrestored.
    """

    async def handler(request: httpx.Request) -> httpx.Response:
        await headers_sent.wait()

        async def body() -> AsyncIterator[bytes]:
            yield FRAME
            await asyncio.sleep(60)

        sse = request.url.path == "/v1/messages"
        content_type = "text/event-stream" if sse else "application/octet-stream"
        return httpx.Response(200, headers={"content-type": content_type}, content=body())

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _app(mode: str, engine: PrivacyEngine, audit: AuditLogger, upstream: httpx.AsyncClient) -> Any:
    if mode == "transparent":
        proxy = Pipeline(engine, origin="http://up.test", client=upstream, audit=audit)
        return create_app(proxy)
    url = "http://up.test/v1/messages"
    provider = GenericProvider(base_url=url)
    settings = Settings(provider={"type": "anthropic", "base_url": url})
    return create_app(
        Pipeline(
            engine,
            provider,
            gateway=True,
            routes=dict(settings.proxy.routes),
            session_strategy=settings.session.strategy,
            audit=audit,
            client=upstream,
        ),
        settings,
    )


async def _drop_after_first_chunk(client: httpx.AsyncClient, url: str) -> None:
    async with client.stream("POST", url, json=BODY) as response:
        async for _ in response.aiter_bytes():
            break


async def _drop_before_headers(client: httpx.AsyncClient, url: str) -> None:
    # Only the wait for the response is short: under load, 80 connections can
    # take longer than that to be accepted, and a connect timeout is no drop.
    with contextlib.suppress(httpx.ReadTimeout):
        await client.post(url, json=BODY, timeout=httpx.Timeout(10.0, read=0.2))


@pytest.mark.parametrize(
    ("mode", "path"),
    [
        ("transparent", "/v1/messages"),
        ("gateway", "/v1/messages"),
        ("transparent", "/v1/files/f/content"),
    ],
    ids=["transparent", "gateway", "transparent-download"],
)
@pytest.mark.parametrize("early", [False, True], ids=["mid-stream", "before-headers"])
async def test_dropped_streams_leave_no_session(mode: str, path: str, early: bool) -> None:
    buf = io.StringIO()
    audit = audit_to(buf)
    vault = SQLiteVault(dsn=":memory:")
    await vault.open(services())
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=vault,
        audit=audit,
    )
    headers_sent = asyncio.Event()
    if not early:
        headers_sent.set()
    app = _app(mode, engine, audit, _upstream(headers_sent))
    # Already listening, so connections queue until the server accepts them.
    sock = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off"))
    serving = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        url = f"http://127.0.0.1:{sock.getsockname()[1]}{path}"
        drop = _drop_before_headers if early else _drop_after_first_chunk
        async with httpx.AsyncClient(limits=httpx.Limits(max_connections=None)) as client:
            await asyncio.gather(*(drop(client, url) for _ in range(STREAMS)))
        headers_sent.set()  # the upstream answers after every client has gone

        for _ in range(200):  # cleanup follows the disconnect; give it time
            if not await vault.list_sessions():
                break
            await asyncio.sleep(0.05)
        left = len(await vault.list_sessions())
    finally:
        # Requests still waiting on the upstream would hold the server's
        # shutdown forever: a failure above must fail the test, not hang it.
        headers_sent.set()
        server.should_exit = True
        await serving
        sock.close()
        await vault.close()

    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    responses = [r for r in records if r["event"] == "proxy.response"]
    assert left == 0
    assert sum(r["event"] == "session.deleted" for r in records) == STREAMS
    assert len(responses) == STREAMS
    assert all(r["aborted"] for r in responses)
    assert not any(r["event"] == "proxy.error" for r in records)


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
@pytest.mark.parametrize("limit", [None, 1], ids=["unlimited", "limited"])
@pytest.mark.parametrize("drop", [False, True], ids=["finished", "disconnected"])
async def test_in_flight_stream_on_real_connection(
    mode: str, limit: int | None, drop: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.app import Privyx

    release = asyncio.Event()
    calls = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if len(calls) > 1:
            return httpx.Response(200, content=b"ok")

        async def frames() -> AsyncIterator[bytes]:
            yield FRAME
            await release.wait()

        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=frames())

    monkeypatch.setattr(
        "privyx.proxy._pipeline.upstream_client",
        lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
    )

    def wrap_errors(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            try:
                await app(scope, receive, send)
            except Exception as exc:
                raise RuntimeError("request failed") from exc

        return middleware

    px = Privyx(
        proxy={"mode": mode},
        server={} if limit is None else {"max_in_flight": limit},
        vault={"type": "memory"},
        features={"audit": False},
        anchor={"secret": ""},
    )
    px.add_middleware(wrap_errors)
    app = px.asgi()
    with socket.create_server(("127.0.0.1", 0)) as sock:
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        serving = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{sock.getsockname()[1]}"
            ) as client:
                async with client.stream("POST", "/v1/messages", json=BODY) as stream:
                    chunks = stream.aiter_bytes()
                    assert await anext(chunks)
                    second = await client.post("/v1/messages", json=BODY)
                    assert second.status_code == (503 if limit else 200)
                    if limit:
                        assert second.content == b""
                    assert len(calls) == (1 if limit else 2)
                    assert (await client.get("/health")).status_code == 200
                    if not drop:
                        release.set()
                        async for _ in chunks:
                            pass
                for _ in range(100):
                    response = await client.post("/v1/messages", json=BODY)
                    if response.status_code != 503:
                        break
                    await asyncio.sleep(0.01)
                assert response.status_code == 200
        finally:
            release.set()
            server.should_exit = True
            await serving
