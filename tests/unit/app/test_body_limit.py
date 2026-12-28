"""The ASGI ingress byte limit, at both server entry points."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from privyx.app import Privyx
from privyx.app._serve import compose
from privyx.proxy._asgi import create_app
from privyx.proxy._pipeline import Reply


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
@pytest.mark.parametrize("entry", ["compose", "create_app"])
@pytest.mark.parametrize("concurrent_limit", [False, True])
async def test_size_is_checked_before_proxy_dispatch(
    mode: str, entry: str, concurrent_limit: bool
) -> None:
    bodies = []
    seen = []

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            bodies.append(b"".join([chunk async for chunk in exchange.body]))
            return Reply(200, body=b"ok")

    def middleware(app: Any) -> Any:
        async def observe(scope: Any, receive: Any, send: Any) -> None:
            seen.append(scope["path"])
            await app(scope, receive, send)

        return observe

    limits = {"max_body_bytes": 4}
    if concurrent_limit:
        limits["max_in_flight"] = 1
    px = Privyx(proxy={"mode": mode}, server=limits)
    path = "/v1/chat/completions"
    if entry == "compose":
        px.add_middleware(middleware)
        stack, router = compose(px, px.settings)
    else:
        served = {path: "openai"} if mode == "gateway" else None
        stack = router = create_app(settings=px.settings, served=served)
    router.state.pipeline = Pipeline()

    async def chunks(*parts: bytes) -> AsyncIterator[bytes]:
        for part in parts:
            yield part

    async def unread() -> AsyncIterator[bytes]:
        raise AssertionError("oversized declared length must not read the body")
        yield b""

    async with httpx.AsyncClient(transport=httpx.ASGITransport(stack), base_url="http://test") as c:
        assert (await c.post(path, content=chunks(b"ab", b"cd"))).status_code == 200
        assert (await c.post(path, content=b"")).status_code == 200
        seen.clear()
        for content, headers in (
            (unread(), {"content-length": "5"}),
            (chunks(b"ab", b"cde"), {}),
            (chunks(b"ab", b"cde"), {"content-length": "1"}),
        ):
            response = await c.post(path, content=content, headers=headers)
            assert (response.status_code, response.content) == (413, b"")
        assert (await c.request("GET", "/health", content=b"12345")).status_code == 413
    assert bodies == [b"abcd", b""]
    assert not seen


async def test_upload_disconnect_does_not_reach_app() -> None:
    from privyx.proxy._body_limit import limit_request_body

    async def unreachable(*args: Any) -> None:
        raise AssertionError("a partial upload must not be dispatched or answered")

    parts = iter(
        [{"type": "http.request", "body": b"ab", "more_body": True}, {"type": "http.disconnect"}]
    )

    async def receive() -> Any:
        return next(parts)

    await limit_request_body(unreachable, maximum=4)(
        {"type": "http", "headers": []}, receive, unreachable
    )


async def test_disconnect_probe_preserves_the_buffered_body() -> None:
    from starlette.requests import Request

    from privyx.proxy._body_limit import limit_request_body

    async def probe(scope: Any, receive: Any, send: Any) -> None:
        request = Request(scope, receive)
        assert not await request.is_disconnected()
        assert await request.body() == b"data"
        assert (await receive())["type"] == "http.disconnect"

    parts = iter([{"type": "http.request", "body": b"data"}, {"type": "http.disconnect"}])

    async def receive() -> Any:
        return next(parts)

    async def send(message: Any) -> None:
        raise AssertionError("accepted request should reach the app")

    await limit_request_body(probe, maximum=4)({"type": "http", "headers": []}, receive, send)


@given(parts=st.lists(st.binary(max_size=16), max_size=12), maximum=st.integers(1, 64))
async def test_chunk_boundaries_do_not_change_admission(parts: list[bytes], maximum: int) -> None:
    from starlette.requests import Request
    from starlette.responses import Response

    from privyx.proxy._body_limit import limit_request_body

    bodies = []

    async def accepted(scope: Any, receive: Any, send: Any) -> None:
        bodies.append(await Request(scope, receive).body())
        await Response(status_code=200)(scope, receive, send)

    async def chunks() -> AsyncIterator[bytes]:
        for part in parts:
            yield part

    transport = httpx.ASGITransport(limit_request_body(accepted, maximum))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/", content=chunks())
    body = b"".join(parts)
    if len(body) <= maximum:
        assert response.status_code == 200 and bodies == [body]
    else:
        assert response.status_code == 413 and response.content == b"" and not bodies
