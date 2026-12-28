"""``Privyx.asgi()``: the edge middleware around the router, and its lifespan."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

pytest.importorskip("fastapi")

from privyx.app import Privyx  # noqa: E402


def _recorder(calls: list[str]) -> Any:
    """A middleware factory whose middleware records its ``name`` on each HTTP request."""

    def factory(app: Any, *, name: str) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] == "http":
                calls.append(name)
            await app(scope, receive, send)

        return middleware

    return factory


async def test_middleware_runs_from_the_highest_priority_in() -> None:
    calls: list[str] = []
    px = Privyx(features={"audit": False})
    record = _recorder(calls)
    px.add_middleware(record, name="inner", priority=-5)
    px.add_middleware(record, name="first-of-ten", priority=10)
    px.add_middleware(record, name="default")
    px.add_middleware(record, name="second-of-ten", priority=10)

    transport = httpx.ASGITransport(app=px.asgi())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")  # every route goes through the edge

    assert response.json() == {"status": "ok"}
    assert calls == ["first-of-ten", "second-of-ten", "default", "inner"]


async def _lifespan(app: Any) -> AsyncIterator[None]:
    """Run ``app``'s lifespan around the body, as a server does."""
    inbox: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    outbox: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    await inbox.put({"type": "lifespan.startup"})
    task = asyncio.create_task(
        app({"type": "lifespan", "asgi": {"version": "3.0"}}, inbox.get, outbox.put)
    )
    assert (await asyncio.wait_for(outbox.get(), 10))["type"] == "lifespan.startup.complete"
    try:
        yield
    finally:
        await inbox.put({"type": "lifespan.shutdown"})
        assert (await asyncio.wait_for(outbox.get(), 10))["type"] == "lifespan.shutdown.complete"
        await task


async def test_a_stream_reaches_the_client_as_it_arrives(monkeypatch: pytest.MonkeyPatch) -> None:
    """The lifespan opens the pipeline, and a stream is relayed event by event, not buffered."""
    released = asyncio.Event()

    class Upstream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'data: {"choices":[{"delta":{"content":"one"}}]}\n\n'
            await released.wait()  # the rest only once the client has the first event
            yield b"data: [DONE]\n\n"

    def reply(request: httpx.Request) -> httpx.Response:
        sse = {"content-type": "text/event-stream"}
        return httpx.Response(200, headers=sse, stream=Upstream())

    monkeypatch.setattr(
        "privyx.proxy._pipeline.upstream_client",
        lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(reply)),
    )
    calls: list[str] = []
    px = Privyx(features={"audit": False}, vault={"type": "memory"}, anchor={"secret": ""})
    px.add_middleware(_recorder(calls), name="edge")
    app = px.asgi()

    body = json.dumps({"stream": True, "messages": [{"role": "user", "content": "hi"}]})
    requests = [{"type": "http.request", "body": body.encode(), "more_body": False}]
    sent: list[dict[str, Any]] = []
    first = asyncio.Event()

    async def receive() -> dict[str, Any]:
        if requests:
            return requests.pop(0)
        await asyncio.Event().wait()  # no disconnect: the client stays
        raise AssertionError

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if message["type"] == "http.response.body" and message.get("body"):
            first.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/chat/completions",
        "raw_path": b"/v1/chat/completions",
        "root_path": "",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "server": ("test", 80),
        "client": ("127.0.0.1", 1),
    }
    async for _ in _lifespan(app):
        task = asyncio.create_task(app(scope, receive, send))
        await asyncio.wait_for(first.wait(), 10)
        assert not released.is_set()  # the first event came while the upstream held the rest
        released.set()
        await asyncio.wait_for(task, 10)

    assert sent[0]["status"] == 200
    streamed = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    assert b'"one"' in streamed and streamed.endswith(b"data: [DONE]\n\n")
    assert calls == ["edge"]


@pytest.mark.parametrize("name", ["max_in_flight", "max_body_bytes"])
@pytest.mark.parametrize("value", [None, False, True, 0, -1, 1.5, "2"])
def test_server_limit_requires_a_positive_integer(name: str, value: Any) -> None:
    from pydantic import ValidationError

    from privyx.config.schema import ServerConfig

    with pytest.raises(ValidationError):
        ServerConfig.model_validate({name: value})
    assert getattr(ServerConfig.model_validate({name: 2}), name) == 2
    assert getattr(ServerConfig(), name) is None


@pytest.mark.parametrize("served", [None, {"/chat": "openai"}])
@pytest.mark.parametrize("ending", ["success", "error", "cancel"])
async def test_limit_covers_response_send_and_only_proxy_routes(served: Any, ending: str) -> None:
    from fastapi import APIRouter

    from privyx.config.schema import Settings
    from privyx.proxy._asgi import create_app
    from privyx.proxy._pipeline import Reply

    entered = asyncio.Event()
    release = asyncio.Event()
    calls = []

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            calls.append(exchange.path)
            return Reply(200, body=b"ok")

    router = APIRouter()

    @router.get("/plugin")
    async def plugin() -> str:
        return "local"

    def instance() -> Any:
        app = create_app(
            settings=Settings(server={"max_in_flight": 1}), router=router, served=served
        )
        app.state.pipeline = Pipeline()
        return app

    app = instance()
    scope = dict(type="http", method="POST", path="/chat", headers=[], query_string=b"")

    async def unread() -> Any:
        raise AssertionError("unexpected body read")

    async def slow_send(message: Any) -> None:
        if message["type"] == "http.response.body":
            entered.set()
            await release.wait()
            if ending == "error":
                raise RuntimeError("send failed")

    first = asyncio.create_task(app(scope.copy(), unread, slow_send))
    try:
        await asyncio.wait_for(entered.wait(), 3)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="http://test"
        ) as client:

            async def forbidden_body() -> AsyncIterator[bytes]:
                raise AssertionError("rejected request body was read")
                yield b""

            rejected = await client.post("/chat", content=forbidden_body())
            assert rejected.status_code == 503 and rejected.content == b""
            assert calls == ["/chat"]
            assert (await client.get("/health")).status_code == 200
            assert (await client.get("/metrics")).status_code == 404
            assert (await client.get("/plugin")).json() == "local"
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(instance()), base_url="http://test"
            ) as other:
                assert (await other.post("/chat")).status_code == 200
            if ending == "cancel":
                first.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await first
            else:
                release.set()
                if ending == "error":
                    with pytest.raises(RuntimeError, match="send failed"):
                        await first
                else:
                    await first
            assert (await client.post("/chat")).status_code == 200
    finally:
        release.set()
        await asyncio.gather(first, return_exceptions=True)


@pytest.mark.parametrize("hold", ["pipeline", "buffer"])
@pytest.mark.parametrize("body_limit", [False, True])
async def test_limit_surrounds_body_reading_and_response_buffering_middleware(
    hold: str, body_limit: bool
) -> None:
    from privyx.app._serve import compose
    from privyx.proxy._pipeline import Reply

    entered = asyncio.Event()
    release = asyncio.Event()
    reads = []

    def buffer(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            reads.append(await receive())
            messages = []

            async def collect(message: Any) -> None:
                messages.append(message)

            await app(scope, receive, collect)
            if hold == "buffer" and not entered.is_set():
                entered.set()
                await release.wait()
            for message in messages:
                await send(message)

        return middleware

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            if hold == "pipeline" and not entered.is_set():
                entered.set()
                await release.wait()
            return Reply(200, body=b"ok")

    limits = {"max_in_flight": 1}
    if body_limit:
        limits["max_body_bytes"] = 8
    px = Privyx(server=limits)
    px.add_middleware(buffer)
    stack, router = compose(px, px.settings)
    router.state.pipeline = Pipeline()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(stack), base_url="http://test"
    ) as client:
        first = asyncio.create_task(client.post("/v1/messages", content=b"first"))
        try:
            await asyncio.wait_for(entered.wait(), 3)

            async def unread() -> AsyncIterator[bytes]:
                raise AssertionError("without a body limit, reject before reading the upload")
                yield b""

            if body_limit:
                # Raw uploads are checked before concurrency admission sees the rewritten route.
                async def oversized_chunks() -> AsyncIterator[bytes]:
                    yield b"12345"
                    yield b"6789"

                for content in (b"123456789", oversized_chunks()):
                    oversized = await client.post("/v1/messages", content=content)
                    assert (oversized.status_code, oversized.content, len(reads)) == (413, b"", 1)
            second = await client.post(
                "/v1/messages", content=b"second" if body_limit else unread()
            )
            assert (second.status_code, len(reads)) == (503, 1)
            assert (await client.get("/health")).status_code == 200
        finally:
            release.set()
            assert (await first).status_code == 200


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
@pytest.mark.parametrize("read_body", [False, True])
@pytest.mark.parametrize("buffer_response", [False, True])
@pytest.mark.parametrize("body_limit", [False, True])
async def test_admission_uses_the_route_after_middleware_rewrites(
    mode: str, read_body: bool, buffer_response: bool, body_limit: bool
) -> None:
    from privyx.app._serve import compose
    from privyx.proxy._pipeline import Reply

    entered = asyncio.Event()
    release = asyncio.Event()
    calls = []
    reads = []

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            calls.append(exchange.path)
            entered.set()
            await release.wait()
            return Reply(200, body=b"ok")

    def rewrite(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            paths = {"/alias": "/local/status", "/local/status": "/v1/messages"}
            path = paths.get(scope["path"], scope["path"])
            await app(dict(scope, path=path, raw_path=path.encode()), receive, send)

        return middleware

    def reader(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            if read_body:
                reads.append((await receive())["body"])
            await app(scope, receive, send)

        return middleware

    limits = {"max_in_flight": 1}
    if body_limit:
        limits["max_body_bytes"] = 8
    px = Privyx(proxy={"mode": mode}, server=limits)

    @px.router.post("/local/status")
    async def local() -> str:
        return "local"

    def buffer(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            messages = []

            async def collect(message: Any) -> None:
                messages.append(message)

            await app(scope, receive, collect)
            for message in messages:
                await send(message)

        return middleware

    if buffer_response:
        px.add_middleware(buffer, priority=2)
    px.add_middleware(rewrite, priority=1)
    px.add_middleware(reader)
    stack, router = compose(px, px.settings)
    router.state.pipeline = Pipeline()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(stack), base_url="http://test"
    ) as client:
        first = asyncio.create_task(client.post("/v1/messages", content=b"one"))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            alias = await client.post("/alias", content=b"local")
            assert (alias.status_code, alias.json()) == (200, "local")
            second = await asyncio.wait_for(client.post("/local/status", content=b"two"), 2)
            assert (second.status_code, second.content) == (503, b"")
            if body_limit:
                # Neither rewrite direction may bypass the body limit, even at capacity.
                for path in ("/alias", "/local/status"):
                    oversized = await client.post(path, content=b"123456789")
                    assert (oversized.status_code, oversized.content) == (413, b"")
            assert calls == ["/v1/messages"]
            assert reads == ([b"one", b"local"] if read_body else [])
        finally:
            release.set()
            await first


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
@pytest.mark.parametrize("body_limit", [False, True])
async def test_admission_follows_body_dependent_rewrite(mode: str, body_limit: bool) -> None:
    from starlette.requests import Request

    from privyx.app._serve import compose
    from privyx.proxy._pipeline import Reply

    entered = asyncio.Event()
    release = asyncio.Event()
    received = []
    forwarded = []

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            forwarded.append(b"".join([chunk async for chunk in exchange.body]))
            entered.set()
            await release.wait()
            return Reply(200, body=b"ok")

    def rewrite(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            if scope["path"] == "/local/status":
                body = await Request(scope, receive).body()
                received.append(body)

                async def replay() -> Any:
                    return {"type": "http.request", "body": body}

                # The body was read on a local route; after the rewrite, the
                # actual proxy dispatch must still acquire a slot.
                scope = dict(scope, path="/v1/messages", raw_path=b"/v1/messages")
                await app(scope, replay, send)
            else:
                await app(scope, receive, send)

        return middleware

    limits = {"max_in_flight": 1}
    if body_limit:
        limits["max_body_bytes"] = 8
    px = Privyx(proxy={"mode": mode}, server=limits)

    @px.router.post("/local/status")
    async def local() -> str:
        return "local"

    px.add_middleware(rewrite)
    stack, router = compose(px, px.settings)
    router.state.pipeline = Pipeline()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(stack), base_url="http://test"
    ) as client:
        first = asyncio.create_task(client.post("/v1/messages", content=b"one"))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            denied = await client.post("/local/status", content=b"two")
            assert (denied.status_code, denied.content) == (503, b"")
            if body_limit:
                oversized = await client.post("/local/status", content=b"123456789")
                assert (oversized.status_code, oversized.content) == (413, b"")
            assert forwarded == [b"one"] and received == [b"two"]
        finally:
            release.set()
            await first
        assert (await client.post("/local/status", content=b"three")).status_code == 200
    assert received == [b"two", b"three"]
    assert forwarded == [b"one", b"three"]


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
@pytest.mark.parametrize("probe", ["disconnect", "stream"])
async def test_rejection_owns_response(mode: str, probe: str) -> None:
    from starlette.requests import Request
    from starlette.responses import StreamingResponse

    from privyx.app._serve import compose
    from privyx.proxy._pipeline import Reply

    entered = asyncio.Event()
    release = asyncio.Event()
    calls = []

    class Pipeline:
        async def handle(self, exchange: Any) -> Reply:
            calls.append(exchange.path)
            entered.set()
            await release.wait()
            return Reply(200, body=b"ok")

    def inspect(app: Any) -> Any:
        async def middleware(scope: Any, receive: Any, send: Any) -> None:
            if scope.get("probe") and probe == "disconnect":
                await Request(scope, receive).is_disconnected()
            if scope.get("probe") and probe == "stream":

                async def chunks() -> AsyncIterator[bytes]:
                    yield (await receive())["body"]

                await StreamingResponse(chunks())(scope, receive, send)
            else:
                await app(scope, receive, send)

        return middleware

    px = Privyx(proxy={"mode": mode}, server={"max_in_flight": 1})
    px.add_middleware(inspect)
    stack, router = compose(px, px.settings)
    router.state.pipeline = Pipeline()
    scope = dict(
        type="http",
        method="POST",
        path="/v1/messages",
        headers=[],
        query_string=b"",
        asgi={"spec_version": "2.4"},
    )
    messages = []
    reads = []

    async def receive() -> Any:
        reads.append(True)
        return {"type": "http.request", "body": b"ok"}

    async def send(message: Any) -> None:
        await asyncio.sleep(0)
        messages.append(message)

    first = asyncio.create_task(stack(scope.copy(), receive, send))
    try:
        await asyncio.wait_for(entered.wait(), 3)
        await stack(dict(scope, probe=True), receive, send)
        assert messages == [
            {"type": "http.response.start", "status": 503, "headers": [(b"content-length", b"0")]},
            {"type": "http.response.body", "body": b""},
        ]
        assert not reads and calls == ["/v1/messages"]
    finally:
        release.set()
        await first
    messages.clear()
    await stack(dict(scope, probe=True), receive, send)
    assert [m["status"] for m in messages if "status" in m] == [200]
    assert b"".join(m["body"] for m in messages if "body" in m) == b"ok"
    assert not messages[-1].get("more_body")
