"""Use AsyncOpenAI with Privyx and a mock provider in the same process."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import uvicorn
from fastapi import Request
from fastapi.responses import Response, StreamingResponse
from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from privyx import Privyx
from privyx.core import Exchange
from privyx.providers import GenericProvider
from privyx.proxy import Pipeline

EMAIL = "ana@example.com"
CONTACT = {"email": EMAIL, "id": 1, "active": True}
MODEL = "mock-chat"
PREFIX = "Email: "
MOCK_KEY = "mock-key"
MOCK_ORIGIN = "http://upstream.invalid"
MOCK_PATH = "/mock/chat/completions"
CHAT_PATH = "/v1/chat/completions"

MockUpstream = Callable[[httpx.Request], Awaitable[httpx.Response]]


class Contact(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    id: int
    active: bool


class ByteStream(httpx.AsyncByteStream):
    """Adapt the reply iterator without buffering. HTTPX closes it with the response."""

    def __init__(self, chunks: AsyncIterator[str | bytes]) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.chunks:
            yield chunk.encode("utf-8") if isinstance(chunk, str) else chunk

    async def aclose(self) -> None:
        if close := getattr(self.chunks, "aclose", None):
            await close()


class ChatTransport(httpx.AsyncBaseTransport):
    """Send the example's only SDK route through Privyx in memory."""

    def __init__(self, pipeline: Pipeline) -> None:
        self.pipeline = pipeline

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.raw_path.partition(b"?")[0] != CHAT_PATH.encode():
            return httpx.Response(404, json={"error": {"message": "Unsupported path"}})
        if request.method != "POST":
            return httpx.Response(
                405, headers={"allow": "POST"}, json={"error": {"message": "Use POST"}}
            )

        reply = await self.pipeline.handle(
            Exchange(
                method=request.method,
                path=CHAT_PATH,
                headers=request.headers,
                body=await request.aread(),
                query=request.url.params.multi_items(),
            )
        )
        headers = httpx.Headers(reply.headers)
        if reply.media_type:
            headers.setdefault("content-type", reply.media_type)
        if reply.stream is not None:
            return httpx.Response(
                reply.status_code, headers=headers, stream=ByteStream(reply.stream)
            )
        return httpx.Response(reply.status_code, headers=headers, content=reply.body)


async def mock_upstream(request: httpx.Request) -> httpx.Response:
    """Echo the placeholder in either a JSON reply or an SSE stream."""
    assert request.method == "POST" and request.url.path == MOCK_PATH
    payload = json.loads(request.content)
    content = payload["messages"][0]["content"]
    contact = None if payload.get("stream") else json.loads(content)
    token = content if contact is None else contact["email"]
    assert re.fullmatch(r"<PRIVYX_EMAIL_[0-9A-F]+>", token), "Expected a masked email"
    envelope = {"id": "chatcmpl-mock", "created": 0, "model": MODEL}
    if contact is not None:
        message = {"role": "assistant", "content": json.dumps(contact)}
        return httpx.Response(
            200,
            json={
                **envelope,
                "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
            },
        )

    async def events() -> AsyncIterator[str]:
        split = len(token) // 2
        for content in (PREFIX, token[:split], token[split:], None):
            choice = {"index": 0, "delta": {"content": content}, "finish_reason": None}
            if content is None:
                choice = {"index": 0, "delta": {}, "finish_reason": "stop"}
            chunk = {**envelope, "object": "chat.completion.chunk", "choices": [choice]}
            yield f"data: {json.dumps(chunk)}\n\n"
        yield "data: [DONE]\n\n"

    return httpx.Response(
        200, headers={"content-type": "text/event-stream"}, stream=ByteStream(events())
    )


def example_app(directory: str, origin: str) -> Privyx:
    # An explicit config skips discovery of the user's files.
    config = Path(directory) / "privyx.yaml"
    config.write_text("{}\n", encoding="utf-8")
    return Privyx(
        config=config,
        upstream_url="",
        provider={"type": "generic", "base_url": origin + MOCK_PATH, "api_key": MOCK_KEY},
        proxy={
            "mode": "gateway",
            "routes": {CHAT_PATH: "openai"},
            "passthrough_unknown": False,
            "tap": False,
        },
        detectors={"regex": {"enabled": True, "builtins": True, "disable": []}},
        policy={"type": "strict", "allowed": ["EMAIL"]},
        operator={"type": "pseudonym"},
        token={
            "namespace": "PRIVYX",
            "format": "<{namespace}_{type}_{id}>",
            "compact": False,
            "label_format": "",
        },
        anchor={"secret": ""},
        vault={"type": "memory"},
        session={"strategy": "ephemeral"},
        features={"audit": False, "directive": False, "tracing": False},
        plugins={"enabled": False},
    )


@asynccontextmanager
async def sdk_client(upstream: MockUpstream = mock_upstream) -> AsyncIterator[AsyncOpenAI]:
    with TemporaryDirectory() as directory, socket.create_server(("127.0.0.1", 0)) as listener:
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        px = example_app(directory, origin)

        async def mock_route(request: Request) -> Response:
            response = await upstream(
                httpx.Request(request.method, str(request.url), content=await request.body())
            )
            if response.is_stream_consumed:
                return Response(response.content, response.status_code, response.headers)

            async def body() -> AsyncIterator[bytes]:
                try:
                    async for chunk in response.aiter_raw():
                        yield chunk
                finally:
                    await response.aclose()

            return StreamingResponse(body(), response.status_code, response.headers)

        # Both endpoints share the listener. The gateway forwards to the mock route.
        px.router.add_api_route(MOCK_PATH, mock_route, methods=["POST"])
        server = uvicorn.Server(
            uvicorn.Config(
                px.asgi(),
                lifespan="on",
                ws="none",
                log_level="warning",
                timeout_graceful_shutdown=5,
            )
        )
        serving = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            # Uvicorn runs Privyx's ASGI startup before serving requests.
            async with asyncio.timeout(10):
                while not server.started:
                    if serving.done():
                        await serving
                        raise RuntimeError("Privyx failed to start")
                    await asyncio.sleep(0.01)
            async with AsyncOpenAI(
                base_url=f"{origin}/v1",
                api_key=MOCK_KEY,
                timeout=10,
                max_retries=0,
            ) as client:
                yield client
        finally:
            # Close the SDK first, then let ASGI shutdown close Privyx's resources.
            server.should_exit = True
            await serving


@asynccontextmanager
async def sdk_client_in_memory(
    upstream: MockUpstream = mock_upstream,
    *,
    upstream_client: httpx.AsyncClient | None = None,
) -> AsyncIterator[AsyncOpenAI]:
    """Open the engine and wire up separate SDK and mock upstream clients."""
    with TemporaryDirectory() as directory:
        px = example_app(directory, MOCK_ORIGIN)
        async with AsyncExitStack() as stack:
            engine = await stack.enter_async_context(px.engine())
            if upstream_client is None:
                upstream_client = await stack.enter_async_context(
                    httpx.AsyncClient(transport=httpx.MockTransport(upstream), trust_env=False)
                )
            provider = GenericProvider(base_url=MOCK_ORIGIN + MOCK_PATH, api_key=MOCK_KEY)
            stack.push_async_callback(provider.close)
            pipeline = Pipeline(
                engine,
                provider,
                gateway=True,
                routes={CHAT_PATH: "openai"},
                passthrough_unknown=False,
                session_strategy="ephemeral",
                client=upstream_client,
            )
            stack.push_async_callback(pipeline.close)
            sdk_http = httpx.AsyncClient(transport=ChatTransport(pipeline), trust_env=False)
            async with AsyncOpenAI(
                base_url="http://privyx.invalid/v1",
                api_key=MOCK_KEY,
                http_client=sdk_http,
                timeout=10,
                max_retries=0,
            ) as client:
                yield client


async def main(*, no_server: bool = False) -> None:
    open_client = sdk_client_in_memory if no_server else sdk_client
    async with open_client() as client:
        reply = await client.chat.completions.create(
            model=MODEL, messages=[{"role": "user", "content": json.dumps(CONTACT)}]
        )
        restored = reply.choices[0].message.content
        assert restored is not None
        contact = Contact.model_validate_json(restored, strict=True)
        assert contact.model_dump() == CONTACT
        print(f"Validated contact: {contact.email}")

        stream = await client.chat.completions.create(
            model=MODEL, messages=[{"role": "user", "content": EMAIL}], stream=True
        )
        parts: list[str] = []
        # Leaving this context also closes the response if the caller is cancelled.
        async with stream:
            async for chunk in stream:
                if chunk.choices and (text := chunk.choices[0].delta.content):
                    parts.append(text)
        assert "".join(parts) == PREFIX + EMAIL
        print("".join(parts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-server", action="store_true", help="run without a listening socket")
    asyncio.run(main(no_server=parser.parse_args().no_server))
