"""HTTPX adapter for in-process Chat Completions."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

import httpx

from privyx.core import Exchange

if TYPE_CHECKING:
    from privyx.proxy import Pipeline

CHAT_PATH = "/v1/chat/completions"


class _ByteStream(httpx.AsyncByteStream):
    """Adapt the reply iterator without buffering. HTTPX closes it with the response."""

    def __init__(self, chunks: AsyncIterator[str | bytes]) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.chunks:
            yield chunk.encode("utf-8") if isinstance(chunk, str) else chunk

    async def aclose(self) -> None:
        if close := getattr(self.chunks, "aclose", None):
            await close()


class _ChatTransport(httpx.AsyncBaseTransport):
    """Send Chat Completions through Privyx in memory."""

    def __init__(self, pipeline: Pipeline) -> None:
        self._pipeline = pipeline
        self._closed = False

    async def aclose(self) -> None:
        self._closed = True

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._closed:
            raise RuntimeError("The Privyx chat transport is closed")
        if request.url.raw_path.partition(b"?")[0] != CHAT_PATH.encode():
            return httpx.Response(404, json={"error": {"message": "Unsupported path"}})
        if request.method != "POST":
            return httpx.Response(
                405, headers={"allow": "POST"}, json={"error": {"message": "Use POST"}}
            )

        headers = httpx.Headers(request.headers)
        headers.pop("x-privyx-session", None)
        reply = await self._pipeline.handle(
            Exchange(
                method=request.method,
                path=CHAT_PATH,
                headers=headers,
                body=await request.aread(),
            )
        )
        headers = httpx.Headers(reply.headers)
        if reply.media_type:
            headers.setdefault("content-type", reply.media_type)
        if reply.stream is not None:
            return httpx.Response(
                reply.status_code, headers=headers, stream=_ByteStream(reply.stream)
            )
        return httpx.Response(reply.status_code, headers=headers, content=reply.body)
