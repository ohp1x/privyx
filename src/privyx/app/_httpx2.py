"""Bridge HTTPX2 for SDKs that require it; the in-process transport stays HTTPX."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import httpx2


class _ResponseStream(httpx2.AsyncByteStream):
    def __init__(self, response: httpx.Response) -> None:
        self.response = response

    async def __aiter__(self) -> AsyncIterator[bytes]:
        # A batch response may already have been read by HTTPX's constructor.
        # Its underlying stream still holds the raw bytes; do not decode them twice.
        stream = self.response.stream
        assert isinstance(stream, httpx.AsyncByteStream)
        async for chunk in stream:
            yield chunk

    async def aclose(self) -> None:
        await self.response.aclose()


class _Transport(httpx2.AsyncBaseTransport):
    def __init__(self, transport: httpx.AsyncBaseTransport) -> None:
        self.transport = transport

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        response = await self.transport.handle_async_request(
            httpx.Request(
                request.method,
                str(request.url),
                headers=request.headers.raw,
                content=await request.aread(),
                extensions=request.extensions,
            )
        )
        return httpx2.Response(
            response.status_code,
            headers=response.headers.raw,
            stream=_ResponseStream(response),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self.transport.aclose()


def _client(transport: httpx.AsyncBaseTransport) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(transport=_Transport(transport), trust_env=False)
