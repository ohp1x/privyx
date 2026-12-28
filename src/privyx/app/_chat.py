"""HTTPX adapter for in-process SDK dialects."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from functools import partial
from typing import TYPE_CHECKING, Any

import httpx

from privyx.core import Exchange

if TYPE_CHECKING:
    from privyx.providers import Provider
    from privyx.proxy import Pipeline

CHAT_PATH = "/v1/chat/completions"
RESPONSES_PATH = "/v1/responses"
MESSAGES_PATH = "/v1/messages"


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

    def __init__(self, pipeline: Pipeline, routes: frozenset[str]) -> None:
        self._pipeline = pipeline
        self._routes = routes
        self._closed = False

    async def aclose(self) -> None:
        self._closed = True

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._closed:
            raise RuntimeError("The Privyx chat transport is closed")
        path = request.url.raw_path.partition(b"?")[0].decode()
        if path not in self._routes:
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
                path=path,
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


def _sdk_http_client(client_type: Callable[..., Any], transport: httpx.AsyncBaseTransport) -> Any:
    """Keep ordinary HTTPX unless the selected Anthropic SDK needs HTTPX2."""
    candidate = client_type
    while isinstance(candidate, partial):
        candidate = candidate.func
    # OpenAI accepts ordinary HTTPX even when its annotation names HTTPX2.
    # Anthropic switched packages; check its declared parameter, not a version number.
    for cls in getattr(candidate, "__mro__", ()):
        if cls.__module__.partition(".")[0] == "anthropic":
            hint = getattr(cls.__init__, "__annotations__", {}).get("http_client")
            if hint is not None and "httpx2.AsyncClient" in str(hint):
                from privyx.app._httpx2 import _client

                return _client(transport)
    return httpx.AsyncClient(transport=transport, trust_env=False)


class _DialectProvider:
    """Keep gateway URL selection local to the SDK transport."""

    def __init__(self, provider: Provider, urls: dict[str, str]) -> None:
        self._provider = provider
        self._urls = urls

    def url(self, path: str, *, stream: bool) -> str:
        return self._urls.get(path, self._provider.url(path, stream=stream))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._provider, name)
