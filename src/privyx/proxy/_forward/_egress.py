"""One validated socket destination, with the original HTTP and TLS identity."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from typing import Any

import httpcore
import httpx

from privyx.config import ForwardOrigin
from privyx.proxy._forward._policy import _Address, public_address

Resolver = Callable[[str, int], Awaitable[tuple[str, ...]]]
BATCH_LIMIT = 16 * 1024 * 1024
SSE_EVENT_LIMIT = 1024 * 1024
STREAM_LIMIT = 32 * 1024 * 1024
_LINE_END = re.compile(rb"\r\n|\r|\n")
_pinned: ContextVar[tuple[ForwardOrigin, _Address] | None] = ContextVar(
    "forward_peer", default=None
)


async def resolve(host: str, port: int) -> tuple[str, ...]:
    answers = await asyncio.get_running_loop().getaddrinfo(
        host + ".", port, type=socket.SOCK_STREAM
    )
    return tuple(dict.fromkeys(str(item[4][0]) for item in answers))


class Egress:
    def __init__(
        self,
        resolver: Resolver = resolve,
        permitted: Callable[[_Address], bool] = public_address,
    ) -> None:
        self._resolve = resolver
        self._permitted = permitted
        self._network = httpcore.AnyIOBackend()

    async def pin(self, origin: ForwardOrigin, limit: float) -> _Address:
        try:
            async with asyncio.timeout(limit):
                answers = await self._resolve(origin.host, origin.port)
            addresses = tuple(ipaddress.ip_address(answer) for answer in answers)
        except (OSError, ValueError):
            raise httpcore.ConnectError("Could not resolve destination") from None
        if not addresses or not all(map(self._permitted, addresses)):
            raise httpcore.ConnectError("Destination address denied")
        return addresses[0]

    async def connect(
        self, origin: ForwardOrigin, chosen: _Address, limit: float | None
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._network.connect_tcp(str(chosen), origin.port, timeout=limit)
        peer = stream.get_extra_info("server_addr")
        if not peer or ipaddress.ip_address(peer[0]) != chosen or peer[1] != origin.port:
            await stream.aclose()
            raise httpcore.ConnectError("Unexpected upstream peer")
        return stream


@contextmanager
def bind(origin: ForwardOrigin, address: _Address) -> Iterator[None]:
    token = _pinned.set((origin, address))
    try:
        yield
    finally:
        _pinned.reset(token)


class _BoundBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, origin: ForwardOrigin, egress: Egress) -> None:
        self._origin = origin
        self._egress = egress

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore backend signature
        local_address: str | None = None,
        socket_options: Iterable[
            tuple[int, int, int] | tuple[int, int, bytes | bytearray] | tuple[int, int, None, int]
        ]
        | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if (host, port) != (self._origin.host, self._origin.port):
            raise httpcore.ConnectError("Unexpected upstream origin")
        pinned = _pinned.get()
        if pinned is None or pinned[0] != self._origin:
            raise httpcore.ConnectError("Upstream address was not validated")
        stream = await self._egress.connect(self._origin, pinned[1], timeout)
        return _TLSOwner(stream) if self._origin.scheme == "https" else stream


class _TLSOwner(httpcore.AsyncNetworkStream):
    """Close the socket if the HTTP connection is cancelled before TLS takes ownership."""

    def __init__(self, stream: httpcore.AsyncNetworkStream) -> None:
        self._stream = stream

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore stream signature
    ) -> httpcore.AsyncNetworkStream:
        try:
            return await self._stream.start_tls(ssl_context, server_hostname, timeout)
        except asyncio.CancelledError:
            with suppress(OSError, httpcore.NetworkError):
                await self._stream.aclose()
            raise

    def get_extra_info(self, info: str) -> Any:
        return self._stream.get_extra_info(info)


@contextmanager
def _httpx_errors() -> Iterator[None]:
    try:
        yield
    except httpcore.ConnectError:
        raise httpx.ConnectError("Upstream connection failed") from None
    except httpcore.PoolTimeout:
        raise httpx.PoolTimeout("Upstream pool timed out") from None
    except httpcore.TimeoutException:
        raise httpx.TimeoutException("Upstream operation timed out") from None
    except (httpcore.NetworkError, httpcore.ProtocolError):
        raise httpx.TransportError("Upstream transport failed") from None


class _Body(httpx.AsyncByteStream):
    def __init__(self, reply: httpcore.Response, *, streaming: bool) -> None:
        self._reply = reply
        self._streaming = streaming

    async def __aiter__(self) -> AsyncIterator[bytes]:
        size = event = line = 0
        after_cr = False
        with _httpx_errors():
            async for data in self._reply.aiter_stream():
                size += len(data)
                if size > (STREAM_LIMIT if self._streaming else BATCH_LIMIT):
                    raise httpx.ReadError("Upstream body exceeds limit")
                if self._streaming:
                    chunk = data[1:] if after_cr and data.startswith(b"\n") else data
                    after_cr = data.endswith(b"\r")
                    start = 0
                    for match in _LINE_END.finditer(chunk):
                        line += match.start() - start
                        event = event + line + 2 if line else 0
                        if event > SSE_EVENT_LIMIT:
                            raise httpx.ReadError("Upstream SSE event exceeds limit")
                        line = 0
                        start = match.end()
                    line += len(chunk) - start
                    if event + line > SSE_EVENT_LIMIT:
                        raise httpx.ReadError("Upstream SSE event exceeds limit")
                yield data

    async def aclose(self) -> None:
        with _httpx_errors():
            await self._reply.aclose()


class BoundTransport(httpx.AsyncBaseTransport):
    def __init__(
        self, origin: ForwardOrigin, egress: Egress, context: ssl.SSLContext, limit: int
    ) -> None:
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Forward egress requires certificate and hostname verification")
        self._origin = origin
        self._pool = httpcore.AsyncConnectionPool(
            network_backend=_BoundBackend(origin, egress),
            ssl_context=context,
            http2=False,
            retries=0,
            max_connections=limit,
            max_keepalive_connections=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        port = url.port or (443 if url.scheme == "https" else 80)
        if (url.scheme, url.host, port) != (
            self._origin.scheme,
            self._origin.host,
            self._origin.port,
        ):
            raise httpx.ConnectError("Unexpected upstream origin")
        upstream = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=url.raw_scheme, host=url.raw_host, port=url.port, target=url.raw_path
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions={"timeout": request.extensions["timeout"]},
        )
        with _httpx_errors():
            reply = await self._pool.handle_async_request(upstream)
        headers = httpx.Headers(reply.headers)
        content_type = headers.get("content-type", "").partition(";")[0].strip().lower()
        if reply.status >= 400:
            await reply.aclose()
            rate = {
                key: value
                for key, value in headers.items()
                if key == "retry-after" or key.startswith("x-ratelimit-")
            }
            return httpx.Response(
                reply.status, headers=rate, json={"error": "Upstream request failed"}
            )
        if reply.status == 204:
            await reply.aclose()
            return httpx.Response(204)
        if (
            300 <= reply.status < 400
            or headers.get("content-encoding", "identity").lower() != "identity"
            or content_type not in {"application/json", "text/event-stream"}
        ):
            await reply.aclose()
            raise httpx.RemoteProtocolError("Unsupported upstream response")
        return httpx.Response(
            reply.status,
            headers=reply.headers,
            stream=_Body(reply, streaming=content_type == "text/event-stream"),
            extensions=reply.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()
