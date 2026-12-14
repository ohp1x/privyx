"""Authenticated loopback HTTP/1.1 with one request per connection or tunnel."""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import logging
import re
import ssl
from collections.abc import AsyncIterator, Coroutine, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from http import HTTPStatus
from typing import Protocol
from urllib.parse import parse_qsl

import h11
import httpcore

from privyx.config import ForwardOrigin, absolute_target, origin_target
from privyx.config.schema import ForwardConfig
from privyx.core import Exchange
from privyx.proxy import Pipeline, Reply
from privyx.proxy._forward._egress import Egress, bind
from privyx.proxy._forward._io import (
    Read,
    Refused,
    TLSChannel,
    Write,
    encode,
    read_body,
    read_head,
    write_reply,
)
from privyx.proxy._forward._policy import _Address
from privyx.proxy._headers import HOP_BY_HOP
from privyx.proxy._mask import AUTH_QUERY_PARAMS
from privyx.proxy._routing import matched_route

_log = logging.getLogger(__name__)
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_BAD_ESCAPE = re.compile(r"%(?![a-fA-F0-9]{2})")
_AUTH_HEADERS = {"authorization", "x-api-key", "x-goog-api-key", "cookie"}
_API_HEADERS = {"anthropic-version", "anthropic-beta", "openai-organization", "openai-project"}
_CREDENTIALS = {
    "openai": {"authorization"},
    "responses": {"authorization"},
    "anthropic": {"authorization", "x-api-key"},
    "gemini": {"authorization", "x-goog-api-key", "key"},
}


class Certificates(Protocol):
    def server_context(self, hostname: str, *, expected_fingerprint: str) -> ssl.SSLContext: ...


@dataclass(frozen=True, slots=True)
class Protect:
    routes: dict[str, str]
    pipeline: Pipeline


def _headers(message: h11.Request) -> tuple[dict[str, str], frozenset[str]]:
    raw = dict(message.headers)
    if len(raw) != len(message.headers):
        raise Refused(400)
    connection = raw.get(b"connection", b"")
    tokens = [part.strip().lower() for part in connection.split(b",")] if connection else []
    if any(not _TOKEN.fullmatch(token) for token in tokens):
        raise Refused(400)
    try:
        return {
            name.decode("ascii"): value.decode("ascii") for name, value in raw.items()
        }, frozenset(token.decode("ascii") for token in tokens)
    except UnicodeError:
        raise Refused(400) from None


def _length(headers: Mapping[str, str], limit: int) -> int:
    if {"transfer-encoding", "trailer", "expect"} & headers.keys():
        raise Refused(400)
    value = int(headers.get("content-length", "0"))
    if value > limit:
        raise Refused(413)
    return value


def _exchange_headers(
    headers: Mapping[str, str],
    connection: frozenset[str],
    dialect: str,
    origin: ForwardOrigin,
    path: str,
    query: str,
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    if "upgrade" in headers or "upgrade" in connection:
        raise Refused(426)
    if {
        "host",
        "content-length",
        "content-type",
        "content-encoding",
        "proxy-authorization",
    } & connection:
        raise Refused(400)
    if (
        headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"
        or headers.get("content-encoding", "identity").lower() != "identity"
    ):
        raise Refused(415)
    if _BAD_ESCAPE.search(query):
        raise Refused(400)
    try:
        params = parse_qsl(
            query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=32
        )
    except ValueError:
        raise Refused(400) from None
    auth = (_AUTH_HEADERS & headers.keys()) | {
        key.lower() for key, _ in params if key.lower() in AUTH_QUERY_PARAMS
    }
    if (auth and origin.scheme != "https") or not auth <= _CREDENTIALS[dialect] or len(auth) > 1:
        raise Refused(403)
    if auth & connection or sum(key.lower() == "key" for key, _ in params) > 1:
        raise Refused(400)
    if any(key.lower() == "key" and (key != "key" or not value) for key, value in params):
        raise Refused(400)
    for key, value in params:
        if key in {"key", "alt", "prettyPrint", "api-version"}:
            continue
        if (
            (key, value) == ("beta", "true")
            and dialect == "anthropic"
            and path.endswith("/messages")
        ):
            continue
        raise Refused(403)
    if sum(key == "beta" for key, _ in params) > 1:
        raise Refused(400)
    selected = (_API_HEADERS | auth | {"content-type"}) - connection - HOP_BY_HOP
    return {name: headers[name] for name in selected if name in headers}, params


class Listener:
    def __init__(
        self,
        config: ForwardConfig,
        protected: Mapping[ForwardOrigin, Protect],
        bypass: frozenset[ForwardOrigin],
        egress: Egress,
        ca: tuple[Certificates, str] | None,
    ) -> None:
        self.config = config
        self.protected = protected
        self.bypass = bypass
        self.egress = egress
        self.ca = ca
        self._credential = f"{config.auth.username}:{config.auth.password}".encode("ascii")
        self._clients: set[asyncio.Task[None]] = set()
        self._closing = False

    @asynccontextmanager
    async def listen(self, host: str, port: int) -> AsyncIterator[int]:
        if host not in {"127.0.0.1", "::1"}:
            raise ValueError("Forward listener requires literal loopback")
        server = await asyncio.start_server(
            self._accepted, host, port, backlog=self.config.max_connections
        )
        self._closing = False
        async with server:
            try:
                yield int(server.sockets[0].getsockname()[1])
            finally:
                self._closing = True
                server.close()
                pending = tuple(self._clients)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await server.wait_closed()

    def _accepted(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing or len(self._clients) >= self.config.max_connections:
            writer.close()
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self._clients.add(task)
        task.add_done_callback(self._clients.discard)

    def _authorized(self, headers: Mapping[str, str], connection: frozenset[str]) -> bool:
        scheme, _, value = headers.get("proxy-authorization", "").partition(" ")
        if scheme.lower() != "basic" or "proxy-authorization" in connection or len(value) > 600:
            return False
        try:
            return hmac.compare_digest(base64.b64decode(value, validate=True), self._credential)
        except ValueError:
            return False

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def read(size: int) -> bytes:
            async with asyncio.timeout(self.config.idle_timeout):
                return await reader.read(size)

        async def write(data: bytes) -> None:
            async with asyncio.timeout(self.config.idle_timeout):
                writer.write(data)
                await writer.drain()

        conn = h11.Connection(h11.SERVER)
        try:
            async with asyncio.timeout(self.config.idle_timeout):
                request = await read_head(conn, read, self.config.max_header_bytes)
            headers, connection = _headers(request)
            if not self._authorized(headers, connection):
                await write_reply(
                    conn, write, Reply(407, {"proxy-authenticate": 'Basic realm="Privyx"'})
                )
                return
            target = request.target.decode("ascii")
            if request.method == b"CONNECT":
                origin = ForwardOrigin.authority(target, "https", connect=True)
                if ForwardOrigin.authority(headers["host"], origin.scheme) != origin or _length(
                    headers, 0
                ):
                    raise Refused(400)
                if "upgrade" in headers or "upgrade" in connection:
                    raise Refused(400)
                if origin not in self.protected and origin not in self.bypass:
                    raise Refused(403)
                await read_body(conn, read, 0)
                await self._tunnel(origin, conn, reader, writer, write)
            else:
                origin, path, query = absolute_target(target)
                if origin.scheme != "http" or origin not in self.protected:
                    raise Refused(403)
                if ForwardOrigin.authority(headers["host"], "http") != origin:
                    raise Refused(421)
                path, _ = origin_target(path)
                await self._protect(
                    origin, path, query, conn, request, headers, connection, reader.read, write
                )
        except Refused as exc:
            await _refuse(conn, write, exc.status)
        except (ValueError, UnicodeError, h11.RemoteProtocolError):
            await _refuse(conn, write, 400)
        except (EOFError, OSError, TimeoutError, httpcore.NetworkError):
            pass
        except Exception as exc:
            _log.warning("Forward connection ended: %s", type(exc).__name__)
        finally:
            writer.close()
            try:
                async with asyncio.timeout(1):
                    await writer.wait_closed()
            except (OSError, TimeoutError):
                writer.transport.abort()

    async def _tunnel(
        self,
        origin: ForwardOrigin,
        outer: h11.Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        write: Write,
    ) -> None:
        try:
            address = await self.egress.pin(origin, self.config.connect_timeout)
            if origin in self.bypass:
                async with asyncio.timeout(self.config.connect_timeout):
                    upstream = await self.egress.connect(
                        origin, address, self.config.connect_timeout
                    )
                try:
                    await write(
                        encode(
                            outer,
                            h11.Response(
                                status_code=200, reason=b"Connection Established", headers=[]
                            ),
                        )
                    )
                    await self._relay(outer, reader, write, upstream)
                finally:
                    await upstream.aclose()
                return
        except (TimeoutError, httpcore.NetworkError, httpcore.TimeoutException):
            raise Refused(502) from None
        if self.ca is None:
            raise Refused(503)
        try:
            authority, fingerprint = self.ca
            context = authority.server_context(origin.host, expected_fingerprint=fingerprint)
        except Exception as exc:
            _log.warning("Forward certificate unavailable: %s", type(exc).__name__)
            raise Refused(503) from None
        await write(
            encode(
                outer, h11.Response(status_code=200, reason=b"Connection Established", headers=[])
            )
        )
        tls = TLSChannel(reader, writer, context)
        conn = h11.Connection(h11.SERVER)
        async with asyncio.timeout(self.config.connect_timeout):
            await tls.handshake(*outer.trailing_data)

        async def tls_write(data: bytes) -> None:
            async with asyncio.timeout(self.config.idle_timeout):
                await tls.write(data)

        try:
            async with asyncio.timeout(self.config.idle_timeout):
                request = await read_head(conn, tls.read, self.config.max_header_bytes)
            headers, connection = _headers(request)
            if ForwardOrigin.authority(headers["host"], "https") != origin:
                raise Refused(421)
            path, query = origin_target(request.target.decode("ascii"))
            await self._protect(
                origin,
                path,
                query,
                conn,
                request,
                headers,
                connection,
                tls.read,
                tls_write,
                address,
            )
        except Refused as exc:
            await _refuse(conn, tls_write, exc.status)
        except (ValueError, UnicodeError, h11.RemoteProtocolError):
            await _refuse(conn, tls_write, 400)
        with suppress(OSError, TimeoutError):
            async with asyncio.timeout(1):
                await tls.notify_close()

    async def _protect(
        self,
        origin: ForwardOrigin,
        path: str,
        query: str,
        conn: h11.Connection,
        request: h11.Request,
        headers: dict[str, str],
        connection: frozenset[str],
        read: Read,
        write: Write,
        address: _Address | None = None,
    ) -> None:
        entry = self.protected[origin]
        match = matched_route(path, entry.routes, aliases=False)
        if "upgrade" in connection or "upgrade" in headers:
            raise Refused(426)
        if request.method != b"POST" or match is None:
            raise Refused(403)
        selected, params = _exchange_headers(
            headers, connection, entry.routes[match], origin, path, query
        )
        length = _length(headers, self.config.max_body_bytes)
        if not length:
            raise Refused(400)
        async with asyncio.timeout(self.config.idle_timeout):
            body = await read_body(conn, read, length)
        if conn.trailing_data[0]:
            raise Refused(400)
        exchange = Exchange(
            "POST", path, selected, body, params, raw_path=path, forward_route=match
        )

        async def dispatch() -> None:
            try:
                chosen = (
                    address
                    if address is not None
                    else await self.egress.pin(origin, self.config.connect_timeout)
                )
            except (TimeoutError, httpcore.NetworkError):
                await _refuse(conn, write, 502)
                return
            with bind(origin, chosen):
                try:
                    reply = await entry.pipeline.handle(exchange)
                except Exception as exc:
                    _log.warning("Forward exchange failed: %s", type(exc).__name__)
                    await _refuse(conn, write, 502)
                    return
                await write_reply(conn, write, reply)

        async def watch() -> None:
            await read(1)

        await _race(dispatch(), watch())

    async def _relay(
        self,
        outer: h11.Connection,
        reader: asyncio.StreamReader,
        write: Write,
        upstream: httpcore.AsyncNetworkStream,
    ) -> None:
        async def to_origin() -> None:
            buffered, eof = outer.trailing_data
            if buffered:
                await upstream.write(buffered, self.config.idle_timeout)
            if not eof:
                while True:
                    async with asyncio.timeout(self.config.idle_timeout):
                        data = await reader.read(16384)
                    if not data:
                        break
                    await upstream.write(data, self.config.idle_timeout)

        async def to_client() -> None:
            while data := await upstream.read(16384, self.config.idle_timeout):
                await write(data)

        await _race(to_origin(), to_client())


async def _race(*operations: Coroutine[None, None, None]) -> None:
    tasks = [asyncio.create_task(operation) for operation in operations]
    try:
        finished, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in finished:
            task.result()
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _refuse(conn: h11.Connection, write: Write, status: int) -> None:
    with suppress(OSError, TimeoutError, h11.LocalProtocolError):
        if conn.our_state is h11.IDLE:
            reason = HTTPStatus(status).phrase
            await write(
                (
                    f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                ).encode()
            )
        elif conn.our_state is h11.SEND_RESPONSE:
            await write_reply(
                conn,
                write,
                Reply(
                    status,
                    media_type="application/json",
                    body=json.dumps(
                        {
                            "error": "Forward request refused",
                        }
                    ).encode(),
                ),
            )
