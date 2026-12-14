"""Bounded HTTP/1.1 framing and TLS over a CONNECT socket."""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Awaitable, Callable
from contextlib import suppress
from http import HTTPStatus

import h11

from privyx.proxy import Reply


class Refused(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class TLSChannel:
    """Own the bytes on both sides of the TLS engine during CONNECT handoff."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        context: ssl.SSLContext,
        *,
        hostname: str | None = None,
        server_side: bool = True,
    ) -> None:
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.peer_closed_tls = False
        self.tls = context.wrap_bio(
            self.incoming, self.outgoing, server_side=server_side, server_hostname=hostname
        )

    async def _flush(self) -> None:
        data = self.outgoing.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def _receive[T](self, operation: Callable[[], T]) -> T:
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                await self._flush()
                data = await self.reader.read(16384)
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()
            else:
                await self._flush()
                return result

    async def handshake(self, buffered: bytes = b"", eof: bool = False) -> None:
        self.incoming.write(buffered)
        if eof:
            self.incoming.write_eof()
        try:
            await self._receive(self.tls.do_handshake)
        except ssl.SSLError:
            await self._flush()
            raise

    async def read(self, size: int) -> bytes:
        try:
            data = await self._receive(lambda: self.tls.read(size))
        except ssl.SSLEOFError:
            return b""
        except ssl.SSLZeroReturnError:
            data = b""
        self.peer_closed_tls = not data
        return data

    async def write(self, data: bytes) -> None:
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[self.tls.write(remaining) :]
            await self._flush()

    async def notify_close(self) -> None:
        with suppress(ssl.SSLWantReadError):
            self.tls.unwrap()
        await self._flush()


Read = Callable[[int], Awaitable[bytes]]
Write = Callable[[bytes], Awaitable[None]]


async def _next(conn: h11.Connection, read: Read) -> h11.Event:
    while (event := conn.next_event()) is h11.NEED_DATA:
        conn.receive_data(await read(4096))
    if not isinstance(event, h11.Event):
        raise Refused(400)
    return event


def encode(conn: h11.Connection, event: h11.Event) -> bytes:
    return conn.send(event) or b""


async def read_head(conn: h11.Connection, read: Read, limit: int) -> h11.Request:
    pending = bytearray()
    while (end := pending.find(b"\r\n\r\n")) < 0:
        if len(pending) >= limit:
            raise Refused(431)
        data = await read(4096)
        if not data:
            raise EOFError
        pending.extend(data)
    if end + 4 > limit:
        raise Refused(431)
    lines = pending[:end].split(b"\r\n")
    if any(b"\r" in line or b"\n" in line or line.startswith((b" ", b"\t")) for line in lines):
        raise Refused(400)
    # h11 folds identical lengths. Reject duplicates in the wire format first.
    lengths = [line for line in lines[1:] if line.lower().startswith(b"content-length:")]
    if len(lengths) > 1 or any(b"," in line for line in lengths):
        raise Refused(400)
    conn.receive_data(bytes(pending))
    request = conn.next_event()
    if not isinstance(request, h11.Request) or request.http_version != b"1.1":
        raise Refused(400)
    return request


async def read_body(conn: h11.Connection, read: Read, length: int) -> bytes:
    body = bytearray()
    while isinstance(event := await _next(conn, read), h11.Data):
        body.extend(event.data)
    if not isinstance(event, h11.EndOfMessage) or len(body) != length:
        raise Refused(400)
    return bytes(body)


async def close_reply(reply: Reply) -> None:
    closer = getattr(reply.stream, "aclose", None)
    if closer is not None:
        await closer()


async def write_reply(conn: h11.Connection, write: Write, reply: Reply) -> None:
    try:
        status = reply.status_code
        headers = [(b"connection", b"close")]
        if reply.media_type:
            headers.append((b"content-type", reply.media_type.encode("ascii")))
        for name, value in reply.headers.items():
            if name in {"retry-after", "proxy-authenticate"} or name.startswith("x-ratelimit-"):
                headers.append((name.encode("ascii"), value.encode("latin-1")))
        if status != 204 and reply.stream is None:
            headers.append((b"content-length", str(len(reply.body or b"")).encode()))
        try:
            reason = HTTPStatus(status).phrase.encode()
        except ValueError:
            reason = b""
        await write(encode(conn, h11.Response(status_code=status, headers=headers, reason=reason)))
        if status != 204:
            if reply.stream is None:
                await write(encode(conn, h11.Data(data=reply.body or b"")))
            else:
                async for chunk in reply.stream:
                    data = chunk.encode() if isinstance(chunk, str) else chunk
                    await write(encode(conn, h11.Data(data=data)))
        await write(encode(conn, h11.EndOfMessage()))
    finally:
        await close_reply(reply)
