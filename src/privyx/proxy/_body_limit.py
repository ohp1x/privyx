"""An opt-in byte limit on incoming ASGI HTTP bodies, before the application runs."""

from __future__ import annotations

from anyio.lowlevel import checkpoint_if_cancelled
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class _TooLarge(Exception):
    pass


async def _read_body(receive: Receive, maximum: int) -> bytes | None:
    """Read at most the limit into the buffer. None means the client disconnected."""
    buffer = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None
        chunk: bytes = message.get("body", b"")
        if len(buffer) + len(chunk) > maximum:
            raise _TooLarge
        if not message.get("more_body", False):
            return bytes(buffer) + chunk if buffer else chunk
        buffer.extend(chunk)


def limit_request_body(app: ASGIApp, maximum: int) -> ASGIApp:
    """Reject oversized requests without letting even a prefix reach the app."""
    limit = str(maximum).encode("ascii")

    async def limited(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await app(scope, receive, send)
            return
        try:
            for name, value in scope["headers"]:
                if name.lower() == b"content-length" and value.isdigit():
                    digits = value.lstrip(b"0")
                    if (len(digits), digits) > (len(limit), limit):
                        raise _TooLarge
            body = await _read_body(receive, maximum)
        except _TooLarge:
            await Response(status_code=413)(scope, receive, send)
            return
        if body is None:
            return

        async def replay() -> Message:
            nonlocal body
            if body is None:
                return await receive()  # subsequent reads see the original disconnect
            # A nonblocking disconnect probe uses an already-cancelled receive.
            await checkpoint_if_cancelled()
            message = {"type": "http.request", "body": body, "more_body": False}
            body = None
            return message

        await app(scope, replay, send)

    return limited
