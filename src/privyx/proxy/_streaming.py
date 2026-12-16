"""Streaming HTTP proxy utilities for the proxy layer."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx

from privyx.proxy._cleanup import run_isolated


class ShieldedCloseStream(httpx.AsyncByteStream):
    """Let HTTPX finish closing the upstream stream even in a cancelled scope."""

    def __init__(self, stream: httpx.AsyncByteStream) -> None:
        self._stream = stream

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._stream.__aiter__()

    async def aclose(self) -> None:
        await run_isolated(self._stream.aclose())


class AuditedStream[T]:
    """Wrap an async generator to ensure cleanup and upstream closure on aclose.

    Python async generators do not execute their try/finally blocks if closed
    before the first item is pulled (in the GEN_CREATED state).  Wrapping the
    stream guarantees that upstream response resources and ephemeral sessions
    are released even when the client disconnects before consuming any chunks.
    A stream that did start runs its own ``finally``, so ``cleanup`` is then
    left to it: it must run once per request.
    """

    def __init__(
        self,
        stream: AsyncIterator[T],
        *,
        response: Any | None = None,
        cleanup: Callable[[], None] | None = None,
    ) -> None:
        self._stream = stream
        self._response = response
        self._cleanup = cleanup
        self._cleaned = False
        self._started = False

    def __aiter__(self) -> AsyncIterator[T]:
        return self

    async def __anext__(self) -> T:
        self._started = True
        return await anext(self._stream)

    async def aclose(self) -> None:
        try:
            if hasattr(self._stream, "aclose"):
                await self._stream.aclose()
        finally:
            await self.close_cleanup()

    async def close_cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            try:
                if self._response is not None and hasattr(self._response, "aclose"):
                    await self._response.aclose()
            finally:
                if self._cleanup is not None and not self._started:
                    self._cleanup()
