"""Cancellation handling for the in-process transport."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

from anyio import CancelScope


async def run_isolated[T](
    operation: Coroutine[Any, Any, T], *, cancel_until: asyncio.Event | None = None
) -> T:
    """Forward cancellation once while opening, never during rollback or teardown."""
    cancelled: asyncio.CancelledError | None = None
    with CancelScope(shield=cancel_until is None) as scope:
        task = asyncio.create_task(operation)
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                if cancelled is None:
                    cancelled = exc
                    # Keep repeated cancellation out of the component's own rollback.
                    scope.shield = True
                    if cancel_until is not None and not cancel_until.is_set():
                        task.cancel()
        if task.cancelled() and cancelled is not None:
            raise cancelled
        result = task.result()
    if cancelled is not None:
        raise cancelled
    return result
