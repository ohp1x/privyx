"""Associate restored values with outgoing frames before the consumer takes them."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any


class _CountedFrame(str):
    restored: int
    serial: int

    def __new__(cls, text: str, restored: int, serial: int) -> _CountedFrame:
        frame = super().__new__(cls, text)
        frame.restored = restored
        frame.serial = serial
        return frame


class FrameAccounting:
    """Stage replacements while constructing frames; the caller counts only handed frames.

    The active scope lasts only for a synchronous router call, never across a
    yield or await. Routers retain their list-of-strings and object contracts.
    """

    def __init__(self) -> None:
        self.pending = 0
        # Object adapters serialize their returned objects into SSE or JSONL
        # frames afterwards. Keep counts by identity, not extra object copies.
        self.objects: dict[int, deque[int]] = {}
        # A wrapping dialect can rebuild the strings it gets from a router.
        # Track only the monotonic frame markers and counts from that returned list.
        self.snapshot: list[tuple[int, int]] | None = None
        self.serial = 0

    def record(self) -> None:
        self.pending += 1

    def counting(self, resolve: Callable[[str], str | None]) -> Callable[[str], str | None]:
        def counted(token: str) -> str | None:
            original = resolve(token)
            if original is not None:
                self.record()
            return original

        return counted

    def take(self) -> int:
        count, self.pending = self.pending, 0
        return count

    def tagged(self, text: str, count: int) -> str:
        self.serial += 1
        return _CountedFrame(text, count, self.serial)

    def frame(self, text: str) -> str:
        return self.tagged(text, self.take())

    def remember(self, frames: list[str]) -> list[str]:
        self.snapshot = [
            (frame.serial, frame.restored) if isinstance(frame, _CountedFrame) else (0, 0)
            for frame in frames
        ]
        return frames

    def unframed(self, frames: list[str]) -> list[str]:
        snapshot, self.snapshot = self.snapshot, None
        if (
            snapshot is not None
            and len(snapshot) == len(frames)
            and any(not isinstance(frame, _CountedFrame) for frame in frames)
        ):
            # A same-length rewrite may strip the internal str subtype. Keep
            # its count for legacy wrappers, but never recover missing tags
            # from a shortened (filtered) list. Surviving tags cost nothing extra.
            retained = [frame.serial for frame in frames if isinstance(frame, _CountedFrame)]
            source = {serial for serial, _ in snapshot}
            # Only infer missing counts for a one-for-one rewrite, not when
            # the wrapper also duplicated or introduced tagged frames.
            if len(retained) == len(set(retained)) and set(retained) <= source:
                self.pending += sum(count for serial, count in snapshot if serial not in retained)
        # A custom dialect may still use the original counted resolver or
        # return plain objects/frames. Its exact individual frame boundaries
        # are unknown: attribute residual counts to its last untagged frame,
        # not to an earlier frame that could be the only one handed off.
        self.pending += sum(sum(counts) for counts in self.objects.values())
        self.objects.clear()
        if self.pending:
            for index in range(len(frames) - 1, -1, -1):
                if not isinstance(frames[index], _CountedFrame):
                    frames = list(frames)
                    frames[index] = self.frame(frames[index])
                    break
        return frames

    def build(self, fn: Callable[[], list[str]]) -> list[str]:
        token = _active.set(self)
        self.snapshot = None
        try:
            return self.unframed(fn())
        finally:
            self.snapshot = None
            _active.reset(token)


def frame_restorations(frame: str) -> int:
    return frame.restored if isinstance(frame, _CountedFrame) else 0


_active: ContextVar[FrameAccounting | None] = ContextVar("stream_frame_accounting", default=None)


def counted_frame(text: str) -> str:
    accounting = _active.get()
    return accounting.frame(text) if accounting is not None else text


def uncounted_frame(text: str) -> str:
    """A control frame cannot carry any pending restoration counts."""
    accounting = _active.get()
    return accounting.tagged(text, 0) if accounting is not None else text


def remember_frames(frames: list[str]) -> list[str]:
    accounting = _active.get()
    return accounting.remember(frames) if accounting is not None else frames


def account_unframed(frames: list[str]) -> list[str]:
    accounting = _active.get()
    return accounting.unframed(frames) if accounting is not None else frames


@contextmanager
def separate_frames() -> Iterator[None]:
    """Build earlier supplementary frames without taking the main frame's counts."""
    accounting = _active.get()
    if accounting is None:
        yield
        return
    pending = accounting.take()
    try:
        yield
    finally:
        accounting.pending = pending


def counted_object(value: Any) -> Any:
    accounting = _active.get()
    if accounting is not None:
        accounting.objects.setdefault(id(value), deque()).append(accounting.take())
    return value


def render_object(value: Any, render: Callable[[Any], str]) -> str:
    text = render(value)
    accounting = _active.get()
    if accounting is not None and (counts := accounting.objects.get(id(value))):
        return accounting.tagged(text, counts.popleft())
    return text
