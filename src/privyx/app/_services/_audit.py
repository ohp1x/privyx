"""The audit service: the totals and records of the audit trail, and the tap's records.

``privyx audit`` and the ``status`` and ``audit-tail`` prompts of
``privyx mcp serve`` call it.  The trail holds counts and entity types only.
"""

from __future__ import annotations

import json
import math
import os
import time
from collections import deque
from collections.abc import Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from privyx.app._privyx import Privyx
    from privyx.features import AuditStats


_TOKEN_KINDS = ("input", "output", "cache_read", "cache_write")


@dataclass
class ModelTotals:
    """One model's complete replies, reported counts, and available cost estimate."""

    model: str | None
    responses: int = 0
    tokens: dict[str, int] = field(default_factory=lambda: dict.fromkeys(_TOKEN_KINDS, 0))
    usage_responses: int = 0
    incomplete_usage_responses: int = 0
    estimated_cost_usd: float | None = None


@dataclass(frozen=True)
class ModelBreakdown:
    """Estimates for priced models with usable counts, not total provider billing."""

    models: list[ModelTotals]
    responses: int
    priced_responses: int
    incomplete_usage_responses: int
    priced_estimated_cost_usd: float | None


@dataclass(frozen=True)
class Totals:
    """The totals of an audit trail, and how many of its lines were not records."""

    path: Path
    stats: AuditStats
    skipped: int
    by_model: ModelBreakdown | None = None


class Audit:
    def __init__(self, app: Privyx) -> None:
        self._app = app

    @property
    def enabled(self) -> bool:
        """Whether the audit trail is written (``features.audit``)."""
        return "audit" in self._app.features.configured()

    @property
    def tapping(self) -> bool:
        """Whether the tap records each masked exchange (``proxy.tap``)."""
        return bool(self._app.settings.proxy.tap)

    def path(self, file: Path | None = None) -> Path:
        """``file``, or the configured ``features.audit.path``."""
        return file or Path(os.path.expanduser(self._app.features.options("audit").path))

    def totals(
        self, file: Path | None = None, *, since: float | None = None, by_model: bool = False
    ) -> Totals:
        """The totals of the trail, of the last ``since`` seconds when given.

        Opt in to ``by_model`` to summarize completed replies with the
        configured model prices and coverage of usable token counts.

        Raises:
            OSError: If the trail cannot be read.
        """
        from privyx.features import AuditStats

        cutoff = time.time() - since if since is not None else None
        stats, skipped = AuditStats(), 0
        models: dict[str | None, ModelTotals] | None = {} if by_model else None
        path = self.path(file)
        for record in self.records(path):
            try:
                if record is None:
                    raise ValueError
                if cutoff is not None and not record["ts"] >= cutoff:
                    continue
                stats.add(record)
            except (KeyError, TypeError, ValueError):
                skipped += 1
                continue
            if models is not None:
                _add_model(models, record)
        breakdown = None
        if models is not None:
            breakdown = _model_breakdown(models, self._app.features.options("audit").prices)
        return Totals(path, stats, skipped, breakdown)

    def records(self, file: Path | None = None) -> Iterator[dict[str, Any] | None]:
        """Each line of the trail as a record, or ``None`` for one that is not.

        Raises:
            OSError: If the trail cannot be read.
        """
        with self.path(file).open(encoding="utf-8", errors="replace") as fh:
            yield from _records(fh)

    def _tail_lines(self, count: int) -> deque[str]:
        """The latest displayable records of the active trail, in file order."""
        from privyx.events import record_line

        recent: deque[str] = deque(maxlen=count)
        with (
            suppress(FileNotFoundError),
            self.path().open(encoding="utf-8", errors="replace") as fh,
        ):
            # Never rewind a trail that may have been truncated. Read about a
            # million characters at a time, always finishing the last line.
            while batch := fh.readlines(1_000_000):
                latest: list[str] = []
                for record in _records(reversed(batch)):
                    if record is None:
                        continue
                    try:
                        latest.append(record_line(record))
                    except Exception:  # a record with fields the formatter cannot display
                        continue
                    if len(latest) == count:
                        break
                recent.extend(reversed(latest))
        return recent

    def conversation(self, native: str, file: Path | None = None) -> list[dict[str, Any]]:
        """The records of the requests of one agent conversation, in the trail's order.

        ``native`` is the agent's own ID of it, such as Claude Code's session
        ID: its ``conversation_ref`` is computed again, for each agent type
        that sends one, and matched on ``proxy.request``.

        Raises:
            ConfigError: If the trail's key cannot be read.
            OSError: If the trail cannot be read.
        """
        from privyx.agents import CONVERSATION_AGENTS
        from privyx.features._audit import conversation_ref, trail_key

        path = self.path(file)
        key = trail_key(self._app.features.options("audit"), path)
        refs = {conversation_ref(key, agent, native) for agent in CONVERSATION_AGENTS}
        requests = {
            record.get("request_id")
            for record in self.records(path)
            if record is not None
            and record.get("event") == "proxy.request"
            and record.get("conversation_ref") in refs
        }
        requests.discard(None)
        return [
            record
            for record in self.records(path)
            if record is not None and record.get("request_id") in requests
        ]

    def tap_files(self, session_id: str | None = None) -> list[Path]:
        """The tap files of ``session_id``, or of every session."""
        from privyx.proxy._tap import tap_file

        directory = Path(os.path.expanduser(self._app.settings.proxy.tap_dir))
        if session_id is not None:
            return [tap_file(directory, session_id)]
        return sorted(directory.glob("*.jsonl")) if directory.is_dir() else []


def _add_model(models: dict[str | None, ModelTotals], record: dict[str, Any]) -> None:
    """Fold an accepted response into its model without retaining the event or session."""
    from privyx.observability.usage import safe_model

    if record.get("event") != "proxy.response" or record.get("aborted", False) is not False:
        return
    status = record.get("status", 200)
    if not isinstance(status, int) or not 100 <= status < 600:
        return

    name = record.get("model")
    model = name if isinstance(name, str) and (name in models or safe_model(name)) else None
    if model not in models:
        models[model] = ModelTotals(model)
    totals = models[model]
    totals.responses += 1
    reported = record.get("usage")
    counts = {}
    if isinstance(reported, dict):
        for kind in _TOKEN_KINDS:
            value = reported.get(kind)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                counts[kind] = value
    for kind, count in counts.items():
        totals.tokens[kind] += count
    totals.usage_responses += bool(counts)
    totals.incomplete_usage_responses += len(counts) != len(_TOKEN_KINDS)


def _model_breakdown(
    models: dict[str | None, ModelTotals], prices: Mapping[str, Any]
) -> ModelBreakdown:
    from privyx.observability.usage import cost

    rows = [models[name] for name in sorted(models, key=lambda name: (name is None, name or ""))]
    known: list[float] = []
    priced = 0
    for row in rows:
        if row.model is None or not row.usage_responses:
            continue
        # A malformed enormous count or non-finite price must not turn an
        # unavailable estimate into invalid JSON or a misleading zero.
        try:
            estimate = cost(row.model, row.tokens, prices)
        except OverflowError:
            continue
        if estimate is not None and math.isfinite(estimate):
            row.estimated_cost_usd = estimate
            known.append(estimate)
            priced += row.usage_responses
    combined = sum(known) if known else None
    return ModelBreakdown(
        rows,
        sum(row.responses for row in rows),
        priced,
        sum(row.incomplete_usage_responses for row in rows),
        combined if combined is not None and math.isfinite(combined) else None,
    )


def _records(lines: Iterable[str]) -> Iterator[dict[str, Any] | None]:
    for line in lines:
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            record = None
        yield record if isinstance(record, dict) else None
