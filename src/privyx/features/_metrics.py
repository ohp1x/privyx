"""The ``metrics`` feature: counters of the audit notifications, served at ``GET /metrics``.

One :class:`AuditStats` serves two readers: the running proxy feeds it every
notification it emits (served as Prometheus text at ``GET /metrics``), and
``privyx audit stats`` feeds it the records of an audit log file.  Both see
the same PII-safe fields the trail holds — event names, entity types, counts —
so neither can expose more than the audit log already does.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from privyx.core import listen
from privyx.events import AuditEvent, AuditWriteFailed, ForwardBlock, ForwardBypass, ForwardProtect
from privyx.features._base import Feature


@dataclass(slots=True)
class AuditStats:
    """Running totals over a stream of audit records (``AuditEvent.to_dict()``)."""

    events: Counter[str] = field(default_factory=Counter)
    entities: Counter[str] = field(default_factory=Counter)
    detector: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    #: Upstream-reported tokens: input, output, cache_read, cache_write.
    tokens: Counter[str] = field(default_factory=Counter)
    restored: int = 0
    response_ms: float = 0.0
    #: Records the audit trail could not write: they are in no log file.
    write_failures: int = 0
    first_ts: float | None = None
    last_ts: float | None = None

    @property
    def forward(self) -> dict[str, int]:
        """Listener decisions explicitly recorded in the log."""
        return {
            "protect": self.events[ForwardProtect.name],
            "bypass": self.events[ForwardBypass.name],
            "block": self.events[ForwardBlock.name],
        }

    def add(self, record: dict[str, Any]) -> None:
        event = record["event"]
        event_count = self.events[event] + 1
        if event == "session.transform":
            # Either update can fail. Stage only this record's keys before applying both.
            entities = _count_updates(self.entities, record.get("entity_counts"))
            detector = _count_updates(self.detector, record.get("detector_counts"))
            dict.update(self.entities, entities)
            dict.update(self.detector, detector)
        elif event == "session.restore":
            self.restored += record.get("transformations") or 0
        elif event == "proxy.response":
            self.response_ms += record.get("duration_ms") or 0.0
            usage = record.get("usage")
            if isinstance(usage, dict):
                self.tokens.update({k: v for k, v in usage.items() if isinstance(v, int)})
        elif event == "proxy.error":
            self.errors[record.get("phase") or "unknown"] += 1
        self.events[event] = event_count
        ts = record.get("ts")
        if isinstance(ts, int | float):
            self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
            self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)

    def prometheus(self) -> str:
        """Render the totals in the Prometheus text exposition format."""
        responses = self.events["proxy.response"]
        lines = [
            *_family(
                "privyx_audit_events_total",
                "counter",
                "Audit events recorded since start, by event type.",
                "event",
                self.events,
            ),
            *_family(
                "privyx_entities_masked_total",
                "counter",
                "Entities pseudonymized in requests, by entity type.",
                "entity_type",
                self.entities,
            ),
            *_family(
                "privyx_detector_counts_total",
                "counter",
                "What detectors reported: llm_calls, llm_input_tokens and "
                "llm_output_tokens (estimated), llm_fallbacks.",
                "counter",
                self.detector,
            ),
            *_family(
                "privyx_proxy_errors_total",
                "counter",
                "Failed exchanges, by the phase that failed.",
                "phase",
                self.errors,
            ),
            *_family(
                "privyx_tokens_total",
                "counter",
                "Tokens the upstream reported, by kind: input (uncached), output, "
                "cache_read, cache_write.",
                "kind",
                self.tokens,
            ),
            "# HELP privyx_pseudonyms_restored_total Pseudonyms restored in responses.",
            "# TYPE privyx_pseudonyms_restored_total counter",
            f"privyx_pseudonyms_restored_total {self.restored}",
            "# HELP privyx_response_duration_seconds Total exchange time of delivered responses.",
            "# TYPE privyx_response_duration_seconds summary",
            f"privyx_response_duration_seconds_sum {self.response_ms / 1000}",
            f"privyx_response_duration_seconds_count {responses}",
            "# HELP privyx_audit_write_failures_total Audit records the trail could not write.",
            "# TYPE privyx_audit_write_failures_total counter",
            f"privyx_audit_write_failures_total {self.write_failures}",
        ]
        return "\n".join(lines) + "\n"


def _count_updates(totals: Counter[str], counts: Any) -> dict[str, int]:
    """Validate a record's counts and compute their updated totals without mutation."""
    if counts is None:
        return {}
    if not isinstance(counts, Mapping):
        raise TypeError("audit counts must be a mapping")
    updates: dict[str, int] = {}
    for key, count in counts.items():
        if (
            not isinstance(key, str)
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count < 0
        ):
            raise ValueError("audit counts must be nonnegative integers keyed by strings")
        updates[key] = totals.get(key, 0) + count
    return updates


def _family(name: str, kind: str, help_: str, label: str, counts: Counter[str]) -> list[str]:
    return [
        f"# HELP {name} {help_}",
        f"# TYPE {name} {kind}",
        *(f'{name}{{{label}="{_escape(k)}"}} {v}' for k, v in sorted(counts.items())),
    ]


def _escape(value: str) -> str:
    # Entity types come from config and plugins, so escape per the text format.
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Metrics(Feature):
    """Counts every audit notification, in-band and cheap, for ``GET /metrics``."""

    name = "metrics"
    enabled_by_default = True

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.stats = AuditStats()

    @listen(AuditEvent)
    def count(self, event: AuditEvent) -> None:
        # What the counters read of a record, without formatting its time.
        self.stats.add({"event": event.name, "ts": event.timestamp, **event.fields})

    @listen(AuditWriteFailed)
    def count_failure(self, event: AuditWriteFailed) -> None:
        self.stats.write_failures += 1
