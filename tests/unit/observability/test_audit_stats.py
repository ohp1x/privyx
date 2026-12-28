"""Validate transform counters before changing any audit totals."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from privyx.features import AuditStats


@pytest.mark.parametrize("populated", [False, True], ids=["empty", "populated"])
@pytest.mark.parametrize("field", ["entity_counts", "detector_counts"])
@pytest.mark.parametrize(
    "counts",
    [
        {"valid": 9, "bad": "invalid"},
        {"bad": True},
        {"bad": -1},
        {"bad": 1.5},
        {1: 2},
        ["bad"],
        [],
        "bad",
        "",
        0,
        False,
    ],
)
def test_malformed_transform_counts_do_not_change_totals(
    populated: bool, field: str, counts: Any
) -> None:
    stats = AuditStats()
    if populated:
        stats.add(
            {
                "event": "session.transform",
                "ts": 2,
                "entity_counts": {"EMAIL": 2},
                "detector_counts": {"llm_calls": 1},
            }
        )
    before = deepcopy(stats)
    record = {
        "event": "session.transform",
        "ts": 1,
        "entity_counts": {"EMAIL": 9},
        "detector_counts": {"llm_calls": 9},
    }
    record[field] = counts

    with pytest.raises((TypeError, ValueError)):
        stats.add(record)

    assert stats == before


def test_valid_transform_counts_accumulate() -> None:
    stats = AuditStats()
    stats.add({"event": "session.transform", "ts": 1})
    stats.add(
        {
            "event": "session.transform",
            "ts": 2,
            "entity_counts": None,
            "detector_counts": {},
        }
    )
    stats.add(
        {
            "event": "session.transform",
            "ts": 4,
            "entity_counts": {"EMAIL": 2, "PERSON": 0},
            "detector_counts": {"llm_calls": 1},
        }
    )
    stats.add(
        {
            "event": "session.transform",
            "ts": 3,
            "entity_counts": {"EMAIL": 3, "PHONE": 2},
            "detector_counts": {"llm_calls": 2, "llm_fallbacks": 0},
        }
    )

    assert dict(stats.entities) == {"EMAIL": 5, "PERSON": 0, "PHONE": 2}
    assert dict(stats.detector) == {"llm_calls": 3, "llm_fallbacks": 0}
    assert dict(stats.events) == {"session.transform": 4}
    assert (stats.first_ts, stats.last_ts) == (1, 4)
