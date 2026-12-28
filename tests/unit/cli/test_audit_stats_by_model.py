"""Per-model audit totals are opt-in and use only the existing JSONL trail."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner, Result

from privyx.app import Privyx
from privyx.app._services import _audit
from privyx.cli.main import cli

_BUCKETS = ("input", "output", "cache_read", "cache_write")


def usage(input: int = 0, output: int = 0, read: int = 0, write: int = 0) -> dict[str, int]:
    return dict(zip(_BUCKETS, (input, output, read, write), strict=True))


def response(ts: int, model: Any = None, **fields: Any) -> dict[str, Any]:
    return {"ts": ts, "event": "proxy.response", "status": 200, "model": model, **fields}


def trail(path: Path, *records: Any) -> None:
    lines = [json.dumps(record) for record in records]
    path.write_text("\n".join([*lines, "not a record"]) + "\n", encoding="utf-8")


def run(path: Path, *options: str) -> Result:
    result = CliRunner().invoke(cli, ["audit", "stats", str(path), *options])
    assert result.exit_code == 0, result.output
    return result


def models(result: dict[str, Any]) -> dict[str | None, dict[str, Any]]:
    return {row["model"]: row for row in result["by_model"]["models"]}


def test_by_model_counts_completed_responses_in_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_audit, "time", SimpleNamespace(time=lambda: 100.0))
    log = tmp_path / "audit.jsonl"
    haiku, opus = "claude-haiku-4-5", "claude-opus-5-5"
    trail(
        log,
        response(89, opus, usage=usage(input=9_000_000)),
        response(90, haiku, session_id="first", usage=usage(500_000, 0, 500_000, 40_000)),
        response(91, haiku, session_id="second", usage=usage(500_000, 0, 500_000, 40_000)),
        response(92, opus, session_id="first", usage=usage(1_000_000, 100_000)),
        response(93, "custom", usage=usage(7)),
        response(94, usage=usage(output=8)),
        {"ts": 95, "event": "proxy.error", "model": opus, "usage": usage(8_000_000)},
        response(96, opus, aborted=True, usage=usage(8_000_000)),
        response(97, "custom", status=503, usage=usage(3)),
        response(98, opus, duration_ms="bad", usage=usage(8_000_000)),
    )
    default = json.loads(run(log, "--since", "10s", "--json").stdout)
    opted = json.loads(run(log, "--since", "10s", "--json", "--by-model").stdout)
    assert {k: v for k, v in opted.items() if k != "by_model"} == default
    assert default["skipped"] == 2
    grouped = models(opted)
    assert set(grouped) == {haiku, opus, "custom", None}
    assert grouped[haiku]["responses"] == 2
    assert grouped[haiku]["tokens"] == usage(1_000_000, 0, 1_000_000, 80_000)
    assert grouped[haiku]["estimated_cost_usd"] == pytest.approx(1.20)
    assert grouped[opus]["tokens"] == usage(1_000_000, 100_000)
    assert grouped[opus]["estimated_cost_usd"] == pytest.approx(6.0)
    assert grouped["custom"]["tokens"] == usage(10)
    assert grouped["custom"]["responses"] == 2
    assert grouped[None]["tokens"] == usage(output=8)
    assert grouped["custom"]["estimated_cost_usd"] is None
    assert grouped[None]["estimated_cost_usd"] is None
    assert opted["by_model"]["responses"] == 6
    assert opted["by_model"]["priced_responses"] == 3
    assert opted["by_model"]["incomplete_usage_responses"] == 0
    assert opted["by_model"]["priced_estimated_cost_usd"] == pytest.approx(7.20)

    plain = run(log, "--since", "10s")
    text = run(log, "--since", "10s", "--by-model")
    assert text.stdout.startswith(plain.stdout)
    assert text.stderr == plain.stderr
    assert "priced responses" in text.stdout and "$7.2000" in text.stdout
    assert "(unnamed)" in text.stdout and "unavailable" in text.stdout


def test_by_model_uses_overrides_and_reports_incomplete_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "prices.yaml"
    config.write_text(
        "features:\n"
        "  audit:\n"
        "    prices:\n"
        "      custom: {input: 2, output: 4, cache_read: 1, cache_write: 3}\n"
        "      custom-long: {input: 6, output: 8}\n"
        "      unknown: {input: 9, output: 9}\n"
    )
    monkeypatch.setenv("PRIVYX_CONFIG", str(config))
    log = tmp_path / "audit.jsonl"
    trail(
        log,
        response(1, "custom-long-v1", usage=usage(100_000, 100_000, 100_000, 100_000)),
        response(
            2,
            "custom-long-v1",
            usage={"input": True, "output": 100_000, "cache_read": -4, "cache_write": "bad"},
        ),
        response(3, "custom-long-v1", usage={"input": 100_000}),
        response(4, "custom-long-v1"),
        response(5, "unknown", usage=usage(100_000)),
        response(6, usage=usage(100_000)),
        response(7, {"nested": "do not display me"}, usage=usage(output=1)),
        response(8, "alice@example.com", usage=usage(output=2)),
        response(9, "custom", usage={"input": False}),
        response(10, "custom", usage=[]),
    )
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    grouped = models(summary)
    custom = grouped["custom-long-v1"]
    assert custom["responses"] == 4
    assert custom["tokens"] == usage(200_000, 200_000, 100_000, 100_000)
    assert custom["usage_responses"] == 3
    assert custom["incomplete_usage_responses"] == 3
    # Longest prefix override (including default 0.1x and 1.25x cache rates).
    assert custom["estimated_cost_usd"] == pytest.approx(3.61)
    assert grouped["unknown"]["estimated_cost_usd"] == pytest.approx(0.9)
    assert grouped[None]["responses"] == 3
    assert grouped[None]["estimated_cost_usd"] is None
    assert grouped["custom"]["tokens"] == usage()
    assert grouped["custom"]["estimated_cost_usd"] is None
    assert summary["tokens"]["input"] == 400_001  # original bool handling unchanged
    assert summary["by_model"]["priced_responses"] == 4
    assert summary["by_model"]["incomplete_usage_responses"] == 5
    assert summary["by_model"]["priced_estimated_cost_usd"] == pytest.approx(4.51)
    assert "do not display me" not in json.dumps(summary["by_model"])
    assert "alice@example.com" not in json.dumps(summary["by_model"])
    text = run(log, "--by-model").stdout
    assert "Incomplete usage" in text and "4/10" in text


def test_no_price_or_no_usage_is_not_zero_cost(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    trail(log, response(1, "claude-haiku-4-5"), response(2, "other", usage=usage()))
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    assert all(row["estimated_cost_usd"] is None for row in models(summary).values())
    assert summary["by_model"]["priced_estimated_cost_usd"] is None
    assert summary["by_model"]["priced_responses"] == 0

    trail(log, response(1, "claude-haiku-4-5", usage=usage()))
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    assert models(summary)["claude-haiku-4-5"]["estimated_cost_usd"] == 0.0
    assert summary["by_model"]["priced_estimated_cost_usd"] == 0.0


def test_by_model_reads_the_trail_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "audit.jsonl"
    trail(log, response(1, "claude-haiku-4-5", usage=usage()))
    audit = Privyx().audit
    original = audit.records
    calls = []

    def records(file: Path):
        calls.append(file)
        yield from original(file)

    monkeypatch.setattr(audit, "records", records)
    result = audit.totals(log, by_model=True)
    assert result.by_model is not None
    assert result.by_model.responses == 1
    assert calls == [log]

    log.write_text("")
    empty = json.loads(run(log, "--by-model", "--json").stdout)
    assert empty["by_model"]["models"] == []
    assert empty["by_model"]["priced_estimated_cost_usd"] is None


def test_builtin_price_override_and_unrepresentable_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "prices.yaml"
    config.write_text("features: {audit: {prices: {claude-haiku-4-5: {input: 2, output: 4}}}}\n")
    monkeypatch.setenv("PRIVYX_CONFIG", str(config))
    log = tmp_path / "audit.jsonl"
    named = "claude-haiku-4-5"
    trail(log, response(1, named, usage=usage(1_000_000)))
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    assert models(summary)[named]["estimated_cost_usd"] == 2.0

    trail(log, response(1, named, usage=usage(10**400)))
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    assert models(summary)[named]["estimated_cost_usd"] is None
    assert summary["by_model"]["priced_estimated_cost_usd"] is None
    assert summary["by_model"]["priced_responses"] == 0
    assert summary["skipped"] == 1  # only the intentionally unreadable line


def test_no_flag_keeps_the_default_schema_and_output(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    trail(log, {"event": "proxy.response", "usage": {"input": True, "output": 2}})
    got = run(log, "--json")
    assert json.loads(got.stdout) == {
        "path": str(log),
        "first": None,
        "last": None,
        "events": {"proxy.response": 1},
        "errors": {},
        "entities": {},
        "restored": 0,
        "tokens": {"input": 1, "output": 2},
        "detector": {},
        "response_ms": 0.0,
        "forward": {"protect": 0, "bypass": 0, "block": 0},
        "skipped": 1,
    }
    human = run(log)
    assert human.stdout == (
        f"Audit log:  {log}\n"
        "Events:     1\n"
        "Requests:   0\n"
        "Responses:  1 (avg 0.00s)\n"
        "Errors:     0\n"
        "Passthrough: 0 (body unmasked)\n"
        "Blocked:    0 (unknown route)\n"
        "Sessions:   0 created, 0 deleted\n"
        "Masked:     0 entities\n"
        "Restored:   0 pseudonyms\n"
        "Tokens:     input 1, output 2, cache read 0, cache write 0 (cache hit rate 0%)\n"
    )
    assert human.stderr == "Skipped 1 unreadable line(s)\n"


def test_completed_http_errors_with_usage_count_but_failed_streams_do_not(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    named = "claude-haiku-4-5"
    trail(
        log,
        response(1, named, status=429, usage=usage(100_000)),
        response(2, named, status=500),
        response(3, named, status=200, aborted=True, usage=usage(100_000)),
        {"ts": 4, "event": "proxy.error", "model": named, "usage": usage(100_000)},
        response(5, named, status="200", usage=usage(100_000)),
        response(6, named, status=False, usage=usage(100_000)),
        response(7, named, status=999, usage=usage(100_000)),
    )
    summary = json.loads(run(log, "--by-model", "--json").stdout)
    row = models(summary)[named]
    assert row["responses"] == 2
    assert row["tokens"] == usage(100_000)
    assert row["incomplete_usage_responses"] == 1
    assert row["estimated_cost_usd"] == pytest.approx(0.1)
    assert summary["by_model"]["priced_responses"] == 1


def test_malformed_transforms_do_not_corrupt_the_model_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_audit, "time", SimpleNamespace(time=lambda: 100.0))
    log = tmp_path / "audit.jsonl"
    trail(
        log,
        response(89, "claude-haiku-4-5", usage=usage(9_000_000)),
        {
            "ts": 90,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 50, "PERSON": 7},
            "detector_counts": {"llm_calls": 10, "llm_fallbacks": True},
        },
        {
            "ts": 91,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 2},
            "detector_counts": {"llm_calls": 1},
        },
        {
            "ts": 92,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 60, "PERSON": "bad"},
            "detector_counts": {"llm_calls": 20},
        },
        {
            "ts": 93,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 3, "PHONE": 2},
            "detector_counts": {"llm_calls": 2, "llm_fallbacks": 0},
        },
        response(
            94,
            "claude-haiku-4-5",
            duration_ms=20,
            usage=usage(1_000_000, 100_000, 1_000_000, 80_000),
        ),
        response(95, "custom", duration_ms=30, usage=usage(7, 8)),
    )
    default = json.loads(run(log, "--since", "10s", "--json").stdout)
    assert default == {
        "path": str(log),
        "first": 91,
        "last": 95,
        "events": {"session.transform": 2, "proxy.response": 2},
        "errors": {},
        "entities": {"EMAIL": 5, "PHONE": 2},
        "restored": 0,
        "tokens": usage(1_000_007, 100_008, 1_000_000, 80_000),
        "detector": {"llm_calls": 3, "llm_fallbacks": 0},
        "response_ms": 50.0,
        "forward": {"protect": 0, "bypass": 0, "block": 0},
        "skipped": 3,
    }
    opted = json.loads(run(log, "--since", "10s", "--json", "--by-model").stdout)
    assert {key: value for key, value in opted.items() if key != "by_model"} == default
    grouped = models(opted)
    assert grouped["claude-haiku-4-5"]["tokens"] == usage(1_000_000, 100_000, 1_000_000, 80_000)
    assert grouped["claude-haiku-4-5"]["estimated_cost_usd"] == pytest.approx(1.70)
    assert grouped["custom"]["tokens"] == usage(7, 8)
    assert grouped["custom"]["estimated_cost_usd"] is None
    assert opted["by_model"]["responses"] == 2
    assert opted["by_model"]["priced_responses"] == 1
    assert opted["by_model"]["incomplete_usage_responses"] == 0
    assert opted["by_model"]["priced_estimated_cost_usd"] == pytest.approx(1.70)
