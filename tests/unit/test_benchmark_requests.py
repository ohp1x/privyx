"""Smoke checks for the request benchmark's synthetic pattern pairs."""

import importlib
import json
from argparse import Namespace
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def benchmark_environment(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "scripts"))
    bench = importlib.import_module("benchmark_requests")
    monkeypatch.setattr(bench, "git", lambda *args: "")


@pytest.mark.parametrize("paired", [False, True])
async def test_request_baseline(tmp_path, paired):
    bench = importlib.import_module("benchmark_requests")
    output = tmp_path / "report.json"
    await bench.main(
        Namespace(size_kb=1, iterations=1, paired_patterns=paired, profile_dir=None, output=output)
    )
    workloads = json.loads(output.read_text())["workloads"]
    if not paired:
        assert list(workloads) == ["conversation", "coding-agent"]
        assert all("target_counts" not in entry for entry in workloads.values())
        return

    assert len(workloads) == 8
    for target, other in (("API_KEY", "SECRET"), ("SECRET", "API_KEY")):
        for scenario in ("conversation", "coding-agent"):
            clean, match = (workloads[f"{scenario}-{target}-{v}"] for v in ("clean", "matching"))
            assert clean["body_bytes"] == match["body_bytes"]
            assert clean["body_sha256"] != match["body_sha256"]
            for expected, entry in enumerate((clean, match)):
                assert entry["target_counts"] == {target: expected, other: 0}
                assert entry["patterns"]["entities"][target]["spans"] == expected
                for mode in ("cold", "cached"):
                    assert entry[mode]["request_ms"]["p95"] == entry[mode]["request_ms"]["p50"]


def test_wrong_fixture_count_is_rejected():
    bench = importlib.import_module("benchmark_requests")
    with pytest.raises(ValueError, match="fixture counts"):
        bench.validate_counts({"plain text": None}, {"API_KEY": 1, "SECRET": 0})


async def test_audit_benchmark(monkeypatch, tmp_path):
    bench = importlib.import_module("benchmark_audit")
    output = tmp_path / "report.json"
    await bench.main(Namespace(size_kb=1, iterations=4, output=output))
    rows = json.loads(output.read_text())["workloads"]["conversation"]["conditions"]
    assert {(r["concurrency"], r["condition"]) for r in rows} == {
        (c, mode) for c in (1, 4) for mode in ("disabled", "memory", "file", "slow")
    }
    for row in rows:
        assert row["events_by_name"]["proxy.request"] == 4
        if row["condition"] == "slow" and row["concurrency"] == 4:
            # All four requests arrive together and share the synchronous writer.
            assert row["request_ms"]["p95"] >= row["events"]
        assert row["write_failures"] == 0
        assert row["close_failures"] == []
        assert row["peak_concurrency"] == row["concurrency"]
        assert len(row["request_ms"]["samples"]) == 4
        assert row["requests_per_second"] == 4 / row["wall_seconds"]

    def fail_write(self, text):
        raise OSError("synthetic write failure")

    monkeypatch.setattr(bench.SlowMemory, "write", fail_write)
    failed = await bench.measure(bench._claude_code_body(1, "benchmark"), "slow", 4, 4)
    assert failed["write_failures"] == failed["events"] > 0


def test_audit_writer_close_failures_are_reported():
    bench = importlib.import_module("benchmark_audit")

    class Broken:
        def flush(self):
            raise OSError("full")

        def close(self):
            raise OSError("closed")

    failures = []
    bench.close_writer(Broken(), failures)
    assert failures == ["flush: full", "close: closed"]


@pytest.mark.parametrize(
    "scenario,count", [("unique", 0), ("repeated", 3), ("changed", 0), ("unmatched", 0)]
)
def test_duplicate_file_reads(scenario, count):
    bench = importlib.import_module("benchmark_duplicate_reads")
    body = bench.fixture(scenario)
    expected = json.loads(json.dumps(body))
    for message in expected["messages"][1 : 2 * count : 2]:
        message["content"][0]["content"] = bench.MARKER
    assert bench.replace_older(body) == count
    assert body == expected


@pytest.mark.parametrize(
    "case", ["error", "mixed", "duplicate-use", "duplicate-result", "args", "tool", "short"]
)
def test_unsafe_file_reads(case):
    bench = importlib.import_module("benchmark_duplicate_reads")
    body = bench.fixture("repeated")
    messages = body["messages"] = body["messages"][:4]
    use, result = (m["content"][0] for m in messages[:2])
    if case == "error":
        result["is_error"] = True
    elif case == "mixed":
        result["content"] = [{"type": "text", "text": "sample"}, {"type": "image"}]
    elif case == "duplicate-use":
        messages[0]["content"].append(use.copy())
    elif case == "duplicate-result":
        messages[1]["content"].append(result.copy())
    elif case == "args":
        use["input"]["offset"] = 3
    elif case == "tool":
        for m in messages[::2]:
            m["content"][0]["name"] = "write"
    else:
        for m in messages[1::2]:
            m["content"][0]["content"] = "x"
    before = json.dumps(body)
    assert bench.replace_older(body) == 0
    assert json.dumps(body) == before
