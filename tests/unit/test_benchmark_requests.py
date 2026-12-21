"""Smoke checks for the request benchmark's synthetic pattern pairs."""

import importlib
import json
from argparse import Namespace
from pathlib import Path

import pytest


@pytest.mark.parametrize("paired", [False, True])
async def test_request_baseline(monkeypatch, tmp_path, paired):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "scripts"))
    bench = importlib.import_module("benchmark_requests")
    monkeypatch.setattr(bench, "git", lambda *args: "")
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


def test_wrong_fixture_count_is_rejected(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "scripts"))
    bench = importlib.import_module("benchmark_requests")
    with pytest.raises(ValueError, match="fixture counts"):
        bench.validate_counts({"plain text": None}, {"API_KEY": 1, "SECRET": 0})
