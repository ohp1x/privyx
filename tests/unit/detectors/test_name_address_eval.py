"""Test the standalone evaluator without spaCy or a model."""

from __future__ import annotations

import importlib
import json
import sys
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import ModuleType

import pytest

from privyx.core import Context, Detection
from privyx.detectors import Detector


@pytest.fixture
def evaluator(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[3] / "scripts"))
    return importlib.import_module("evaluate_name_address")


def test_labels_use_character_offsets_after_markup_is_removed(evaluator: ModuleType) -> None:
    case = evaluator.parse_case("en-01", "en", "✉ ⟦PERSON:Ada Vale⟧, ⟦POSTAL_ADDRESS:1 Pine St.⟧")

    assert case.text == "✉ Ada Vale, 1 Pine St."
    assert case.labels == {(2, 10, "PERSON"), (12, 22, "POSTAL_ADDRESS")}


def test_boundary_errors_are_a_subset_of_false_positives(evaluator: ModuleType) -> None:
    labels = {(1, 5), (6, 10), (14, 16)}
    predictions = {(1, 5), (2, 4), (6, 9), (10, 12), (12, 14)}

    assert evaluator.score(labels, predictions) == {"tp": 1, "fp": 4, "fn": 2, "boundary_errors": 2}


def test_evaluation_groups_by_case_language_and_checks_entity_type(evaluator: ModuleType) -> None:
    class FakeDetector(Detector):
        def detect_sync(self, text: str, context: Context) -> Detection:
            result = Detection()
            entity = "PERSON" if text.startswith("Name") else "LOCATION"
            result.add(6, len(text), entity, text[6:])
            result.add(6, len(text), entity, text[6:])
            result.add(0, 4, "EMAIL", text[:4])
            return result

    cases = [
        evaluator.parse_case("en-01", "en", "Name: ⟦PERSON:Ada Vale⟧"),
        evaluator.parse_case("en-02", "en", "Name: ⟦POSTAL_ADDRESS:1 Oak St⟧"),
        evaluator.parse_case("id-01", "id", "Kirim ⟦POSTAL_ADDRESS:Jl. Renda 9⟧"),
        evaluator.parse_case("id-02", "id", "Cuaca Purnama"),
    ]
    rows = {
        (row["language"], row["entity"]): row for row in evaluator.evaluate(FakeDetector(), cases)
    }

    assert rows["en", "PERSON"]["precision"] == 0.5
    assert rows["en", "PERSON"]["recall"] == 1.0
    assert rows["en", "POSTAL_ADDRESS"]["fn"] == 1
    assert rows["en", "POSTAL_ADDRESS"]["precision"] is None
    assert rows["id", "PERSON"]["recall"] is None
    assert rows["id", "POSTAL_ADDRESS"]["precision"] == 0.5
    assert rows["id", "POSTAL_ADDRESS"]["recall"] == 1.0
    assert all(row["boundary_errors"] == 0 for row in rows.values())


def test_default_report_contains_no_corpus_text(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py"])
    monkeypatch.setitem(sys.modules, "spacy", None)
    monkeypatch.setitem(sys.modules, "presidio_analyzer", None)

    evaluator.main()

    stdout = capsys.readouterr().out
    report = json.loads(stdout)
    assert [run["detector"] for run in report["runs"]] == ["regex"]
    rows = report["runs"][0]["metrics"]
    assert {(row["language"], row["entity"]) for row in rows} == {
        (language, entity) for language in ("en", "id") for entity in ("PERSON", "POSTAL_ADDRESS")
    }
    assert all(row["tp"] + row["fn"] > 0 for row in rows)
    for case in evaluator.load_cases(evaluator.CORPUS.read_bytes()):
        assert json.dumps(case.text)[1:-1] not in stdout
        for start, end, _ in case.labels:
            assert json.dumps(case.text[start:end])[1:-1] not in stdout


def test_missing_model_fails_before_starting_presidio(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def installed_version(package: str) -> str:
        if package == "en_core_web_sm":
            raise PackageNotFoundError(package)
        return "0.0.0"

    monkeypatch.setattr(evaluator, "version", installed_version)
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py", "--presidio"])
    monkeypatch.setitem(sys.modules, "presidio_analyzer", None)

    with pytest.raises(SystemExit, match="2"):
        evaluator.main()
    stdout, stderr = capsys.readouterr()
    assert stdout == ""
    assert "en_core_web_sm" in stderr
