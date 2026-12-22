"""Check detection, upstream visibility, and restoration on the same exchange."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from privyx.core import Context, Detection, Session, TransformResult
from privyx.detectors import RegexDetector
from privyx.operators import PseudonymOperator
from privyx.policies import DefaultPolicy, StrictPolicy


@pytest.fixture
def evaluator(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "scripts"))
    return importlib.import_module("evaluate_name_address")


async def test_policy_exclusion_and_partial_boundary_survive_an_exact_echo(
    evaluator: ModuleType,
) -> None:
    cases = [
        evaluator.parse_case(
            "en-01", "en", "Send ⟦PERSON:Ada Vale⟧ to ⟦POSTAL_ADDRESS:1 Pine St.⟧."
        ),
        evaluator.parse_case("id-01", "id", "Halo, ⟦PERSON:Ana Rimba⟧."),
    ]
    detector = RegexDetector(terms={"PERSON": ["Ada Vale"], "POSTAL_ADDRESS": ["1 Pine"]})

    async def report(allowed: list[str]) -> dict:
        rows = await evaluator.evaluate_masking(detector, StrictPolicy(allowed=allowed), cases)
        return {(row["language"], row["entity"]): row for row in rows}

    covered = await report(["PERSON", "POSTAL_ADDRESS"])
    excluded = await report(["EMAIL", "POSTAL_ADDRESS"])
    person = excluded["en", "PERSON"]
    assert covered["en", "PERSON"]["fully_visible"]["count"] == 0
    assert covered["en", "PERSON"]["partly_visible"]["count"] == 0
    assert person["before_policy"]["precision"] == person["before_policy"]["recall"] == 1
    assert person["after_policy"]["precision"] is None
    assert person["after_policy"]["recall"] == 0
    visible = {"count": 1, "case_ids": ["en-01"]}
    assert person["fully_visible"] == visible
    assert person["policy_exclusions"] == visible
    assert person["detector_misses"]["count"] == 0

    address = excluded["en", "POSTAL_ADDRESS"]
    assert address["before_policy"] == address["after_policy"]
    assert address["before_policy"] == {
        "tp": 0,
        "fp": 1,
        "fn": 1,
        "precision": 0,
        "recall": 0,
        "boundary_errors": 1,
    }
    assert address["fully_visible"]["count"] == 0
    assert address["partly_visible"] == {"count": 1, "case_ids": ["en-01"]}
    assert address["detector_misses"]["count"] == address["policy_exclusions"]["count"] == 0

    missed = excluded["id", "PERSON"]
    visible = {"count": 1, "case_ids": ["id-01"]}
    assert missed["fully_visible"] == visible
    assert missed["detector_misses"] == visible
    assert missed["policy_exclusions"]["count"] == 0
    assert all(row["restoration_failures"]["count"] == 0 for row in excluded.values())


async def test_visibility_uses_the_upstream_request_even_when_policy_selects_the_value(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = evaluator.parse_case("en-01", "en", "Hello, ⟦PERSON:Ada Vale⟧.")
    detector = RegexDetector(terms={"PERSON": ["Ada Vale"]})
    pseudonymize = PseudonymOperator.pseudonymize

    async def expose(
        self: PseudonymOperator, text: str, detection: Detection, session: Session, context: Context
    ) -> TransformResult:
        await pseudonymize(self, text, detection, session, context)
        return TransformResult(text=text)

    monkeypatch.setattr(PseudonymOperator, "pseudonymize", expose)
    person = (await evaluator.evaluate_masking(detector, DefaultPolicy(), [case]))[0]
    assert person["after_policy"]["tp"] == 1
    assert person["fully_visible"] == {"count": 1, "case_ids": ["en-01"]}
    assert person["policy_exclusions"]["count"] == person["restoration_failures"]["count"] == 0


async def test_exact_restoration_failure_is_reported_without_upstream_visibility(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = evaluator.parse_case("en-01", "en", "Hello, ⟦PERSON:Ada Vale⟧.")
    detector = RegexDetector(terms={"PERSON": ["Ada Vale"]})
    deanonymize = PseudonymOperator.deanonymize

    async def change_punctuation(
        self: PseudonymOperator, text: str, session: Session, context: Context
    ) -> TransformResult:
        result = await deanonymize(self, text, session, context)
        return TransformResult(text=result.text + "!")

    monkeypatch.setattr(PseudonymOperator, "deanonymize", change_punctuation)
    person = (await evaluator.evaluate_masking(detector, DefaultPolicy(), [case]))[0]
    assert person["fully_visible"]["count"] == person["partly_visible"]["count"] == 0
    assert person["restoration_failures"] == {"count": 1, "case_ids": ["en-01"]}


def test_masking_report_is_opt_in_and_contains_no_values(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py"])
    evaluator.main()
    baseline = json.loads(capsys.readouterr().out)
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py", "--masking"])
    evaluator.main()
    stdout = capsys.readouterr().out
    measured = json.loads(stdout)
    rows = measured["runs"][0].pop("masking")

    assert measured == baseline
    assert {(row["language"], row["entity"]) for row in rows} == {
        (language, entity) for language in ("en", "id") for entity in evaluator.ENTITIES
    }
    for row in rows:
        assert row["detector_misses"]["count"] == row["fully_visible"]["count"] == 7
        assert row["restoration_failures"]["count"] == 0
    assert "<PRIVYX_" not in stdout
    for case in evaluator.load_cases(evaluator.CORPUS.read_bytes()):
        assert json.dumps(case.text)[1:-1] not in stdout
        for start, end, _ in case.labels:
            assert json.dumps(case.text[start:end])[1:-1] not in stdout


def test_organization_report(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py", "--organizations"])
    evaluator.main()
    output = capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py", "--org"])
    evaluator.main()
    assert capsys.readouterr().out == output
    runs = json.loads(output)["runs"]
    assert [run["detector"] for run in runs] == ["regex", "explicit_terms"]
    for run in runs:
        rows = {(r["language"], r["group"]): r for r in run["masking"]}
        for language in ("en", "id"):
            known = rows[language, "known"]
            assert known["labels"] == 2
            assert known["fully_visible"]["count"] == (2 if run["detector"] == "regex" else 0)
            assert rows[language, "unseen"]["fully_visible"]["count"] == 2
            for group in ("code", "log"):
                assert rows[language, group]["before_policy"]["fp"] == 0
        assert all(row["restoration_failures"]["count"] == 0 for row in rows.values())
    for case in evaluator.load_cases(evaluator.ORG_CORPUS.read_bytes()):
        for start, end, _ in case.labels:
            assert json.dumps(case.text[start:end])[1:-1] not in output


def test_organization_holdout(
    evaluator: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert evaluator.ORG_TERMS == [
        "PT Kabut Émbun",
        "Koperasi Rona Pagi",
        "Café Finch Ltd",
        "Lumen Vale Studio",
    ]
    original = evaluator.load_cases(evaluator.ORG_CORPUS.read_bytes())
    cases = evaluator.load_cases(evaluator.ORG_HOLDOUT.read_bytes())
    previous = {c.text[a:b] for c in original for a, b, _ in c.labels}
    assert len({c.case_id for c in cases}) == len(cases)
    for language in ("id", "en"):
        subset = [c for c in cases if c.language == language]
        names = {c.text[a:b] for c in subset for a, b, _ in c.labels}
        assert len(names) >= 20 and names.isdisjoint(previous)
        assert any(not name.isascii() for name in names)
        assert any(term in name for term in evaluator.ORG_TERMS for name in names)
        for group in ("code", "log"):
            assert len({c.text for c in subset if c.group == group and not c.labels}) >= 10

    monkeypatch.setattr(sys, "argv", ["evaluate_name_address.py", "--unseen-organizations"])
    evaluator.main()
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["cases"] == {"en": 40, "id": 40}
    for case in cases:
        assert json.dumps(case.text)[1:-1] not in output
        for start, end, _ in case.labels:
            assert json.dumps(case.text[start:end])[1:-1] not in output
    for run in report["runs"]:
        for row in run["masking"]:
            assert row["restoration_failures"]["count"] == 0
            if row["group"] == "unseen":
                partial = 2 if run["detector"] == "explicit_terms" else 0
                assert row["partly_visible"]["count"] == partial
                assert row["fully_visible"]["count"] == 20 - partial
