"""Run explicitly with pytest to check the spans kept by your masking policy."""

import json
import os
import subprocess
from pathlib import Path

import pytest

CONFIG = Path(__file__).with_name("privyx.yaml")

# Case ID: (synthetic input, expected (category, start, end) tuples).
CASES = {
    "custom-term": ("Ship Apollo", [("PROJECT", 5, 11)]),
    "policy-exclusion": ("Acme ships Apollo", [("PROJECT", 11, 17)]),
    "unicode-offsets": ("😀 mail ana@example.com", [("EMAIL", 7, 22)]),
    "clean": ("return total + 1", []),
}

# Only known category labels may appear in failure messages.
REPORTABLE_CATEGORIES = {"EMAIL", "PROJECT", "ORGANIZATION"}


def reject_constant(_: str) -> None:
    raise ValueError


def cli_env() -> dict[str, str]:
    # Allow the executable search path and Windows process startup settings.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env["PYTHONUTF8"] = "1"
    return env


def mismatch(case_id: str) -> str | None:
    text, expected = CASES[case_id]
    try:
        result = subprocess.run(
            ["privyx", "-c", str(CONFIG), "detect", "--stdin", "--json", "--policy"],
            input=text,
            capture_output=True,
            encoding="utf-8",
            env=cli_env(),
            timeout=30,
            check=False,
        )
    except OSError:
        return "could not start Privyx"
    except subprocess.TimeoutExpired:
        return "Privyx timed out"
    except UnicodeError:
        return "Privyx output was not UTF-8"

    if result.returncode:
        return f"Privyx exited with status {result.returncode}"

    try:
        findings = json.loads(result.stdout, parse_constant=reject_constant)["findings"]
    except (ValueError, TypeError, KeyError, RecursionError):
        return "invalid Privyx findings JSON"
    if not isinstance(findings, list):
        return "invalid Privyx findings JSON"

    actual = []
    for finding in findings:
        if not isinstance(finding, dict):
            return "invalid Privyx finding"
        category = finding.get("category")
        start, end = finding.get("start"), finding.get("end")
        if not isinstance(category, str) or type(start) is not int or type(end) is not int:
            return "invalid Privyx finding"
        actual.append((category, start, end))

    if sorted(actual) == sorted(expected):
        return None

    def reportable(spans: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
        return sorted(
            (category if category in REPORTABLE_CATEGORIES else "<unknown category>", start, end)
            for category, start, end in spans
        )

    return f"expected {reportable(expected)}, got {reportable(actual)}"


@pytest.mark.parametrize("case_id", CASES)
def test_masking_spans(case_id: str) -> None:
    problem = mismatch(case_id)
    if problem is not None:
        pytest.fail(f"{case_id}: {problem}", pytrace=False)


def test_lint_fixture_file(tmp_path: Path) -> None:
    fixture = tmp_path / "mail fixture.txt"
    try:
        fixture.write_text("😀 mail ana@example.com", encoding="utf-8")
        result = subprocess.run(
            ["privyx", "-c", str(CONFIG), "config", "lint", "--file", str(fixture),
             "--expect", "ana@example.com", "--json"],
            env=cli_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except OSError:
        problem = "could not write fixture or start Privyx"
    except subprocess.TimeoutExpired:
        problem = "Privyx timed out"
    else:
        if result.returncode == 0:
            return
        problem = f"Privyx exited with status {result.returncode}"
    pytest.fail(f"file fixture: {problem}", pytrace=False)
