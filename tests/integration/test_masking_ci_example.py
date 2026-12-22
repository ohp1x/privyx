"""Exercise the copyable masking CI example through pytest."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).parents[2] / "examples" / "masking_ci"


@pytest.fixture
def example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("test_masking.py", "privyx.yaml"):
        shutil.copyfile(EXAMPLE / name, tmp_path / name)
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent), prepend=os.pathsep)
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    return tmp_path


def run_example(example: Path, *args: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "pytest", "-q", "--showlocals", "--tb=long"]
    return subprocess.run(
        [*command, "test_masking.py", *args],
        cwd=example,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def test_masking_ci_example_runs(example: Path) -> None:
    result = run_example(example)
    assert result.returncode == 0
    assert "5 passed" in result.stdout


def test_documented_expect_file_example(example: Path) -> None:
    guide = (EXAMPLE.parents[1] / "docs/guide/examples.md").read_text(encoding="utf-8")
    section = guide.split("### Check a list of literals with the current checkout", 1)[1]
    script = section.split("```sh\n", 1)[1].split("\n```", 1)[0]
    result = subprocess.run(["sh", "-ec", script], cwd=example, capture_output=True, text=True)
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"findings": [], "leaks": 0}


@pytest.mark.parametrize(
    "constant", ["NaN", "Infinity", "-Infinity", pytest.param(None, id="duplicate")]
)
def test_masking_ci_example_reports_safe_failures(example: Path, constant: str | None) -> None:
    finding = '{"category": "EMAIL", "start": 7, "end": 22}'
    if constant is None:
        fields = f'"findings": [{finding}, {finding}]'
        message = "expected [('EMAIL', 7, 22)], got [('EMAIL', 7, 22), ('EMAIL', 7, 22)]"
    else:
        fields = f'"findings": [{finding}], "diagnostic": {constant}'
        message = "invalid Privyx findings JSON"
    payload = "{" + fields + ', "extra": "stdout canary"}'
    (example / "conftest.py").write_text(
        "from subprocess import CompletedProcess\n"
        "from types import SimpleNamespace\n"
        "import pytest\n\n"
        "@pytest.fixture(autouse=True)\n"
        "def fake_cli(monkeypatch, request):\n"
        "    def run(args, **kwargs):\n"
        f"        return CompletedProcess(args, 0, {payload!r}, 'stderr canary')\n"
        "    monkeypatch.setattr(request.module, 'subprocess', SimpleNamespace(run=run))\n",
        encoding="utf-8",
    )

    result = run_example(example, "-k", "unicode-offsets")
    output = result.stdout + result.stderr
    for hidden in ("ana@example.com", "😀", "stdout canary", "stderr canary", "Traceback"):
        if hidden in output:
            pytest.fail("example exposed input or raw CLI diagnostics", pytrace=False)
    assert result.returncode == 1
    assert f"unicode-offsets: {message}" in output


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        ('monkeypatch.setenv("PATH", "")', "could not write fixture or start Privyx"),
        ('(tmp_path / "mail fixture.txt").mkdir()', "could not write fixture or start Privyx"),
        (
            'def timeout(args, **kwargs):\n'
            '        raise subprocess.TimeoutExpired(args, 30)\n'
            '    monkeypatch.setattr(subprocess, "run", timeout)',
            "Privyx timed out",
        ),
    ],
    ids=["missing-executable", "write-failure", "timeout"],
)
def test_file_fixture_reports_safe_failures(example: Path, setup: str, message: str) -> None:
    (example / "conftest.py").write_text(
        "import subprocess\n"
        "import pytest\n\n"
        "@pytest.fixture(autouse=True)\n"
        "def fail_fixture(monkeypatch, tmp_path):\n"
        f"    {setup}\n",
        encoding="utf-8",
    )
    result = run_example(example, "-k", "test_lint_fixture_file")
    output = result.stdout + result.stderr
    if any(hidden in output for hidden in ("ana@example.com", "😀", "--expect", "Traceback")):
        pytest.fail("file fixture exposed input or command arguments", pytrace=False)
    assert result.returncode == 1
    assert f"file fixture: {message}" in output
