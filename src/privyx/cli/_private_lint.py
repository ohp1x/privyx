"""Run private text lint with plugin output discarded through process shutdown."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypedDict, cast

from privyx.app import Privyx
from privyx.config import CHOSEN_PRESETS


class Finding(TypedDict):
    entity: str
    start: int
    end: int
    state: str
    reason: str


def lint_findings(text: str, expect: str | list[str] | None) -> list[Finding]:
    result = asyncio.run(Privyx().diagnostics.lint(text, expect))
    assert hasattr(result, "findings")
    return [
        Finding(entity=f.entity, start=f.start, end=f.end, state=f.state, reason=f.reason)
        for f in result.findings
    ]


def private_lint(text: str, literals: list[str]) -> list[Finding]:
    with TemporaryDirectory() as directory:
        report = Path(directory) / "findings.json"
        subprocess.run(
            [sys.executable, "-P", "-m", __name__, str(report)],
            input=json.dumps([text, literals, CHOSEN_PRESETS.get()]).encode("ascii"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        return cast(list[Finding], json.loads(report.read_bytes()))


if __name__ == "__main__":
    text, literals, presets = json.load(sys.stdin.buffer)
    CHOSEN_PRESETS.set(tuple(presets))
    findings = lint_findings(text, literals)
    Path(sys.argv[1]).write_text(json.dumps(findings), encoding="ascii")
