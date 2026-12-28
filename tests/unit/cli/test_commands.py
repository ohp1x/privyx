"""Tests for the CLI surface.

The CLI is orchestration only (principle #12), so these tests check that each
command reaches the *configured* components — the failure mode being a command
that quietly hardcodes its own detector or vault and ignores ``--config``.
"""

from __future__ import annotations

import base64
import errno
import json
import os
import re
import tempfile
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest
from click.testing import CliRunner

from privyx.app import Privyx
from privyx.cli.commands import audit as audit_commands
from privyx.cli.main import cli
from privyx.events import record_line
from privyx.secrets import KeychainResolver, OnePasswordResolver
from privyx.testing import audit_to

EMAIL = "alice@example.com"


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def sqlite_config(tmp_path: Path) -> Path:
    """A config with a real on-disk vault, so state survives between commands."""
    path = tmp_path / "config.yaml"
    path.write_text(
        "vault:\n"
        "  type: sqlite\n"
        f"  dsn: sqlite+aiosqlite:///{tmp_path / 'privyx.db'}\n"
        "anchor:\n"  # counter tokens, which the tests name
        "  secret: ''\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def counters(monkeypatch: pytest.MonkeyPatch) -> None:
    """No anchor, so tokens are the counters the tests name."""
    monkeypatch.setenv("PRIVYX_ANCHOR_SECRET", "")


# --------------------------------------------------------------------------
# detect


def test_detect_reports_spans(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["detect", f"mail {EMAIL}"])
    assert result.exit_code == 0
    assert result.stdout == f"     5:22    EMAIL             {EMAIL!r}\n"
    assert result.stderr == ""


def test_detect_transform_shows_an_anchored_token_by_default(runner: CliRunner) -> None:
    first = runner.invoke(cli, ["detect", "--transform", f"mail {EMAIL}"])
    again = runner.invoke(cli, ["detect", "--transform", f"mail {EMAIL}"])
    assert first.exit_code == 0
    token = re.search(r"<PRIVYX_EMAIL_[0-9A-F]{16}>", first.output)
    assert token and token[0] in again.output  # the same key, the same token
    assert (Path.home() / ".privyx" / "anchor.key").exists()


def test_detect_honours_config_patterns(runner: CliRunner, tmp_path: Path) -> None:
    """A custom pattern from the config file is actually used."""
    config = tmp_path / "c.yaml"
    config.write_text(
        'detectors:\n  regex:\n    patterns:\n      TICKET: "TCK-[0-9]{4}"\n', encoding="utf-8"
    )

    result = runner.invoke(cli, ["-c", str(config), "detect", "see TCK-1234"])

    assert result.exit_code == 0
    assert "TICKET" in result.output


def test_detect_applies_policy(runner: CliRunner, tmp_path: Path) -> None:
    """``--no-policy`` shows raw detections; the default filters them."""
    config = tmp_path / "c.yaml"
    config.write_text("policy:\n  type: strict\n  allowed: [SSN]\n", encoding="utf-8")

    filtered = runner.invoke(cli, ["-c", str(config), "detect", f"mail {EMAIL}"])
    unfiltered = runner.invoke(cli, ["-c", str(config), "detect", "--no-policy", f"mail {EMAIL}"])

    assert "No sensitive entities detected." in filtered.output
    assert "EMAIL" in unfiltered.output


def test_detect_without_text_exits_nonzero(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["detect"])
    assert result.exit_code == 1
    assert result.stdout == "Usage: privyx detect [--stdin] <text>\n"
    assert result.stderr == ""


@pytest.mark.parametrize(
    "options", [[], ["--json"], ["--explain", "--transform"]], ids=["text", "json", "combined"]
)
def test_detect_reports_bad_config(runner: CliRunner, tmp_path: Path, options: list[str]) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        'detectors:\n  regex:\n    patterns:\n      BAD: "([unclosed"\n', encoding="utf-8"
    )

    result = runner.invoke(cli, ["-c", str(config), "detect", *options, "text"])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Error: invalid regex for entity 'BAD'" in result.stderr


def test_detect_json_reports_unicode_offsets_without_values_or_vault(
    runner: CliRunner, sqlite_config: Path
) -> None:
    result = runner.invoke(cli, ["-c", str(sqlite_config), "detect", "--json", "😀", "mail", EMAIL])

    assert result.exit_code == 0
    assert result.stderr == ""
    assert json.loads(result.stdout) == {"findings": [{"start": 7, "end": 24, "category": "EMAIL"}]}
    assert not (sqlite_config.parent / "privyx.db").exists()


@pytest.mark.parametrize(
    ("text", "findings"),
    [
        ("", []),
        ("ordinary text\n", []),
        (
            f"😀\nmail {EMAIL}\nmail bob@example.com\n",
            [
                {"start": 7, "end": 24, "category": "EMAIL"},
                {"start": 30, "end": 45, "category": "EMAIL"},
            ],
        ),
    ],
)
def test_detect_json_reads_stdin(
    runner: CliRunner, text: str, findings: list[dict[str, int | str]]
) -> None:
    result = runner.invoke(cli, ["detect", "--stdin", "--json"], input=text)

    assert result.exit_code == 0
    assert result.stderr == ""
    assert json.loads(result.stdout) == {"findings": findings}


def test_detect_json_applies_policy_unless_disabled(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    terms: {PROJECT: [apollo]}\n"
        "policy:\n  type: strict\n  allowed: [EMAIL]\n",
        encoding="utf-8",
    )
    args = ["-c", str(config), "detect", "--json", f"apollo mail {EMAIL}"]
    filtered = runner.invoke(cli, args)
    unfiltered = runner.invoke(cli, [*args, "--no-policy"])

    email = {"start": 12, "end": 29, "category": "EMAIL"}
    assert filtered.exit_code == unfiltered.exit_code == 0
    assert filtered.stderr == unfiltered.stderr == ""
    assert json.loads(filtered.stdout) == {"findings": [email]}
    assert json.loads(unfiltered.stdout) == {
        "findings": [{"start": 0, "end": 6, "category": "PROJECT"}, email]
    }


@pytest.mark.parametrize(
    "options",
    [
        ["--transform", "text"],
        ["--explain", "text"],
        ["--explain", "--transform", "text"],
        ["--pattern", "[a-z]"],
        ["--entity", "EMAIL"],
    ],
)
def test_detect_json_rejects_incompatible_options(runner: CliRunner, options: list[str]) -> None:
    result = runner.invoke(cli, ["detect", "--json", *options])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "--json cannot be combined with" in result.stderr
    assert options[0] in result.stderr


def test_detect_json_requires_text_or_stdin(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["detect", "--json"])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Provide text or use --stdin" in result.stderr


def test_detect_explain_names_the_detector_and_the_policy(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n"
        "  regex:\n"
        "    terms:\n      PROJECT: [bluebird]\n"
        "  tickets:\n"
        "    type: regex\n    builtins: false\n"
        "    patterns:\n      TICKET: 'TCK-\\d+'\n"
        "policy:\n  type: strict\n  allowed: [EMAIL, PROJECT]\n",
        encoding="utf-8",
    )
    text = f"mail {EMAIL} about bluebird, ticket TCK-42"
    result = runner.invoke(cli, ["-c", str(config), "detect", "--explain", text])

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()

    def block(value: str) -> list[str]:
        start = next(i for i, line in enumerate(lines) if repr(value) in line)
        return lines[start + 1 : start + 3]

    assert block(EMAIL) == ["        found by  regex: built-in pattern EMAIL", "        masked"]
    assert block("bluebird") == ["        found by  regex: terms PROJECT", "        masked"]
    assert block("TCK-42") == [
        "        found by  tickets (regex): pattern TICKET",
        "        not masked: the strict policy masks only the types in policy.allowed",
    ]


@pytest.mark.parametrize(
    ("text", "options", "has_preview"),
    [
        (f"apollo mail {EMAIL}", [], True),
        ("apollo", ["--no-policy"], True),
        ("apollo", [], False),
        ("ordinary text", [], False),
    ],
)
def test_detect_explain_and_transform_shows_the_same_preview(
    runner: CliRunner, tmp_path: Path, text: str, options: list[str], has_preview: bool
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    terms: {PROJECT: [apollo]}\n"
        "policy:\n  type: strict\n  allowed: [EMAIL]\n"
        "anchor:\n  secret: ''\n",
        encoding="utf-8",
    )
    args = ["-c", str(config), "detect", *options, text]
    explained = runner.invoke(cli, [*args, "--explain"])
    transformed = runner.invoke(cli, [*args, "--transform"])
    combined = runner.invoke(cli, [*args, "--explain", "--transform"])
    assert explained.exit_code == transformed.exit_code == combined.exit_code == 0
    assert explained.stderr == transformed.stderr == combined.stderr == ""
    _, separator, preview = transformed.stdout.partition("\n\n")
    assert bool(separator) == has_preview
    assert combined.stdout == explained.stdout + ("\n" + preview if has_preview else "")


def test_detect_explain_shows_a_partly_masked_span(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n"
        "    patterns:\n      OUTER: abcdef\n      INNER: bcd\n"
        "policy:\n  type: strict\n  allowed: [INNER]\n",
        encoding="utf-8",
    )
    result = runner.invoke(cli, ["-c", str(config), "detect", "--explain", "abcdef"])

    assert "OUTER" in result.output
    assert "partly masked: only 'bcd' as INNER; the rest is sent as is" in result.output
    assert "        masked" not in result.output


def test_detect_explain_gives_each_reason_once(runner: CliRunner) -> None:
    # Two PHONE matches overlap the card number: one reason for both.
    result = runner.invoke(cli, ["detect", "--explain", "card 4111 1111 1111 1111"])

    assert result.exit_code == 0, result.output
    assert result.output.splitlines()[1:] == [
        "        found by  regex: built-in pattern PHONE",
        "        found by  regex: built-in pattern CREDIT_CARD",
        "        masked",
    ]


def test_help_texts_hold_no_rst_markup(runner: CliRunner) -> None:
    def helps(command: click.Command, path: list[str]) -> Iterator[tuple[str, str]]:
        ctx = click.Context(command, info_name=" ".join(path))
        yield " ".join(path), command.get_help(ctx)
        if isinstance(command, click.Group):
            for name in command.list_commands(ctx):
                sub = command.get_command(ctx, name)
                if sub is not None:
                    yield from helps(sub, [*path, name])

    assert [path for path, text in helps(cli, ["privyx"]) if "``" in text] == []


def test_detect_explain_names_an_opt_in_entity(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("detectors:\n  regex:\n    enable: [CRYPTO_WALLET]\n", encoding="utf-8")
    address = "0x" + "ab" * 20
    result = runner.invoke(cli, ["-c", str(config), "detect", "--explain", f"pay {address}"])

    assert result.exit_code == 0, result.output
    assert "found by  regex: built-in pattern CRYPTO_WALLET" in result.output


def test_detect_explain_credits_merged_terms_and_patterns(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    terms: {PERSON: [john smith]}\n"
        "    patterns: {PERSON: 'EMP-\\d+'}\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli, ["-c", str(config), "detect", "--explain", "ask john smith or EMP-12"]
    )

    assert result.exit_code == 0, result.output
    assert "found by  regex: terms PERSON" in result.output
    assert "found by  regex: pattern PERSON" in result.output


def test_detect_explain_credits_only_merged_entities_to_their_terms(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    terms: {PERSON: [john smith], EMAIL: [ops desk]}\n"
        "    patterns:\n"
        "      {PERSON: 'EMP-\\d+', EMPLOYEE_ID: 'E\\d{6}', EMAIL: 'alice@example\\.com'}\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli,
        ["-c", str(config), "detect", "--explain", "ask john smith, E123456, alice@example.com"],
    )

    assert result.exit_code == 0, result.output
    assert "found by  regex: pattern EMPLOYEE_ID" in result.output
    assert "found by  regex: pattern EMAIL" in result.output
    assert "found by  regex: terms EMAIL" not in result.output


def test_detect_explain_credits_merged_terms_found_once_folded(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    normalize: true\n    terms: {PERSON: [john smith]}\n"
        "    patterns: {PERSON: 'EMP-\\d+'}\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli, ["-c", str(config), "detect", "--explain", "ask ｊｏｈｎ ｓｍｉｔｈ"]
    )

    assert result.exit_code == 0, result.output
    assert "found by  regex: terms PERSON, once folded" in result.output


def test_detect_explain_names_a_decoded_finding(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("detectors:\n  regex:\n    decode: true\n", encoding="utf-8")
    hidden = base64.b64encode(EMAIL.encode()).decode()
    result = runner.invoke(cli, ["-c", str(config), "detect", "--explain", f"blob {hidden}"])

    assert result.exit_code == 0, result.output
    assert "found by  regex: built-in pattern EMAIL, once joined or decoded" in result.output


@pytest.mark.parametrize("decode", ["false", "true"])
def test_detect_explain_names_a_folded_finding(
    runner: CliRunner, tmp_path: Path, decode: str
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        f"detectors:\n  regex:\n    normalize: true\n    decode: {decode}\n", encoding="utf-8"
    )
    hidden = base64.b64encode(EMAIL.encode()).decode()
    text = f"mail ａｎａ@ｅｘａｍｐｌｅ.ｃｏｍ, blob {hidden}"
    result = runner.invoke(cli, ["-c", str(config), "detect", "--explain", text])

    assert result.exit_code == 0, result.output
    assert "found by  regex: built-in pattern EMAIL, once folded" in result.output
    decoded = "found by  regex: built-in pattern EMAIL, once joined or decoded"
    assert (decoded in result.output) == (decode == "true")


def test_detect_explain_without_policy_masks_everything(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["detect", "--explain", "--no-policy", f"mail {EMAIL}"])
    assert "found by  regex: built-in pattern EMAIL" in result.output
    assert "not masked" not in result.output


# --------------------------------------------------------------------------
# lint


def _lint(runner: CliRunner, tmp_path: Path, config: str) -> tuple[int, dict[str, list[str]]]:
    """Run ``privyx config lint`` and group the spellings under the advice line above them."""
    path = tmp_path / "c.yaml"
    path.write_text(config, encoding="utf-8")
    result = runner.invoke(cli, ["-c", str(path), "config", "lint"])
    groups: dict[str, list[str]] = {}
    lines: list[str] = []
    for line in result.output.splitlines():
        if line.startswith("  "):
            lines.append(line.split(maxsplit=2)[2])
        else:
            lines = groups[line] = []
    return result.exit_code, groups


def test_lint_text_reports_leaks_and_safe_json(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    merge_terms: false\n"
        "    terms:\n      PERSON: [john smith]\n    patterns:\n      PERSON: smith\n",
        encoding="utf-8",
    )
    result = runner.invoke(cli, ["-c", str(config), "config", "lint", "hello john smith"])
    assert result.exit_code == 1
    assert "partly" in result.output and "PERSON" in result.output
    result = runner.invoke(cli, ["-c", str(config), "config", "lint", "--json", "hello john smith"])
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report["leaks"] == 1 and report["findings"][0]["start"] == 6
    assert "john smith" not in result.output
    mixed = runner.invoke(cli, ["-c", str(config), "config", "lint", "hello JOHN SMITH"])
    assert mixed.exit_code == 1 and "6:16" in mixed.output


def test_lint_text_stdin_clean_and_unicode_offsets(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    merge_terms: false\n"
        "    terms:\n      PERSON: [john]\n    patterns:\n      PERSON: xxxxx\n",
        encoding="utf-8",
    )
    result = runner.invoke(cli, ["-c", str(config), "config", "lint", "--stdin"], input="😀\njohn")
    assert result.exit_code == 1
    assert "start" not in result.output and "2:6" in result.output
    clean = runner.invoke(cli, ["-c", str(config), "config", "lint", "--stdin"], input="hello")
    assert clean.exit_code == 0 and "No leaks" in clean.output
    no_input = runner.invoke(cli, ["-c", str(config), "config", "lint"])
    assert "Checked" in no_input.output


def test_lint_file_matches_stdin_and_supports_paths_with_spaces(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns:\n      EMAIL: '[^ ]+@[^ ]+'\n",
        encoding="utf-8",
    )
    source = tmp_path / "input with spaces.txt"
    fixture = "😀\nmail john"
    source.write_bytes(fixture.encode("utf-8"))
    args = ["-c", str(config), "config", "lint", "--expect", "john", "--json"]
    from_file = runner.invoke(cli, [*args, "--file", str(source)])
    from_stdin = runner.invoke(cli, [*args, "--stdin"], input=fixture)
    assert from_file.exit_code == from_stdin.exit_code == 1
    assert from_file.stdout == from_stdin.stdout
    assert json.loads(from_file.stdout)["findings"][0]["start"] == fixture.index("john")
    assert "john" not in from_file.stdout


def test_lint_file_empty_missing_invalid_and_conflicting_sources(
    runner: CliRunner, tmp_path: Path
) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")
    result = runner.invoke(cli, ["config", "lint", "--file", str(empty), "--json"])
    assert result.exit_code == 0 and json.loads(result.stdout) == {"findings": [], "leaks": 0}

    missing = runner.invoke(cli, ["config", "lint", "--file", str(tmp_path / "missing.txt")])
    assert missing.exit_code == 2 and "--file" in missing.stderr
    invalid = tmp_path / "invalid.txt"
    invalid.write_bytes(b"sensitive fixture\xff")
    result = runner.invoke(cli, ["config", "lint", "--file", str(invalid), "--json"])
    assert result.exit_code == 2 and "--file" in result.stderr
    assert result.stdout == "" and "sensitive fixture" not in result.stderr

    for sources in (["", "--stdin"], ["", "--file", str(empty)], ["--stdin", "--file", str(empty)]):
        conflict = runner.invoke(cli, ["config", "lint", *sources])
        assert conflict.exit_code == 2 and "exactly one" in conflict.stderr


def test_lint_expect_checks_literal_occurrences_without_exposing_value(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns:\n      EMAIL: '[^ ]+@[^ ]+'\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli,
        [
            "-c", str(config), "config", "lint", "mail ana@example.com",
            "--expect", "ana@example.com", "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["leaks"] == 0

    result = runner.invoke(
        cli,
        [
            "-c", str(config), "config", "lint", "secret secret",
            "--expect", "secret", "--json",
        ],
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["leaks"] == 2
    assert "secret" not in result.output


def test_lint_expect_reports_partial_and_policy_rejected_json(
    runner: CliRunner, tmp_path: Path
) -> None:
    partial = tmp_path / "partial.yaml"
    partial.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns:\n      PERSON: jo\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli, ["-c", str(partial), "config", "lint", "john", "--expect", "john", "--json"]
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["findings"] == [{
        "entity": "EXPECTED", "start": 0, "end": 4,
        "state": "partly", "reason": "detector or policy left sensitive characters unmasked",
    }]
    assert "john" not in result.stdout

    rejected = tmp_path / "rejected.yaml"
    rejected.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns:\n      PERSON: john\npolicy:\n  type: strict\n  allowed: [EMAIL]\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli, ["-c", str(rejected), "config", "lint", "john", "--expect", "john", "--json"]
    )
    assert result.exit_code == 1
    assert json.loads(result.stdout)["findings"][0]["state"] == "missed"
    assert "john" not in result.stdout


def test_lint_expect_repeated_occurrences_and_unicode_offsets(
    runner: CliRunner, tmp_path: Path
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns:\n      EMAIL: '[^ ]+@[^ ]+'\n",
        encoding="utf-8",
    )
    repeated = runner.invoke(
        cli,
        [
            "-c", str(config), "config", "lint", "ana@example.com ana@example.com",
            "--expect", "ana@example.com", "--json",
        ],
    )
    assert repeated.exit_code == 0
    assert json.loads(repeated.stdout)["leaks"] == 0

    unicode = runner.invoke(
        cli,
        ["-c", str(config), "config", "lint", "😀 john", "--expect", "john", "--json"],
    )
    assert unicode.exit_code == 1
    finding = json.loads(unicode.stdout)["findings"][0]
    assert (finding["start"], finding["end"]) == (2, 6)
    assert "john" not in unicode.stdout


def test_lint_expect_checks_overlapping_occurrences(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n    terms: {}\n"
        "    patterns: {PERSON: '^aba'}\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli, ["-c", str(config), "config", "lint", "ababa", "--expect", "aba", "--json"]
    )
    assert result.exit_code == 1
    [finding] = json.loads(result.stdout)["findings"]
    assert (finding["entity"], finding["state"], finding["start"], finding["end"]) == (
        "EXPECTED", "partly", 2, 5
    )


def test_lint_expect_rejects_missing_source_and_empty_value(runner: CliRunner) -> None:
    for args in (["--expect", "x"], ["--expect", ""]):
        result = runner.invoke(cli, ["config", "lint", *args])
        assert result.exit_code == 2

    result = runner.invoke(cli, ["config", "lint", "fixture", "--expect", "secret", "--json"])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "secret" not in result.stderr


def test_lint_expect_file(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "detectors:\n  regex:\n    patterns: {PERSON: aba, PROJECT: xy}\n"
        "policy:\n  type: strict\n  allowed: [PROJECT]\n", encoding="utf-8"
    )
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("😀ababa xyz xy", encoding="utf-8")
    expected = tmp_path / "expected.json"
    args = ["-c", str(config), "config", "lint", "--expect-file", str(expected)]
    expected.write_text('["xy", "xyz", "aba", "aba", "😀"]', encoding="utf-8")
    for options in (["--stdin"], ["--file", str(prompt)]):
        result = runner.invoke(cli, [*args, *options, "--json"], input=prompt.read_text())
        assert result.exit_code == 1
        report = json.loads(result.output)
        assert report["leaks"] == 4
        assert [(f["start"], f["end"], f["state"]) for f in report["findings"]] == [
            (0, 1, "missed"), (1, 4, "missed"), (3, 6, "missed"), (7, 10, "partly")
        ]
        plain = runner.invoke(cli, [*args, *options], input=prompt.read_text())
        assert plain.exit_code == 1
        for value in ("aba", "xyz", "😀"):
            assert value not in plain.output + result.output
    expected.write_text('["xy", "x"]')
    assert runner.invoke(cli, [*args, "--file", str(prompt)]).exit_code == 0


async def test_lint_list_selects_policy_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import AsyncMock

    from privyx.app._services import _diagnostics

    select = AsyncMock(wraps=_diagnostics.select)
    monkeypatch.setattr(_diagnostics, "select", select)
    config = tmp_path / "config.yaml"
    config.write_text("{}")
    await Privyx(config=config).diagnostics.lint("first second", ["first", "second"])
    select.assert_awaited_once()


def test_lint_expect_file_usage_errors(runner: CliRunner, tmp_path: Path) -> None:
    expected = tmp_path / "values"
    args = ["config", "lint", "--expect-file", str(expected)]
    for payload in (None, b'["private"', b'\xff', b'{}', b'[]', b'[""]', b'[1]', b'["absent"]'):
        if payload is not None:
            expected.write_bytes(payload)
        result = runner.invoke(cli, [*args, "private", "--json"])
        assert result.exit_code == 2
        assert "private" not in result.output and "absent" not in result.output
    expected.write_text('["private"]')
    for extra in (
        [], ["private", "--stdin"], ["private", "--expect", "private"], ["text", "private"]
    ):
        result = runner.invoke(cli, [*args, *extra])
        assert result.exit_code == 2
        assert "private" not in result.output


def test_lint_expect_file_hides_diagnostic_errors(
    runner: CliRunner, tmp_path: Path
) -> None:
    plugin = tmp_path / "demo.py"
    plugin.write_text(
        "import os\n"
        "def setup(app):\n"
        "    os.write(1, b'private')\n"
        "    os.write(2, b'private')\n"
        "    raise ValueError('private')\n"
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n")
    expected = tmp_path / "values"
    expected.write_text('["private"]')
    for options in ([], ["--json"]):
        result = runner.invoke(cli, ["-c", str(config), "config", "lint",
                                     "--expect-file", str(expected), "private", *options])
        assert result.exit_code == 1
        assert "Could not check the input" in result.output
        assert "private" not in result.output


@pytest.mark.parametrize("prefix", [["--"], ["--expect"], ["--file"]])
def test_lint_literal_expect_file_keeps_legacy_error(runner: CliRunner, prefix: list[str]) -> None:
    args = ["config", "lint", *prefix, "--expect-file", "one", "extra"]
    result = runner.invoke(cli, args)
    assert result.exit_code == 2
    assert "unexpected extra argument" in result.output
    assert "extra" in result.output


def test_lint_expect_file_hides_plugin_exit(tmp_path: Path) -> None:
    import subprocess
    import sys

    plugin = tmp_path / "demo.py"
    plugin.write_text("def setup(app):\n    raise SystemExit('synthetic canary')\n")
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n")
    expected = tmp_path / "values"
    expected.write_text('["synthetic canary"]')
    args = [sys.executable, "-m", "privyx.cli.main", "-c", str(config), "config", "lint", "--stdin"]
    for options in ([], ["--json"]):
        for mode in (["--expect-file", str(expected)], ["--expect", "synthetic canary"]):
            result = subprocess.run(
                [*args, *mode, *options], input="synthetic canary",
                capture_output=True, text=True, timeout=30,
            )
            assert result.returncode == 1
            assert result.stdout == ""
            assert ("synthetic canary" in result.stderr) == (mode[0] == "--expect")


def test_lint_expect_file_from_project_with_privyx_module(tmp_path: Path) -> None:
    import shutil
    import subprocess
    import sys

    executable = shutil.which("privyx", path=str(Path(sys.executable).parent))
    assert executable is not None
    (tmp_path / "privyx.py").touch()
    (tmp_path / "privyx.yaml").write_text(
        "detectors:\n  regex:\n    builtins: false\n"
        "presets:\n  mail:\n    detectors:\n      regex:\n        builtins: true\n"
    )
    (tmp_path / "expected.json").write_text('["ana@example.com"]')
    result = subprocess.run(
        [executable, "-c", "privyx.yaml", "--preset", "mail", "config", "lint",
         "--stdin", "--expect-file", "expected.json", "--json"],
        cwd=tmp_path, input="ana@example.com", capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"findings": [], "leaks": 0}
    assert result.stderr == ""


def test_lint_expect_file_separates_deferred_output(tmp_path: Path) -> None:
    import subprocess
    import sys

    plugin = tmp_path / "demo.py"
    plugin.write_text(
        "import atexit, ctypes, os, sys\n"
        "def setup(app):\n"
        "    if sys.platform.startswith('linux'):\n"
        "        ctypes.CDLL(None).puts(b'synthetic canary')\n"
        "    atexit.register(os.write, 1, b'synthetic canary')\n"
        "    atexit.register(os.write, 2, b'synthetic canary')\n"
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n")
    expected = tmp_path / "values"
    expected.write_text('["ana@example.com"]')
    args = [sys.executable, "-m", "privyx.cli.main", "-c", str(config), "config", "lint",
            "--stdin", "--expect-file", str(expected)]
    for options in ([], ["--json"]):
        result = subprocess.run([*args, *options], input="ana@example.com", capture_output=True,
                                text=True, timeout=30)
        assert result.returncode == 0
        assert result.stderr == ""
        if options:
            assert json.loads(result.stdout) == {"findings": [], "leaks": 0}
        else:
            assert result.stdout == "No leaks found.\n"


def test_lint_text_requires_one_argument(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["config", "lint", "one", "two"])
    assert result.exit_code == 2
    assert "unexpected extra argument" in result.output


def test_lint_suggests_the_option_that_masks_a_spelling(runner: CliRunner, tmp_path: Path) -> None:
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    terms:\n      PERSON: [john smith]\n"
        "    underscore_separates_words: false\n    term_variants: false\n",
    )

    assert code == 1
    assert "'DB_JOHN SMITH'" in groups["Set detectors.regex.underscore_separates_words: true"]
    assert "'id_10.0.0.1'" in groups["Set detectors.regex.underscore_separates_words: true"]
    assert groups["Set detectors.regex.decode: true"] == ["'john%20smith'"]
    assert "'j\\u200bohn smith'" in groups["Set detectors.regex.normalize: true"]
    assert groups["Set detectors.regex.term_variants: true"] == ["'john_smith'"]
    assert "'john smith'" not in str(groups)


def test_lint_passes_once_the_options_are_on(runner: CliRunner, tmp_path: Path) -> None:
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    terms:\n      PERSON: [john, smith, john smith]\n"
        "    decode: true\n    normalize: true\n    underscore_separates_words: true\n",
    )

    assert code == 0
    assert list(groups) == ["Checked 26 spellings of 3 terms and 4 built-in values: all masked."]


def test_lint_suggests_options_that_only_mask_together(runner: CliRunner, tmp_path: Path) -> None:
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    builtins: false\n    terms:\n      PROJECT: [apollo]\n"
        "    patterns:\n      PROJECT: 'apollo-\\d+'\n"
        "    merge_terms: false\n    underscore_separates_words: false\n",
    )

    assert code == 1
    assert groups["Set detectors.regex.merge_terms: true"] == ["'apollo'"]
    both = (
        "Set detectors.regex.merge_terms: true and detectors.regex.underscore_separates_words: true"
    )
    assert groups[both] == ["'DB_APOLLO'", "'apollo_dev'"]


def test_lint_leaves_out_the_separators_of_a_fullwidth_spelling(
    runner: CliRunner, tmp_path: Path
) -> None:
    # The regex masks each word on its own, so the space between them is left.
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    builtins: false\n    terms:\n      PERSON: [john smith]\n"
        "    patterns:\n      PERSON: '(?i:john|smith)'\n"
        "    normalize: true\n    decode: true\n    underscore_separates_words: true\n",
    )

    assert code == 0, groups


def test_lint_names_the_policy_that_drops_a_term(runner: CliRunner, tmp_path: Path) -> None:
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    builtins: false\n    terms:\n      PERSON: [john]\n"
        "policy:\n  type: strict\n  allowed: [EMAIL]\n",
    )

    assert code == 1
    reason = "Found, but the strict policy masks only the types in policy.allowed"
    assert "'john'" in groups[reason]
    assert "'DB_JOHN'" in groups[reason]


def test_lint_skips_detectors_it_cannot_run_offline(runner: CliRunner, tmp_path: Path) -> None:
    code, groups = _lint(
        runner,
        tmp_path,
        "detectors:\n  regex:\n    builtins: false\n    terms:\n      PERSON: [john]\n"
        "    underscore_separates_words: false\n  llm: {}\n",
    )

    assert code == 1
    assert "Not checked: detector llm (llm)" in groups
    assert "'DB_JOHN'" in groups["Set detectors.regex.underscore_separates_words: true"]


@pytest.mark.parametrize(
    ("config", "exit_code", "counts"),
    [
        pytest.param("{}\n", 0, {}, id="empty-config"),
        pytest.param(
            "detectors:\n  regex: false\n  offline: {type: llm}\n",
            0,
            {"checked": 0, "unchecked": 1, "spellings": 0, "samples": 0},
            id="no-regex",
        ),
        pytest.param(
            "detectors:\n  regex:\n    terms:\n      PROJECT: [apollo]\n",
            1,
            {"terms": 1, "spellings": 13, "leaks": 2},
            id="findings",
        ),
        pytest.param(
            "detectors:\n  regex:\n    decode: true\n    normalize: true\n"
            "    terms:\n      PROJECT: [xz]\n  offline: {type: llm}\n",
            0,
            {"unchecked": 1, "warnings": 1, "terms": 1, "spellings": 13},
            id="short-term-warning",
        ),
    ],
)
def test_lint_json_reports_only_counts(
    runner: CliRunner, tmp_path: Path, config: str, exit_code: int, counts: dict[str, int]
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(config, encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(path), "config", "lint", "--json"])

    assert result.exit_code == exit_code, result.output
    assert result.stderr == ""
    report = json.loads(result.stdout)
    assert report == {
        "checked": 1,
        "unchecked": 0,
        "warnings": 0,
        "terms": 0,
        "spellings": 8,
        "samples": 4,
        "leaks": 0,
        **counts,
    }
    assert all(type(count) is int for count in report.values())


def test_lint_json_invalid_config_writes_only_to_stderr(runner: CliRunner, tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("server:\n  port: invalid\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(path), "config", "lint", "--json"])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "invalid setting 'server.port'" in result.stderr


def test_lint_json_rejects_unknown_options(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["config", "lint", "--json", "--unknown"])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "No such option '--unknown'" in result.stderr


@pytest.mark.parametrize(
    ("args", "lint_leaks", "expected"),
    [
        (
            ["detect", EMAIL],
            False,
            {"findings": [{"start": 0, "end": len(EMAIL), "category": "EMAIL"}]},
        ),
        (["config", "lint"], False, {"leaks": 0}),
        (["config", "lint"], True, {"leaks": 2}),
        (["config", "routes"], False, {"mode": "transparent"}),
    ],
)
def test_json_report_keeps_plugin_messages_on_stderr(
    runner: CliRunner, tmp_path: Path, args: list[str], lint_leaks: bool, expected: dict[str, Any]
) -> None:
    plugin = tmp_path / "demo.py"
    plugin.write_text(
        "import click\n"
        "print('Importing demo')\n"
        "def setup(app):\n"
        "    click.echo('Setting up demo')\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    settings = f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n"
    if lint_leaks:
        settings += "detectors:\n  regex:\n    terms: {PROJECT: [apollo]}\n"
    config.write_text(settings, encoding="utf-8")
    command = ["-c", str(config), *args]
    diagnostics = "Importing demo\nSetting up demo\n"

    result = runner.invoke(cli, [*command, "--json"])
    assert result.exit_code == int(lint_leaks), result.output
    report = json.loads(result.stdout)
    assert isinstance(report, dict)
    assert {key: report[key] for key in expected} == expected
    assert result.stderr == diagnostics

    human = runner.invoke(cli, command)
    assert human.exit_code == result.exit_code
    assert human.stdout.startswith(diagnostics)
    assert human.stderr == ""


@pytest.mark.parametrize("args", [["detect", EMAIL], ["config", "lint"], ["config", "routes"]])
def test_json_report_redirects_plugin_subprocess_output(tmp_path: Path, args: list[str]) -> None:
    import subprocess
    import sys

    plugin = tmp_path / "demo.py"
    plugin.write_text(
        "import subprocess, sys\n"
        "def setup(app):\n"
        "    subprocess.run([sys.executable, '-c', \"print('plugin ready')\"], check=True)\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n")
    result = subprocess.run(
        [sys.executable, "-m", "privyx.cli.main", "-c", str(config), *args, "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, result.stderr
    assert isinstance(json.loads(result.stdout), dict)
    assert result.stderr == "plugin ready\n"


def test_json_report_restores_stdout_after_plugin_failure(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    plugin = tmp_path / "demo.py"
    plugin.write_text(
        "import os\n"
        "def setup(app):\n"
        "    os.write(1, b'starting\\n')\n"
        "    raise ValueError('setup failed')\n"
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  enabled: true\n  paths: [{plugin.as_posix()}]\n")
    with pytest.raises(SystemExit) as exc:
        cli.main(["-c", str(config), "detect", EMAIL, "--json"], standalone_mode=False)
    assert exc.value.code == 1
    os.write(1, b"restored\n")
    print("after failure")
    captured = capfd.readouterr()
    assert captured.out == "restored\nafter failure\n"
    assert "starting" in captured.err
    assert "setup failed" in captured.err


# --------------------------------------------------------------------------
# inspect session


def test_session_show_masks_values_by_default(runner: CliRunner, sqlite_config: Path) -> None:
    """A session written by one command is readable by the next — and masked.

    Masking is principle #11: routine inspection must not print PII.
    """
    session_id = _seed_session(sqlite_config)

    result = runner.invoke(cli, ["-c", str(sqlite_config), "session", "show", session_id])

    assert result.exit_code == 0
    assert "<PRIVYX_EMAIL_1>" in result.output
    assert EMAIL not in result.output
    assert "al" in result.output and "*" in result.output
    assert "--reveal" in result.output


def test_session_show_reveal_shows_values(runner: CliRunner, sqlite_config: Path) -> None:
    session_id = _seed_session(sqlite_config)

    result = runner.invoke(
        cli, ["-c", str(sqlite_config), "session", "show", "--reveal", session_id]
    )

    assert result.exit_code == 0
    assert EMAIL in result.output


def test_session_show_missing_exits_nonzero(runner: CliRunner, sqlite_config: Path) -> None:
    result = runner.invoke(cli, ["-c", str(sqlite_config), "session", "show", "ses_nope"])

    assert result.exit_code == 1
    assert "Session not found" in result.output


def test_session_show_sums_tokens_and_cost_from_the_audit_trail(
    runner: CliRunner, tmp_path: Path
) -> None:
    log = tmp_path / "audit.log"
    usage = {"input": 1_000_000, "output": 100_000, "cache_read": 3_000_000, "cache_write": 0}
    records = [
        {
            "event": "proxy.response",
            "session_id": "ses_a",
            "model": "claude-opus-5-5",
            "usage": usage,
        },
        {"event": "proxy.response", "session_id": "ses_a", "model": "gpt-x", "usage": usage},
        {"event": "proxy.response", "session_id": "ses_b", "model": "gpt-x", "usage": usage},
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    config = tmp_path / "c.yaml"
    config.write_text(f"features:\n  audit:\n    path: {log}\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "session", "show", "ses_a"])

    assert result.exit_code == 0, result.output
    assert "not in the vault" in result.output
    assert "Responses:  2" in result.output
    assert "input 2,000,000, output 200,000, cache read 6,000,000" in result.output
    assert "(cache hit rate 75%)" in result.output
    # 1M input at $4 + 100k output at $20 + 3M cache reads at $0.20.
    assert "Cost:       ~$6.6000 (estimate; claude-opus-5-5)" in result.output
    assert "No price for: gpt-x (set features.audit.prices)" in result.output

    config.write_text(
        f"features:\n  audit:\n    path: {log}\n"
        "    prices:\n      gpt-x: {input: 1, output: 1}\n",
        encoding="utf-8",
    )
    priced = runner.invoke(cli, ["-c", str(config), "session", "show", "ses_a"])
    assert "(estimate; claude-opus-5-5, gpt-x)" in priced.output


def test_session_show_finds_an_id_that_json_escapes(runner: CliRunner, tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    record = {"event": "proxy.response", "session_id": 'session"one', "usage": {"input": 5}}
    log.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
    config = tmp_path / "c.yaml"
    config.write_text(f"features:\n  audit:\n    path: {log}\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "session", "show", 'session"one'])

    assert result.exit_code == 0, result.output
    assert "Responses:  1" in result.output


def test_session_token_names_its_session_masked(runner: CliRunner, sqlite_config: Path) -> None:
    session_id = _seed_session(sqlite_config)

    result = runner.invoke(cli, ["-c", str(sqlite_config), "session", "token", "<PRIVYX_EMAIL_1>"])

    assert result.exit_code == 0, result.output
    assert "Type: EMAIL" in result.output
    assert session_id in result.output
    assert EMAIL not in result.output
    assert "never (no vault.ttl)" in result.output


def test_session_token_reveal_and_missing(runner: CliRunner, sqlite_config: Path) -> None:
    _seed_session(sqlite_config)
    args = ["-c", str(sqlite_config), "session", "token"]

    assert EMAIL in runner.invoke(cli, [*args, "--reveal", "<PRIVYX_EMAIL_1>"]).output
    missing = runner.invoke(cli, [*args, "<PRIVYX_EMAIL_99>"])
    assert missing.exit_code == 1
    assert "Not found in any session" in missing.output


def test_config_routes_lists_the_configured_paths(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "proxy:\n  passthrough_unknown: false\n  routes:\n    /v1/messages: anthropic\n",
        encoding="utf-8",
    )
    result = runner.invoke(cli, ["-c", str(config), "config", "routes"])

    assert result.exit_code == 0, result.output
    assert "/v1/messages  anthropic" in result.output
    assert "/v1/chat/completions" not in result.output
    assert "refused with 403" in result.output


@pytest.mark.parametrize(("provider", "gemini"), [("generic", False), ("google", True)])
def test_config_routes_shows_what_the_gateway_serves(
    runner: CliRunner, tmp_path: Path, provider: str, gemini: bool
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(f"proxy:\n  mode: gateway\nprovider:\n  type: {provider}\n")

    result = runner.invoke(cli, ["-c", str(config), "config", "routes"])

    assert result.exit_code == 0, result.output
    assert ("/*/models/*:generateContent" in result.output) is gemini
    assert "/api/chat" not in result.output
    assert "/v1/messages/count_tokens" not in result.output


def test_detect_checks_an_entitys_regex_and_a_pattern(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    patterns:\n      ORDER: 'ORD-(\\d+)+X'\n", encoding="utf-8"
    )
    args = ["-c", str(config), "detect"]

    risky = runner.invoke(cli, [*args, "--entity", "ORDER"])
    assert "Entity:  ORDER" in risky.output
    assert "ReDoS:   risky" in risky.output
    assert "µs per KB" in risky.output  # the sample does not set it off

    builtin = runner.invoke(cli, [*args, "--entity", "EMAIL"])
    assert "no nested repeat found" in builtin.output
    assert "µs per KB" in builtin.output

    raw = runner.invoke(cli, [*args, "--pattern", r"EMP-\d{6}"])
    assert "Entity" not in raw.output and "no nested repeat found" in raw.output

    assert runner.invoke(cli, [*args, "--pattern", "("]).exit_code == 1
    assert runner.invoke(cli, [*args, "--entity", "NOPE"]).exit_code == 1
    assert runner.invoke(cli, [*args, "--pattern", "x", "text"]).exit_code == 2


@pytest.mark.parametrize("builtins", ["true", "false"])
def test_optional_opt_out_is_valid_for_the_check_and_explain(
    runner: CliRunner, tmp_path: Path, builtins: str
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        f"detectors:\n  regex:\n    builtins: {builtins}\n    disable: [CRYPTO_WALLET]\n"
    )
    checked = runner.invoke(cli, ["-c", str(config), "detect", "--entity", "CRYPTO_WALLET"])
    assert checked.exit_code == 1, checked.output  # turned off: no regex of the config
    explained = runner.invoke(cli, ["-c", str(config), "detect", "--explain", "ordinary prose"])
    assert explained.exit_code == 0, explained.output


@pytest.mark.parametrize("command", [["detect", "--entity", "CRYPTO_WALLET"], ["detect", "text"]])
def test_conflicting_detector_switches_fail_in_cli(
    runner: CliRunner, tmp_path: Path, command: list[str]
) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        "detectors:\n  regex:\n    enable: [CRYPTO_WALLET]\n    disable: [CRYPTO_WALLET]\n"
    )
    result = runner.invoke(cli, ["-c", str(config), *command])
    assert result.exit_code == 1, result.output
    assert "both 'enable' and 'disable'" in result.output


def test_detect_reports_a_stall_the_check_misses(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.app._services import _masking

    monkeypatch.setattr(_masking, "BENCH_TIMEOUT", 0.5)
    result = runner.invoke(cli, ["-c", os.devnull, "detect", "--pattern", "(?:.|..)+Z"])

    assert result.exit_code == 0, result.output
    assert "no nested repeat found" in result.output  # the static check misses it
    assert "stalled" in result.output


# session list / prune (show is the same command as `inspect session`)


def test_session_list_shows_counts_not_values(runner: CliRunner, sqlite_config: Path) -> None:
    session_id = _seed_session(sqlite_config)

    result = runner.invoke(cli, ["-c", str(sqlite_config), "session", "list"])

    assert result.exit_code == 0
    assert session_id in result.output
    assert "1 session(s)" in result.output
    assert EMAIL not in result.output


def test_session_prune_deletes_idle_sessions_and_audits(
    runner: CliRunner, sqlite_config: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_log = tmp_path / "audit.log"
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(audit_log))
    idle, active = _seed_session(sqlite_config), _seed_session(sqlite_config)
    _age_session(sqlite_config, idle, 8 * 86400)
    prune = ["-c", str(sqlite_config), "session", "prune", "--older-than", "7d"]

    dry = runner.invoke(cli, [*prune, "--dry-run"])
    assert dry.exit_code == 0
    assert idle in dry.output and "Would prune 1 session(s)" in dry.output
    assert not audit_log.exists()

    result = runner.invoke(cli, prune)
    assert result.exit_code == 0
    assert "Pruned 1 session(s)" in result.output

    listed = runner.invoke(cli, ["-c", str(sqlite_config), "session", "list"]).output
    assert idle not in listed and active in listed
    events = [json.loads(line) for line in audit_log.read_text().splitlines()]
    assert [(e["event"], e["session_id"], e["reason"], e["mapping_count"]) for e in events] == [
        ("session.deleted", idle, "prune", 1)
    ]


def test_session_prune_keeps_a_session_used_since_it_was_listed(
    runner: CliRunner, sqlite_config: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.vaults import SQLiteVault

    audit_log = tmp_path / "audit.log"
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(audit_log))
    used, idle = _seed_session(sqlite_config), _seed_session(sqlite_config)
    _age_session(sqlite_config, used, 8 * 86400)
    _age_session(sqlite_config, idle, 8 * 86400)
    listed = SQLiteVault.list_sessions

    async def used_right_after(self: SQLiteVault) -> list[Any]:
        sessions = await listed(self)
        session = await self.get(used)
        assert session is not None
        session.touch()
        await self.save(session)
        return sessions

    monkeypatch.setattr(SQLiteVault, "list_sessions", used_right_after)
    prune = ["-c", str(sqlite_config), "session", "prune", "--older-than", "7d"]
    result = runner.invoke(cli, prune)
    monkeypatch.setattr(SQLiteVault, "list_sessions", listed)

    assert result.exit_code == 0
    assert "Pruned 1 session(s)" in result.output
    assert used not in result.output
    left = runner.invoke(cli, ["-c", str(sqlite_config), "session", "list"]).output
    assert used in left and idle not in left
    events = [json.loads(line) for line in audit_log.read_text().splitlines()]
    assert [e["session_id"] for e in events] == [idle]


def test_session_prune_leaves_a_session_a_request_holds(
    runner: CliRunner, sqlite_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.core import SessionBusyError
    from privyx.vaults import SQLiteVault

    held = _seed_session(sqlite_config)
    _age_session(sqlite_config, held, 8 * 86400)

    @asynccontextmanager
    async def busy(_self: SQLiteVault, session_id: str) -> AsyncIterator[str]:
        raise SessionBusyError(f"timed out waiting for the session lock: {session_id}")
        yield ""

    lock = SQLiteVault.lock
    monkeypatch.setattr(SQLiteVault, "lock", busy)
    prune = ["-c", str(sqlite_config), "session", "prune", "--older-than", "7d"]
    result = runner.invoke(cli, prune)
    monkeypatch.setattr(SQLiteVault, "lock", lock)

    assert result.exit_code == 0
    assert "Pruned 0 session(s)" in result.output
    assert held in runner.invoke(cli, ["-c", str(sqlite_config), "session", "list"]).output


def _write_audit_log(path: Path) -> None:
    now = time.time()
    records = [
        {"ts": now - 10 * 86400, "event": "session.created", "session_id": "ses_old"},
        {"ts": now, "event": "session.created", "request_id": "req_1", "session_id": "ses_1"},
        {
            "ts": now,
            "event": "session.transform",
            "request_id": "req_1",
            "session_id": "ses_1",
            "entity_counts": {"EMAIL": 2, "PERSON": 1},
            "transformations": 3,
        },
        {"ts": now, "event": "proxy.request", "request_id": "req_1", "status": 200},
        {"ts": now, "event": "session.restore", "request_id": "req_1", "transformations": 2},
        {
            "ts": now,
            "event": "proxy.response",
            "request_id": "req_1",
            "duration_ms": 1500.0,
            "usage": {"input": 100, "output": 20, "cache_read": 300, "cache_write": 0},
        },
        {
            "ts": now,
            "event": "proxy.error",
            "request_id": "req_2",
            "phase": "upstream",
            "error_type": "ConnectError",
        },
    ]
    lines = [json.dumps(r) for r in records]
    path.write_text("\n".join([*lines, "not json"]) + "\n", encoding="utf-8")


def test_audit_stats_summarizes_the_log(runner: CliRunner, tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    _write_audit_log(log)

    result = runner.invoke(cli, ["audit", "stats", str(log)])

    assert result.exit_code == 0
    assert "Requests:   1" in result.output
    assert "Responses:  1 (avg 1.50s)" in result.output
    assert "Errors:     1 (upstream 1)" in result.output
    assert "Sessions:   2 created, 0 deleted" in result.output
    assert "Masked:     3 entities" in result.output
    assert "Restored:   2 pseudonyms" in result.output
    assert "Tokens:     input 100, output 20, cache read 300, cache write 0" in result.output
    assert "(cache hit rate 75%)" in result.output
    assert "EMAIL   2" in result.output
    assert "Skipped 1 unreadable line(s)" in result.output

    recent = runner.invoke(cli, ["audit", "stats", str(log), "--since", "7d"])
    assert "Sessions:   1 created" in recent.output


@pytest.mark.parametrize(
    ("options", "first", "count"),
    [([], 98, 4), (["--since", "1s"], 99, 3), (["--since", "0s"], 100, 2)],
    ids=["unbounded", "one-second", "zero-seconds"],
)
def test_audit_stats_since_uses_an_inclusive_cutoff(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    options: list[str],
    first: int,
    count: int,
) -> None:
    from privyx.app._services import _audit

    monkeypatch.setattr(_audit, "time", SimpleNamespace(time=lambda: 100.0))
    log = tmp_path / "audit.log"
    log.write_text(
        "".join(json.dumps({"ts": ts, "event": "proxy.request"}) + "\n" for ts in range(98, 102)),
        encoding="utf-8",
    )

    result = runner.invoke(cli, ["audit", "stats", str(log), "--json", *options])

    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert (summary["first"], summary["last"]) == (first, 101)
    assert summary["events"] == {"proxy.request": count}
    assert summary["skipped"] == 0


@pytest.mark.parametrize("invalid_first", [True, False], ids=["invalid-first", "invalid-last"])
def test_audit_stats_excludes_skipped_records(
    runner: CliRunner, tmp_path: Path, invalid_first: bool
) -> None:
    log = tmp_path / "audit.log"
    valid = [
        {"ts": 1, "event": "proxy.response", "duration_ms": 100, "usage": {"input": 2}},
        {
            "ts": 2,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 1},
            "detector_counts": {"llm_calls": 1},
        },
        {
            "ts": 2.5,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 2, "PERSON": 1},
            "detector_counts": {"llm_calls": 2},
        },
        {"ts": 3, "event": "session.restore", "transformations": 2},
        {"ts": 4, "event": "proxy.error", "phase": "upstream"},
    ]
    invalid = [
        {"ts": 5, "event": "proxy.response", "duration_ms": "bad", "usage": {"input": 9}},
        {
            "ts": 6,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 9},
            "detector_counts": 1,
        },
        {
            "ts": 6.5,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 9, "PERSON": "bad"},
            "detector_counts": {"llm_calls": 9},
        },
        {
            "ts": 6.75,
            "event": "session.transform",
            "entity_counts": {"EMAIL": 9},
            "detector_counts": {"llm_calls": "bad"},
        },
        {"ts": 7, "event": "session.restore", "transformations": "bad"},
        {"ts": 0, "event": "proxy.error", "phase": ["upstream"]},
    ]
    args = ["audit", "stats", str(log)]
    log.write_text("\n".join(map(json.dumps, valid)) + "\n", encoding="utf-8")
    clean = runner.invoke(cli, [*args, "--json"])
    assert clean.exit_code == 0, clean.output

    clean_summary = json.loads(clean.stdout)
    assert clean_summary["entities"] == {"EMAIL": 3, "PERSON": 1}
    assert clean_summary["detector"] == {"llm_calls": 3}
    assert clean_summary["events"]["session.transform"] == 2
    assert (clean_summary["first"], clean_summary["last"]) == (1, 4)
    assert clean_summary["skipped"] == 0

    records = [*invalid, *valid] if invalid_first else [*valid, *invalid]
    log.write_text("\n".join(map(json.dumps, records)) + "\n", encoding="utf-8")
    mixed = runner.invoke(cli, [*args, "--json"])
    assert mixed.exit_code == 0, mixed.output
    assert json.loads(mixed.stdout) == {**clean_summary, "skipped": len(invalid)}

    human = runner.invoke(cli, args)
    assert human.exit_code == 0, human.output
    assert "Responses:  1 (avg 0.10s)" in human.output
    assert "Masked:     4 entities" in human.stdout
    assert f"Skipped {len(invalid)} unreadable line(s)" in human.stderr


@pytest.mark.parametrize("invalid_first", [True, False], ids=["invalid-first", "invalid-last"])
@pytest.mark.parametrize("field", ["entity_counts", "detector_counts"])
def test_audit_stats_rejects_malformed_transform_counts(
    runner: CliRunner, tmp_path: Path, field: str, invalid_first: bool
) -> None:
    log = tmp_path / "audit.log"
    valid = {"event": "session.transform", "ts": 2, "entity_counts": {"EMAIL": 2}}
    invalid = {"event": "session.transform", "ts": 1, "entity_counts": {"EMAIL": 9}}
    key = "EMAIL" if field == "entity_counts" else "llm_calls"
    invalid[field] = {key: "bad"}
    records = [invalid, valid] if invalid_first else [valid, invalid]
    log.write_text("\n".join(map(json.dumps, records)) + "\n", encoding="utf-8")

    args = ["audit", "stats", str(log)]
    result = runner.invoke(cli, [*args, "--json"])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert summary["entities"] == {"EMAIL": 2}
    assert summary["detector"] == {}
    assert summary["events"] == {"session.transform": 1}
    assert (summary["first"], summary["last"]) == (2, 2)
    assert summary["skipped"] == 1

    human = runner.invoke(cli, args)
    assert human.exit_code == 0, human.output
    assert "Masked:     2 entities" in human.stdout
    assert "Events:     1" in human.stdout
    assert "Skipped 1 unreadable line(s)" in human.stderr
    assert "bad" not in human.output


def test_audit_stats_reads_the_configured_path(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "audit.log"
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(log))

    for command in (["audit", "stats"], ["audit", "tail", "--no-follow"]):
        missing = runner.invoke(cli, command)
        assert missing.exit_code == 1
        assert missing.output == (
            f"Error: no audit trail at {log} yet: the proxy writes it as it serves requests\n"
        )
    monkeypatch.setenv("PRIVYX_FEATURES__AUDIT__ENABLED", "false")
    off = runner.invoke(cli, ["audit", "stats"])
    assert "the audit feature is off (privyx features enable audit)" in off.output
    named = runner.invoke(cli, ["audit", "stats", str(tmp_path / "other.log")])
    assert named.output == f"Error: no audit trail at {tmp_path / 'other.log'}\n"

    monkeypatch.delenv("PRIVYX_FEATURES__AUDIT__ENABLED")
    _write_audit_log(log)
    assert "Requests:   1" in runner.invoke(cli, ["audit", "stats"]).output


def test_audit_stats_counts_unknown_route_decisions(runner: CliRunner, tmp_path: Path) -> None:

    log = tmp_path / "audit.log"
    with log.open("w") as writer:
        audit = audit_to(writer)
        audit.route_decision(allowed=True, method="POST")
        audit.route_decision(allowed=False, method="GET")
    result = runner.invoke(cli, ["audit", "stats", str(log)])
    assert result.exit_code == 0
    assert "Passthrough: 1 (body unmasked)" in result.output
    assert "Blocked:    1 (unknown route)" in result.output
    assert "Forward:" not in result.output


def test_audit_tail_prints_the_last_events_readably(runner: CliRunner, tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    _write_audit_log(log)

    result = runner.invoke(cli, ["audit", "tail", str(log), "-n", "3", "--no-follow"])

    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert len(lines) == 3
    assert "proxy.response" in lines[0] and "req_1" in lines[0] and "duration_ms=1500.0" in lines[0]
    assert "phase=upstream error_type=ConnectError" in lines[1]
    assert lines[2] == "not json"


@pytest.mark.parametrize("lines", [0, 1])
@pytest.mark.parametrize("split_at", ["event", "utf8", "newline", "crlf"])
def test_audit_tail_waits_for_the_startup_record_newline(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lines: int,
    split_at: str,
) -> None:
    log = tmp_path / "audit.log"
    request = {"ts": 1, "event": "proxy.request"}
    response = {"ts": 2, "event": "proxy.response", "model": "café"}
    ending = b"\r\n" if split_at == "crlf" else b"\n"
    serialized = json.dumps(response, ensure_ascii=False).encode() + ending
    split = {
        "event": serialized.index(b"response"),
        "utf8": serialized.index(b"\xc3") + 1,
        "newline": len(serialized) - 1,
        "crlf": len(serialized) - 1,
    }[split_at]
    log.write_bytes(json.dumps(request).encode() + ending + serialized[:split])
    args = ["audit", "tail", str(log), "-n", str(lines)]

    snapshot = runner.invoke(cli, [*args, "--no-follow"])
    eof = (
        record_line(response)
        if split_at in {"newline", "crlf"}
        else serialized[:split].decode(errors="replace")
    )
    assert snapshot.exit_code == 0, snapshot.output
    assert snapshot.stdout.splitlines() == ([eof] if lines else [])

    writes = [serialized[split:-1], b"\n"] if split < len(serialized) - 1 else [b"\n"]
    chunks = iter(writes)

    def poll(_: float) -> None:
        chunk = next(chunks, None)
        if chunk is None:
            raise KeyboardInterrupt
        click.echo("poll")
        with log.open("ab") as fh:
            fh.write(chunk)

    monkeypatch.setattr(audit_commands, "time", SimpleNamespace(sleep=poll))
    followed = runner.invoke(cli, args)
    assert followed.exit_code == 0, followed.output
    recent = [record_line(request)] if lines else []
    assert followed.stdout.splitlines() == recent + ["poll"] * len(writes) + [record_line(response)]


def test_audit_tail_discards_startup_fragment_when_log_is_truncated(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = tmp_path / "audit.log"
    log.write_text('{"ts": 1, "event": "proxy.request", "request_id": "req_1', encoding="utf-8")
    response = {"ts": 2, "event": "proxy.response"}
    polls = iter(["truncate", "rewind"])

    def poll(_: float) -> None:
        match next(polls, None):
            case "truncate":
                log.write_text(json.dumps(response) + "\n", encoding="utf-8")
            case None:
                raise KeyboardInterrupt

    monkeypatch.setattr(audit_commands, "time", SimpleNamespace(sleep=poll))
    result = runner.invoke(cli, ["audit", "tail", str(log), "-n", "0"])
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [record_line(response)]


def test_session_prune_rejects_a_bare_number(runner: CliRunner, sqlite_config: Path) -> None:
    result = runner.invoke(cli, ["-c", str(sqlite_config), "session", "prune", "--older-than", "7"])

    assert result.exit_code == 2
    assert "e.g. 7d" in result.output


def _age_session(config: Path, session_id: str, seconds: float) -> None:
    """Push a session's last activity ``seconds`` into the past."""
    import asyncio

    from privyx import load_config
    from privyx.app._build import open_vault

    async def _run() -> None:
        vault, close = await open_vault(load_config(config))
        try:
            session = await vault.get(session_id)
            assert session is not None
            session.updated_at -= seconds
            await vault.save(session)
        finally:
            await close()

    asyncio.run(_run())


def _seed_session(config: Path) -> str:
    """Write one session through the configured vault and return its id."""
    import asyncio

    from privyx import load_config
    from privyx.app._build import build_engine

    async def _run() -> str:
        engine, close = await build_engine(load_config(config))
        try:
            session = await engine.get_or_create_session()
            await engine.transform(f"mail {EMAIL}", session=session)
            return session.session_id
        finally:
            await close()

    return asyncio.run(_run())


# --------------------------------------------------------------------------
# doctor


def test_doctor_all_checks_pass_with_defaults(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["doctor"])

    assert result.exit_code == 0
    checks = (
        "plugins",
        "detector",
        "permissions",
        "vault",
        "provider",
        "proxy",
        "streaming",
        "routes",
        "configuration",
    )
    for check in checks:
        assert f"✓ {check}" in result.output


@pytest.mark.parametrize("unavailable", [False, True])
def test_doctor_resolves_secrets_once_per_invocation(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unavailable: bool
) -> None:
    from privyx.core import ConfigError

    calls: list[str] = []

    def resolve(reference: str, path: str) -> str:
        calls.append(reference)
        if unavailable:
            raise ConfigError("password manager unavailable")
        return "example-credential"

    monkeypatch.setattr(OnePasswordResolver, "resolve", staticmethod(resolve))
    config = tmp_path / "config.yaml"
    for item in ("first", "second"):
        reference = f"op://example/{item}/credential"
        config.write_text(f"provider:\n  api_key: {reference}\n")
        result = runner.invoke(cli, ["-c", str(config), "doctor"])
        assert result.exit_code == (1 if unavailable else 0), result.output
        if unavailable:
            assert "configuration: ConfigError: password manager unavailable" in result.output
            assert result.output.count("✗") == 1
        else:
            assert result.output.count("✓") == 10
        assert "example-credential" not in result.output
        assert calls.count(reference) == 1
    assert len(calls) == 2


def test_doctor_shares_settings_between_checks(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib

    from privyx.config.schema import Settings

    module = importlib.import_module("privyx.app._services._diagnostics")
    snapshots: list[Settings] = []
    for name in (
        "plugins",
        "detector",
        "permissions",
        "vault",
        "provider",
        "proxy",
        "streaming",
        "routes",
        "configuration",
    ):
        original = getattr(module, f"_check_{name}")

        def record(settings: Settings, app: object, check=original) -> tuple[bool, str]:
            snapshots.append(settings)
            return check(settings, app)

        monkeypatch.setattr(module, f"_check_{name}", record)

    result = runner.invoke(cli, ["doctor"])
    assert result.exit_code == 0, result.output
    assert len(snapshots) == 9
    assert isinstance(snapshots[0], Settings)
    assert all(settings is snapshots[0] for settings in snapshots)


def test_doctor_covers_every_documented_check(runner: CliRunner) -> None:
    """All component checks plus effective route coverage are visible."""
    result = runner.invoke(cli, ["doctor"])
    assert result.output.count("✓") + result.output.count("✗") == 10


def test_doctor_fails_on_broken_config(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text(
        'detectors:\n  regex:\n    patterns:\n      BAD: "([unclosed"\n', encoding="utf-8"
    )

    result = runner.invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 1
    assert "✗ detector" in result.output


def test_doctor_uses_the_configured_vault(runner: CliRunner, sqlite_config: Path) -> None:
    result = runner.invoke(cli, ["-c", str(sqlite_config), "doctor"])

    assert result.exit_code == 0
    assert "✓ vault: sqlite" in result.output


def test_doctor_detects_insecure_file_permissions(runner: CliRunner, tmp_path: Path) -> None:
    db = tmp_path / "privyx.db"
    db.touch()
    db.chmod(0o644)
    config = tmp_path / "c.yaml"
    config.write_text(f"vault:\n  type: sqlite\n  dsn: {db}\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 1
    assert "✗ permissions" in result.output
    assert "chmod 600" in result.output


@pytest.mark.parametrize("passthrough", [False, True])
def test_doctor_reports_effective_route_coverage(
    runner: CliRunner, tmp_path: Path, passthrough: bool
) -> None:
    config = tmp_path / "routes.yaml"
    config.write_text(f"proxy:\n  passthrough_unknown: {str(passthrough).lower()}\n")
    result = runner.invoke(cli, ["-c", str(config), "doctor"])
    assert result.exit_code == 0
    assert "/v1/responses (responses)" in result.output
    assert "/v1/messages/count_tokens (anthropic)" in result.output
    assert ("WITHOUT body masking" if passthrough else "blocked (403)") in result.output


def test_doctor_reports_invalid_routes(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "routes.yaml"
    config.write_text("proxy:\n  routes:\n    missing-slash: unsupported\n")
    result = runner.invoke(cli, ["-c", str(config), "doctor"])
    assert result.exit_code == 1
    assert "✗ routes: invalid path or unsupported schema" in result.output


def test_doctor_reports_gateway_auxiliary_gaps(runner: CliRunner, tmp_path: Path) -> None:
    config = tmp_path / "routes.yaml"
    config.write_text("proxy:\n  mode: gateway\n")
    result = runner.invoke(cli, ["-c", str(config), "doctor"])
    assert result.exit_code == 0
    assert "unlisted paths return 404" in result.output
    assert "WITHOUT body masking" not in result.output
    assert "/responses/compact" in result.output.split("default paths outside coverage: ")[1]


@pytest.mark.parametrize(("provider", "served"), [("generic", False), ("google", True)])
def test_doctor_counts_gateway_gemini_routes_only_with_google(
    runner: CliRunner, tmp_path: Path, provider: str, served: bool
) -> None:
    config = tmp_path / "routes.yaml"
    config.write_text(f"proxy:\n  mode: gateway\nprovider:\n  type: {provider}\n")
    result = runner.invoke(cli, ["-c", str(config), "doctor"])
    assert result.exit_code == 0
    covered = result.output.split("masking route(s): ")[1].split(";")[0]
    assert ("/*/models/*:generateContent (gemini)" in covered) is served


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
def test_doctor_reports_a_replaced_route_map(runner: CliRunner, tmp_path: Path, mode: str) -> None:
    config = tmp_path / "routes.yaml"
    config.write_text(f"proxy:\n  mode: {mode}\n  routes:\n    /v1/messages: anthropic\n")
    result = runner.invoke(cli, ["-c", str(config), "doctor"])
    assert result.exit_code == 0
    assert "1 masking route(s): /v1/messages (anthropic)" in result.output
    assert "/chat/completions" in result.output.split("default paths outside coverage: ")[1]


# --------------------------------------------------------------------------
# run


def test_run_lists_known_targets(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run", "--list"])

    assert result.exit_code == 0
    assert "claude" in result.output
    assert "ANTHROPIC_BASE_URL" in result.output


def test_run_without_target_is_a_usage_error(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run"])
    assert result.exit_code != 0
    assert "TARGET" in result.output


def test_run_unknown_command_exits_127(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run", "definitely-not-installed", "--env-var", "SOME_BASE_URL"])

    assert result.exit_code == 127
    assert "not found on PATH" in result.output


def test_run_unknown_target_without_env_var_is_a_usage_error(runner: CliRunner) -> None:
    """An unrecognised tool needs --env-var; guessing would silently do nothing."""
    result = runner.invoke(cli, ["run", "some-tool"])

    assert result.exit_code != 0
    assert "no agent profile 'some-tool'" in result.output
    assert "--env-var" in result.output
    assert "--provider openai or anthropic" in result.output


@pytest.mark.parametrize(
    ("provider", "injected"),
    [
        (
            "openai",
            [
                "OPENAI_API_BASE=http://127.0.0.1:<auto>/v1 [unknown command, provider openai]",
                "OPENAI_BASE_URL=http://127.0.0.1:<auto>/v1 [unknown command, provider openai]",
            ],
        ),
        (
            "anthropic",
            ["ANTHROPIC_BASE_URL=http://127.0.0.1:<auto> [unknown command, provider anthropic]"],
        ),
        (
            "google",
            ["GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:<auto> [unknown command, provider google]"],
        ),
    ],
)
def test_run_unknown_target_gets_the_usual_variables_of_its_provider(
    runner: CliRunner, provider: str, injected: list[str]
) -> None:
    result = runner.invoke(cli, ["run", "--dry-run", "-p", provider, "some-tool"])

    assert result.exit_code == 0, result.output
    env = result.output.split("Environment injected:\n")[1].splitlines()
    assert [line.strip() for line in env] == injected


def test_run_gemini_points_every_endpoint_at_privyx_and_refuses_unrouted_paths(
    runner: CliRunner,
) -> None:
    from privyx import load_config
    from privyx.proxy._routing import detect_schema

    result = runner.invoke(cli, ["run", "--dry-run", "gemini"])

    assert result.exit_code == 0, result.output
    assert "Upstream: https://generativelanguage.googleapis.com [" in result.output
    env = result.output.split("Environment injected:\n")[1].splitlines()
    assert [line.split("=")[0].strip() for line in env] == [
        "CODE_ASSIST_ENDPOINT",
        "GOOGLE_GEMINI_BASE_URL",
        "GOOGLE_VERTEX_BASE_URL",
    ]
    settings = load_config(None, agent="gemini")
    assert settings.proxy.passthrough_unknown is False
    # Google login and Vertex paths are not routed, so they are refused.
    for path in (
        "/v1internal:streamGenerateContent",
        "/v1/projects/p/locations/l/publishers/google/models/m:generateContent",
    ):
        assert detect_schema(path, settings.proxy.routes, frozenset({"gemini"})) is None
    assert load_config(None, agent="claude").proxy.passthrough_unknown is True


@pytest.mark.parametrize(
    ("host", "url"),
    [
        ("", "http://127.0.0.1:11434"),
        ("0.0.0.0", "http://127.0.0.1:11434"),  # what a server binds to
        (":9000", "http://127.0.0.1:9000"),
        ("gpu.example.test", "http://gpu.example.test:11434"),
        ("gpu.example.test:8080", "http://gpu.example.test:8080"),
        ("http://gpu.example.test", "http://gpu.example.test:80"),
        ("https://gpu.example.test/", "https://gpu.example.test:443"),
        ("[::1]:9000", "http://[::1]:9000"),
    ],
)
def test_ollama_host_is_read_as_ollama_reads_it(host: str, url: str) -> None:
    from privyx.agents._ollama import ollama_url

    assert ollama_url(host) == url


def _dry_run(runner: CliRunner, *argv: str, config: Path | None = None) -> dict[str, str]:
    options = ["-c", str(config)] if config else []
    result = runner.invoke(cli, [*options, "run", "--dry-run", *argv])
    assert result.exit_code == 0, result.output
    head = result.output.split("Environment injected:\n")[0]
    return dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)


def test_run_ollama_model_runs_ollama_run(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    plan = _dry_run(runner, "ollama:llama3.2", "--verbose")

    assert plan["Profile"] == "ollama"
    assert plan["Command"] == "ollama run llama3.2 --verbose"
    assert plan["Upstream"] == "http://127.0.0.1:11434 [defaults]"
    result = runner.invoke(cli, ["run", "--dry-run", "ollama:llama3.2"])
    assert "OLLAMA_HOST=http://127.0.0.1:<auto>" in result.output
    error = runner.invoke(cli, ["run", "--dry-run", "ollama:"])
    assert error.exit_code != 0
    assert "name a model after ollama:" in error.output


def test_run_ollama_goes_to_the_server_ollama_host_names_unless_told_otherwise(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "gpu.example.test")

    from_env = _dry_run(runner, "ollama:qwen")["Upstream"]
    flag = _dry_run(runner, "-u", "http://other.test:1", "ollama:qwen")["Upstream"]
    config = tmp_path / "privyx.yaml"
    config.write_text("agents:\n  ollama:\n    upstream: http://cfg.test:11434\n")
    configured = _dry_run(runner, "ollama", config=config)["Upstream"]

    assert from_env == "http://gpu.example.test:11434 [environment OLLAMA_HOST]"
    assert flag.startswith("http://other.test:1 ")
    assert configured.startswith("http://cfg.test:11434 ")
    monkeypatch.setenv("OLLAMA_HOST", "gpu.example.test:port")
    assert "OLLAMA_HOST is not a valid address" in runner.invoke(cli, ["run", "ollama"]).output


def test_run_a_colon_profile_of_the_users_own_wins_over_ollama_model(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    config = tmp_path / "privyx.yaml"
    config.write_text('agents:\n  "ollama:work":\n    args: [run, mistral]\n')

    plan = _dry_run(runner, "ollama:work", config=config)

    assert plan["Profile"] == "ollama:work"
    assert plan["Command"] == "ollama run mistral"


@pytest.mark.skipif(os.name == "nt", reason="a shell script stands in for ollama")
def test_run_ollama_without_a_server_stops_before_starting_the_tool(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import socket

    marker = tmp_path / "started"
    tool = tmp_path / "ollama"
    tool.write_text(f"#!/bin/sh\ntouch {marker}\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    with socket.socket() as sock:  # a port nothing listens on
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    result = runner.invoke(cli, ["run", "-u", f"http://127.0.0.1:{port}", "ollama:llama3.2"])

    assert result.exit_code == 1
    assert f"no Ollama server answers at http://127.0.0.1:{port}" in result.output
    assert "ollama serve" in result.output
    assert not marker.exists()


@pytest.mark.skipif(os.name == "nt", reason="a shell script stands in for ollama")
def test_run_an_ollama_wrapper_checks_the_server_too(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool = tmp_path / "ollama-wrap"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    config = tmp_path / "privyx.yaml"
    config.write_text(f"agents:\n  wrapped:\n    extends: ollama\n    command: {tool}\n")
    checked: list[str] = []
    monkeypatch.setattr(
        "privyx.agents._ollama.OllamaAgent.check", lambda self, upstream: checked.append(upstream)
    )
    monkeypatch.setattr("privyx.app._services._agents.Agents.run", lambda *a, **kw: 0)
    monkeypatch.setenv("OLLAMA_HOST", "gpu.example.test")

    runner.invoke(cli, ["-c", str(config), "run", "wrapped"])

    assert checked == ["http://gpu.example.test:11434"]


def test_run_ollama_sends_no_key_of_privyx_to_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from privyx import load_config
    from privyx.providers import resolve_api_key

    monkeypatch.setenv("PRIVYX_API_KEY", "router-key")

    assert resolve_api_key(load_config(None, agent="ollama")) is None
    assert resolve_api_key(load_config(None)) == "router-key"


def test_check_ollama_reports_an_address_httpx_cannot_use(runner: CliRunner) -> None:
    from privyx.agents import OllamaAgent
    from privyx.core import PrivyxError

    with pytest.raises(PrivyxError, match="no Ollama server answers"):
        OllamaAgent().check("http://bad host:11434")


def test_check_ollama_passes_when_the_server_answers() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from privyx.agents import OllamaAgent

    class Server(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"error": "unauthorized"}'  # behind a proxy that wants a login
            self.send_response(401)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # Any answer will do.
        OllamaAgent().check(f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()


def test_run_unknown_target_with_env_var_gets_only_that_variable(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run", "--dry-run", "-p", "openai", "--env-var", "X", "some-tool"])

    assert result.exit_code == 0, result.output
    env = result.output.split("Environment injected:\n")[1].splitlines()
    assert [line.strip() for line in env] == ["X=http://127.0.0.1:<auto> [CLI]"]


def test_run_unknown_target_suggests_a_near_profile(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run", "claude-discovery"])

    assert result.exit_code != 0
    assert "did you mean 'claude'?" in result.output


def test_run_rejects_a_port_out_of_range(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["run", "--port", "70000", "--env-var", "X", "--", "true"])

    assert result.exit_code == 2
    assert "0<=x<=65535" in result.output


def test_run_reports_a_port_in_use_in_one_line(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not uvicorn's log line followed by an unretrieved task exception."""
    import socket
    import sys

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    with socket.create_server(("127.0.0.1", 0)) as busy:
        port = busy.getsockname()[1]
        result = runner.invoke(
            cli,
            ["run", "--no-anchor", "--port", str(port), "--env-var", "X", "--", sys.executable],
        )

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert f"Error: cannot listen on 127.0.0.1:{port}: " in result.output


@pytest.mark.parametrize("variable", ["PRIVYX_LOG_FILE", "PRIVYX_AUDIT_PATH"])
def test_run_reports_an_unwritable_log_file_or_audit_path_in_one_line(
    variable: str, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    (tmp_path / "file").write_text("")  # a file where a directory is needed
    monkeypatch.setenv(variable, str(tmp_path / "file" / "privyx.log"))

    result = runner.invoke(cli, ["run", "--no-anchor", "--env-var", "X", "--", "true"])

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert "Error: cannot write " in result.output


@pytest.mark.parametrize("log_file", [False, True])
def test_run_writes_nothing_to_the_tools_terminal(tmp_path: Path, log_file: bool) -> None:
    """The tool owns the terminal, so a warning would land on its screen.

    Run in a subprocess, as for real: pytest's own log handlers would keep
    logging from printing a warning to stderr as its last resort.  The three
    lines ``privyx run`` prints itself go to stderr, so stdout holds only what the
    tool printed and can be piped into a parser.
    """
    import os
    import subprocess
    import sys

    pytest.importorskip("uvicorn")

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.error, urllib.request\n"
        "request = urllib.request.Request(\n"
        "    os.environ['ANTHROPIC_BASE_URL'] + '/v1/messages', data=b'{\"messages\": []}',\n"
        "    headers={'content-type': 'application/json'},\n"
        ")\n"
        "try:\n"
        "    urllib.request.urlopen(request, timeout=30)\n"
        "except urllib.error.HTTPError as exc:\n"
        "    print('status', exc.code)\n",
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("PRIVYX_")}
    env["PRIVYX_AUDIT_ENABLED"] = "0"
    if log_file:
        env["PRIVYX_LOG_FILE"] = str(tmp_path / "privyx.log")
    # Nothing listens on port 9: the upstream is unreachable, which Privyx logs.
    command = ["run", "--no-anchor", "--provider", "anthropic", "--upstream", "http://127.0.0.1:9",
               "--env-var", "ANTHROPIC_BASE_URL", "--", sys.executable, str(probe)]  # fmt: skip
    result = subprocess.run(
        [sys.executable, "-c", "from privyx.cli.main import cli; cli()", *command],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )

    assert result.stdout == "status 502\n"
    started = [line.split()[0] for line in result.stderr.splitlines()]
    assert started == ["Privyx", "Running:", "ANTHROPIC_BASE_URL", "provider"]
    if log_file:
        assert "no response from the upstream" in (tmp_path / "privyx.log").read_text()


@pytest.mark.parametrize(
    ("host", "origin"), [("127.0.0.1", "http://127.0.0.1:"), ("::1", "http://[::1]:")]
)
async def test_run_spawns_target_against_a_live_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str, origin: str
) -> None:
    """The spawned process really can reach the proxy through the injected URL.

    This is the whole point of ``privyx run``: an unmodified tool talks to what
    it thinks is the provider.  The child asserts on its own side and exits
    non-zero if the URL is unreachable, so a proxy that never started — or
    bound to a different port — fails here rather than at first use.
    """
    import socket
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    if ":" in host:
        try:
            socket.create_server((host, 0), family=socket.AF_INET6).close()
        except OSError:
            pytest.skip("no IPv6 loopback on this machine")
    monkeypatch.setenv("PRIVYX_HOST", host)

    # `run` writes its audit trail to audit.path; keep it inside tmp_path so the
    # test does not drop a privyx-audit.log in the repo root.
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))

    from privyx.agents._plan import Target

    from ._launch import serve_target

    result_file = tmp_path / "result.json"
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import json, os, pathlib, urllib.request\n"
        "url = os.environ['PROBE_BASE_URL']\n"
        "with urllib.request.urlopen(url + '/health', timeout=5) as fh:\n"
        "    health = json.load(fh)\n"
        f"out = pathlib.Path({str(result_file)!r})\n"
        "out.write_text(json.dumps({'url': url, 'health': health}))\n",
        encoding="utf-8",
    )

    spec = Target(command=sys.executable, provider="generic", env_vars=("PROBE_BASE_URL",))
    code = await serve_target(
        spec,
        [str(probe)],
        # Keep the test hermetic: no per-user anchor.key written under $HOME.
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0, "the spawned tool could not reach the proxy"
    recorded = json.loads(result_file.read_text())
    assert recorded["health"] == {"status": "ok"}
    assert recorded["url"].startswith(origin)


@pytest.mark.parametrize("anchor_env", [None, ""], ids=["default", "empty-env"])
async def test_run_provisions_anchor_secret_by_default(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, anchor_env: str | None
) -> None:
    """The default persists a key; an empty environment override disables it."""
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    if anchor_env is None:
        monkeypatch.delenv("PRIVYX_ANCHOR_SECRET", raising=False)
    else:
        monkeypatch.setenv("PRIVYX_ANCHOR_SECRET", anchor_env)

    from privyx.agents._plan import Target

    from ._launch import serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.request\n"
        "urllib.request.urlopen(os.environ['PROBE_BASE_URL'] + '/health', timeout=5).read()\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="generic", env_vars=("PROBE_BASE_URL",))

    # No anchor flag: the environment can override automatic provisioning.
    code = await serve_target(
        spec,
        [str(probe)],
    )

    assert code == 0
    anchor_key = home / ".privyx" / "anchor.key"
    if anchor_env == "":
        assert not anchor_key.exists()
        return
    assert anchor_key.exists()
    secret = anchor_key.read_text(encoding="utf-8").strip()
    assert len(secret) == 64
    int(secret, 16)  # valid hex


Seen = list[tuple[str, dict[str, str], str]]


def test_run_profile_routes_real_child_and_masks_payload(
    runner: CliRunner, tmp_path: Path, upstream: tuple[str, Seen], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A YAML profile reaches the real runner, proxy and engine with argv intact."""
    import sys

    import yaml

    url, seen = upstream
    monkeypatch.setenv("WORK_SOURCE_TOKEN", "referenced-private-token")
    monkeypatch.setenv("CUSTOM_FLAG", "shell-value")
    probe = tmp_path / "probe.py"
    config = tmp_path / "profile.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "agents": {
                    "parent": {
                        "command": sys.executable,
                        "provider": "anthropic",
                        "upstream": url,
                        "base_path": "/v1",
                        "env_vars": ["PROBE_BASE_URL"],
                        "args": [str(probe), "--token", "actual-token"],
                        "env": {
                            "CUSTOM_FLAG": "profile-value",
                            "PROBE_BASE_URL": "https://bypass.example",
                        },
                    },
                    "work": {"extends": "parent", "env_from": {"AUTH_TOKEN": "WORK_SOURCE_TOKEN"}},
                },
                "features": {"audit": {"path": str(tmp_path / "audit.log")}},
            }
        )
    )
    probe.write_text(
        "import os, sys, urllib.request\n"
        "assert sys.argv[1:] == ['--token', 'actual-token', '--cli-flag']\n"
        "assert os.environ['CUSTOM_FLAG'] == 'profile-value'\n"
        "assert os.environ['AUTH_TOKEN'] == 'referenced-private-token'\n"
        "assert os.environ['PROBE_BASE_URL'] == os.environ['EXTRA_BASE_URL']\n"
        "urllib.request.urlopen(urllib.request.Request(\n"
        "    os.environ['PROBE_BASE_URL'] + '/messages',\n"
        '    data=b\'{"messages": [{"role": "user", "content": "alice@example.com"}]}\',\n'
        "    headers={'content-type': 'application/json'},\n"
        "), timeout=5).read()\n"
        "sys.exit(7)\n"
    )
    result = runner.invoke(
        cli,
        [
            "-c",
            str(config),
            "run",
            "--no-anchor",
            "work",
            "--env-var",
            "EXTRA_BASE_URL",
            "--",
            "--cli-flag",
        ],
    )
    assert result.exit_code == 7, result.output
    assert len(seen) == 1
    assert seen[0][0] == "/v1/messages"
    assert EMAIL not in seen[0][2]
    assert "<PRIVYX_EMAIL_" in seen[0][2]
    assert "actual-token" not in result.output
    assert "referenced-private-token" not in result.output
    audit = (tmp_path / "audit.log").read_text()
    assert "referenced-private-token" not in audit and "profile-value" not in audit


async def test_run_relays_the_tools_own_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, upstream: tuple[str, Seen]
) -> None:
    """With no key configured, the tool's key or login reaches the upstream.

    Claude Code sends ``x-api-key``, or ``authorization`` for a subscription
    login, plus ``anthropic-beta`` for the features its body uses.  Dropping
    them answered every request with 401 ``x-api-key header is required``.
    """
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    for name in ("PRIVYX_API_KEY", "PRIVYX_ANTHROPIC_API_KEY", "PRIVYX_UPSTREAM_URL"):
        monkeypatch.delenv(name, raising=False)
    url, seen = upstream

    from privyx.agents._plan import Target

    from ._launch import TARGETS, serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.request\n"
        "for auth in ({'x-api-key': 'sk-ant-client'}, {'authorization': 'Bearer oat-client'}):\n"
        "    urllib.request.urlopen(urllib.request.Request(\n"
        "        os.environ['ANTHROPIC_BASE_URL'] + '/v1/messages?beta=true',\n"
        '        data=b\'{"messages": [{"role": "user", "content": "hi"}]}\',\n'
        "        headers={'content-type': 'application/json', 'anthropic-beta': 'b1', **auth},\n"
        "    ), timeout=5).read()\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="anthropic", env_vars=TARGETS["claude"].env_vars)
    code = await serve_target(
        spec,
        [str(probe)],
        upstream=url,
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    assert [path for path, *_ in seen] == ["/v1/messages?beta=true"] * 2
    assert seen[0][1]["x-api-key"] == "sk-ant-client"
    assert seen[1][1]["authorization"] == "Bearer oat-client"
    assert all(headers["anthropic-beta"] == "b1" for _, headers, _ in seen)


async def test_run_serves_the_gateway_from_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, upstream: tuple[str, Seen]
) -> None:
    """``proxy.mode: gateway`` posts to the provider's URL as written, with its key.

    That is what an upstream behind a base path needs; the transparent proxy
    would keep only its origin.  The key goes there because its provider points
    there.
    """
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    monkeypatch.setenv("PRIVYX_ANTHROPIC_API_KEY", "sk-ant-privyx")
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    url, seen = upstream
    config = tmp_path / "gateway.yaml"
    config.write_text(
        f"proxy:\n  mode: gateway\nproviders:\n  anthropic:\n    base_url: {url}/base/v1/messages\n"
    )
    monkeypatch.setenv("PRIVYX_CONFIG", str(config))

    from privyx.agents._plan import Target

    from ._launch import TARGETS, serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.request\n"
        "urllib.request.urlopen(urllib.request.Request(\n"
        "    os.environ['ANTHROPIC_BASE_URL'] + '/v1/messages',\n"
        '    data=b\'{"messages": [{"role": "user", "content": "hi"}]}\',\n'
        "    headers={'content-type': 'application/json'},\n"
        "), timeout=5).read()\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="anthropic", env_vars=TARGETS["claude"].env_vars)
    code = await serve_target(
        spec,
        [str(probe)],
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    assert [path for path, *_ in seen] == ["/base/v1/messages"]
    assert seen[0][1]["x-api-key"] == "sk-ant-privyx"


# Each known tool reduced to how it finds its base URL.  Port 9 stands in for
# the provider the real tool would call when privyx run does not reach it.
FAKE_TOOL = """
import json, os, sys, urllib.request
args = sys.argv[1:]
if TOOL == "claude":  # --settings outranks settings.json, which outranks the environment
    settings = json.loads(args[args.index("--settings") + 1]) if "--settings" in args else {}
    base = settings.get("env", {}).get("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
    path, body = "/v1/messages", {"messages": [{"role": "user", "content": TEXT}]}
elif TOOL == "codex":  # its config, not OPENAI_BASE_URL
    # A -c after the subcommand replaces every -c before it; past `--` nothing is a flag.
    flags = args[: args.index("--")] if "--" in args else args
    sub = flags[flags.index("exec") :] if "exec" in flags else []
    level = sub if any(arg.startswith(("-c", "--config")) for arg in sub) else flags
    config = [arg.split("=", 1)[1] for arg in level if arg.startswith("openai_base_url=")]
    base = json.loads(config[0]) if config else "http://127.0.0.1:9"
    path, body = "/responses", {"input": TEXT}
else:  # the OpenAI SDK, whose base URL ends in /v1
    base = os.environ["OPENAI_API_BASE" if TOOL == "aider" else "OPENAI_BASE_URL"]
    path, body = "/chat/completions", {"messages": [{"role": "user", "content": TEXT}]}
urllib.request.urlopen(urllib.request.Request(
    base + path, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
), timeout=5).read()
"""


@pytest.mark.parametrize(
    ("name", "argv", "path"),
    [
        ("claude", [], "/v1/messages"),
        ("codex", [], "/v1/responses"),
        ("codex", ["exec", "-c", 'model="m"', "hi"], "/v1/responses"),
        ("codex", ["exec", "--config=model=m", "--", "hi"], "/v1/responses"),
        ("openai", [], "/v1/chat/completions"),
        ("aider", [], "/v1/chat/completions"),
    ],
)
async def test_run_points_each_known_target_at_the_proxy(
    name: str,
    argv: list[str],
    path: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    upstream: tuple[str, Seen],
) -> None:
    """Every known tool reaches Privyx, on a masked path.

    Codex reads its base URL from its config, not ``OPENAI_BASE_URL``, and drops
    the override given before a subcommand once the user's own arguments hold a
    ``-c`` after it; a base
    URL in Claude Code's settings.json outranks its environment; and the OpenAI
    SDK expects ``/v1`` in its base URL, without which its ``/chat/completions``
    is forwarded as is.
    """
    import sys
    from dataclasses import replace

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    for var in ("PRIVYX_API_KEY", "PRIVYX_ANTHROPIC_API_KEY", "PRIVYX_OPENAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    url, seen = upstream

    from ._launch import TARGETS, serve_target

    tool = tmp_path / name
    tool.write_text(
        f"#!{sys.executable}\nTOOL, TEXT = {name!r}, {f'mail {EMAIL}'!r}\n{FAKE_TOOL}",
        encoding="utf-8",
    )
    tool.chmod(0o755)
    spec = replace(TARGETS[name], command=str(tool))
    code = await serve_target(
        spec,
        argv,
        upstream=url,
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0, f"{name} did not reach Privyx"
    assert [seen_path for seen_path, *_ in seen] == [path]
    body = seen[0][2]
    assert EMAIL not in body
    assert "PRIVYX_EMAIL" in body


def test_run_repeats_the_codex_override_only_after_a_config_flag_of_the_users() -> None:
    from privyx.agents._codex import codex_args as _codex_args

    override = ["-c", 'openai_base_url="http://proxy/v1"']

    assert _codex_args("http://proxy/v1", ["exec", "hi"]) == [*override, "exec", "hi"]
    # An attached value counts; a `-c` past `--` is an argument, not a flag.
    assert _codex_args("http://proxy/v1", ["exec", "-cmodel=m", "--", "-c"]) == [
        *override, "exec", "-cmodel=m", *override, "--", "-c"
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("paths", "fail_transform", "warning", "counts"),
    [
        ([], False, None, {"requests": 0, "passthrough": 0, "failed": 0}),
        (
            ["/v1/models"],
            False,
            "1 request(s) from",
            {"requests": 1, "passthrough": 1, "failed": 0},
        ),
        (
            ["GET /v1/models"],
            False,
            None,
            {"requests": 1, "passthrough": 1, "failed": 0},
        ),
        (["/v1/models", "/v1/messages"], False, None, None),
        (
            ["/v1/messages"],
            True,
            "1 request(s) from",
            {"requests": 1, "passthrough": 0, "failed": 1},
        ),
    ],
    ids=["none", "models-only", "bodyless-only", "mixed", "transform-error"],
)
async def test_run_warns_when_no_request_took_a_masking_route(
    paths: list[str],
    fail_transform: bool,
    warning: str | None,
    counts: dict[str, int] | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    upstream: tuple[str, Seen],
) -> None:
    """Requests that reach Privyx prove nothing until one is masked on its way out.

    The terminal hears of it only when a request carried content or failed: no
    request, or none with a body, is what help or a tool closed before its first
    prompt looks like too, so only the audit trail records it.
    """
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    if fail_transform:

        async def broken(*args: object, **kwargs: object) -> None:
            raise RuntimeError("detector crashed")

        monkeypatch.setattr("privyx.proxy._pipeline.transform_request", broken)
    url, _ = upstream

    from privyx.agents._plan import Target

    from ._launch import serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.error, urllib.request\n"
        f"for path in {paths!r}:\n"
        "    get = path.startswith('GET ')\n"
        "    try:\n"
        "        urllib.request.urlopen(urllib.request.Request(\n"
        "            os.environ['ANTHROPIC_BASE_URL'] + path.removeprefix('GET '),\n"
        "            data=None if get else b'{\"messages\": []}',\n"
        "            headers={'content-type': 'application/json'},\n"
        "        ), timeout=5).read()\n"
        "    except urllib.error.HTTPError:\n"
        "        pass\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="anthropic", env_vars=("ANTHROPIC_BASE_URL",))
    code = await serve_target(
        spec,
        [str(probe)],
        upstream=url,
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    err = capsys.readouterr().err
    events = [json.loads(line) for line in (tmp_path / "audit.log").read_text().splitlines()]
    unproxied = [e for e in events if e["event"] == "run.unproxied"]
    if warning is None:
        assert "Warning:" not in err
    else:
        assert f"Warning: {warning}" in err
    if counts is None:
        assert unproxied == []
        return
    [event] = unproxied
    assert {k: event[k] for k in counts} == counts
    assert event["blocked"] == 0
    # Counts only: no path, body, or credential.
    assert "/v1/" not in err + json.dumps(event)
    assert "messages" not in json.dumps(event)


async def test_run_stops_the_tool_at_its_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    upstream: tuple[str, Seen],
) -> None:
    """The profile's budget refuses the turns after its limit, and the trail says why."""
    import sys

    from privyx.config.schema import BudgetConfig

    pytest.importorskip("uvicorn")
    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    url, seen = upstream

    from privyx.agents._plan import Target

    from ._launch import serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, urllib.request, urllib.error\n"
        "for _ in range(3):\n"
        "    try:\n"
        "        urllib.request.urlopen(urllib.request.Request(\n"
        "            os.environ['ANTHROPIC_BASE_URL'] + '/v1/messages',\n"
        "            data=b'{\"messages\": []}',\n"
        "            headers={'content-type': 'application/json'},\n"
        "        ), timeout=5).read()\n"
        "    except urllib.error.HTTPError as exc:\n"
        "        print(exc.code)\n",
        encoding="utf-8",
    )
    spec = Target(
        command=sys.executable,
        provider="anthropic",
        env_vars=("ANTHROPIC_BASE_URL",),
        budget=BudgetConfig(max_turns=2),
    )
    code = await serve_target(
        spec,
        [str(probe)],
        upstream=url,
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    assert len(seen) == 2
    assert "the turn budget (2 turns) is reached, after 2 turn(s)" in capsys.readouterr().err
    assert '"event": "run.budget_exceeded"' in (tmp_path / "audit.log").read_text()


async def test_run_counts_a_masked_request_still_awaiting_its_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A tool may exit before the upstream answers; its request still went out masked."""
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    arrived = threading.Event()

    class Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["content-length"]))
            arrived.set()
            time.sleep(1)  # answers after the tool has exited
            self.send_response(200)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    from privyx.agents._plan import Target

    from ._launch import serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, time, urllib.parse, http.client\n"
        "url = urllib.parse.urlsplit(os.environ['ANTHROPIC_BASE_URL'])\n"
        "conn = http.client.HTTPConnection(url.hostname, url.port)\n"
        "conn.request('POST', '/v1/messages', body=b'{\"messages\": []}',\n"
        "             headers={'content-type': 'application/json'})\n"
        "time.sleep(0.5)  # exits without reading the response\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="anthropic", env_vars=("ANTHROPIC_BASE_URL",))
    try:
        code = await serve_target(
            spec,
            [str(probe)],
            upstream=f"http://127.0.0.1:{server.server_address[1]}",
            session_strategy="ephemeral",
            no_anchor=True,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert code == 0
    assert arrived.is_set()
    assert "Warning:" not in capsys.readouterr().err
    assert "run.unproxied" not in (tmp_path / "audit.log").read_text()


async def test_run_counts_a_request_still_being_masked_when_the_tool_exits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    upstream: tuple[str, Seen],
) -> None:
    """The summary waits for requests in flight: masking may finish after the exit."""
    import asyncio
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    monkeypatch.setenv("PRIVYX_AUDIT_PATH", str(tmp_path / "audit.log"))
    monkeypatch.delenv("PRIVYX_UPSTREAM_URL", raising=False)
    import privyx.proxy._pipeline as transparent

    original = transparent.transform_request

    async def slow(*args: object, **kwargs: object) -> object:
        await asyncio.sleep(1)  # still masking after the tool has exited
        return await original(*args, **kwargs)

    monkeypatch.setattr(transparent, "transform_request", slow)
    url, seen = upstream

    from privyx.agents._plan import Target

    from ._launch import serve_target

    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, time, urllib.parse, http.client\n"
        "url = urllib.parse.urlsplit(os.environ['ANTHROPIC_BASE_URL'])\n"
        "conn = http.client.HTTPConnection(url.hostname, url.port)\n"
        "conn.request('POST', '/v1/messages', body=b'{\"messages\": []}',\n"
        "             headers={'content-type': 'application/json'})\n"
        "time.sleep(0.3)  # exits without reading the response\n",
        encoding="utf-8",
    )
    spec = Target(command=sys.executable, provider="anthropic", env_vars=("ANTHROPIC_BASE_URL",))
    code = await serve_target(
        spec,
        [str(probe)],
        upstream=url,
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    assert [path for path, *_ in seen] == ["/v1/messages"]
    assert "Warning:" not in capsys.readouterr().err
    assert "run.unproxied" not in (tmp_path / "audit.log").read_text()


async def test_run_keeps_the_audit_trail_out_of_the_working_directory(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tool runs in the user's project, where an audit log is litter."""
    import sys

    pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")

    for var in ("PRIVYX_AUDIT_PATH", "PRIVYX_AUDIT_ENABLED", "PRIVYX_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)

    from privyx.agents._plan import Target

    from ._launch import serve_target

    spec = Target(command=sys.executable, provider="generic", env_vars=("PROBE_BASE_URL",))
    code = await serve_target(
        spec,
        ["-c", "pass"],
        session_strategy="ephemeral",
        no_anchor=True,
    )

    assert code == 0
    assert list(project.iterdir()) == []
    assert (home / ".privyx" / "audit.log").exists()


# --------------------------------------------------------------------------
# ~/.privyx


def test_the_default_database_is_in_the_home_directory(
    runner: CliRunner, home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PRIVYX_VAULT", "sqlite")

    result = runner.invoke(cli, ["session", "list"])

    assert result.exit_code == 0, result.output
    assert (home / ".privyx" / "privyx.db").exists()
    assert list(tmp_path.iterdir()) == []


def test_audit_stats_reads_the_home_directory_by_default(runner: CliRunner, home: Path) -> None:
    log = home / ".privyx" / "audit.log"
    log.parent.mkdir()
    _write_audit_log(log)

    assert "Requests:   1" in runner.invoke(cli, ["audit", "stats"]).output


def test_trust_allows_the_local_config(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    nothing = runner.invoke(cli, ["config", "trust"])
    assert nothing.exit_code == 1
    assert "no privyx.yaml, .privyx/config.yaml, or .privyx/settings.yaml" in nothing.output

    config = Path.cwd() / "privyx.yaml"
    config.write_text("server:\n  port: 9001\n", encoding="utf-8")
    assert "Server: 127.0.0.1:8000" in runner.invoke(cli, ["config"]).output
    assert runner.invoke(cli, ["config", "path"]).output.strip() == "defaults"

    result = runner.invoke(cli, ["config", "trust"])

    assert result.exit_code == 0
    assert result.output.strip() == f"Trusted {config}"
    assert "Server: 127.0.0.1:9001" in runner.invoke(cli, ["config"]).output
    assert runner.invoke(cli, ["config", "path"]).output.strip() == str(config)


@pytest.mark.parametrize("xdg", [False, True], ids=["default directories", "XDG directories"])
def test_files_from_earlier_locations_move_into_the_home_directory(
    runner: CliRunner, home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, xdg: bool
) -> None:
    from privyx.security.keys import read_or_create_anchor_secret

    config_dir, state_dir = home / ".config", home / ".local" / "state"
    if xdg:
        config_dir, state_dir = tmp_path / "xdg-config", tmp_path / "xdg-state"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(config_dir))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    anchor, audit = config_dir / "privyx" / "anchor.key", state_dir / "privyx" / "audit.log"
    for path in (anchor, audit):
        path.parent.mkdir(parents=True)
    anchor.write_text("a" * 64, encoding="utf-8")
    anchor.chmod(0o600)
    _write_audit_log(audit)

    result = runner.invoke(cli, ["audit", "stats"])

    assert result.exit_code == 0, result.output
    assert "Requests:   1" in result.output  # the trail is read where it now is
    assert f"Moved {anchor} to {home / '.privyx' / 'anchor.key'}" in result.output
    assert not anchor.exists()
    assert not audit.exists()
    assert (home / ".privyx" / "anchor.key").stat().st_mode & 0o777 == 0o600
    assert read_or_create_anchor_secret() == "a" * 64  # pseudonyms stay what they were


def test_a_file_the_home_directory_already_has_is_not_replaced(
    runner: CliRunner, home: Path
) -> None:
    earlier, current = home / ".config" / "privyx" / "anchor.key", home / ".privyx" / "anchor.key"
    for path, secret in ((earlier, "a" * 64), (current, "b" * 64)):
        path.parent.mkdir(parents=True)
        path.write_text(secret, encoding="utf-8")

    result = runner.invoke(cli, ["config"])

    assert result.exit_code == 0, result.output
    assert "Moved" not in result.output
    assert earlier.read_text(encoding="utf-8") == "a" * 64
    assert current.read_text(encoding="utf-8") == "b" * 64


# --------------------------------------------------------------------------
# config


def test_config_show_outputs_settings(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["config", "show"])

    assert result.exit_code == 0
    shown = json.loads(result.stdout)
    assert shown["server"]["port"] == 8000 and shown["detectors"]["regex"]["type"] == "regex"


def test_config_sources_reports_winning_layers(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    included = tmp_path / "included.yaml"
    included.write_text(
        "server:\n  port: 9001\nvault:\n  ttl: 60\n  type: sqlite\n", encoding="utf-8"
    )
    config = tmp_path / "config.yaml"
    config.write_text(
        "include: included.yaml\nserver:\n  port: 9002\nvault:\n  ttl: 120\n", encoding="utf-8"
    )
    monkeypatch.setenv("PRIVYX_PORT", "9003")

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["server.port"] == {"value": 9003, "source": "environment"}
    assert shown["vault.ttl"] == {"value": 120, "source": str(config)}
    assert shown["vault.type"] == {"value": "sqlite", "source": str(included)}
    assert shown["server.host"] == {"value": "127.0.0.1", "source": "defaults"}
    assert shown["provider.api_key"] == {"value": "", "source": "defaults"}
    assert shown["plugins.paths"] == {"value": [], "source": "defaults"}


@pytest.mark.parametrize("environment", [False, True])
def test_config_sources_tracks_the_fields_of_each_detector(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: bool
) -> None:
    included = tmp_path / "included.yaml"
    included.write_text(
        "detectors:\n  regex:\n    cache: true\n    terms: {PERSON: [john smith]}\n"
        "  own:\n    type: regex\n    builtins: false\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text(
        "include: included.yaml\ndetectors:\n  regex:\n    cache: true\n  own:\n    cache: true\n",
        encoding="utf-8",
    )
    if environment:
        monkeypatch.setenv("PRIVYX_DETECTOR_CACHE", "false")

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    for name in ("regex", "own"):
        assert shown[f"detectors.{name}.cache.enabled"] == {
            "value": not environment,
            "source": "environment" if environment else str(config),
        }
        assert shown[f"detectors.{name}.cache.max_size"] == {"value": 10000, "source": "defaults"}
        assert shown[f"detectors.{name}.normalize"] == {"value": False, "source": "defaults"}
    assert shown["detectors.own.type"]["source"] == str(included)
    assert shown["detectors.regex.type"]["source"] == "defaults"  # named like its type
    assert shown["detectors.regex.terms.PERSON"] == {"value": ["***"], "source": str(included)}


def test_config_sources_names_where_a_detector_is_turned_off(
    runner: CliRunner, tmp_path: Path
) -> None:
    (tmp_path / "included.yaml").write_text(
        "detectors:\n  own:\n    type: regex\n    builtins: false\n    cache: false\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text("include: included.yaml\ndetectors:\n  own: false\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["detectors.own.enabled"] == {"value": False, "source": str(config)}
    assert shown["detectors.own.cache.enabled"] == {
        "value": False,
        "source": str(tmp_path / "included.yaml"),
    }


def test_config_sources_tracks_inherited_profile_fields(runner: CliRunner, tmp_path: Path) -> None:
    included = tmp_path / "included.yaml"
    included.write_text(
        "agents:\n  base:\n    command: example\n    privyx:\n"
        "      session:\n        strategy: client\n"
        "      detectors:\n        own:\n          type: regex\n          builtins: false\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.yaml"
    config.write_text(
        "include: included.yaml\nagents:\n  work:\n    extends: base\n"
        "    privyx:\n      detectors:\n        own:\n          cache: false\n",
        encoding="utf-8",
    )

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["agents.work.command"] == {"value": "example", "source": str(included)}
    assert shown["agents.work.extends"] == {"value": "base", "source": str(config)}
    assert shown["agents.work.privyx.session.strategy"] == {
        "value": "client",
        "source": str(included),
    }
    assert shown["agents.work.privyx.detectors.own.type"] == {
        "value": "regex",
        "source": str(included),
    }
    assert shown["agents.work.privyx.detectors.own.cache"] == {
        "value": False,
        "source": str(config),
    }


def test_config_sources_clears_shorthand_when_replaced_by_mapping(
    runner: CliRunner, tmp_path: Path
) -> None:
    included = tmp_path / "included.yaml"
    included.write_text("detectors:\n  regex:\n    cache: false\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "include: included.yaml\ndetectors:\n  regex:\n    cache:\n      max_size: 200\n",
        encoding="utf-8",
    )

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["detectors.regex.cache.enabled"] == {"value": True, "source": "defaults"}
    assert shown["detectors.regex.cache.max_size"] == {"value": 200, "source": str(config)}


def test_config_sources_does_not_print_secret_values_in_errors(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "sk-" + "proj-abc123"
    monkeypatch.setenv("TEST_SECRET_PORT", secret)
    config = tmp_path / "config.yaml"
    config.write_text(
        "server:\n  port: ${TEST_SECRET_PORT}\nprovider:\n  api_key: ${TEST_SECRET_PORT}\n"
    )

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 1
    assert "Error: invalid setting" in result.output
    assert "Traceback" not in result.output
    assert secret not in result.output


def test_config_sources_masks_resolved_secrets(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "sk-" + "proj-abc123"
    calls: list[str] = []

    def resolve(reference: str, path: str) -> str:
        calls.append(path)
        return secret

    monkeypatch.setattr(OnePasswordResolver, "resolve", staticmethod(resolve))
    config = tmp_path / "config.yaml"
    config.write_text("provider:\n  api_key: op://example/item/credential\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "config", "show", "--sources"])

    assert result.exit_code == 0, result.output
    assert calls == ["provider.api_key"]
    assert secret not in result.output
    assert "op://" not in result.output
    assert json.loads(result.stdout)["provider.api_key"] == {"value": "***", "source": str(config)}


def test_config_path_names_the_files_in_use_or_defaults(
    runner: CliRunner, home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(cli, ["config", "path"]).output.strip() == "defaults"

    named = tmp_path / "custom.yaml"
    named.write_text("server:\n  port: 9000\n", encoding="utf-8")
    result = runner.invoke(cli, ["-c", str(named), "config", "path"])
    assert result.exit_code == 0
    assert result.output.strip() == str(named)

    home_config = home / ".privyx" / "config.yaml"
    home_config.parent.mkdir()
    home_config.write_text("server:\n  port: 9001\n", encoding="utf-8")
    assert runner.invoke(cli, ["config", "path"]).output.strip() == str(home_config)

    included = tmp_path / "extra.yaml"
    included.write_text("log:\n  level: debug\n", encoding="utf-8")
    project = tmp_path / "privyx.yaml"
    project.write_text("include: extra.yaml\nserver:\n  port: 9002\n", encoding="utf-8")
    assert runner.invoke(cli, ["config", "path"]).output.strip() == str(home_config)

    trusted = runner.invoke(cli, ["config", "trust"])
    assert trusted.exit_code == 0, trusted.output
    result = runner.invoke(cli, ["config", "path"])
    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [str(home_config), str(included), str(project)]


@pytest.mark.parametrize(
    "reference", ["op://example/item/credential", "keychain://example/account"]
)
def test_config_path_does_not_resolve_secrets(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reference: str
) -> None:
    from privyx.core import ConfigError

    def unavailable(reference: str, path: str) -> str:
        raise ConfigError("password manager unavailable")

    monkeypatch.setattr(OnePasswordResolver, "resolve", staticmethod(unavailable))
    monkeypatch.setattr(KeychainResolver, "resolve", staticmethod(unavailable))
    included = tmp_path / "credentials.yaml"
    included.write_text(f"provider:\n  api_key: {reference}\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("include: credentials.yaml\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "config", "path"])

    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [str(included), str(config)]


def test_config_path_does_not_validate_settings(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("server:\n  port: invalid\n", encoding="utf-8")
    monkeypatch.setenv("PRIVYX_SESSION_STRATEGY", "bogus")

    result = runner.invoke(cli, ["-c", str(config), "config", "path"])

    assert result.exit_code == 0, result.output
    assert result.output.strip() == str(config)


@pytest.mark.parametrize("content", [None, "include: missing.yaml\n", "server: [\n"])
def test_config_path_reports_file_errors_without_traceback(
    runner: CliRunner, tmp_path: Path, content: str | None
) -> None:
    config = tmp_path / "config.yaml"
    if content is not None:
        config.write_text(content, encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "config", "path"])

    assert result.exit_code == 1
    assert "Error:" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("args", [["config"], ["config", "show"]])
def test_config_reports_bad_config_without_traceback(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    monkeypatch.setenv("PRIVYX_SESSION_STRATEGY", "bogus")

    result = runner.invoke(cli, args)

    assert result.exit_code == 1
    assert "Error: invalid setting" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("flag", [[], ["--sources"]])
def test_config_show_masks_secrets(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: list[str]
) -> None:
    # The last two come from detector config, which spells out what it hides.
    secrets = ["sk-env-key", "hunter2", "anchor-secret", "Bearer hdr-token", "llm-key"]
    secrets += ["Ann Acme", "Falcon"]
    config = tmp_path / "c.yaml"
    config.write_text(
        "vault:\n"
        "  type: redis\n"
        "  redis_url: redis://:hunter2@cache:6379/0\n"
        "anchor:\n  secret: anchor-secret\n"
        "provider:\n  headers:\n    Authorization: Bearer hdr-token\n"
        "detectors:\n"
        "  regex:\n"
        "    patterns: {CODENAME: 'Project\\s+Falcon'}\n"
        "    terms: {PERSON: [Ann Acme]}\n"
        "  llm:\n"
        "    llm_api_key: llm-key\n"
        "    llm_instructions: Also mask Project Falcon\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PRIVYX_OPENAI_API_KEY", "sk-env-key")
    monkeypatch.delenv("PRIVYX_API_KEY", raising=False)

    result = runner.invoke(cli, ["-c", str(config), "config", "show", *flag])

    assert result.exit_code == 0, result.output
    assert not [s for s in secrets if s in result.output]
    shown = json.loads(result.stdout)
    if flag:
        assert shown["vault.redis_url"]["value"] == "redis://:***@cache:6379/0"
        assert shown["providers.openai.api_key"] == {"value": "***", "source": "environment"}
        assert shown["provider.api_key"] == {"value": "", "source": "defaults"}
        assert shown["detectors.regex.patterns.CODENAME"]["value"] == "***"
        assert shown["detectors.regex.terms.PERSON"]["value"] == ["***"]
        return
    assert shown["vault"]["redis_url"] == "redis://:***@cache:6379/0"
    assert shown["providers"]["openai"]["api_key"] == "***"
    assert shown["provider"]["api_key"] == ""  # unset stays visible as unset
    assert shown["detectors"]["regex"]["patterns"] == {"CODENAME": "***"}  # names stay
    assert shown["detectors"]["regex"]["terms"] == {"PERSON": ["***"]}


def test_cli_exposes_every_documented_command(runner: CliRunner) -> None:
    """The CLI tree: 15 commands; the names of earlier versions run, hidden."""
    from privyx.cli.main import COMMANDS

    result = runner.invoke(cli, ["--help"])

    rows = result.output.split("Commands:")[1].splitlines()
    listed = [line.split()[0] for line in rows if line[:2] == "  " and line[2:3] != " "]
    assert listed == [
        "run",
        "proxy",
        "cert",
        "mask",
        "unmask",
        "detect",
        "scan",
        "doctor",
        "config",
        "session",
        "audit",
        "hook",
        "mcp",
        "features",
        "plugin",
    ]
    for name in COMMANDS:
        command = cli.get_command(click.Context(cli), name)
        assert command is not None, name
        assert not command.hidden, name
        assert COMMANDS[name][1] == command.get_short_help_str(limit=200), name

    sub = runner.invoke(cli, ["session", "--help"])
    for command in ("list", "show", "prune"):
        assert command in sub.output
    sub = runner.invoke(cli, ["audit", "--help"])
    for command in ("stats", "tail"):
        assert command in sub.output


def test_version_flag(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "privyx" in result.output


def test_detect_stdin(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["detect", "--stdin"], input=f"mail {EMAIL}\n")

    assert result.exit_code == 0
    assert "EMAIL" in result.output


def test_detect_json_safe_output_has_no_raw_pii_when_masked() -> None:
    """Sanity-check the masking helper itself."""
    from privyx.cli.commands.session import _mask

    assert _mask("alice@example.com") == "al*************om"
    assert _mask("abc") == "***"
    assert json.dumps(_mask(EMAIL))  # serializable, no surprises


# --------------------------------------------------------------------------
# mask / unmask


@pytest.mark.usefixtures("counters")
def test_mask_unmask_round_trips_through_a_map_file(runner: CliRunner, tmp_path: Path) -> None:
    map_path = tmp_path / "m.json"

    masked = runner.invoke(cli, ["mask", "--map", str(map_path), f"mail {EMAIL}"])
    assert masked.exit_code == 0
    assert "<PRIVYX_EMAIL_1>" in masked.stdout
    assert EMAIL not in masked.stdout

    back = runner.invoke(cli, ["unmask", "--map", str(map_path), masked.stdout.strip()])
    assert back.exit_code == 0
    assert back.stdout.strip() == f"mail {EMAIL}"


@pytest.mark.parametrize("command", ["mask", "unmask"])
@pytest.mark.parametrize(
    "alias",
    [
        "same",
        "relative",
        "relative-map",
        "symlink-output",
        "symlink-map",
        "parent-output",
        "parent-map",
        "hardlink",
    ],
)
def test_mask_map_output_alias_is_rejected(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, alias: str
) -> None:
    directory = tmp_path / "real"
    directory.mkdir()
    target = directory / "map.json"
    first = runner.invoke(cli, ["mask", "--map", str(target), EMAIL])
    assert first.exit_code == 0, first.stderr
    before = target.read_bytes()
    map_path = output_path = target
    if alias in {"relative", "relative-map"}:
        monkeypatch.chdir(tmp_path)
        relative = Path("real") / ".." / "real" / target.name
        if alias == "relative-map":
            map_path = relative
        else:
            output_path = relative
    elif alias in {"symlink-output", "symlink-map", "hardlink"}:
        link = tmp_path / "alias.json"
        if alias == "hardlink":
            os.link(target, link)
        else:
            link.symlink_to(target)
        if alias == "symlink-map":
            map_path = link
        else:
            output_path = link
    elif alias in {"parent-output", "parent-map"}:
        link = tmp_path / "alias-dir"
        link.symlink_to(directory, target_is_directory=True)
        if alias == "parent-map":
            map_path = link / target.name
        else:
            output_path = link / target.name

    def identity(path: Path) -> tuple[int, int, int]:
        st = path.lstat()
        return st.st_dev, st.st_ino, st.st_nlink

    identities = {path: identity(path) for path in [target, map_path, output_path]}
    entries = set(tmp_path.rglob("*"))
    links = {path: (identity(path), path.readlink()) for path in entries if path.is_symlink()}
    source = "bob@example.com" if command == "mask" else first.stdout.strip()
    failed = runner.invoke(cli, [command, "--map", str(map_path), "-o", str(output_path), source])
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "--map and --output must refer to different files" in failed.stderr
    assert target.read_bytes() == before
    assert all(identity(path) == expected for path, expected in identities.items())
    assert all((identity(path), path.readlink()) == expected for path, expected in links.items())
    assert map_path.samefile(output_path)
    assert set(tmp_path.rglob("*")) == entries
    restored = runner.invoke(cli, ["unmask", "--map", str(map_path), first.stdout.strip()])
    assert restored.exit_code == 0, restored.stderr
    assert restored.stdout.strip() == EMAIL


@pytest.mark.parametrize("command", ["mask", "unmask"])
@pytest.mark.parametrize(
    "alias", ["same", "relative", "dangling-output", "dangling-map", "both-dangling", "parent"]
)
def test_mask_map_output_alias_does_not_create_new_map(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, alias: str
) -> None:
    directory = tmp_path / "real"
    directory.mkdir()
    target = directory / "map.json"
    map_path = output_path = target
    aliases = []
    if alias == "relative":
        monkeypatch.chdir(tmp_path)
        output_path = Path("real") / ".." / "real" / target.name
    elif alias in {"dangling-output", "dangling-map", "both-dangling"}:
        link = tmp_path / "alias.json"
        link.symlink_to(target)
        aliases.append(link)
        if alias == "dangling-map":
            map_path = link
        else:
            output_path = link
        if alias == "both-dangling":
            other = tmp_path / "other.json"
            other.symlink_to(link.name)
            aliases.append(other)
            map_path = other
    elif alias == "parent":
        link = tmp_path / "alias-dir"
        link.symlink_to(directory, target_is_directory=True)
        aliases.append(link)
        output_path = link / target.name
    links = {link: (link.readlink(), link.lstat().st_ino) for link in aliases}
    entries = set(tmp_path.rglob("*"))

    failed = runner.invoke(cli, [command, "--map", str(map_path), "-o", str(output_path), EMAIL])
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "--map and --output must refer to different files" in failed.stderr
    assert not target.exists()
    assert not map_path.exists() and not output_path.exists()
    assert set(tmp_path.rglob("*")) == entries
    assert all(link.is_symlink() for link in links)
    assert all(
        (link.readlink(), link.lstat().st_ino) == expected for link, expected in links.items()
    )


@pytest.mark.parametrize("command", ["mask", "unmask"])
@pytest.mark.parametrize("parent_error", [None, errno.EIO, errno.ENOENT])
def test_missing_map_checks_parent_identity(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    parent_error: int | None,
) -> None:
    left, right = tmp_path / "left", tmp_path / "right"
    left.mkdir()
    right.mkdir()
    left, right = left.resolve(), right.resolve()
    map_path, output_path = left / "map.json", right / "map.json"
    samefile = Path.samefile

    def parent_identity(path: Path, other: Path) -> bool:
        if {path, other} == {left, right}:
            if parent_error is not None:
                raise OSError(parent_error, "simulated parent identity error")
            # Two mount paths can name the same directory without resolving
            # to the same path. Neither child exists yet.
            return True
        return samefile(path, other)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "samefile", parent_identity)
        failed = runner.invoke(
            cli, [command, "--map", str(map_path), "-o", str(output_path), EMAIL]
        )
    assert failed.exit_code == 1
    assert failed.stdout == ""
    expected = (
        "--map and --output must refer to different files"
        if parent_error is None
        else "simulated parent identity error"
    )
    assert expected in failed.stderr
    assert list(left.iterdir()) == list(right.iterdir()) == []


@pytest.mark.parametrize(
    "aliased_parents", [False, True], ids=["distinct-parents", "distinct-names"]
)
def test_missing_map_allows_distinct_destination(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aliased_parents: bool
) -> None:
    left, right = tmp_path / "left", tmp_path / "right"
    left.mkdir()
    right.mkdir()
    left, right = left.resolve(), right.resolve()
    map_path = left / "map.json"
    output_path = right / ("output.txt" if aliased_parents else map_path.name)
    samefile = Path.samefile

    def parent_identity(path: Path, other: Path) -> bool:
        if {path, other} == {left, right}:
            return aliased_parents
        return samefile(path, other)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "samefile", parent_identity)
        flags = ["--map", str(map_path), "-o", str(output_path)]
        masked = runner.invoke(cli, ["mask", *flags, EMAIL])
        assert masked.exit_code == 0, masked.stderr
        text = output_path.read_text(encoding="utf-8")
        assert EMAIL not in text
        before = map_path.read_bytes()
        output_path.unlink()
        restored = runner.invoke(cli, ["unmask", *flags, text])
        assert restored.exit_code == 0, restored.stderr
    assert output_path.read_text(encoding="utf-8") == EMAIL
    assert map_path.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="POSIX paths distinguish case in their spelling")
def test_mask_rechecks_case_alias_after_map_save(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path.resolve()
    map_path, output_path = directory / "map.json", directory / "MAP.JSON"
    samefile = Path.samefile
    write_text = Path.write_text

    def aliased_identity(path: Path, other: Path) -> bool:
        if {path, other} == {map_path, output_path} and map_path.is_file():
            # The filesystem can recognize the same file only after it exists.
            return True
        return samefile(path, other)

    def aliased_write(path: Path, text: str, *args: Any, **kwargs: Any) -> int:
        # Model an output open through the alternate spelling on an insensitive volume.
        return write_text(map_path if path == output_path else path, text, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "samefile", aliased_identity)
        patch.setattr(Path, "write_text", aliased_write)
        failed = runner.invoke(
            cli, ["mask", "--map", str(map_path), "-o", str(output_path), EMAIL]
        )
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "--map and --output must refer to different files" in failed.stderr
    assert list(directory.iterdir()) == [map_path]
    before = map_path.read_bytes()
    mapping = json.loads(before)["mapping"]
    assert list(mapping.values()) == [EMAIL]
    restored = runner.invoke(cli, ["unmask", "--map", str(map_path), next(iter(mapping))])
    assert restored.exit_code == 0, restored.stderr
    assert restored.stdout.strip() == EMAIL
    assert map_path.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="POSIX paths distinguish case in their spelling")
def test_mask_case_variant_paths_follow_filesystem_identity(
    runner: CliRunner, tmp_path: Path
) -> None:
    map_path, output_path = tmp_path / "map.json", tmp_path / "MAP.JSON"
    map_path.touch()
    aliases = output_path.exists()
    map_path.unlink()

    masked = runner.invoke(cli, ["mask", "--map", str(map_path), "-o", str(output_path), EMAIL])
    if aliases:
        assert masked.exit_code == 1
        assert masked.stdout == ""
        assert "--map and --output must refer to different files" in masked.stderr
        assert set(tmp_path.iterdir()) == {map_path}
        assert map_path.samefile(output_path)
    else:
        assert masked.exit_code == 0, masked.stderr
        assert not map_path.samefile(output_path)

    before = map_path.read_bytes()
    mapping = json.loads(before)["mapping"]
    assert list(mapping.values()) == [EMAIL]
    token = next(iter(mapping))
    if not aliases:
        assert output_path.read_text(encoding="utf-8") == token
    restored = runner.invoke(cli, ["unmask", "--map", str(map_path), token])
    assert restored.exit_code == 0, restored.stderr
    assert restored.stdout.strip() == EMAIL
    assert map_path.read_bytes() == before


@pytest.mark.parametrize("command", ["mask", "unmask"])
def test_map_output_alias_is_rejected_before_loading_map(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    from privyx.cli.commands import mask as commands

    path = tmp_path / "map.json"
    path.write_bytes(b"not a mapping")

    def unexpected(*args: Any, **kwargs: Any) -> None:
        pytest.fail("a map/output collision must be rejected before loading a map")

    with monkeypatch.context() as patch:
        patch.setattr(commands, "_load_map", unexpected)
        failed = runner.invoke(cli, [command, "--map", str(path), "-o", str(path), EMAIL])
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "--map and --output must refer to different files" in failed.stderr
    assert path.read_bytes() == b"not a mapping"


@pytest.mark.parametrize("output", ["default-stdout", "dash-stdout", "separate", "in-place"])
def test_map_output_distinct_round_trip(runner: CliRunner, tmp_path: Path, output: str) -> None:
    map_path = tmp_path / "map.json"
    source = tmp_path / "input.txt"
    source.write_text(EMAIL, encoding="utf-8")
    masked_file = tmp_path / "masked.txt" if output == "separate" else source
    flags = ["--map", str(map_path)]
    mask_flags = [*flags, "-i", str(source)]
    if output == "dash-stdout":
        mask_flags += ["-o", "-"]
    elif output in {"separate", "in-place"}:
        mask_flags += ["-o", str(masked_file)]
    masked = runner.invoke(cli, ["mask", *mask_flags])
    assert masked.exit_code == 0, masked.stderr
    if output in {"separate", "in-place"}:
        assert masked.stdout == ""
        text = masked_file.read_text(encoding="utf-8")
    else:
        text = masked.stdout.strip()
    assert EMAIL not in text
    before = map_path.read_bytes()
    if output in {"separate", "in-place"}:
        restored_file = tmp_path / "restored.txt" if output == "separate" else source
        restored = runner.invoke(
            cli, ["unmask", *flags, "-i", str(masked_file), "-o", str(restored_file)]
        )
        assert restored.exit_code == 0, restored.stderr
        assert restored.stdout == ""
        assert restored_file.read_text(encoding="utf-8") == EMAIL
    else:
        if output == "dash-stdout":
            flags += ["-o", "-"]
        restored = runner.invoke(cli, ["unmask", *flags, text])
        assert restored.exit_code == 0, restored.stderr
        assert restored.stdout.strip() == EMAIL
    assert map_path.read_bytes() == before


def test_map_output_dash_is_stdout_even_for_a_map_named_dash(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    flags = ["--map", "-", "-o", "-"]
    masked = runner.invoke(cli, ["mask", *flags, EMAIL])
    assert masked.exit_code == 0, masked.stderr
    mapping = Path("-")
    before = mapping.read_bytes()
    restored = runner.invoke(cli, ["unmask", *flags, masked.stdout.strip()])
    assert restored.exit_code == 0, restored.stderr
    assert restored.stdout.strip() == EMAIL
    assert mapping.read_bytes() == before


def test_output_without_map_round_trips_through_session(
    runner: CliRunner, tmp_path: Path, sqlite_config: Path
) -> None:
    output = tmp_path / "text.txt"
    flags = ["-c", str(sqlite_config)]
    mapping = ["--session", "demo"]
    masked = runner.invoke(cli, [*flags, "mask", *mapping, "-o", str(output), EMAIL])
    assert masked.exit_code == 0, masked.stderr
    assert EMAIL not in output.read_text(encoding="utf-8")
    restored = runner.invoke(
        cli, [*flags, "unmask", *mapping, "-i", str(output), "-o", str(output)]
    )
    assert restored.exit_code == 0, restored.stderr
    assert output.read_text(encoding="utf-8") == EMAIL


@pytest.mark.parametrize("command", ["mask", "unmask"])
def test_map_output_resolution_error_is_not_ignored(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    target = tmp_path / "map.json"
    output = tmp_path / "output.txt"
    first = runner.invoke(cli, ["mask", "--map", str(target), EMAIL])
    assert first.exit_code == 0, first.stderr
    before = target.read_bytes()
    stat = os.stat

    def broken_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if path == str(output):
            raise OSError(errno.EIO, "simulated path resolution error")
        return stat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", broken_stat)
        failed = runner.invoke(
            cli, [command, "--map", str(target), "-o", str(output), first.stdout.strip()]
        )
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "simulated path resolution error" in failed.stderr
    assert target.read_bytes() == before
    assert not output.exists()


@pytest.mark.parametrize("command", ["mask", "unmask"])
def test_map_output_identity_error_is_not_ignored(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    map_path = tmp_path / "map.json"
    output_path = tmp_path / "output.txt"
    first = runner.invoke(cli, ["mask", "--map", str(map_path), EMAIL])
    assert first.exit_code == 0, first.stderr
    before = map_path.read_bytes()
    output_path.write_bytes(b"unchanged")

    samefile = Path.samefile

    def broken_identity(path: Path, other: Path) -> bool:
        if {path, other} == {map_path, output_path}:
            raise OSError(errno.EIO, "simulated file identity error")
        return samefile(path, other)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "samefile", broken_identity)
        failed = runner.invoke(
            cli, [command, "--map", str(map_path), "-o", str(output_path), first.stdout.strip()]
        )
    assert failed.exit_code == 1
    assert failed.stdout == ""
    assert "simulated file identity error" in failed.stderr
    assert map_path.read_bytes() == before
    assert output_path.read_bytes() == b"unchanged"


def test_mask_continues_an_existing_map_instead_of_overwriting_it(
    runner: CliRunner, tmp_path: Path
) -> None:
    """A second document masked against the same map keeps the first one's tokens."""
    map_path = tmp_path / "m.json"

    first = runner.invoke(cli, ["mask", "--map", str(map_path), EMAIL])
    second = runner.invoke(cli, ["mask", "--map", str(map_path), f"bob@example.com and {EMAIL}"])

    assert first.stdout.strip() in second.stdout
    mapping = json.loads(map_path.read_text(encoding="utf-8"))["mapping"]
    assert sorted(mapping.values()) == [EMAIL, "bob@example.com"]


def test_mask_continues_a_linked_map_privately(runner: CliRunner, tmp_path: Path) -> None:
    target = tmp_path / "map.json"
    link = tmp_path / "link.json"
    link.symlink_to(target.name)
    first = runner.invoke(cli, ["mask", "--map", str(link), EMAIL])
    assert first.exit_code == 0
    assert target.exists() and link.is_symlink()
    target.chmod(0o644)
    second = runner.invoke(cli, ["mask", "--map", str(link), "bob@example.net"])
    assert second.exit_code == 0
    assert link.is_symlink()
    assert target.stat().st_mode & 0o777 == 0o600
    masked = f"{first.stdout.strip()} and {second.stdout.strip()}"
    restored = runner.invoke(cli, ["unmask", "--map", str(target), masked])
    assert restored.exit_code == 0
    assert restored.stdout.strip() == f"{EMAIL} and bob@example.net"


@pytest.mark.usefixtures("counters")
@pytest.mark.parametrize("via_symlink", [False, True])
def test_mask_rejects_a_hard_linked_map(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, via_symlink: bool
) -> None:
    from privyx.app._services._masking import Masking

    target = tmp_path / "map.json"
    alias = tmp_path / "alias.json"
    first = runner.invoke(cli, ["mask", "--map", str(target), EMAIL])
    assert first.exit_code == 0
    before = target.read_bytes()
    os.link(target, alias)
    path = alias
    if via_symlink:
        path = tmp_path / "symlink.json"
        path.symlink_to(alias.name)
    output = tmp_path / "masked.txt"

    async def unexpected(*args: Any, **kwargs: Any) -> None:
        pytest.fail("a hard-linked map must be rejected before masking")

    with monkeypatch.context() as patch:
        patch.setattr(Masking, "mask", unexpected)
        for name in (target, path):
            failed = runner.invoke(
                cli, ["mask", "--map", str(name), "bob@example.net", "-o", str(output)]
            )
            assert failed.exit_code == 1
            assert "hard-linked" in failed.stderr
            assert failed.stdout == ""
            assert not output.exists()
    assert target.samefile(alias)
    assert target.stat().st_nlink == 2
    assert target.read_bytes() == alias.read_bytes() == before
    if via_symlink:
        assert path.is_symlink() and path.samefile(alias)
    for name in (target, path):
        restored = runner.invoke(cli, ["unmask", "--map", str(name), first.stdout.strip()])
        assert restored.exit_code == 0
        assert restored.stdout.strip() == EMAIL


def test_mask_rejects_a_hard_link_created_during_save(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "map.json"
    alias = tmp_path / "alias.json"
    first = runner.invoke(cli, ["mask", "--map", str(target), EMAIL])
    assert first.exit_code == 0
    before = target.read_bytes()
    chmod = os.chmod

    def link_after_write(path: str, mode: int) -> None:
        chmod(path, mode)
        if Path(path).parent == tmp_path and Path(path).name.startswith(".privyx-"):
            os.link(target, alias)

    with monkeypatch.context() as patch:
        patch.setattr(os, "chmod", link_after_write)
        failed = runner.invoke(cli, ["mask", "--map", str(target), "bob@example.net"])

    assert failed.exit_code == 1
    assert "hard-linked" in failed.stderr
    assert failed.stdout == ""
    assert target.samefile(alias)
    assert target.stat().st_nlink == 2
    assert target.read_bytes() == alias.read_bytes() == before
    assert set(tmp_path.iterdir()) == {target, alias}
    restored = runner.invoke(cli, ["unmask", "--map", str(alias), first.stdout.strip()])
    assert restored.exit_code == 0
    assert restored.stdout.strip() == EMAIL


@pytest.mark.parametrize("via_symlink", [False, True])
def test_mask_rejects_a_missing_intermediate_directory(
    runner: CliRunner, tmp_path: Path, via_symlink: bool
) -> None:
    existing = tmp_path / "map.json"
    first = runner.invoke(cli, ["mask", "--map", str(existing), EMAIL])
    assert first.exit_code == 0
    before = existing.read_bytes()
    path = tmp_path / "missing" / ".." / existing.name
    if via_symlink:
        link = tmp_path / "link.json"
        link.symlink_to(path)
        path = link
    failed = runner.invoke(cli, ["mask", "--map", str(path), "bob@example.net"])
    assert failed.exit_code == 1
    assert existing.read_bytes() == before


@pytest.mark.parametrize("suffix", ["/", "/."])
def test_mask_does_not_treat_a_directory_path_as_a_map(
    runner: CliRunner, tmp_path: Path, suffix: str
) -> None:
    existing = tmp_path / "map.json"
    first = runner.invoke(cli, ["mask", "--map", str(existing), EMAIL])
    assert first.exit_code == 0
    before = existing.read_bytes()
    failed = runner.invoke(cli, ["mask", "--map", str(existing) + suffix, "bob@example.net"])
    assert failed.exit_code == 1
    assert existing.read_bytes() == before


def test_mask_does_not_replace_a_read_only_map(runner: CliRunner, tmp_path: Path) -> None:
    map_path = tmp_path / "map.json"
    first = runner.invoke(cli, ["mask", "--map", str(map_path), EMAIL])
    assert first.exit_code == 0
    before = map_path.read_bytes()
    map_path.chmod(0o400)
    if os.access(map_path, os.W_OK):
        pytest.skip("this account can write read-only files")
    failed = runner.invoke(cli, ["mask", "--map", str(map_path), "bob@example.net"])
    assert failed.exit_code == 1
    assert map_path.read_bytes() == before


@pytest.mark.parametrize("failure", ["create", "open", "write", "close", "replace"])
def test_failed_map_update_preserves_earlier_output(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    map_path = tmp_path / "map.json"
    first = runner.invoke(cli, ["mask", "--map", str(map_path), EMAIL])
    assert first.exit_code == 0
    before = map_path.read_bytes()

    def no_space(*args: object) -> None:
        raise OSError(errno.ENOSPC, "simulated full disk")

    fdopen = os.fdopen
    opened: list[int] = []

    @contextmanager
    def failing_writer(fd: int, *args: Any, **kwargs: Any) -> Iterator[Any]:
        if failure == "open":
            opened.append(fd)
            no_space()
        with fdopen(fd, *args, **kwargs) as stream:
            if failure == "write":
                stream.write = no_space
            yield stream
        if failure == "close":
            no_space()

    with monkeypatch.context() as patch:
        if failure == "create":
            patch.setattr(tempfile, "mkstemp", lambda **_: no_space())
        elif failure == "replace":
            patch.setattr(os, "replace", no_space)
        else:
            patch.setattr(os, "fdopen", failing_writer)
        failed = runner.invoke(cli, ["mask", "--map", str(map_path), "bob@example.net"])

    assert failed.exit_code == 1
    assert "simulated full disk" in failed.stderr
    assert failed.stdout == ""
    if failure == "open":
        with pytest.raises(OSError) as closed:
            os.fstat(opened[0])
        assert closed.value.errno == errno.EBADF
    assert map_path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [map_path]
    restored = runner.invoke(cli, ["unmask", "--map", str(map_path), first.stdout.strip()])
    assert restored.exit_code == 0
    assert restored.stdout.strip() == EMAIL


@pytest.mark.parametrize("layered", [False, True], ids=["single-file", "with-include"])
def test_migrated_config_restores_and_extends_a_map_from_0_3_5(
    runner: CliRunner, tmp_path: Path, layered: bool
) -> None:
    # Output of 0.3.5 config migrate for the main settings, with a fixed test anchor.
    config = tmp_path / "your.yaml"
    settings_file = tmp_path / "base.yaml" if layered else config
    port = 8124 if layered else 8123
    settings_file.write_text(
        f"server:\n  port: {port}\n"
        "detectors:\n  regex:\n    terms:\n      PROJECT:\n      - apollo\n"
        "anchor:\n  secret: example-anchor\n"
        "operator:\n  type: pseudonym\n  id_length: 12\n"
        "token: {}\n",
        encoding="utf-8",
    )
    options = ["-c", str(config)]
    if layered:
        config.write_text(
            "include: base.yaml\n"
            "presets:\n  quiet:\n    log:\n      level: error\n"
            "agents:\n  helper:\n    command: example-agent\n"
            "    env_vars:\n    - OPENAI_BASE_URL\n    presets:\n    - quiet\n"
            "    privyx:\n      server:\n        host: 127.0.0.2\n    type: env\n",
            encoding="utf-8",
        )
        result = runner.invoke(cli, [*options, "run", "--dry-run", "--port", "8177", "helper"])
        assert result.exit_code == 0, result.output
        assert "Type: env" in result.stdout
        assert "Proxy: http://127.0.0.2:8177" in result.stdout
        assert 'log.level = "error" [presets.quiet]' in result.stdout
        options += ["--preset", "quiet"]

    for command in (["config", "validate"], ["doctor"]):
        result = runner.invoke(cli, [*options, *command])
        assert result.exit_code == 0, result.output
    result = runner.invoke(cli, [*options, "config", "show"])
    assert result.exit_code == 0, result.output
    settings = json.loads(result.stdout)
    assert settings["server"]["port"] == port
    assert settings["operator"]["id_length"] == 12
    assert settings["detectors"]["regex"]["terms"] == {"PROJECT": ["***"]}
    if layered:
        assert settings["log"]["level"] == "error"

    # Output of 0.3.5 mask --map, with fixed session metadata.
    email_token = "<PRIVYX_EMAIL_2D0CFCD3AAC0>"
    project_token = "<PRIVYX_PROJECT_449892E81228>"
    old_text = f"{EMAIL} works on apollo"
    old_masked = f"{email_token} works on {project_token}"
    old_mapping = {email_token: EMAIL, project_token: "apollo"}
    map_path = tmp_path / "map.json"
    map_path.write_text(
        json.dumps(
            {
                "session_id": "ses_0000000000000001",
                "mapping": old_mapping,
                "created_at": 1.0,
                "updated_at": 2.0,
                "metadata": {},
            }
        ),
        encoding="utf-8",
    )

    restored = runner.invoke(cli, [*options, "unmask", "--map", str(map_path), old_masked])
    assert restored.exit_code == 0, restored.output
    assert restored.stdout.strip() == old_text
    fresh = runner.invoke(cli, [*options, "mask", "--map", str(tmp_path / "fresh.json"), old_text])
    assert fresh.exit_code == 0, fresh.output
    assert fresh.stdout.strip() == old_masked

    new_text = "bob@example.com"
    new_masked = "<PRIVYX_EMAIL_FF1E6F12A642>"
    extended = runner.invoke(cli, [*options, "mask", "--map", str(map_path), new_text])
    assert extended.exit_code == 0, extended.output
    assert extended.stdout.strip() == new_masked
    assert json.loads(map_path.read_text(encoding="utf-8"))["mapping"] == {
        **old_mapping,
        new_masked: new_text,
    }
    restored = runner.invoke(
        cli, [*options, "unmask", "--map", str(map_path), f"{old_masked}\n{new_masked}"]
    )
    assert restored.exit_code == 0, restored.output
    assert restored.stdout.strip() == f"{old_text}\n{new_text}"


def test_mask_creates_the_map_file_owner_only(runner: CliRunner, tmp_path: Path) -> None:
    """The map holds the original values."""
    map_path = tmp_path / "m.json"
    umask = os.umask(0o022)  # a plain write would then create it 0644
    try:
        result = runner.invoke(cli, ["mask", "--map", str(map_path), f"mail {EMAIL}"])
    finally:
        os.umask(umask)

    assert result.exit_code == 0
    assert map_path.stat().st_mode & 0o777 == 0o600


def test_mask_unmask_round_trips_through_the_vault(runner: CliRunner, sqlite_config: Path) -> None:
    masked = runner.invoke(
        cli, ["-c", str(sqlite_config), "mask", "--session", "demo", f"mail {EMAIL}"]
    )
    assert masked.exit_code == 0
    assert "session: demo" in masked.stderr

    back = runner.invoke(
        cli, ["-c", str(sqlite_config), "unmask", "--session", "demo", masked.stdout.strip()]
    )
    assert back.exit_code == 0
    assert back.stdout.strip() == f"mail {EMAIL}"


@pytest.mark.usefixtures("counters")
def test_mask_json_keeps_structure_and_non_string_values(runner: CliRunner, tmp_path: Path) -> None:
    """Also covers format auto-detection: the .json extension picks the JSON walk."""
    source = tmp_path / "in.json"
    source.write_text(
        json.dumps({"user": {"email": EMAIL, "age": 30, "ok": True, "x": None}}), encoding="utf-8"
    )

    result = runner.invoke(cli, ["mask", "--map", str(tmp_path / "m.json"), "-i", str(source)])

    assert result.exit_code == 0
    assert json.loads(result.stdout) == {
        "user": {"email": "<PRIVYX_EMAIL_1>", "age": 30, "ok": True, "x": None}
    }


@pytest.mark.usefixtures("counters")
def test_mask_json_path_limits_the_walk(runner: CliRunner, tmp_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["mask", "--map", str(tmp_path / "m.json"), "-f", "json", "--path", "$.user", "--stdin"],
        input=json.dumps({"user": {"email": EMAIL}, "other": "bob@example.com"}),
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["user"]["email"] == "<PRIVYX_EMAIL_1>"
    assert payload["other"] == "bob@example.com"


@pytest.mark.usefixtures("counters")
def test_mask_json_sees_a_value_with_its_key(runner: CliRunner, tmp_path: Path) -> None:
    """``{"password": "hunter2"}`` is a secret by its key, also in a list under it
    and in JSON Lines; a number is checked alone, and masked becomes its token."""
    record = {
        "password": "hunter2",
        "pins": ["letmein"],
        "card": 4111111111111111,
        "token_limit": 4000,
    }
    for fmt, source in (("json", json.dumps(record)), ("jsonl", json.dumps(record) + "\n")):
        result = runner.invoke(
            cli,
            ["mask", "--map", str(tmp_path / f"{fmt}.json"), "-f", fmt, "--stdin"],
            input=source,
        )

        assert result.exit_code == 0
        assert json.loads(result.stdout) == {
            "password": "<PRIVYX_SECRET_1>",
            "pins": ["letmein"],  # `pins` names no secret
            "card": "<PRIVYX_CREDIT_CARD_2>",
            "token_limit": 4000,
        }


@pytest.mark.usefixtures("counters")
def test_mask_jsonl_keeps_one_record_per_line(runner: CliRunner, tmp_path: Path) -> None:
    source = tmp_path / "in.jsonl"
    source.write_text(f'{{"e": "{EMAIL}"}}\n{{"e": "bob@example.com"}}\n', encoding="utf-8")
    out = tmp_path / "out.jsonl"

    result = runner.invoke(
        cli, ["mask", "--map", str(tmp_path / "m.json"), "-i", str(source), "-o", str(out)]
    )

    assert result.exit_code == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert [json.loads(line)["e"] for line in lines] == ["<PRIVYX_EMAIL_1>", "<PRIVYX_EMAIL_2>"]


def test_unmask_leaves_unknown_tokens_alone(runner: CliRunner, tmp_path: Path) -> None:
    map_path = tmp_path / "m.json"
    runner.invoke(cli, ["mask", "--map", str(map_path), EMAIL])

    result = runner.invoke(cli, ["unmask", "--map", str(map_path), "<PRIVYX_EMAIL_99>"])

    assert result.exit_code == 0
    assert result.stdout.strip() == "<PRIVYX_EMAIL_99>"


def test_unmask_without_a_mapping_source_exits_nonzero(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["unmask", "<PRIVYX_EMAIL_1>"])

    assert result.exit_code == 1
    assert "--map" in result.stderr


def test_unmask_unknown_session_exits_nonzero(runner: CliRunner, sqlite_config: Path) -> None:
    result = runner.invoke(cli, ["-c", str(sqlite_config), "unmask", "--session", "nope", "x"])

    assert result.exit_code == 1
    assert "session not found" in result.stderr


def test_mask_warns_when_the_mapping_cannot_survive_the_process(runner: CliRunner) -> None:
    """The default vault is `memory`, so without --map the output is unrecoverable."""
    result = runner.invoke(cli, ["mask", f"mail {EMAIL}"])

    assert result.exit_code == 0
    assert "memory" in result.stderr
    assert "--map" in result.stderr


def test_mask_without_input_exits_nonzero(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["mask"])

    assert result.exit_code == 1


# --------------------------------------------------------------------------
# proxy


def test_proxy_reload_restarts_and_rereads_config(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--reload` re-runs the server with the *new* config, then exits cleanly."""
    config = tmp_path / "c.yaml"
    config.write_text("server:\n  port: 9001\n", encoding="utf-8")
    ports: list[int] = []

    def fake_serve(app: Privyx, *, watch: list[Path] | None = None) -> bool:
        assert watch == [config]
        ports.append(app.settings.server.port)
        if len(ports) == 1:
            config.write_text("server:\n  port: 9002\n", encoding="utf-8")
            return True  # as if the watcher had fired
        return False

    monkeypatch.setattr("privyx.app.Privyx.serve", fake_serve)

    result = runner.invoke(cli, ["-c", str(config), "proxy", "--reload"])

    assert result.exit_code == 0, result.output
    assert ports == [9001, 9002]


def test_proxy_reload_watches_every_config_file_in_use(
    runner: CliRunner, home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    home_config = home / ".privyx" / "config.yaml"
    home_config.parent.mkdir()
    home_config.write_text("server:\n  port: 9001\n", encoding="utf-8")
    local = Path.cwd() / "privyx.yaml"
    local.write_text("log:\n  level: debug\n", encoding="utf-8")
    assert runner.invoke(cli, ["config", "trust"]).exit_code == 0
    watched: list[list[Path] | None] = []

    def fake_serve(app: Privyx, *, watch: list[Path] | None = None) -> bool:
        watched.append(watch)
        return False

    monkeypatch.setattr("privyx.app.Privyx.serve", fake_serve)

    result = runner.invoke(cli, ["proxy", "--reload"])

    assert result.exit_code == 0, result.output
    assert watched == [[home_config, local]]


def test_reload_notices_a_change_to_any_watched_file(tmp_path: Path) -> None:
    from privyx.app._serve import mtimes

    paths = [tmp_path / "a.yaml", tmp_path / "b.yaml"]
    for path in paths:
        path.write_text("port: 9001\n", encoding="utf-8")
    before = mtimes(paths)

    os.utime(paths[1], ns=(1, 1))
    assert mtimes(paths) not in (None, before)

    paths[1].unlink()  # between an editor's delete and its write
    assert mtimes(paths) is None


def test_proxy_ssl_options_applied(runner: CliRunner, monkeypatch: pytest.MonkeyPatch) -> None:
    captured_settings: list[object] = []

    def fake_serve(app: Privyx, *, watch: list[Path] | None = None) -> bool:
        captured_settings.append(app.settings)
        return False

    monkeypatch.setattr("privyx.app.Privyx.serve", fake_serve)

    result = runner.invoke(
        cli,
        [
            "proxy",
            "--ssl-certfile",
            "/tmp/cert.pem",
            "--ssl-keyfile",
            "/tmp/key.pem",
            "--ssl-keyfile-password",
            "mypass",
            "--ssl-ca-certs",
            "/tmp/ca.pem",
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(captured_settings) == 1
    tls = captured_settings[0].server.tls  # type: ignore[attr-defined]
    assert tls.certfile == "/tmp/cert.pem"
    assert tls.keyfile == "/tmp/key.pem"
    assert tls.keyfile_password == "mypass"
    assert tls.ca_certs == "/tmp/ca.pem"
    assert tls.enabled


def test_proxy_ssl_requires_both_cert_and_key(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["proxy", "--ssl-certfile", "/tmp/cert.pem"])
    assert result.exit_code == 1
    assert "Both --ssl-certfile and --ssl-keyfile are required" in result.output


async def test_the_transparent_pipeline_follows_the_proxy_settings() -> None:
    import httpx

    from privyx import load_config
    from privyx.app._build import build_engine, build_provider
    from privyx.app._serve import build_pipeline
    from privyx.providers import ApiKey

    settings = load_config(
        extra={
            "proxy": {"passthrough_unknown": False},
            "provider": "openai",
            "providers": {
                "openai": {"api_key": "sk-per-type", "timeout": 42, "max_connections": 7}
            },
        }
    )
    engine, close_vault = await build_engine(settings)
    provider = build_provider(settings)
    pipeline = build_pipeline(settings, engine, provider)
    try:
        assert not pipeline.gateway
        assert pipeline._passthrough_unknown is False  # noqa: SLF001
        auth = provider.auth()
        assert isinstance(auth, ApiKey) and auth.key == "sk-per-type"  # as in the gateway
        client = pipeline._client  # noqa: SLF001
        assert client.timeout == httpx.Timeout(connect=10.0, read=42.0, write=42.0, pool=10.0)
        assert client._transport._pool._max_connections == 7  # type: ignore[attr-defined]  # noqa: SLF001
    finally:
        await pipeline.close()
        await close_vault()


@pytest.mark.parametrize("mode", ["transparent", "gateway"])
async def test_proxy_gives_running_requests_a_grace_period(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("uvicorn")
    from privyx.app import _serve

    captured: dict[str, object] = {}

    class Built(Exception):
        pass

    def fake_config(app: object, **kwargs: object) -> None:
        captured.update(kwargs)
        raise Built  # stop before uvicorn starts

    monkeypatch.setattr("uvicorn.Config", fake_config)

    with pytest.raises(Built):
        await _serve.serve(Privyx(proxy={"mode": mode}, features={"audit": False}))

    assert captured["timeout_graceful_shutdown"] == _serve.SHUTDOWN_GRACE_SECONDS


async def test_a_signal_stop_lets_cut_requests_clean_up_first() -> None:
    """After SIGTERM, uvicorn cancels what outlived the grace period without
    waiting for it, then raises the signal again, which by default kills the
    process before the vault and the audit log close."""
    import asyncio
    import signal

    import httpx

    uvicorn = pytest.importorskip("uvicorn")
    from privyx.app._serve import serve_until

    started, cleaned = asyncio.Event(), asyncio.Event()

    async def app(scope: dict[str, object], receive: object, send: object) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})  # type: ignore[operator]
        started.set()
        try:
            await asyncio.sleep(60)  # a long stream
        finally:
            await asyncio.sleep(0.2)  # its ephemeral session's deletion
            cleaned.set()

    killed: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda sig, frame: killed.append(sig))
    server = uvicorn.Server(
        uvicorn.Config(
            app, port=0, log_level="warning", lifespan="off", timeout_graceful_shutdown=0.1
        )
    )
    try:
        serving = asyncio.create_task(serve_until(server, None))
        while not server.started:
            assert not serving.done()  # it failed to start
            await asyncio.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        async with httpx.AsyncClient() as client:
            async with client.stream("GET", f"http://127.0.0.1:{port}/"):
                await started.wait()
                server.handle_exit(signal.SIGTERM, None)  # what the signal does
                await serving
    except httpx.HTTPError:
        pass  # the cut stream
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert cleaned.is_set()  # before serve_until returned
    assert not killed


@pytest.mark.parametrize(
    ("argv", "stdin"),
    [
        (["run", "--list"], None),
        (["run", "--dry-run", "claude"], None),
        (["mask", "--stdin"], "mail ana@example.com\n"),
        (["doctor"], None),
        (["config", "show"], None),
        (["hook", "pre-commit"], None),
    ],
)
def test_an_unused_profile_reference_is_never_resolved(
    runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
    stdin: str | None,
) -> None:
    import subprocess

    calls: list[str] = []
    monkeypatch.setattr(OnePasswordResolver, "resolve", staticmethod(lambda r, p: calls.append(r)))
    monkeypatch.setattr(KeychainResolver, "resolve", staticmethod(lambda r, p: calls.append(r)))
    monkeypatch.delenv("TEST_UNSET_PROFILE", raising=False)
    config = tmp_path / "config.yaml"
    config.write_text(
        "agents:\n  unused:\n    command: unused\n"
        "    env: {TOKEN: '${TEST_UNSET_PROFILE}', KEY: op://example/item/credential}\n"
        "    args: ['--key=${TEST_UNSET_PROFILE}']\n"
        "    privyx: {anchor: {secret: keychain://example/account}}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PRIVYX_CONFIG", str(config))
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(cli, argv, input=stdin)

    assert "TEST_UNSET_PROFILE is not set" not in result.output
    assert "default token format" not in result.output
    assert calls == []
    if argv[0] != "doctor":
        assert result.exit_code == 0, result.output


def test_the_selected_profile_reports_a_missing_reference(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TEST_UNSET_PROFILE", raising=False)
    config = tmp_path / "config.yaml"
    config.write_text(
        "agents:\n  claude:\n    env: {TOKEN: '${TEST_UNSET_PROFILE}'}\n", encoding="utf-8"
    )

    result = runner.invoke(cli, ["-c", str(config), "run", "--dry-run", "claude"])

    assert result.exit_code == 1
    assert "TEST_UNSET_PROFILE is not set" in result.output


def test_config_path_does_not_interpolate(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TEST_UNSET_PORT", raising=False)
    included = tmp_path / "port.yaml"
    included.write_text("server:\n  port: ${TEST_UNSET_PORT}\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("include: port.yaml\nlog:\n  file: ${TEST_UNSET_PORT}\n", encoding="utf-8")

    result = runner.invoke(cli, ["-c", str(config), "config", "path"])

    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [str(included), str(config)]


def test_run_budget_warning_is_metadata_only_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    from privyx.app._run import RunOutcome
    from privyx.cli.commands.run import _show_outcome

    _show_outcome(
        RunOutcome(
            code=0,
            requests=0,
            unproxied=None,
            unmasked=False,
            stopped=None,
            warnings=(("token", 75, 100),),
        ),
        False,
        command="agent",
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Warning: token budget nearly reached (75/100)" in captured.err
