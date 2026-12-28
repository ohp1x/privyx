"""JSON Lines use LF boundaries, not Unicode line breaks inside JSON strings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx import Privyx
from privyx.app._services._masking import apply
from privyx.cli.main import cli

EMAILS = ("alice@example.com", "bob@example.com")
SEPARATORS = ("\u0085", "\u2028", "\u2029")


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(
        "vault: {type: memory}\nanchor: {secret: ''}\nfeatures: {audit: false, tracing: false}\n",
        encoding="utf-8",
    )
    return path


def _input(separator: str, escaped: bool, eol: str, terminal: bool) -> tuple[str, list[dict]]:
    records = [
        {"note": f"first{separator}second", "email": EMAILS[0]},
        {"note": f"third{separator}fourth", "email": EMAILS[1]},
    ]
    lines = [
        "",
        " \t",
        json.dumps(records[0], ensure_ascii=escaped),
        "",
        "\t ",
        json.dumps(records[1], ensure_ascii=escaped),
    ]
    return eol.join(lines) + (eol if terminal else ""), records


def _records(text: str, *, stdout: bool) -> list[dict]:
    assert text.endswith("\n") == stdout
    lines = text.removesuffix("\n").split("\n")
    assert len(lines) == 6
    assert lines[:2] == ["", " \t"]
    assert lines[3:5] == ["", "\t "]
    return [json.loads(lines[2]), json.loads(lines[5])]


@pytest.mark.parametrize("separator", SEPARATORS, ids=["nel", "ls", "ps"])
@pytest.mark.parametrize("escaped", [False, True], ids=["literal", "escaped"])
@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("terminal", [False, True], ids=["no-final-lf", "final-lf"])
async def test_python_round_trip(
    config: Path, separator: str, escaped: bool, eol: str, terminal: bool
) -> None:
    source, records = _input(separator, escaped, eol, terminal)
    app = Privyx(config)
    masked = await app.masking.mask(source, fmt="jsonl")
    found = _records(masked.text, stdout=False)
    assert separator in masked.text
    assert [row["note"] for row in found] == [row["note"] for row in records]
    assert all(row["email"].startswith("<PRIVYX_EMAIL_") for row in found)
    assert all(email not in masked.text for email in EMAILS)
    assert (
        _records(
            await app.masking.unmask(masked.text, fmt="jsonl", session=masked.session), stdout=False
        )
        == records
    )


@pytest.mark.parametrize("separator", SEPARATORS, ids=["nel", "ls", "ps"])
@pytest.mark.parametrize("escaped", [False, True], ids=["literal", "escaped"])
@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("terminal", [False, True], ids=["no-final-lf", "final-lf"])
def test_cli_round_trip(
    config: Path, tmp_path: Path, separator: str, escaped: bool, eol: str, terminal: bool
) -> None:
    source, records = _input(separator, escaped, eol, terminal)
    runner = CliRunner()
    mapping = tmp_path / "map.json"
    flags = ["-f", "jsonl", "--map", str(mapping), "--stdin"]
    masked = runner.invoke(cli, ["-c", str(config), "mask", *flags], input=source)
    assert masked.exit_code == 0, masked.stderr
    found = _records(masked.stdout, stdout=True)
    assert separator in masked.stdout
    assert [row["note"] for row in found] == [row["note"] for row in records]
    assert all(row["email"].startswith("<PRIVYX_EMAIL_") for row in found)
    assert all(email not in masked.stdout for email in EMAILS)
    restored = runner.invoke(cli, ["-c", str(config), "unmask", *flags], input=masked.stdout)
    assert restored.exit_code == 0, restored.stderr
    assert _records(restored.stdout, stdout=True) == records


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("", ""),
        ("\n", ""),
        ("\n\n", "\n"),
        (" \t\r\n", " \t"),
        ("\r\n \t\r\n\r\n", "\n \t\n"),
        (" \t", " \t"),
        ("{}\n", "{}"),
        ("{}\r\n\r\n", "{}\n"),
    ],
)
async def test_walker_preserves_blank_and_terminal_line_behavior(
    source: str, expected: str
) -> None:
    async def unchanged(leaf: str) -> str:
        return leaf

    assert await apply(source, "jsonl", (), unchanged) == expected


@pytest.mark.parametrize("separator", [*SEPARATORS, "\v", "\f", "\x1c", "\u00a0", "\u2003"])
@pytest.mark.parametrize("blank_record", [False, True], ids=["between-objects", "invalid-blank"])
async def test_python_rejects_invalid_records(
    config: Path, separator: str, blank_record: bool
) -> None:
    app = Privyx(config)
    valid = await app.masking.mask("{}", fmt="jsonl")
    boundary = f"\n{separator}\n" if blank_record else separator
    source = "{}" + boundary + "{}\n"
    with pytest.raises(json.JSONDecodeError):
        await app.masking.mask(source, fmt="jsonl")
    with pytest.raises(json.JSONDecodeError):
        await app.masking.unmask(source, fmt="jsonl", session=valid.session)


@pytest.mark.parametrize("separator", [*SEPARATORS, "\v", "\u00a0"])
@pytest.mark.parametrize("blank_record", [False, True], ids=["between-objects", "invalid-blank"])
def test_cli_rejects_invalid_records(
    config: Path, tmp_path: Path, separator: str, blank_record: bool
) -> None:
    runner = CliRunner()
    mapping = tmp_path / "map.json"
    flags = ["-f", "jsonl", "--map", str(mapping), "--stdin"]
    assert runner.invoke(cli, ["-c", str(config), "mask", *flags], input="{}").exit_code == 0
    before = mapping.read_bytes()
    boundary = f"\n{separator}\n" if blank_record else separator
    source = "{}" + boundary + "{}\n"
    for command in ("mask", "unmask"):
        result = runner.invoke(cli, ["-c", str(config), command, *flags], input=source)
        assert result.exit_code == 1
        assert result.stdout == ""
        assert result.stderr.startswith("Error: ")
        assert mapping.read_bytes() == before


async def test_python_rejects_bare_cr_between_objects(config: Path) -> None:
    with pytest.raises(json.JSONDecodeError):
        await Privyx(config).masking.mask("{}\r{}", fmt="jsonl")


async def test_escaped_ascii_controls_round_trip(config: Path) -> None:
    controls = "\n\r\t\v\f\x1c\x1d\x1e"
    payload = {"note": controls, "email": EMAILS[0]}
    app = Privyx(config)
    masked = await app.masking.mask(json.dumps(payload), fmt="jsonl")
    assert EMAILS[0] not in masked.text
    assert json.loads(masked.text)["note"] == controls
    restored = await app.masking.unmask(masked.text, fmt="jsonl", session=masked.session)
    assert json.loads(restored) == payload


def test_cli_escaped_ascii_controls_round_trip(config: Path, tmp_path: Path) -> None:
    controls = "\n\r\t\v\f\x1c\x1d\x1e"
    payload = {"note": controls, "email": EMAILS[0]}
    runner = CliRunner()
    flags = ["-f", "jsonl", "--map", str(tmp_path / "map.json"), "--stdin"]
    masked = runner.invoke(cli, ["-c", str(config), "mask", *flags], input=json.dumps(payload))
    assert masked.exit_code == 0, masked.stderr
    assert EMAILS[0] not in masked.stdout
    assert json.loads(masked.stdout)["note"] == controls
    restored = runner.invoke(cli, ["-c", str(config), "unmask", *flags], input=masked.stdout)
    assert restored.exit_code == 0, restored.stderr
    assert json.loads(restored.stdout) == payload


async def test_mask_malformed_later_record_preserves_provided_session(config: Path) -> None:
    app = Privyx(config)
    masked = await app.masking.mask(EMAILS[0])
    before = masked.session.to_dict()
    source = json.dumps({"email": EMAILS[1]}) + '\n{"broken"'
    with pytest.raises(json.JSONDecodeError):
        await app.masking.mask(source, fmt="jsonl", session=masked.session)
    assert masked.session.to_dict() == before


async def test_scalar_jsonl_records_are_not_blank_lines(config: Path) -> None:
    app = Privyx(config)
    source = 'null\r\n \t\r\nfalse\r\n0\r\n""\r\n'
    masked = await app.masking.mask(source, fmt="jsonl")
    assert masked.text == 'null\n \t\nfalse\n0\n""'
    assert await app.masking.unmask(masked.text, fmt="jsonl", session=masked.session) == masked.text
