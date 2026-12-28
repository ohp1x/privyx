"""JSONL file adapters preserve record delimiters and reject malformed input atomically."""

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx import Privyx
from privyx.cli.main import cli

_FORMATS = [
    pytest.param("input.jsonl", "auto", id="jsonl-auto"),
    pytest.param("input.ndjson", "auto", id="ndjson-auto"),
    pytest.param("input.json", "jsonl", id="explicit-jsonl"),
]


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(
        f"vault: {{type: sqlite, dsn: 'sqlite+aiosqlite:///{tmp_path / 'v.db'}'}}\n"
        "anchor: {secret: ''}\nfeatures: {audit: false, tracing: false}\n",
        encoding="utf-8",
    )
    return path


def _sessions(config: Path) -> dict:
    return {
        session.session_id: session.to_dict()
        for session in asyncio.run(Privyx(config).sessions.list())
    }


@pytest.mark.parametrize(("name", "fmt"), _FORMATS)
@pytest.mark.parametrize("command", ["mask", "unmask"])
@pytest.mark.parametrize("output", ["stdout", "new", "existing"])
@pytest.mark.parametrize(
    "raw", [b"{}\r{}", b'{"email":"bob@example.com"}\n{}\r{}'], ids=["first", "later"]
)
def test_file_rejects_lone_cr(
    config: Path, tmp_path: Path, name: str, fmt: str, command: str, output: str, raw: bytes
) -> None:
    runner = CliRunner()
    mapping = tmp_path / "map.json"
    flags = ["--map", str(mapping)]
    assert (
        runner.invoke(cli, ["-c", str(config), "mask", *flags, "alice@example.com"]).exit_code == 0
    )
    before_map = mapping.read_bytes()
    before_sessions = _sessions(config)

    source = tmp_path / name
    source.write_bytes(raw)
    destination = tmp_path / "output.jsonl"
    if output == "existing":
        destination.write_bytes(b"unchanged")
    if output != "stdout":
        flags += ["-o", str(destination)]
    result = runner.invoke(cli, ["-c", str(config), command, *flags, "-f", fmt, "-i", str(source)])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr.startswith("Error: ")
    assert mapping.read_bytes() == before_map
    assert _sessions(config) == before_sessions
    if output == "existing":
        assert destination.read_bytes() == b"unchanged"
    else:
        assert not destination.exists()


@pytest.mark.parametrize("session", ["anonymous", "new-id", "existing-id", "new-map"])
@pytest.mark.parametrize("output", ["stdout", "file"])
@pytest.mark.parametrize("bad", [b'{"broken"', b"{}\r{}"], ids=["json", "lone-cr"])
def test_mask_malformed_later_record_preserves_vault(
    config: Path, tmp_path: Path, session: str, output: str, bad: bytes
) -> None:
    runner = CliRunner()
    assert (
        runner.invoke(
            cli, ["-c", str(config), "mask", "--session", "keep", "alice@example.com"]
        ).exit_code
        == 0
    )
    before = _sessions(config)
    mapping = tmp_path / "new-map.json"
    flags = {
        "anonymous": [],
        "new-id": ["--session", "new"],
        "existing-id": ["--session", "keep"],
        "new-map": ["--map", str(mapping)],
    }[session]
    destination = tmp_path / "output.jsonl"
    if output == "file":
        flags += ["-o", str(destination)]
    source = tmp_path / "bad.jsonl"
    # A valid initial record must not be persisted before the next fails.
    source.write_bytes(b'{"email":"bob@example.com"}\n' + bad)
    result = runner.invoke(cli, ["-c", str(config), "mask", *flags, "-i", str(source)])
    assert result.exit_code == 1
    assert result.stderr.startswith("Error: ")
    assert result.stdout == ""
    assert _sessions(config) == before
    assert not mapping.exists()
    assert not destination.exists()


@pytest.mark.parametrize(("name", "fmt"), _FORMATS)
@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("escaped", [False, True], ids=["literal", "escaped"])
def test_file_round_trip(
    config: Path, tmp_path: Path, name: str, fmt: str, newline: str, escaped: bool
) -> None:
    records = [
        {"email": "alice@example.com", "note": "a\u0085b\u2028c\u2029d\r\n\t\v\f"},
        {"email": "bob@example.com", "note": "e\u2029f"},
    ]
    source = tmp_path / name
    source.write_bytes(
        newline.join(
            (json.dumps(records[0], ensure_ascii=escaped), " \t", json.dumps(records[1]))
        ).encode("utf-8")
        + newline.encode("utf-8")
    )
    runner = CliRunner()
    masked_file = tmp_path / "masked" / name
    masked_file.parent.mkdir()
    flags = ["--map", str(tmp_path / "map.json"), "-f", fmt]
    masked = runner.invoke(
        cli,
        ["-c", str(config), "mask", *flags, "-i", str(source), "-o", str(masked_file)],
    )
    assert masked.exit_code == 0, masked.stderr
    text = masked_file.read_text(encoding="utf-8")
    assert all(record["email"] not in text for record in records)
    assert [json.loads(line)["note"] for line in text.split("\n") if line.strip()] == [
        record["note"] for record in records
    ]
    restored = runner.invoke(cli, ["-c", str(config), "unmask", *flags, "-i", str(masked_file)])
    assert restored.exit_code == 0, restored.stderr
    assert [json.loads(line) for line in restored.stdout.split("\n") if line.strip()] == records


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_explicit_non_jsonl_keeps_universal_newlines(
    config: Path, tmp_path: Path, fmt: str
) -> None:
    runner = CliRunner()
    source = tmp_path / "input.ndjson"
    source.write_bytes(b"first\rsecond\r\nthird" if fmt == "text" else b'{\r"n": 1\r}')
    flags = ["--map", str(tmp_path / "map.json"), "-f", fmt, "-i", str(source)]
    for command in ("mask", "unmask"):
        result = runner.invoke(cli, ["-c", str(config), command, *flags])
        assert result.exit_code == 0, result.stderr
        if fmt == "text":
            assert result.stdout == "first\nsecond\nthird\n"
        else:
            assert json.loads(result.stdout) == {"n": 1}
