"""Tests for `privyx mask --stream` and `unmask --stream`, and the `privyx pipe` alias."""

from __future__ import annotations

import asyncio
import io
import json
import signal
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.cli.main import cli

EMAIL = "alice@example.com"


@pytest.fixture
def config(tmp_path: Path) -> Path:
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


@pytest.mark.parametrize("fmt", [None, "auto", "text"], ids=["default", "auto", "text"])
def test_masks_and_restores_lines_byte_for_byte(config: Path, fmt: str | None) -> None:
    runner = CliRunner()
    options = [] if fmt is None else ["--format", fmt]
    source = f"a {EMAIL}\r\nno value \xff\nb {EMAIL}".encode("latin-1")
    masked = runner.invoke(
        cli, ["-c", str(config), "mask", "--stream", "--session", "s1", *options], input=source
    )
    assert masked.exit_code == 0, masked.output
    assert masked.stderr == "session: s1\n"
    assert EMAIL not in masked.stdout
    # Line endings are kept; a byte that is not UTF-8 is replaced, not fatal.
    # stdout_bytes: click's Result.stdout turns CRLF into LF.
    token = "<PRIVYX_EMAIL_1>"
    assert masked.stdout_bytes.decode() == f"a {token}\r\nno value \ufffd\nb {token}"

    restored = runner.invoke(
        cli,
        ["-c", str(config), "unmask", "--stream", "--session", "s1", *options],
        input=masked.stdout_bytes,
    )
    assert restored.exit_code == 0, restored.output
    assert restored.stdout_bytes.decode() == f"a {EMAIL}\r\nno value \ufffd\nb {EMAIL}"


def _stored_sessions(config: Path) -> list[tuple[str, str, float]]:
    # Include the complete saved mapping and its timestamp, not just the session count.
    with closing(sqlite3.connect(config.parent / "privyx.db")) as db:
        return db.execute(
            "SELECT session_id, payload, updated_at FROM sessions ORDER BY session_id"
        ).fetchall()


@pytest.mark.parametrize("command", ["mask", "unmask"])
@pytest.mark.parametrize("fmt", ["json", "jsonl"])
@pytest.mark.parametrize("session", ["existing", "new"])
@pytest.mark.parametrize("malformed", [False, True])
def test_structured_stream_formats_are_usage_errors_without_changing_sessions(
    config: Path, command: str, fmt: str, session: str, malformed: bool
) -> None:
    runner = CliRunner()
    seed = runner.invoke(
        cli, ["-c", str(config), "mask", "--stream", "--session", "existing"], input=EMAIL + "\n"
    )
    assert seed.exit_code == 0, seed.output
    before = _stored_sessions(config)
    assert len(before) == 1

    if command == "mask":
        value = "bob@example.net"
        source = (
            f"not json {value}\n"
            if malformed
            else json.dumps({"email": value, "card": 4111111111111111}) + "\n"
        )
    else:
        token = seed.stdout.strip()
        source = f"not json {token}\n" if malformed else json.dumps({"email": token}) + "\n"
    result = runner.invoke(
        cli,
        ["-c", str(config), command, "--stream", "--format", fmt, "--session", session],
        input=source,
    )
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert f"--format {fmt}" in result.stderr and "plain text" in result.stderr
    assert _stored_sessions(config) == before


@pytest.mark.parametrize("command", ["mask", "unmask"])
def test_structured_stream_format_is_refused_before_session_setup(
    config: Path, command: str
) -> None:
    result = CliRunner().invoke(
        cli, ["-c", str(config), command, "--stream", "-f", "jsonl"], input="{}\n"
    )
    assert result.exit_code == 2, result.output
    assert result.stdout == "" and "--format jsonl" in result.stderr
    assert not (config.parent / "privyx.db").exists()


@pytest.mark.parametrize("command", ["mask", "unmask"])
def test_help_documents_stream_format_restriction(command: str) -> None:
    result = CliRunner().invoke(cli, [command, "--help"])
    assert result.exit_code == 0
    assert "--stream accepts auto or text only." in " ".join(result.stdout.split())


@pytest.mark.parametrize("fmt", ["json", "jsonl"])
def test_structured_formats_still_work_without_stream(config: Path, fmt: str) -> None:
    runner = CliRunner()
    args = ["--format", fmt, "--stdin", "--session", "s1"]
    records = [{"email": EMAIL, "count": 3}]
    if fmt == "jsonl":
        records.append({"email": "bob@example.net", "count": 4})
    source = "\n".join(json.dumps(row) for row in records) + "\n"

    def parse(text: str) -> list[dict[str, object]]:
        return (
            [json.loads(line) for line in text.splitlines()]
            if fmt == "jsonl"
            else [json.loads(text)]
        )

    masked = runner.invoke(cli, ["-c", str(config), "mask", *args], input=source)
    assert masked.exit_code == 0, masked.output
    assert parse(masked.stdout) == [
        {"email": f"<PRIVYX_EMAIL_{i}>", "count": row["count"]} for i, row in enumerate(records, 1)
    ]
    restored = runner.invoke(cli, ["-c", str(config), "unmask", *args], input=masked.stdout)
    assert restored.exit_code == 0, restored.output
    assert parse(restored.stdout) == records
    for command in ("mask", "unmask"):
        invalid = runner.invoke(cli, ["-c", str(config), command, *args], input="not json\n")
        assert invalid.exit_code == 1 and "Error:" in invalid.stderr


def test_restore_needs_a_session(config: Path) -> None:
    result = CliRunner().invoke(cli, ["-c", str(config), "unmask", "--stream"], input="x\n")
    assert result.exit_code == 1
    assert "unmask --stream needs --session" in result.stderr


def test_restore_of_an_unknown_session_fails(config: Path) -> None:
    result = CliRunner().invoke(
        cli, ["-c", str(config), "unmask", "--stream", "--session", "nope"], input="x\n"
    )
    assert result.exit_code == 1
    assert "session not found: nope" in result.stderr


def _cli(*args: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", "from privyx.cli.main import cli; cli()", *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


@pytest.mark.parametrize("operator", ["pseudonym", "fpe"])
def test_restore_follows_a_masking_pipe_on_a_new_session(config: Path, operator: str) -> None:
    """`mask --stream | ... | unmask --stream` on a session neither has seen yet.

    Both start together, so restore must not look the session up before its
    first line, and must see what masking adds after it started, also when
    the substitute is a literal value rather than a token.
    """
    with config.open("a", encoding="utf-8") as fh:
        fh.write(f"operator:\n  type: {operator}\n")
    runner = CliRunner()
    proc = _cli("-c", str(config), "unmask", "--stream", "--session", "new")
    assert proc.stdin is not None and proc.stdout is not None
    try:
        time.sleep(1.5)  # past start-up, where it used to look the session up
        assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
        for value in (EMAIL, "bob@example.com"):
            masked = runner.invoke(
                cli, ["-c", str(config), "mask", "--stream", "--session", "new"], input=f"{value}\n"
            )
            assert masked.exit_code == 0, masked.output
            assert value not in masked.stdout
            proc.stdin.write(masked.stdout_bytes)
            proc.stdin.flush()
            assert proc.stdout.readline() == f"{value}\n".encode()
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    finally:
        proc.kill()


def test_masking_keeps_what_another_writer_added(config: Path) -> None:
    """A long-running pipe must not mask from, and save, a stale copy of its session."""
    runner = CliRunner()
    proc = _cli("-c", str(config), "mask", "--stream", "--session", "s1")
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(f"{EMAIL}\n".encode())
        proc.stdin.flush()
        assert proc.stdout.readline() == b"<PRIVYX_EMAIL_1>\n"
        other = runner.invoke(
            cli,
            ["-c", str(config), "mask", "--stream", "--session", "s1"],
            input="bob@example.com\n",
        )
        assert other.stdout == "<PRIVYX_EMAIL_2>\n"
        proc.stdin.write(b"carol@example.com\n")
        proc.stdin.flush()
        assert proc.stdout.readline() == b"<PRIVYX_EMAIL_3>\n"
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    finally:
        proc.kill()
    restored = runner.invoke(
        cli,
        ["-c", str(config), "unmask", "--stream", "--session", "s1"],
        input="<PRIVYX_EMAIL_1> <PRIVYX_EMAIL_2> <PRIVYX_EMAIL_3>\n",
    )
    assert restored.stdout == f"{EMAIL} bob@example.com carol@example.com\n"


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize("expired", [False, True])
def test_pipe_stops_when_the_session_vanishes(config: Path, restore: bool, expired: bool) -> None:
    """A pruned or expired session is not restored from what was read before."""
    from privyx import load_config
    from privyx.app._build import build_engine

    async def delete() -> None:
        engine, close = await build_engine(load_config(config))
        try:
            assert await engine.delete_session("s1", reason="test")
        finally:
            await close()

    if expired:
        config.write_text(
            config.read_text().replace("  type: sqlite", "  type: sqlite\n  ttl: 3600")
        )

    runner = CliRunner()
    runner.invoke(
        cli, ["-c", str(config), "mask", "--stream", "--session", "s1"], input=f"{EMAIL}\n"
    )
    proc = _cli("-c", str(config), "unmask" if restore else "mask", "--stream", "--session", "s1")
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        proc.stdin.write(b"<PRIVYX_EMAIL_1>\n" if restore else f"{EMAIL}\n".encode())
        proc.stdin.flush()
        assert proc.stdout.readline() == (
            f"{EMAIL}\n".encode() if restore else b"<PRIVYX_EMAIL_1>\n"
        )
        if expired:
            import sqlite3

            with sqlite3.connect(config.parent / "privyx.db") as db:
                db.execute("UPDATE sessions SET updated_at = 0 WHERE session_id = ?", ("s1",))
        else:
            asyncio.run(delete())
        proc.stdin.write(b"<PRIVYX_EMAIL_1>\n" if restore else b"ana@example.com\n")
        proc.stdin.flush()
        assert proc.wait(timeout=10) == 1
        assert proc.stdout.read() == b""
        assert b"session not found: s1" in proc.stderr.read()
    finally:
        proc.kill()


def test_a_read_error_ends_the_command(
    config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Failing(io.BytesIO):
        def readline(self, size: int | None = -1) -> bytes:
            if self.tell():
                raise OSError("input/output error")
            return super().readline(size)

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(Failing(f"{EMAIL}\nmore\n".encode())))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["-c", str(config), "mask", "--stream"], standalone_mode=False)
    assert exit_.value.code == 1
    out, err = capsys.readouterr()
    assert out == "<PRIVYX_EMAIL_1>\n"
    assert "Error: input/output error" in err


def test_ctrl_c_stops_a_pipe_whose_reader_stopped_reading(tmp_path: Path) -> None:
    """Blocked writing to a full stdout pipe, Ctrl-C still ends it."""
    config = tmp_path / "memory.yaml"
    config.write_text("server:\n  port: 8000\n", encoding="utf-8")
    proc = _cli("-c", str(config), "mask", "--stream")
    assert proc.stdin is not None
    try:
        # 80 KB through a 64 KB stdout pipe nobody reads; what is left of the
        # input fits in the stdin pipe, so this write returns.
        proc.stdin.write((b"x" * 99 + b"\n") * 800)
        proc.stdin.flush()
        time.sleep(1.5)  # until it blocks on the full pipe
        assert proc.poll() is None
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=10) == 130
    finally:
        proc.kill()


def test_each_line_is_written_before_the_next_is_read(config: Path) -> None:
    """Run as for real: a line comes out while stdin is still open, and Ctrl-C ends it."""
    proc = _cli("-c", str(config), "mask", "--stream")
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(f"mail {EMAIL}\n".encode())
        proc.stdin.flush()
        assert proc.stdout.readline() == b"mail <PRIVYX_EMAIL_1>\n"
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=10) == 130
    finally:
        proc.kill()


def test_concurrent_pipe_processes_keep_distinct_mappings(config: Path) -> None:
    initialized = CliRunner().invoke(
        cli, ["-c", str(config), "mask", "--stream", "--session", "shared"], input=""
    )
    assert initialized.exit_code == 0, initialized.output
    # Slow masking after the session read to expose overlapping updates reliably.
    script = """
import asyncio
from privyx.engine import PrivacyEngine
from privyx.cli.main import cli
original = PrivacyEngine.transform
async def slow(self, *args, **kwargs):
    await asyncio.sleep(0.2)
    return await original(self, *args, **kwargs)
PrivacyEngine.transform = slow
cli()
"""
    processes = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                "-c",
                str(config),
                "mask",
                "--stream",
                "--session",
                "shared",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(2)
    ]
    values = ["ana@example.com", "bob@example.com"]
    outputs = []
    try:
        for proc in processes:
            assert proc.stderr is not None
            assert proc.stderr.readline() == b"session: shared\n"
        for proc, value in zip(processes, values, strict=True):
            assert proc.stdin is not None
            proc.stdin.write(f"{value}\n".encode())
            proc.stdin.flush()
        for proc in processes:
            stdout, stderr = proc.communicate(timeout=10)
            assert proc.returncode == 0, stderr
            outputs.append(stdout)
        assert len(set(outputs)) == 2
        for output, value in zip(outputs, values, strict=True):
            restored = CliRunner().invoke(
                cli,
                ["-c", str(config), "unmask", "--stream", "--session", "shared"],
                input=output,
            )
            assert restored.exit_code == 0, restored.output
            assert restored.stdout == f"{value}\n"
    finally:
        for proc in processes:
            proc.kill()
            proc.wait(timeout=10)


def test_stream_reads_stdin_only(config: Path) -> None:
    result = CliRunner().invoke(cli, ["-c", str(config), "mask", "--stream", "text"])

    assert result.exit_code == 2
    assert "leave out TEXT" in result.stderr
