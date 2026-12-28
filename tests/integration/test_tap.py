"""``audit.tap``: each masked exchange before and after masking, owner-only."""

from __future__ import annotations

import errno
import json
import os
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from privyx.cli.main import cli
from privyx.core import Exchange
from privyx.detectors import RegexDetector
from privyx.engine import PrivacyEngine
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.proxy import Pipeline
from privyx.proxy._tap import Tap, tap_file
from privyx.testing import audit_to
from privyx.vaults import MemoryVault

EMAIL = "alice@example.com"


def _upstream(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    text = f"Sent to {body['messages'][-1]['content'].split()[-1]}."
    if body.get("stream"):
        events = [{"choices": [{"delta": {"content": part}}]} for part in (text[:12], text[12:])]
        sse = "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=sse)
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


def _proxy(tap: Tap | None) -> Pipeline:
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(_upstream))
    return Pipeline(engine, origin="https://up.test", client=client, tap=tap)


async def _exchange(proxy: Pipeline, *, stream: bool = False) -> str:
    body = {"stream": stream, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"x-privyx-session": "ses_tap"},
            body=json.dumps(body).encode(),
        )
    )
    if result.stream is not None:
        return "".join([chunk async for chunk in result.stream])
    return result.body.decode()


@pytest.mark.parametrize("stream", [False, True])
async def test_tap_records_both_sides_of_an_exchange(tmp_path: Path, stream: bool) -> None:
    proxy = _proxy(Tap(tmp_path / "tap"))

    reply = await _exchange(proxy, stream=stream)

    assert EMAIL in reply
    path = tmp_path / "tap" / "ses_tap.jsonl"
    request, response = (json.loads(line) for line in path.read_text().splitlines())
    assert request["stage"] == "request" and request["path"] == "/v1/chat/completions"
    assert request["schema"] == "openai"  # the route's format, by name
    assert EMAIL in json.dumps(request["before"])
    assert EMAIL not in json.dumps(request["after"])
    assert response["stage"] == "response" and response["stream"] is stream
    assert response["request_id"] == request["request_id"]
    assert EMAIL not in json.dumps(response["upstream"])
    assert EMAIL in json.dumps(response["restored"])
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_no_tap_writes_nothing(tmp_path: Path) -> None:
    import asyncio

    asyncio.run(_exchange(_proxy(None)))
    assert list(tmp_path.iterdir()) == []


def test_a_client_session_id_never_becomes_a_path(tmp_path: Path) -> None:
    path = tap_file(tmp_path, "../../etc/passwd")
    assert path.parent == tmp_path
    assert path.name.startswith("_") and ".." not in path.name
    # No session can name the file another one is hashed to.
    hashed = tap_file(tmp_path, "session/one")
    assert tap_file(tmp_path, hashed.stem) != hashed


def test_export_and_watch_keep_only_the_session_asked_for(tmp_path: Path) -> None:
    """Two sessions in one file, as on a case-insensitive file system."""
    tap = Tap(tmp_path / "tap")
    tap.record("ses_a", "req_1", "request", path="/v1/x", before={"m": "mine"}, after={"m": "A"})
    shared = tap_file(tap.directory, "ses_a")
    with shared.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"session_id": "ses_A", "stage": "request", "after": "other"}) + "\n")
    config = tmp_path / "c.yaml"
    config.write_text(
        f"proxy:\n  tap: true\n  tap_dir: {tap.directory}\n"
        f"features:\n  audit:\n    path: {tmp_path / 'none.log'}\n",
        encoding="utf-8",
    )
    out = tmp_path / "a.zip"
    runner = CliRunner()

    runner.invoke(
        cli, ["-c", str(config), "session", "export", "ses_a", "--forensic", "-o", str(out)]
    )
    watched = runner.invoke(cli, ["-c", str(config), "audit", "watch", "ses_a", "--no-follow"])

    with zipfile.ZipFile(out) as archive:
        transcript = archive.read("transcript.jsonl").decode()
    assert "ses_a" in transcript and "ses_A" not in transcript
    assert "ses_a" in watched.output and "ses_A" not in watched.output


async def test_audit_watch_shows_what_masking_changed(tmp_path: Path) -> None:
    await _exchange(_proxy(Tap(tmp_path / "tap")), stream=True)
    config = tmp_path / "c.yaml"
    config.write_text(f"proxy:\n  tap: true\n  tap_dir: {tmp_path / 'tap'}\n", encoding="utf-8")

    result = CliRunner().invoke(cli, ["-c", str(config), "audit", "watch", "--no-follow"])

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert any("request" in line and "/v1/chat/completions" in line for line in lines)
    assert f"  mail [-{EMAIL}-]{{+<PRIVYX_EMAIL_1>+}}" in lines
    assert any("response" in line and "status 200 stream" in line for line in lines)
    assert f"  Sent to [-<PRIVYX_EMAIL_1>-]{{+{EMAIL}+}}." in lines

    one = CliRunner().invoke(cli, ["-c", str(config), "audit", "watch", "--no-follow", "ses_x"])
    assert one.output == ""


def _watch_row(index: int, *, session_id: str = "ses_demo", ts: int | None = None) -> bytes:
    return (
        json.dumps(
            {
                "session_id": session_id,
                "request_id": f"req_{index:04d}",
                "stage": "request",
                "ts": index if ts is None else ts,
                "path": "/v1/example",
                "before": "example",
                "after": "example",
            }
        )
        + "\n"
    ).encode("utf-8")


def _watch_paths(tmp_path: Path) -> tuple[Path, Path]:
    tap = tmp_path / "tap"
    tap.mkdir()
    config = tmp_path / "watch.yaml"
    config.write_text(
        f"proxy:\n  tap: true\n  tap_dir: {tap}\n"
        "anchor: {secret: ''}\nfeatures: {audit: false, tracing: false}\n",
        encoding="utf-8",
    )
    return config, tap_file(tap, "ses_demo")


def _watch_ids(text: str) -> list[str]:
    return [word for word in text.split() if word.startswith("req_")]


@pytest.mark.parametrize("larger", [False, True], ids=["equal-size", "larger"])
def test_audit_watch_follows_replaced_tap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, larger: bool
) -> None:
    from privyx.cli.commands import audit as commands

    config, path = _watch_paths(tmp_path)
    path.write_bytes(_watch_row(1))
    replacement = tmp_path / "replacement"
    # Deliberately write a larger replacement out of timestamp order.
    replacement.write_bytes(_watch_row(3) + _watch_row(2) if larger else _watch_row(2))
    old = path.stat()
    new = replacement.stat()
    assert (old.st_dev, old.st_ino) != (new.st_dev, new.st_ino)
    assert new.st_size > old.st_size if larger else new.st_size == old.st_size

    def replace() -> None:
        replacement.replace(path)

    def append() -> None:
        with path.open("ab") as fh:
            fh.write(_watch_row(4))

    actions = iter([replace, lambda: None, append, lambda: None])

    def poll(_interval: float) -> None:
        try:
            action = next(actions)
        except StopIteration:
            raise KeyboardInterrupt from None
        action()

    runner = CliRunner()
    with monkeypatch.context() as patch:
        patch.setattr(commands.time, "sleep", poll)
        result = runner.invoke(cli, ["-c", str(config), "audit", "watch", "ses_demo"])
    assert result.exit_code == 0, result.output
    expected = ["req_0002", "req_0003"] if larger else ["req_0002"]
    assert _watch_ids(result.stdout) == ["req_0001", *expected, "req_0004"]
    fresh = runner.invoke(cli, ["-c", str(config), "audit", "watch", "ses_demo", "--no-follow"])
    assert fresh.exit_code == 0, fresh.output
    assert _watch_ids(fresh.stdout) == [*expected, "req_0004"]


def test_audit_watch_append_truncation_partial_and_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.cli.commands import audit as commands

    config, path = _watch_paths(tmp_path)
    # Initial limit applies after sorting and filtering records in a shared file.
    path.write_bytes(_watch_row(2) + _watch_row(1) + _watch_row(9, session_id="ses_DEMO"))
    initial_inode = (path.stat().st_dev, path.stat().st_ino)
    partial = _watch_row(4)
    split = len(partial) // 2

    def append(data: bytes) -> None:
        with path.open("ab") as fh:
            fh.write(data)

    def truncate() -> None:
        path.write_bytes(_watch_row(5))
        st = path.stat()
        assert (st.st_dev, st.st_ino) == initial_inode

    actions = iter(
        [
            lambda: append(_watch_row(3)),
            lambda: None,
            lambda: append(partial[:split]),
            lambda: None,
            lambda: append(partial[split:]),
            truncate,
            lambda: append(_watch_row(6)),
            lambda: None,
        ]
    )

    def poll(_interval: float) -> None:
        try:
            action = next(actions)
        except StopIteration:
            raise KeyboardInterrupt from None
        action()

    with monkeypatch.context() as patch:
        patch.setattr(commands.time, "sleep", poll)
        result = CliRunner().invoke(
            cli, ["-c", str(config), "audit", "watch", "ses_demo", "-n", "1"]
        )
    assert result.exit_code == 0, result.output
    assert _watch_ids(result.stdout) == ["req_0002", "req_0003", "req_0004", "req_0005", "req_0006"]


@pytest.mark.skipif(os.name != "posix", reason="replacing an open file requires POSIX semantics")
def test_audit_watch_inspects_open_file_not_replaced_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.cli.commands.audit import _read_new

    _, path = _watch_paths(tmp_path)
    path.write_bytes(_watch_row(1) + _watch_row(2))
    offsets = {}
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0001", "req_0002"]
    with path.open("ab") as fh:
        fh.write(_watch_row(3))
    replacement = tmp_path / "replacement"
    replacement.write_bytes(_watch_row(4))
    real_open = Path.open

    def open_and_replace(self, *args, **kwargs):
        fh = real_open(self, *args, **kwargs)
        if self == path:
            replacement.replace(path)
        return fh

    # The old file remains readable through the descriptor even though its path now
    # points to a shorter replacement. Its prior records must not be replayed.
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", open_and_replace)
        assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0003"]
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0004"]
    assert _read_new([path], offsets) == []


def test_audit_watch_waits_for_final_newline_in_replaced_file(tmp_path: Path) -> None:
    from privyx.cli.commands.audit import _read_new

    _, path = _watch_paths(tmp_path)
    path.write_bytes(_watch_row(1))
    offsets = {}
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0001"]
    replacement = tmp_path / "replacement"
    replacement.write_bytes(_watch_row(2) + _watch_row(3).removesuffix(b"\n"))
    replacement.replace(path)
    # The second record is valid JSON already, but is still an unfinished line.
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0002"]
    assert _read_new([path], offsets) == []
    with path.open("ab") as fh:
        fh.write(b"\n")
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0003"]
    assert _read_new([path], offsets) == []


def test_audit_watch_keeps_offset_when_read_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager
    from types import SimpleNamespace

    from privyx.cli.commands.audit import _read_new

    _, path = _watch_paths(tmp_path)
    path.write_bytes(_watch_row(1) + _watch_row(2))
    offsets = {}
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0001", "req_0002"]
    before = offsets.copy()
    path.write_bytes(_watch_row(3))  # shrink the existing file
    real_open = Path.open

    def fail_read():
        raise OSError("simulated tap read error")

    @contextmanager
    def failed_open(self, *args, **kwargs):
        with real_open(self, *args, **kwargs) as fh:
            yield SimpleNamespace(fileno=fh.fileno, seek=fh.seek, read=fail_read)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", failed_open)
        assert _read_new([path], offsets) == []
    assert offsets == before
    assert [r["request_id"] for r in _read_new([path], offsets)] == ["req_0003"]
    assert _read_new([path], offsets) == []


@pytest.mark.parametrize("reverse", [False, True], ids=["invalid-first", "invalid-last"])
@pytest.mark.parametrize(
    "malformed",
    [
        {"entity_counts": {}, "detector_counts": {"llm_calls": "bad"}},
        {"entity_counts": {"EMAIL": 99}, "detector_counts": []},
        {"entity_counts": {"EMAIL": "bad"}, "detector_counts": {"llm_calls": 1}},
    ],
    ids=["detector-value", "detector-shape", "entity-value"],
)
def test_forensic_export_keeps_events_with_invalid_counts(
    tmp_path: Path, reverse: bool, malformed: dict[str, object]
) -> None:
    rows = [
        {"event": "session.transform", "session_id": "ses_a", "ts": 1, **malformed},
        {
            "event": "session.transform",
            "session_id": "ses_a",
            "ts": 2,
            "entity_counts": {"EMAIL": 2},
        },
    ]
    if reverse:
        rows.reverse()
    audit = tmp_path / "audit.log"
    original = "".join(json.dumps(row) + "\n" for row in rows)
    audit.write_text(original, encoding="utf-8")
    config = tmp_path / "c.yaml"
    config.write_text(
        f"features:\n  audit:\n    path: {audit}\nproxy:\n  tap_dir: {tmp_path / 'tap'}\n",
        encoding="utf-8",
    )
    out = tmp_path / "case.zip"
    result = CliRunner().invoke(
        cli, ["-c", str(config), "session", "export", "ses_a", "--forensic", "-o", str(out)]
    )

    assert result.exit_code == 0, result.output
    assert "2 event(s)" in result.output
    with zipfile.ZipFile(out) as archive:
        summary = json.loads(archive.read("summary.json"))
        events = [json.loads(line) for line in archive.read("events.jsonl").splitlines()]
        assert archive.read("transcript.jsonl") == b""
    assert events == rows
    assert audit.read_text(encoding="utf-8") == original
    assert summary["entities_masked"] == {"EMAIL": 2}
    assert summary["events"] == {"session.transform": 1}
    assert (summary["first_ts"], summary["last_ts"]) == (1, 2)


def test_forensic_export_keeps_only_the_masked_side(tmp_path: Path) -> None:
    import asyncio
    import io

    log = io.StringIO()
    proxy = _proxy(Tap(tmp_path / "tap"))
    proxy._audit = audit_to(log)  # noqa: SLF001

    async def exchanges() -> None:
        await _exchange(proxy)
        await _exchange(proxy, stream=True)

    asyncio.run(exchanges())
    (tmp_path / "audit.log").write_text(log.getvalue(), encoding="utf-8")
    config = tmp_path / "c.yaml"
    config.write_text(
        f"proxy:\n  tap_dir: {tmp_path / 'tap'}\n"
        f"features:\n  audit:\n    path: {tmp_path / 'audit.log'}\n",
        encoding="utf-8",
    )
    out = tmp_path / "case.zip"
    runner = CliRunner()

    result = runner.invoke(
        cli, ["-c", str(config), "session", "export", "ses_tap", "--forensic", "-o", str(out)]
    )

    assert result.exit_code == 0, result.output
    with zipfile.ZipFile(out) as archive:
        assert sorted(archive.namelist()) == ["events.jsonl", "summary.json", "transcript.jsonl"]
        everything = b"".join(archive.read(name) for name in archive.namelist())
        summary = json.loads(archive.read("summary.json"))
        transcript = archive.read("transcript.jsonl").decode().splitlines()
    assert EMAIL.encode() not in everything
    assert b"<PRIVYX_EMAIL_1>" in everything
    assert summary["events"]["proxy.response"] == 2
    assert summary["transcript_records"] == {"request": 2, "response": 2}
    assert {"before", "restored"}.isdisjoint(json.loads(transcript[0]))
    if os.name == "posix":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600

    again = runner.invoke(
        cli, ["-c", str(config), "session", "export", "ses_tap", "--forensic", "-o", str(out)]
    )
    assert again.exit_code == 1 and "cannot write" in again.output
    missing = runner.invoke(cli, ["-c", str(config), "session", "export", "ses_none", "--forensic"])
    assert missing.exit_code == 1 and "Nothing recorded" in missing.output
    no_flag = runner.invoke(cli, ["-c", str(config), "session", "export", "ses_tap"])
    assert no_flag.exit_code == 2


@pytest.fixture
def forensic_case(tmp_path: Path) -> tuple[list[str], Path, dict[Path, bytes]]:
    """A fixed, synthetic audit and tap, separate from the destination directory."""
    audit = tmp_path / "audit.log"
    taps = tmp_path / "tap"
    taps.mkdir()
    tap = tap_file(taps, "ses_demo")
    rows = [
        {
            "event": "session.transform",
            "session_id": "ses_demo",
            "ts": 1,
            "entity_counts": {"EMAIL": 2},
        },
        {
            "event": "proxy.response",
            "session_id": "ses_demo",
            "ts": 2,
            "usage": {"input": 3, "output": 4},
        },
        {"event": "proxy.response", "session_id": "ses_other", "ts": 9},
    ]
    transcript = [
        {
            "session_id": "ses_demo",
            "stage": "request",
            "ts": 1,
            "before": {"text": EMAIL},
            "after": {"text": "<PRIVYX_EMAIL_1>"},
        },
        {
            "session_id": "ses_demo",
            "stage": "response",
            "ts": 2,
            "upstream": {"text": "<PRIVYX_EMAIL_1>"},
            "restored": {"text": EMAIL},
        },
        {"session_id": "ses_other", "stage": "request", "ts": 9, "after": "other"},
    ]
    evidence = {
        audit: "".join(json.dumps(row) + "\n" for row in rows).encode(),
        tap: "".join(json.dumps(row) + "\n" for row in transcript).encode(),
    }
    for path, content in evidence.items():
        path.write_bytes(content)
    config = tmp_path / "c.yaml"
    config.write_text(
        f"features:\n  audit:\n    path: {audit}\n  tracing: false\n"
        f"anchor: {{secret: ''}}\nproxy:\n  tap_dir: {taps}\n",
        encoding="utf-8",
    )
    destination = tmp_path / "exports"
    destination.mkdir()
    out = destination / "case.zip"
    args = ["-c", str(config), "session", "export", "ses_demo", "--forensic", "-o", str(out)]
    return args, out, evidence


def _assert_complete_forensic_zip(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
        assert set(archive.namelist()) == {"summary.json", "events.jsonl", "transcript.jsonl"}
        summary = json.loads(archive.read("summary.json"))
        events = [json.loads(line) for line in archive.read("events.jsonl").splitlines()]
        transcript = [json.loads(line) for line in archive.read("transcript.jsonl").splitlines()]
    assert [event["event"] for event in events] == ["session.transform", "proxy.response"]
    assert all(row["session_id"] == "ses_demo" for row in events + transcript)
    assert summary["entities_masked"] == {"EMAIL": 2}
    assert summary["tokens"] == {"input": 3, "output": 4}
    assert (summary["first_ts"], summary["last_ts"]) == (1, 2)
    assert [row["stage"] for row in transcript] == ["request", "response"]
    assert transcript[0]["after"] == transcript[1]["upstream"] == {"text": "<PRIVYX_EMAIL_1>"}
    assert all({"before", "restored"}.isdisjoint(row) for row in transcript)
    assert EMAIL not in json.dumps(transcript)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def _assert_evidence_unchanged(evidence: dict[Path, bytes]) -> None:
    assert all(path.read_bytes() == content for path, content in evidence.items())


@pytest.mark.parametrize(
    "phase",
    ["create", "file-open", "zip-open", "write", "zip-close", "file-close", "fd-close", "publish"],
)
def test_forensic_export_failure_is_retryable(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    args, out, evidence = forensic_case
    runner = CliRunner()
    writestr = zipfile.ZipFile.writestr
    fdopen = os.fdopen
    close = os.close
    mkstemp = tempfile.mkstemp
    staged: set[int] = set()
    observed: list[tuple[bool, int]] = []
    failure = OSError(errno.EIO, "simulated archive I/O failure")
    if phase == "write":
        failure = OSError(errno.ENOSPC, "simulated disk full")
    elif phase == "publish":
        failure = OSError(errno.EOPNOTSUPP, "hard links unsupported")
    elif phase == "create":
        failure = OSError(errno.EACCES, "simulated permission denied")

    def observe(fd: int) -> None:
        observed.append((out.exists(), stat.S_IMODE(os.fstat(fd).st_mode)))

    def fail_writestr(archive, name, data, *args, **kwargs):
        if name == "events.jsonl":
            observe(archive.fp.fileno())
            raise failure
        return writestr(archive, name, data, *args, **kwargs)

    def fail_zip_open(file, *args, **kwargs):
        observe(file.fileno())
        raise failure

    def fail_zip_close(archive):
        observe(archive.fp.fileno())
        raise failure

    def fail_file_close(fd, mode="r", *args, **kwargs):
        file = fdopen(fd, mode, *args, **kwargs)
        if mode != "wb":
            return file

        @contextmanager
        def closing():
            with file:
                observe(fd)
                yield file
            raise failure

        return closing()

    def capture_descriptor(*args, **kwargs):
        fd, name = mkstemp(*args, **kwargs)
        if Path(name).parent == out.parent:
            staged.add(fd)
        return fd, name

    def fail_file_open(fd, mode="r", *args, **kwargs):
        if fd in staged:
            observe(fd)
            raise failure
        return fdopen(fd, mode, *args, **kwargs)

    def fail_fd_close(fd):
        if fd in staged:
            staged.remove(fd)
            observe(fd)
            close(fd)
            if phase == "fd-close":
                raise failure
        else:
            close(fd)

    def fail_create(*args, **kwargs):
        raise failure

    def fail_publish(source, destination, *args, **kwargs):
        assert Path(source).parent == out.parent and Path(destination) == out
        _assert_complete_forensic_zip(Path(source))
        observed.append((out.exists(), stat.S_IMODE(Path(source).stat().st_mode)))
        raise failure

    with monkeypatch.context() as patch:
        if phase == "create":
            patch.setattr(tempfile, "mkstemp", fail_create)
        elif phase == "file-open":
            patch.setattr(tempfile, "mkstemp", capture_descriptor)
            patch.setattr(os, "fdopen", fail_file_open)
            patch.setattr(os, "close", fail_fd_close)
        elif phase == "zip-open":
            patch.setattr(zipfile, "ZipFile", fail_zip_open)
        elif phase == "write":
            patch.setattr(zipfile.ZipFile, "writestr", fail_writestr)
        elif phase == "zip-close":
            patch.setattr(zipfile.ZipFile, "_write_end_record", fail_zip_close)
        elif phase == "file-close":
            patch.setattr(os, "fdopen", fail_file_close)
        elif phase == "fd-close":
            patch.setattr(tempfile, "mkstemp", capture_descriptor)
            patch.setattr(os, "close", fail_fd_close)
        else:
            patch.setattr(os, "link", fail_publish)
        failed = runner.invoke(cli, args)

    assert failed.exit_code == 1
    assert not staged
    assert "cannot write" in failed.stderr and failure.strerror in failed.stderr
    assert "Traceback" not in failed.output
    assert not out.exists()
    assert list(out.parent.iterdir()) == []
    if phase != "create":
        assert observed and all(not published for published, _ in observed)
        if os.name == "posix":
            assert all(mode == 0o600 for _, mode in observed)
    _assert_evidence_unchanged(evidence)

    retried = runner.invoke(cli, args)
    assert retried.exit_code == 0, retried.output
    _assert_complete_forensic_zip(out)
    assert list(out.parent.iterdir()) == [out]
    _assert_evidence_unchanged(evidence)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and parent traversal semantics")
@pytest.mark.parametrize("other_parent", [False, True], ids=["absent", "present"])
def test_forensic_export_stages_in_resolved_parent(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
    other_parent: bool,
) -> None:
    args, out, evidence = forensic_case
    root = out.parent.parent
    actual = root / "actual"
    sub = actual / "sub"
    sub.mkdir(parents=True)
    destination = actual / "exports"
    destination.mkdir()
    alias = root / "alias"
    alias.symlink_to(sub, target_is_directory=True)
    requested = alias / ".." / "exports" / out.name
    written = destination / out.name
    if not other_parent:
        out.parent.rmdir()

    mkstemp = tempfile.mkstemp
    staged: list[Path] = []

    def capture(*args, **kwargs):
        fd, name = mkstemp(*args, **kwargs)
        if Path(name).name.startswith(".privyx-"):
            staged.append(Path(name).parent.resolve())
        return fd, name

    with monkeypatch.context() as patch:
        patch.setattr(tempfile, "mkstemp", capture)
        result = CliRunner().invoke(cli, [*args[:-1], str(requested)])
    assert result.exit_code == 0, result.output
    assert f"Wrote {requested}" in result.stdout
    assert staged == [destination.resolve()]
    assert written.samefile(requested)
    _assert_complete_forensic_zip(written)
    assert list(destination.iterdir()) == [written]
    assert not out.exists()
    if other_parent:
        assert list(out.parent.iterdir()) == []
    else:
        assert not out.parent.exists()

    before = written.read_bytes()
    repeated = CliRunner().invoke(cli, [*args[:-1], str(requested)])
    assert repeated.exit_code == 1
    assert "cannot write" in repeated.stderr
    assert written.read_bytes() == before
    assert list(destination.iterdir()) == [written]
    _assert_evidence_unchanged(evidence)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics")
@pytest.mark.parametrize("dangling", [False, True], ids=["existing", "dangling"])
def test_forensic_export_does_not_follow_output_symlink(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]], dangling: bool
) -> None:
    args, out, evidence = forensic_case
    target = out.parent.parent / "target.zip"
    previous = b"another export"
    if not dangling:
        target.write_bytes(previous)
    out.symlink_to(target)

    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 1
    assert "cannot write" in result.stderr
    assert out.is_symlink() and out.readlink() == target
    if dangling:
        assert not target.exists()
    else:
        assert target.read_bytes() == previous
    assert list(out.parent.iterdir()) == [out]
    _assert_evidence_unchanged(evidence)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and parent traversal semantics")
@pytest.mark.parametrize("loop", [False, True], ids=["missing", "symlink-loop"])
def test_forensic_export_rejects_invalid_parent(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]], loop: bool
) -> None:
    args, out, evidence = forensic_case
    invalid = out.parent.parent / "invalid"
    if loop:
        invalid.symlink_to(invalid.name, target_is_directory=True)
    # Lexically normalizing this path would hide the invalid intermediate parent.
    requested = invalid / ".." / out.parent.name / out.name
    result = CliRunner().invoke(cli, [*args[:-1], str(requested)])
    assert result.exit_code == 1
    assert "cannot write" in result.stderr
    assert "Traceback" not in result.output
    assert list(out.parent.iterdir()) == []
    _assert_evidence_unchanged(evidence)


@pytest.mark.parametrize("concurrent", [False, True], ids=["existing", "concurrent"])
def test_forensic_export_does_not_replace_evidence(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
    concurrent: bool,
) -> None:
    args, out, evidence = forensic_case
    previous = b"another export"
    link = os.link

    def publish_after_another_writer(source, destination, *args, **kwargs):
        assert Path(destination) == out and Path(source).parent == out.parent
        _assert_complete_forensic_zip(Path(source))
        with out.open("xb") as file:
            file.write(previous)
        return link(source, destination, *args, **kwargs)

    if concurrent:
        monkeypatch.setattr(os, "link", publish_after_another_writer)
    else:
        out.write_bytes(previous)
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 1
    assert "cannot write" in result.stderr
    assert "Traceback" not in result.output
    assert out.read_bytes() == previous
    assert list(out.parent.iterdir()) == [out]
    _assert_evidence_unchanged(evidence)


@pytest.mark.parametrize("write_fails", [True, False], ids=["failed-write", "published"])
def test_forensic_export_reports_failed_temporary_cleanup(
    forensic_case: tuple[list[str], Path, dict[Path, bytes]],
    monkeypatch: pytest.MonkeyPatch,
    write_fails: bool,
) -> None:
    args, out, evidence = forensic_case
    unlink = os.unlink
    writestr = zipfile.ZipFile.writestr
    remaining: list[Path] = []

    def fail_cleanup(path, *args, **kwargs):
        temporary = Path(path)
        if temporary.parent == out.parent and temporary.name.startswith(".privyx-"):
            remaining.append(temporary)
            raise OSError(errno.EACCES, "simulated cleanup failure")
        return unlink(path, *args, **kwargs)

    def fail_write(archive, name, data, *args, **kwargs):
        if name == "events.jsonl":
            raise OSError(errno.ENOSPC, "simulated disk full")
        return writestr(archive, name, data, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", fail_cleanup)
        if write_fails:
            patch.setattr(zipfile.ZipFile, "writestr", fail_write)
        result = CliRunner().invoke(cli, args)

    try:
        assert result.exit_code == 1
        assert "cannot remove temporary archive" in result.stderr
        assert "simulated cleanup failure" in result.stderr
        assert len(remaining) == 1 and remaining[0].exists()
        assert str(remaining[0]) in result.stderr
        if os.name == "posix":
            assert stat.S_IMODE(remaining[0].stat().st_mode) == 0o600
        if write_fails:
            assert not out.exists()
            assert "simulated disk full" in result.stderr
        else:
            assert "archive written" in result.stderr
            _assert_complete_forensic_zip(out)
        assert "Traceback" not in result.output
        _assert_evidence_unchanged(evidence)
    finally:
        for temporary in remaining:
            temporary.unlink(missing_ok=True)
