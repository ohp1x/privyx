"""MCP server tool and protocol tests."""

import json
import os
import random
import signal
import subprocess
import sys
from collections import deque
from contextlib import contextmanager, suppress
from io import IOBase, StringIO, UnsupportedOperation
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from privyx import Privyx
from privyx.cli.main import cli
from privyx.mcp._serve import _audit_tail, _handle, _respond, _tool_result


def _resolved(root):
    return Path(root or Path.cwd()).resolve()


async def _run(name, arguments, config=None, root=None, engine=None):
    """A tools/call result, decoded: (value or message, is_error)."""
    app = Privyx(str(config) if config else None)
    async with app.engine():
        if engine is not None:
            app._engine = engine  # a stand-in for the engine the server holds open
        result = await _tool_result({"name": name, "arguments": arguments}, app, _resolved(root))
    text = result["content"][0]["text"]
    if result.get("isError"):
        return text, True
    return json.loads(text), False


def _sqlite(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f"vault:\n  type: sqlite\n  dsn: sqlite+aiosqlite:///{tmp_path / 'v.db'}\n")
    return config


class _KeepAll:
    async def decide(self, detection, context):
        return detection


def _cli(*args, env=None):
    return subprocess.Popen(
        [sys.executable, "-c", "from privyx.cli.main import cli; cli()", "mcp", "serve", *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )


# --------------------------------------------------------------------------
# privyx_scan


@pytest.mark.asyncio
async def test_scan_does_not_return_values():
    result, error = await _run("privyx_scan", {"text": "ana@example.com"})
    assert not error
    assert result["findings"][0]["category"] == "EMAIL"
    assert "ana@example.com" not in str(result)


@pytest.mark.asyncio
async def test_scan_filters_categories_before_merging():
    from privyx.core import Detection, Span

    class Detector:
        async def detect(self, text, context):
            return Detection([Span(0, 4, "EMAIL", text), Span(0, 4, "PHONE", text)])

    engine = SimpleNamespace(detector=Detector(), policy=_KeepAll())
    result, _ = await _run("privyx_scan", {"text": "test", "categories": ["phone"]}, engine=engine)
    assert result == {"filtered_out": 1, "findings": [{"start": 0, "end": 4, "category": "PHONE"}]}


@pytest.mark.asyncio
async def test_scan_applies_the_policy(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("policy:\n  type: strict\n  allowed: [PHONE]\n")
    result, _ = await _run("privyx_scan", {"text": "ana@example.com"}, config)
    assert result == {"findings": []}


# --------------------------------------------------------------------------
# privyx_precommit_check


@pytest.mark.asyncio
async def test_precommit_checks_added_lines():
    diff = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,1 +1,2 @@\n existing\n+password = hunter2\n"
    result, _ = await _run("privyx_precommit_check", {"git_diff": diff})
    assert not result["ok"]
    assert result["findings"][0]["line"] == 2
    assert "hunter2" not in str(result)


@pytest.mark.asyncio
async def test_precommit_checks_diff_without_prefix():
    diff = (
        "diff --git notes.txt notes.txt\n--- notes.txt\n+++ notes.txt\n"
        "@@ -0,0 +1,2 @@\n+password = hunter2\n+<PRIVYX_EMAIL_1>\n"
    )
    result, _ = await _run("privyx_precommit_check", {"git_diff": diff})
    assert result["findings"] == [
        {"path": "notes.txt", "line": 1, "category": "SECRET"},
        {"path": "notes.txt", "line": 2, "category": "placeholder"},
    ]


@pytest.mark.asyncio
async def test_precommit_uses_server_token_config(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text('token:\n  namespace: SAMPLE\n  format: "[[{namespace}:{type}:{id}]]"\n')
    diff = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+[[SAMPLE:EMAIL:1]]\n"
    result, _ = await _run("privyx_precommit_check", {"git_diff": diff}, config)
    assert result == {
        "ok": False,
        "findings": [{"path": "a", "line": 1, "category": "placeholder"}],
    }


@pytest.mark.parametrize(
    ("diff", "expected"),
    [
        pytest.param(
            "--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
            "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "new.txt", "line": 1, "category": "SECRET"}],
            id="deleted-then-added",
        ),
        pytest.param(
            "--- a/x.txt\n+++ b/x.txt\n@@ -0,0 +1 @@\n+ok\n"
            "--- a/y.txt\n+++ b/y.txt\n@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "y.txt", "line": 1, "category": "SECRET"}],
            id="two-files",
        ),
        pytest.param(
            "--- a/x.txt\n+++ b/x.txt\n@@ -1,2 +1,3 @@\n one\n\n+password = hunter2\n",
            [{"path": "x.txt", "line": 3, "category": "SECRET"}],
            id="context-without-space",
        ),
        pytest.param(
            "--- a/x.txt\n+++ b/x.txt\n@@ -0,0 +1 @@\n+ok\n+password = hunter2\n",
            [{"path": "x.txt", "line": 2, "category": "SECRET"}],
            id="count-too-small",
        ),
        pytest.param(
            "--- a/x.txt\n+++ b/x.txt\n@@ -0,0 +1,5 @@\n+ok\n"
            "--- a/y.txt\n+++ b/y.txt\n@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "y.txt", "line": 1, "category": "SECRET"}],
            id="count-too-large",
        ),
        pytest.param(
            "--- a/old.txt\n+++ /dev/null\n@@ -1,5 +0,0 @@\n-a\n-b\n"
            "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "new.txt", "line": 1, "category": "SECRET"}],
            id="count-too-large-after-deleted-file",
        ),
        pytest.param(
            "@@ -1 +1 @@\n-x\n+password = hunter2\n",
            [{"path": "(unknown)", "line": 1, "category": "SECRET"}],
            id="hunk-without-header",
        ),
        pytest.param(
            "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-a\n+b\n--- x\n+++ password = hunter2\n",
            [{"path": "f.txt", "line": 2, "category": "SECRET"}],
            id="header-shaped-lines-after-short-count",
        ),
        pytest.param(
            "--- f.txt\t2024-01-01 00:00:00\n+++ f.txt\t2024-01-02 00:00:00\n"
            "@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "f.txt", "line": 1, "category": "SECRET"}],
            id="diff-u-timestamps",
        ),
        pytest.param(
            "--- a/one.txt\n+++ b/one.txt\n@@ -1,2 +1,2 @@\n-a\n+b\n"
            "--- a/two.txt\n+++ b/two.txt\n@@ -0,0 +1 @@\n+password = hunter2\n",
            # The header used up the count exactly, so it reads as a removed
            # and an added line, as it would in a correct diff: the label is
            # wrong, the secret is still found.
            [{"path": "one.txt", "line": 1, "category": "SECRET"}],
            id="count-too-large-by-the-header",
        ),
        pytest.param(
            "diff --cc f\nindex f2ad6c7,6178079..0000000\n--- a/f\n+++ b/f\n"
            "@@@ -1,1 -1,1 +1,3 @@@\n- c\n++ok\n +password = hunter2\n+ b\n",
            [{"path": "f", "line": 2, "category": "SECRET"}],
            id="combined-merge-diff",
        ),
        pytest.param(
            "--- a.py\r\n+++ a.py\r\n@@ -0,0 +1 @@\r\n+password = hunter2\r\n",
            [{"path": "a.py", "line": 1, "category": "SECRET"}],
            id="crlf",
        ),
        pytest.param(
            "--- b/config.py\n+++ b/config.py\n@@ -0,0 +1 @@\n+password = hunter2\n",
            [{"path": "b/config.py", "line": 1, "category": "SECRET"}],
            id="plain-diff-of-a-b-directory",
        ),
        pytest.param(
            "\x1b[1mdiff --git a/x b/x\x1b[m\n\x1b[1m--- a/x\x1b[m\n\x1b[1m+++ b/x\x1b[m\n"
            "\x1b[36m@@ -0,0 +1 @@\x1b[m\n\x1b[32m+\x1b[m\x1b[32mpassword = hunter2\x1b[m\n",
            [{"path": "x", "line": 1, "category": "SECRET"}],
            id="colored",
        ),
    ],
)
@pytest.mark.asyncio
async def test_precommit_reads_plain_unified_diffs(diff, expected):
    result, _ = await _run("privyx_precommit_check", {"git_diff": diff})
    assert result["findings"] == expected


# --------------------------------------------------------------------------
# privyx_sanitize_file


@pytest.mark.asyncio
async def test_sanitize_never_overwrites_and_leaves_no_session(tmp_path):
    from privyx.app._build import build_engine

    config = _sqlite(tmp_path)
    (tmp_path / "input.txt").write_text("ana@example.com")
    args = {"path": "input.txt", "output_path": "output.txt"}
    result, error = await _run("privyx_sanitize_file", args, config, tmp_path)
    assert not error and result["output_path"] == "output.txt"
    assert "ana@example.com" not in (tmp_path / "output.txt").read_text()

    for output in ("output.txt", "input.txt"):
        message, error = await _run(
            "privyx_sanitize_file", {**args, "output_path": output}, config, tmp_path
        )
        assert error and message == "output file already exists"
    engine, close = await build_engine(Privyx(str(config)).settings)
    try:
        assert [s.session_id for s in await engine.vault.list_sessions()] == [result["session_id"]]
    finally:
        await close()


@pytest.mark.asyncio
async def test_sanitize_session_restores_with_persistent_vault(tmp_path):
    (tmp_path / "input.txt").write_text("ana@example.com")
    config = _sqlite(tmp_path)
    result, _ = await _run("privyx_sanitize_file", {"path": "input.txt"}, config, tmp_path)
    assert "warning" not in result
    restored = await Privyx(str(config)).masking.unmask(
        result["text"], session_id=result["session_id"]
    )
    assert restored == "ana@example.com"


@pytest.mark.asyncio
async def test_sanitize_sees_a_json_value_with_its_key(tmp_path):
    """`{"password": "hunter2"}` is a secret by its key; a number is checked alone."""
    (tmp_path / "input.json").write_text(
        json.dumps({"password": "hunter2", "card": 4111111111111111, "token_limit": 4000})
    )
    result, error = await _run(
        "privyx_sanitize_file", {"path": "input.json"}, _sqlite(tmp_path), tmp_path
    )
    assert not error
    masked = json.loads(result["text"])
    assert "hunter2" not in result["text"] and "4111111111111111" not in result["text"]
    assert masked["token_limit"] == 4000


@pytest.mark.asyncio
async def test_sanitize_memory_vault_warns_and_keeps_nothing(tmp_path):
    (tmp_path / "input.txt").write_text("ana@example.com")
    app = Privyx()
    async with app.engine() as engine:
        result = await _tool_result(
            {"name": "privyx_sanitize_file", "arguments": {"path": "input.txt"}},
            app,
            tmp_path.resolve(),
        )
        value = json.loads(result["content"][0]["text"])
        assert "lost after this call" in value["warning"]
        assert "session_id" not in value
        assert await engine.vault.list_sessions() == []


@pytest.mark.asyncio
async def test_sanitize_refuses_paths_outside_the_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.txt").write_text("ana@example.com")
    (root / "link.txt").symlink_to(tmp_path / "secret.txt")
    for args in (
        {"path": str(tmp_path / "secret.txt")},
        {"path": "../secret.txt"},
        {"path": "link.txt"},
        {"path": "link.txt", "output_path": "../out.txt"},
    ):
        message, error = await _run("privyx_sanitize_file", args, root=root)
        assert error and message == "path is outside the server's root", args
    assert not (tmp_path / "out.txt").exists()


@pytest.mark.asyncio
async def test_sanitize_masks_json(tmp_path):
    (tmp_path / "data.json").write_text('{"email": "ana@example.com", "n": 1}')
    result, _ = await _run("privyx_sanitize_file", {"path": "data.json"}, root=tmp_path)
    value = json.loads(result["text"])
    assert value["n"] == 1 and "ana@example.com" not in result["text"]


@pytest.mark.asyncio
@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
async def test_sanitize_jsonl_preserves_unicode_values(tmp_path, separator):
    payload = {"note": f"first{separator}second", "email": "ana@example.com"}
    source = tmp_path / "data.jsonl"
    source.write_text(json.dumps(payload, ensure_ascii=False) + "\r\n", encoding="utf-8")
    config = _sqlite(tmp_path)
    result, error = await _run("privyx_sanitize_file", {"path": source.name}, config, tmp_path)
    assert not error
    assert separator in result["text"] and payload["email"] not in result["text"]
    restored = await Privyx(str(config)).masking.unmask(
        result["text"], fmt="jsonl", session_id=result["session_id"]
    )
    assert json.loads(restored) == payload


@pytest.mark.asyncio
@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
async def test_sanitize_jsonl_rejects_invalid_boundaries(tmp_path, separator):
    source = tmp_path / "bad.jsonl"
    source.write_text("{}" + separator + "{}\n", encoding="utf-8")
    config = _sqlite(tmp_path)
    args = {"path": source.name, "output_path": "out.jsonl"}
    result, error = await _run("privyx_sanitize_file", args, config, tmp_path)
    assert error and result == "file is not valid JSON"
    assert not (tmp_path / "out.jsonl").exists()
    assert await Privyx(str(config)).sessions.list() == []


@pytest.mark.parametrize(
    ("name", "fmt"),
    [("bad.jsonl", "auto"), ("bad.ndjson", "auto"), ("bad.json", "jsonl")],
)
@pytest.mark.parametrize("output", [None, "out.jsonl", "existing.jsonl"])
@pytest.mark.parametrize(
    "raw", [b"{}\r{}", b'{"email":"bob@example.com"}\n{}\r{}'], ids=["first", "later"]
)
async def test_sanitize_jsonl_file_rejects_lone_cr(tmp_path, name, fmt, output, raw):
    source = tmp_path / name
    source.write_bytes(raw)
    existing = tmp_path / "existing.jsonl"
    if output == existing.name:
        existing.write_bytes(b"unchanged")
    config = _sqlite(tmp_path)
    app = Privyx(config)
    await app.masking.mask("alice@example.com", session_id="keep")
    before = [s.to_dict() for s in await app.sessions.list()]
    args = {"path": name, "format": fmt}
    if output is not None:
        args["output_path"] = output
    message, error = await _run("privyx_sanitize_file", args, config, tmp_path)
    assert error
    if output == existing.name:
        assert message == "output file already exists"
        assert existing.read_bytes() == b"unchanged"
    else:
        assert message == "file is not valid JSON"
        assert not existing.exists()
    assert not (tmp_path / "out.jsonl").exists()
    assert [s.to_dict() for s in await app.sessions.list()] == before


@pytest.mark.parametrize(
    ("name", "fmt"),
    [("input.jsonl", "auto"), ("input.ndjson", "auto"), ("input.txt", "jsonl")],
)
@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("output", [None, "out.jsonl"])
async def test_sanitize_jsonl_raw_file_round_trip(tmp_path, name, fmt, newline, output):
    payloads = [
        {"email": "alice@example.com", "note": "a\u0085b\u2028c\u2029d\r\n\t\v\f"},
        {"email": "bob@example.com", "note": "e\u2029f"},
    ]
    (tmp_path / name).write_bytes(
        (
            newline.join(
                [json.dumps(payloads[0], ensure_ascii=False), " \t", json.dumps(payloads[1])]
            )
            + newline
        ).encode("utf-8")
    )
    args = {"path": name, "format": fmt}
    if output is not None:
        args["output_path"] = output
    config = _sqlite(tmp_path)
    result, error = await _run("privyx_sanitize_file", args, config, tmp_path)
    assert not error
    text = (tmp_path / output).read_text(encoding="utf-8") if output else result["text"]
    assert all(payload["email"] not in text for payload in payloads)
    restored = await Privyx(config).masking.unmask(
        text, fmt="jsonl", session_id=result["session_id"]
    )
    assert [json.loads(line) for line in restored.split("\n") if line.strip()] == payloads


@pytest.mark.parametrize("fmt", ["text", "json"])
async def test_sanitize_explicit_non_jsonl_keeps_universal_newlines(tmp_path, fmt):
    (tmp_path / "data.ndjson").write_bytes(
        b"first\rsecond\r\nthird" if fmt == "text" else b'{\r"n": 1\r}'
    )
    args = {"path": "data.ndjson", "format": fmt}
    result, error = await _run("privyx_sanitize_file", args, _sqlite(tmp_path), tmp_path)
    assert not error
    if fmt == "text":
        assert result["text"] == "first\nsecond\nthird"
    else:
        assert json.loads(result["text"]) == {"n": 1}


@pytest.mark.asyncio
async def test_tool_errors_say_what_is_wrong(tmp_path):
    (tmp_path / "bad.json").write_text('{"email": "ana@example.com"')
    cases = [
        ({"path": "missing.txt"}, "file not found"),
        ({"path": "bad.json"}, "file is not valid JSON"),
        ({"path": 1}, "path and output_path must be strings"),
        ({"path": "bad.json", "format": "xml"}, "format must be auto, text, json, or jsonl"),
        ({"path": "."}, "path is not a regular file"),
        ({"path": "fifo"}, "path is not a regular file"),
        ({"path": "bad.json", "output_path": "no/out.json"}, "output directory does not exist"),
        ({"path": "loop"}, "invalid path"),
        ({"path": "a\x00b"}, "invalid path"),
    ]
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    os.mkfifo(tmp_path / "fifo")
    for args, expected in cases:
        assert await _run("privyx_sanitize_file", args, root=tmp_path) == (expected, True)
    message, error = await _run("privyx_scan", {"text": "x", "categories": []})
    assert error and message == "categories must be a non-empty array of strings"


@pytest.mark.asyncio
async def test_unexpected_tool_error_logs_only_its_type(capsys):
    class Detector:
        async def detect(self, text, context):
            raise RuntimeError(f"boom {text}")

    engine = SimpleNamespace(detector=Detector(), policy=_KeepAll())
    message, error = await _run("privyx_scan", {"text": "ana@example.com"}, engine=engine)
    assert error and message == "Tool failed; see the server's log."
    err = capsys.readouterr().err
    assert "privyx_scan failed: RuntimeError" in err
    assert "ana@example.com" not in err


# --------------------------------------------------------------------------
# Prompts


def _record(event, ts, **fields):
    record = {"schema_version": 1, "ts": ts, "event": event, "request_id": None}
    return json.dumps({**record, "session_id": "s1", **fields})


async def _prompt(name, config=None, engine=None):
    """The text of a prompts/get answer."""
    app = Privyx(str(config) if config else None)
    async with app.engine():
        if engine is not None:
            app._engine = engine  # a stand-in for the engine the server holds open
        request = {"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": name}}
        answer = await _handle(request, app, Path.cwd())
    (message,) = answer["result"]["messages"]
    assert message["role"] == "user"
    return message["content"]["text"]


@pytest.mark.asyncio
async def test_status_counts_sessions_and_audit_without_values(tmp_path):
    config = _sqlite(tmp_path)
    audit = tmp_path / "audit.log"
    config.write_text(config.read_text() + f"features:\n  audit:\n    path: {audit}\n")
    await Privyx(str(config)).masking.mask("ana@example.com and bob@example.com", session_id="s1")
    audit.write_text(
        "\n".join(
            [
                _record("proxy.request", 1000.0, status=200),
                _record("session.transform", 1001.0, entity_counts={"EMAIL": 2, "PERSON": 1}),
                _record("proxy.error", 1002.0, phase="upstream", error_type="ConnectError"),
                _record("session.restore", 1003.0, transformations=2),
                "ana@example.com is not a record",
                "[1, 2]",
            ]
        )
        + "\n"
    )
    text = await _prompt("status", config)
    assert "Vault: sqlite, 1 session(s), 2 mapping(s)" in text
    assert "  s1  last active " in text
    assert "Audit trail: 4 event(s)" in text
    assert "Requests: 1, errors: 1 (upstream 1)" in text
    assert "Masked: 3 entities (EMAIL 2, PERSON 1)" in text
    assert "Restored: 2 pseudonyms" in text
    assert "Skipped 2 unreadable line(s)" in text
    assert "@example.com" not in text


@pytest.mark.asyncio
async def test_status_lists_only_the_latest_sessions(tmp_path):
    config = _sqlite(tmp_path)
    for i in range(7):
        await Privyx(str(config)).masking.mask(f"user{i}@example.com", session_id=f"s{i}")
    text = await _prompt("status", config)
    assert "7 session(s)" in text
    assert "  s6  last active" in text
    assert "  s1  last active" not in text
    assert "  and 2 more" in text


@pytest.mark.asyncio
async def test_status_with_memory_vault_and_no_audit_trail(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f"features:\n  audit:\n    path: {tmp_path / 'missing.log'}\n")
    text = await _prompt("status", config)
    assert "Vault: memory, which each privyx process keeps to itself" in text
    assert "Audit trail: no events yet" in text
    assert await _prompt("audit-tail", config) == "No Privyx audit events yet."


@pytest.mark.asyncio
async def test_status_names_only_the_type_of_a_vault_error(tmp_path):
    class Vault:
        async def list_sessions(self):
            raise RuntimeError("redis://:hunter2@cache.example.com")

    text = await _prompt("status", _sqlite(tmp_path), SimpleNamespace(vault=Vault()))
    assert "Vault: sqlite, sessions cannot be listed (RuntimeError)" in text
    assert "hunter2" not in text


@pytest.mark.asyncio
async def test_audit_prompts_report_an_unreadable_or_disabled_trail(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f"features:\n  audit:\n    path: {tmp_path}\n")  # a directory
    assert "Audit trail: cannot be read (Is a directory)" in await _prompt("status", config)
    assert await _prompt("audit-tail", config) == (
        "The Privyx audit trail cannot be read (Is a directory)."
    )
    config.write_text("features: {audit: false}\n")
    assert "Audit trail: off (features.audit.enabled is false)" in await _prompt("status", config)
    assert await _prompt("audit-tail", config) == (
        "The Privyx audit trail is off (features.audit.enabled is false)."
    )


@pytest.mark.asyncio
async def test_audit_tail_shows_the_latest_records_and_skips_other_lines(tmp_path):
    audit = tmp_path / "audit.log"
    config = tmp_path / "config.yaml"
    config.write_text(f"features:\n  audit:\n    path: {audit}\n")
    lines = [_record("session.restore", 1000.0 + i, transformations=i) for i in range(12)]
    lines += ["ana@example.com", '{"event": "no ts"}']
    lines.insert(11, _record("proxy.error", 1011.5, phase="upstream"))
    audit.write_text("\n".join(lines) + "\n")
    text = await _prompt("audit-tail", config)
    head, events = text.split("\n\n")
    assert head == "The latest Privyx audit events, which never hold the masked values:"
    events = events.splitlines()
    assert len(events) == 10
    assert "transformations=3" in events[0]  # 13 records, the last 10
    assert "proxy.error" in events[-2]
    assert "\x1b[" not in text  # no terminal colors
    assert "ana@example.com" not in text
    assert "no ts" not in text


def _audit_app(tmp_path):
    audit = tmp_path / "audit.jsonl"
    config = tmp_path / "config.yaml"
    config.write_text(f"features:\n  audit:\n    path: {audit}\n")
    return audit, Privyx(str(config))


def _full_audit_tail(path):
    from privyx.events import record_line

    recent = deque(maxlen=10)
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            with suppress(Exception):
                record = json.loads(line)
                if isinstance(record, dict):
                    recent.append(record_line(record))
    if not recent:
        return "No Privyx audit events yet."
    return "The latest Privyx audit events, which never hold the masked values:\n\n" + "\n".join(
        recent
    )


def test_audit_tail_matches_a_full_scan_of_mixed_logs(tmp_path):
    audit, app = _audit_app(tmp_path)
    rng = random.Random(42)
    broken = [
        b"",
        b"not a record",
        b"[1, 2]",
        b"\xff",
        b'{"event":"missing ts"}',
        b'{"ts":1e999,"event":"unformattable ts"}',
        b'{"ts":1000,"event":"unformattable request","request_id":[1]}',
        b"[" * 2000 + b"]" * 2000,
    ]
    for i in range(200):
        lines = []
        for n in range(i // 2):
            if rng.randrange(10) <= i % 10:
                line = _record("session.restore", 2000.0 - n, transformations=n)
                lines.append(line.encode())
            else:
                lines.append(rng.choice(broken))
        # Include a valid record with raw UTF-8 and a bad byte, as well as partial final JSON.
        if i % 3 == 1:
            lines.append(b'{"ts":1000,"event":"session.restore","note":"caf\xc3\xa9 \xff"}')
        elif i % 3 == 2:
            lines.append(b'{"event":')
        separator = (b"\n", b"\r\n", b"\r")[i % 3]
        audit.write_bytes(separator.join(lines) + (separator if i % 2 else b""))
        assert _audit_tail(app) == _full_audit_tail(audit), i


def test_audit_tail_skips_parsing_most_of_a_clean_trail(tmp_path, monkeypatch):
    from privyx.app._services import _audit

    audit, app = _audit_app(tmp_path)
    lines = [_record("session.restore", 1000.0, transformations=i) for i in range(30_000)]
    lines += [line for i in range(10) for line in (_record("session.restore", i), "bad")]
    audit.write_text("\n".join(lines))
    expected = _full_audit_tail(audit)
    parsed = 0

    def loads(line):
        nonlocal parsed
        parsed += 1
        return json.loads(line)

    monkeypatch.setattr(_audit, "json", SimpleNamespace(loads=loads))
    assert _audit_tail(app) == expected
    assert 0 < parsed < len(lines) // 100


def test_audit_tail_keeps_records_across_large_and_malformed_lines(tmp_path):
    audit, app = _audit_app(tmp_path)
    lines = [_record("session.restore", 1000.0, transformations=i) for i in range(12)]
    lines.append(" " * 2_000_000 + _record("session.restore", 1000.0, transformations=12))
    lines.append("x" * 2_000_000)
    lines.append(_record("session.restore", 1000.0, transformations=13))
    audit.write_text("\n".join(lines))
    assert _audit_tail(app) == _full_audit_tail(audit)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(
            "replace",
            marks=pytest.mark.skipif(
                os.name == "nt", reason="Windows can block renaming open files"
            ),
        ),
        pytest.param(
            "unlink",
            marks=pytest.mark.skipif(
                os.name == "nt", reason="Windows can block deleting open files"
            ),
        ),
        "copytruncate",
        "copytruncate-empty",
        "nonseekable",
    ],
)
def test_audit_tail_reads_one_trail_when_the_recent_window_is_too_short(
    tmp_path, monkeypatch, change
):
    audit, app = _audit_app(tmp_path)
    lines = [_record("session.restore", 1000.0, transformations=i) for i in range(12)]
    content = "\n".join(lines + ["bad"] * 300)
    audit.write_text(content)
    expected = _full_audit_tail(audit)
    open_path = Path.open
    opened = 0

    class NonSeekable(StringIO):
        def seekable(self):
            return False

        def seek(self, *args):
            raise UnsupportedOperation("seek")

    @contextmanager
    def open_trail(path, *args, **kwargs):
        nonlocal opened
        if path != audit:
            with open_path(path, *args, **kwargs) as fh:
                yield fh
            return
        opened += 1
        if change == "nonseekable":
            with NonSeekable(content) as fh:
                yield fh
            return
        with open_path(path, *args, **kwargs) as fh:
            rotated = False

            class RotatingTrail(IOBase):
                seekable = fh.seekable
                seek = fh.seek

                def __iter__(self):
                    nonlocal rotated
                    yield from fh
                    if not rotated:
                        rotated = True
                        if change == "unlink":
                            audit.unlink()
                        elif change == "replace":
                            audit.rename(tmp_path / "audit.jsonl.1")
                            with open_path(audit, "w") as replacement:
                                replacement.write(_record("new.file", 2000.0))
                        else:
                            with open_path(audit, "w") as replacement:
                                if change == "copytruncate":
                                    replacement.write(_record("new.file", 2000.0))

            yield RotatingTrail()

    monkeypatch.setattr(Path, "open", open_trail)
    assert _audit_tail(app) == expected
    assert opened == 1


@pytest.mark.asyncio
async def test_prompts_are_listed_and_an_unknown_one_is_an_error():
    request = {"jsonrpc": "2.0", "id": 1}
    initialize, listed, unknown = await _answers(
        json.dumps({**request, "method": "initialize", "params": {}}),
        json.dumps({**request, "method": "prompts/list"}),
        json.dumps({**request, "method": "prompts/get", "params": {"name": "protect"}}),
    )
    assert "prompts" in initialize["result"]["capabilities"]
    prompts = listed["result"]["prompts"]
    assert [p["name"] for p in prompts] == ["status", "audit-tail"]
    assert not any("arguments" in p for p in prompts)
    assert unknown["error"] == {"code": -32602, "message": "Unknown prompt"}


# --------------------------------------------------------------------------
# Protocol


async def _answers(*lines):
    return [await _respond(line, Privyx(), Path.cwd()) for line in lines]


@pytest.mark.asyncio
async def test_protocol_errors():
    request = {"jsonrpc": "2.0", "id": 1}
    answers = await _answers(
        "{not json",
        "[]",
        json.dumps({**request, "method": "nope"}),
        json.dumps({**request, "method": "tools/call", "params": {"name": "nope"}}),
        json.dumps({**request, "method": "tools/list", "params": []}),
        json.dumps({**request, "result": {}}),
        json.dumps({"id": 9, "method": "ping"}),
        json.dumps({**request, "method": "tools/call", "params": {"name": ["x"]}}),
        "[" * 200_000,
    )
    assert [a and a["error"]["code"] for a in answers] == [
        -32700,
        -32600,
        -32601,
        -32602,
        -32602,
        None,
        -32600,
        -32602,
        -32700,
    ]
    assert answers[6]["id"] == 9  # no "jsonrpc", but the caller still gets its id


@pytest.mark.asyncio
async def test_protocol_answers_batches():
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "nope"},
    ]
    (answer,) = await _answers(json.dumps(batch))
    assert [r["id"] for r in answer] == [1, 2]
    assert answer[0]["result"] == {}
    (answer,) = await _answers(json.dumps(batch[1:2]))
    assert answer is None


@pytest.mark.asyncio
async def test_protocol_negotiates_versions():
    def initialize(version):
        params = {"protocolVersion": version}
        return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})

    answers = await _answers(initialize("2024-11-05"), initialize("1999-01-01"))
    assert [a["result"]["protocolVersion"] for a in answers] == ["2024-11-05", "2025-06-18"]


def test_protocol_lists_tools_and_skips_notifications_and_blank_lines():
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = "\n\n".join(map(json.dumps, messages)) + "\n\n"
    result = CliRunner().invoke(cli, ["mcp", "serve"], input=stdin)
    assert result.exit_code == 0, result.output
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r["id"] for r in responses] == [1, 2]
    assert len(responses[1]["result"]["tools"]) == 3


def test_output_from_a_tool_goes_to_stderr(monkeypatch):
    async def noisy(*args):
        print("noise")
        return {"ok": True}

    monkeypatch.setattr("privyx.mcp._serve._call", noisy)
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    request["params"] = {"name": "privyx_scan", "arguments": {}}
    result = CliRunner().invoke(cli, ["mcp", "serve"], input=json.dumps(request) + "\n")
    assert json.loads(result.stdout)["id"] == 1
    assert "noise" in result.stderr


def test_stdio_is_utf8_whatever_the_locale():
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    request["params"] = {"name": "privyx_scan", "arguments": {"text": "café ana@example.com"}}
    process = _cli(env=env)
    out, err = process.communicate(json.dumps(request, ensure_ascii=False).encode() + b"\n", 30)
    assert process.returncode == 0, err
    findings = json.loads(json.loads(out)["result"]["content"][0]["text"])["findings"]
    assert findings[0]["start"] == 5


def test_one_ctrl_c_stops_the_server():
    process = _cli()
    process.stdin.write(b'{"jsonrpc": "2.0", "id": 1, "method": "ping"}\n')
    process.stdin.flush()
    assert json.loads(process.stdout.readline())["id"] == 1
    process.send_signal(signal.SIGINT)
    assert process.wait(10) == 130
    process.stdin.close()


def test_client_closing_stdout_exits_quietly():
    process = _cli()
    process.stdout.close()
    _, err = process.communicate(b'{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}\n' * 200, 30)
    assert process.returncode == 0
    assert err == b""


def test_lone_surrogate_and_internal_error_do_not_stop_the_server(monkeypatch):
    real = _handle

    async def flaky(message, *args):
        if message.get("id") == 2:
            raise RuntimeError("boom")
        return await real(message, *args)

    monkeypatch.setattr("privyx.mcp._serve._handle", flaky)
    lines = [
        '{"jsonrpc": "2.0", "id": "\\ud800", "method": "ping"}',
        '{"jsonrpc": "2.0", "id": 2, "method": "ping"}',
        '{"jsonrpc": "2.0", "id": 3, "method": "ping"}',
    ]
    result = CliRunner().invoke(cli, ["mcp", "serve"], input="\n".join(lines) + "\n")
    assert result.exit_code == 0, result.output
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r["id"] for r in responses] == ["\ud800", 2, 3]
    assert responses[1]["error"]["code"] == -32603


def test_output_below_python_goes_to_stderr():
    # A plugin that prints as it loads, through Python and straight to fd 1.
    script = (
        "import os, privyx.app._plugins as loader\n"
        "real = loader.load_plugins\n"
        "def noisy(*args):\n"
        "    print('noise from python', flush=True)\n"
        "    os.write(1, b'noise from fd\\n')\n"
        "    return real(*args)\n"
        "loader.load_plugins = noisy\n"
        "from privyx.cli.main import cli\n"
        "cli()\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script, "mcp", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out, err = process.communicate(b'{"jsonrpc": "2.0", "id": 1, "method": "ping"}\n', 30)
    assert process.returncode == 0, err
    assert [json.loads(line)["id"] for line in out.splitlines()] == [1]
    assert b"noise from python" in err and b"noise from fd" in err


@pytest.mark.asyncio
async def test_sanitize_saves_the_session_once(tmp_path):
    config = _sqlite(tmp_path)
    leaves = {f"k{i}": f"user{i}@example.com" for i in range(50)}
    (tmp_path / "data.json").write_text(json.dumps(leaves))
    app = Privyx(str(config))
    saves = 0
    async with app.engine() as engine:
        save = engine.vault.save

        async def counted(*args, **kwargs):
            nonlocal saves
            saves += 1
            return await save(*args, **kwargs)

        engine.vault.save = counted
        result = await _tool_result(
            {"name": "privyx_sanitize_file", "arguments": {"path": "data.json"}},
            app,
            tmp_path.resolve(),
        )
    assert not result.get("isError")
    assert saves == 1


def test_a_response_too_deep_to_write_does_not_stop_the_server(monkeypatch):
    # Deeper than any stack: from 3.14 the limit depends on the stack's size.
    deep: list = []
    for _ in range(1_000_000):
        deep = [deep]

    async def handle(message, *args):
        return {"jsonrpc": "2.0", "id": deep if message["id"] == 1 else message["id"], "result": {}}

    monkeypatch.setattr("privyx.mcp._serve._handle", handle)
    lines = [json.dumps({"jsonrpc": "2.0", "id": i, "method": "ping"}) for i in (1, 2)]
    result = CliRunner().invoke(cli, ["mcp", "serve"], input="\n".join(lines) + "\n")
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    assert [(r["id"], "error" in r) for r in responses] == [(None, True), (2, False)]


def test_the_mcp_group_has_serve():
    from privyx.cli.commands.mcp import mcp

    assert "serve" in mcp.commands


def test_nan_ids_get_valid_json():
    def strict(constant):
        raise AssertionError(f"not JSON: {constant}")

    lines = [
        '{"jsonrpc": "2.0", "id": NaN, "method": "ping"}',
        '{"jsonrpc": "2.0", "id": 1e999, "method": "ping"}',
    ]
    result = CliRunner().invoke(cli, ["mcp", "serve"], input="\n".join(lines) + "\n")
    responses = [json.loads(line, parse_constant=strict) for line in result.stdout.splitlines()]
    assert [r["error"]["code"] for r in responses] == [-32603, -32603]


@pytest.mark.asyncio
async def test_failed_cleanup_keeps_the_reason(tmp_path):
    from privyx.core import VaultError

    (tmp_path / "bad.json").write_text("{")
    app = Privyx()

    async def broken(*args, **kwargs):
        raise VaultError("vault down")

    async with app.engine() as engine:
        engine.delete_session = broken
        result = await _tool_result(
            {"name": "privyx_sanitize_file", "arguments": {"path": "bad.json"}},
            app,
            tmp_path.resolve(),
        )
    assert result["content"][0]["text"] == "file is not valid JSON"


@pytest.mark.asyncio
async def test_failed_write_leaves_no_output(tmp_path):
    # A lone surrogate survives masking but cannot be written as UTF-8.
    (tmp_path / "data.json").write_text('{"a": "\\ud800"}')
    args = {"path": "data.json", "output_path": "out.json"}
    _, error = await _run("privyx_sanitize_file", args, root=tmp_path)
    assert error
    assert not (tmp_path / "out.json").exists()


@pytest.mark.asyncio
async def test_a_batch_answer_that_cannot_be_written_spares_the_others():
    from privyx.mcp._serve import _dumps

    batch = (
        '[{"jsonrpc": "2.0", "id": 1, "method": "ping"},'
        ' {"jsonrpc": "2.0", "id": NaN, "method": "ping"}]'
    )
    (answer,) = await _answers(batch)
    written = json.loads(_dumps(answer), parse_constant=lambda c: pytest.fail(c))
    assert [(r["id"], "error" in r) for r in written] == [(1, False), (None, True)]
