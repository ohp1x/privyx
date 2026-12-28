"""Forward CA status through the CLI with isolated certificate state."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.cli.commands import cert as cert_commands
from privyx.cli.main import cli
from privyx.security import ForwardCA, _forward_ca

ISSUED = datetime(2000, 1, 1, tzinfo=UTC)


@pytest.fixture
def ca_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pytest.importorskip("cryptography")
    if os.name == "nt":
        pytest.importorskip("win32security")
    elif os.name != "posix":
        pytest.skip("Requires POSIX or Windows private state")
    path = tmp_path.resolve() / "ca"
    monkeypatch.setenv("PRIVYX_PROXY__FORWARD__CA_DIR", str(path))
    monkeypatch.setattr(_forward_ca, "_now", lambda: ISSUED)
    return path


def test_status_keeps_default_text_for_an_expired_ca(ca_dir: Path) -> None:
    root = ForwardCA(ca_dir).init()
    result = CliRunner().invoke(cli, ["cert", "status"])

    assert result.exit_code == 0
    assert result.stderr == ""
    assert result.stdout == (
        f"SHA-256 fingerprint: {root.fingerprint}\n"
        f"Valid from: {root.not_before.isoformat()}\n"
        f"Valid through: {root.not_after.isoformat()}\n"
    )


@pytest.mark.parametrize(
    ("flags", "exit_code"),
    [([], 0), (["--json"], 0), (["--json", "--check-expiry", "0"], 1)],
)
def test_status_routes_plugin_diagnostics(
    ca_dir: Path, tmp_path: Path, flags: list[str], exit_code: int
) -> None:
    root = ForwardCA(ca_dir).init()
    plugin = tmp_path / "banner.py"
    plugin.write_text(
        "def setup(app):\n    print('Example plugin initialized')\n", encoding="utf-8"
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  paths: [{json.dumps(str(plugin))}]\n", encoding="utf-8")

    result = CliRunner().invoke(cli, ["-c", str(config), "cert", "status", *flags])

    assert result.exit_code == exit_code, result.output
    if "--json" in flags:
        assert json.loads(result.stdout) == {
            "fingerprint": root.fingerprint,
            "not_before": root.not_before.isoformat(),
            "not_after": root.not_after.isoformat(),
        }
        assert result.stderr == "Example plugin initialized\n"
    else:
        assert result.stdout == (
            "Example plugin initialized\n"
            f"SHA-256 fingerprint: {root.fingerprint}\n"
            f"Valid from: {root.not_before.isoformat()}\n"
            f"Valid through: {root.not_after.isoformat()}\n"
        )
        assert result.stderr == ""


@pytest.mark.parametrize(
    ("flags", "days", "offset", "exit_code"),
    [
        (["--json"], None, timedelta(days=1), 0),
        (["--json"], 30, -timedelta(microseconds=1), 0),
        (["--json"], 30, timedelta(), 1),
        (["--json"], 30, timedelta(microseconds=1), 1),
        ([], 0, -timedelta(microseconds=1), 0),
        ([], 0, timedelta(), 1),
        ([], 0, timedelta(microseconds=1), 1),
        (["--json"], 10**12, timedelta(days=-20), 1),
    ],
)
def test_status_output_and_expiry_exit(
    ca_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    flags: list[str],
    days: int | None,
    offset: timedelta,
    exit_code: int,
) -> None:
    root = ForwardCA(ca_dir).init()
    if days is not None and days <= 365:
        now = root.not_after - timedelta(days=days) + offset
    else:
        now = root.not_after + offset

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None) -> datetime:
            assert tz is UTC
            return now

    monkeypatch.setattr(cert_commands, "datetime", Clock)
    args = ["cert", "status", *flags]
    if days is not None:
        args.extend(["--check-expiry", str(days)])
    private_file = ca_dir / "root.private.pem"
    original = private_file.read_bytes()
    files = sorted(ca_dir.iterdir())

    result = CliRunner().invoke(cli, args)

    assert result.exit_code == exit_code, result.output
    assert result.stderr == ""
    if "--json" in flags:
        assert json.loads(result.stdout) == {
            "fingerprint": root.fingerprint,
            "not_before": root.not_before.isoformat(),
            "not_after": root.not_after.isoformat(),
        }
    else:
        assert result.stdout.startswith(f"SHA-256 fingerprint: {root.fingerprint}\n")
    assert private_file.read_bytes() == original
    assert sorted(ca_dir.iterdir()) == files


@pytest.mark.parametrize(
    ("args", "exit_code"),
    [
        (["status"], 0),
        (["status", "--json"], 0),
        (["status", "--check-expiry", "0"], 1),
        (["status", "--json", "--check-expiry", "0"], 1),
        (["export"], 0),
    ],
)
@pytest.mark.parametrize("env_override", [False, True])
def test_read_only_commands_do_not_resolve_secrets(
    ca_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    exit_code: int,
    env_override: bool,
) -> None:
    from privyx.core import ConfigError
    from privyx.secrets import OnePasswordResolver

    calls = []

    def unavailable(*args: object) -> str:
        calls.append("resolve")
        raise ConfigError("example credential store unavailable")

    monkeypatch.setattr(OnePasswordResolver, "resolve", unavailable)
    config = tmp_path / "config.yaml"
    configured = tmp_path / "unused-ca" if env_override else ca_dir
    config.write_text(
        "proxy:\n  mode: forward\n  forward:\n"
        f"    ca_dir: {json.dumps(str(configured))}\n"
        "    auth:\n      password: op://example/item/password\n",
        encoding="utf-8",
    )
    if not env_override:
        monkeypatch.delenv("PRIVYX_PROXY__FORWARD__CA_DIR")
    root = ForwardCA(ca_dir).init()
    private_file = ca_dir / "root.private.pem"
    before = private_file.read_bytes()
    files = sorted(ca_dir.iterdir())

    result = CliRunner().invoke(cli, ["-c", str(config), "cert", *args])

    assert calls == []
    assert result.exit_code == exit_code, result.output
    assert result.stderr == ""
    if args[0] == "export":
        assert result.stdout_bytes == root.public_pem
    elif "--json" in args:
        assert json.loads(result.stdout) == {
            "fingerprint": root.fingerprint,
            "not_before": root.not_before.isoformat(),
            "not_after": root.not_after.isoformat(),
        }
    else:
        assert result.stdout == (
            f"SHA-256 fingerprint: {root.fingerprint}\n"
            f"Valid from: {root.not_before.isoformat()}\n"
            f"Valid through: {root.not_after.isoformat()}\n"
        )
    assert private_file.read_bytes() == before
    assert sorted(ca_dir.iterdir()) == files
    assert not (tmp_path / "unused-ca").exists()


def test_export_writes_only_the_public_pem(ca_dir: Path, tmp_path: Path) -> None:
    root = ForwardCA(ca_dir).init()
    plugin = tmp_path / "banner.py"
    plugin.write_text(
        "def setup(app):\n    print('Example plugin initialized')\n", encoding="utf-8"
    )
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  paths: [{json.dumps(str(plugin))}]\n", encoding="utf-8")

    result = CliRunner().invoke(cli, ["-c", str(config), "cert", "export"])

    assert result.exit_code == 0, result.output
    assert result.stdout_bytes == root.public_pem
    assert result.stderr == "Example plugin initialized\n"


def test_export_uses_selected_preset(
    ca_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = ForwardCA(ca_dir).init()
    monkeypatch.delenv("PRIVYX_PROXY__FORWARD__CA_DIR")
    config = tmp_path / "config.yaml"
    config.write_text(
        f"proxy: {{forward: {{ca_dir: {json.dumps(str(tmp_path / 'unused-ca'))}}}}}\n"
        "presets:\n  local-ca:\n    proxy:\n      forward:\n"
        f"        ca_dir: {json.dumps(str(ca_dir))}\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "--preset", "local-ca", "cert", "export"])

    assert result.exit_code == 0, result.output
    assert result.stdout_bytes == root.public_pem
    assert result.stderr == ""
    assert not (tmp_path / "unused-ca").exists()


@pytest.mark.parametrize("args", [["init"], ["rotate", "--yes"]])
def test_mutating_commands_still_load_resolved_settings(
    ca_dir: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    from privyx.core import ConfigError
    from privyx.secrets import OnePasswordResolver

    def unavailable(*args: object) -> str:
        raise ConfigError("example credential store unavailable")

    monkeypatch.setattr(OnePasswordResolver, "resolve", unavailable)
    monkeypatch.setenv("PRIVYX_PROXY__FORWARD__AUTH__PASSWORD", "op://example/item/password")
    root = ForwardCA(ca_dir).init()

    result = CliRunner().invoke(cli, ["cert", *args])

    assert result.exit_code == 1, result.output
    assert result.stderr == "Error: example credential store unavailable\n"
    assert ForwardCA(ca_dir).status() == root


@pytest.mark.parametrize("corrupt", [False, True])
@pytest.mark.parametrize(
    "args", [["status"], ["status", "--json", "--check-expiry", "30"], ["export"]]
)
def test_read_only_commands_preserve_ca_errors(
    ca_dir: Path, corrupt: bool, args: list[str]
) -> None:
    private_file = ca_dir / "root.private.pem"
    if corrupt:
        ForwardCA(ca_dir).init()
        private_file.write_bytes(b"synthetic damaged CA data")
        error = "Forward CA state contains an invalid certificate or key."
    else:
        error = "No forward CA. Run 'privyx cert init'."

    result = CliRunner().invoke(cli, ["cert", *args])

    assert result.exit_code == 1, result.output
    assert result.stdout == ""
    assert result.stderr == f"Error: {error}\n"
    if corrupt:
        assert private_file.read_bytes() == b"synthetic damaged CA data"
    else:
        assert not ca_dir.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("args", [["status"], ["status", "--json"], ["export"]])
@pytest.mark.parametrize("location", ["directory", "record"])
def test_read_only_commands_refuse_insecure_state(
    ca_dir: Path, args: list[str], location: str
) -> None:
    ForwardCA(ca_dir).init()
    private_file = ca_dir / "root.private.pem"
    target = ca_dir if location == "directory" else private_file
    original_mode = stat.S_IMODE(target.stat().st_mode)
    insecure_mode = 0o750 if location == "directory" else 0o640
    target.chmod(insecure_mode)
    try:
        result = CliRunner().invoke(cli, ["cert", *args])
        assert result.exit_code == 1, result.output
        assert result.stdout_bytes == b""
        assert result.stderr == (
            "Error: Cannot access forward CA state. Check the path, ownership and permissions.\n"
        )
        assert stat.S_IMODE(target.stat().st_mode) == insecure_mode
    finally:
        target.chmod(original_mode)


@pytest.mark.parametrize("days", ["-1", "1.5"])
def test_status_rejects_invalid_days(days: str) -> None:
    result = CliRunner().invoke(cli, ["cert", "status", "--check-expiry", days])

    assert result.exit_code == 2
    assert "Invalid value for '--check-expiry'" in result.stderr
