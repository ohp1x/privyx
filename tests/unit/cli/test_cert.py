"""Forward CA status through the CLI with isolated certificate state."""

from __future__ import annotations

import json
import os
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


def test_status_with_options_does_not_resolve_secrets(
    ca_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from privyx.secrets import OnePasswordResolver

    def unexpected_lookup(*args: object) -> str:
        pytest.fail("CA monitoring asked a password manager for a secret")

    monkeypatch.setattr(OnePasswordResolver, "resolve", unexpected_lookup)
    monkeypatch.setenv("PRIVYX_PROXY__MODE", "forward")
    monkeypatch.setenv("PRIVYX_PROXY__FORWARD__AUTH__PASSWORD", "op://example/item/password")
    root = ForwardCA(ca_dir).init()

    result = CliRunner().invoke(cli, ["cert", "status", "--json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["fingerprint"] == root.fingerprint


@pytest.mark.parametrize("corrupt", [False, True])
@pytest.mark.parametrize("flags", [[], ["--json", "--check-expiry", "30"]])
def test_status_preserves_ca_errors(ca_dir: Path, corrupt: bool, flags: list[str]) -> None:
    private_file = ca_dir / "root.private.pem"
    if corrupt:
        ForwardCA(ca_dir).init()
        private_file.write_bytes(b"synthetic damaged CA data")
        error = "Forward CA state contains an invalid certificate or key."
    else:
        error = "No forward CA. Run 'privyx cert init'."

    result = CliRunner().invoke(cli, ["cert", "status", *flags])

    assert result.exit_code == 1, result.output
    assert result.stdout == ""
    assert result.stderr == f"Error: {error}\n"
    if corrupt:
        assert private_file.read_bytes() == b"synthetic damaged CA data"
    else:
        assert not ca_dir.exists()


@pytest.mark.parametrize("days", ["-1", "1.5"])
def test_status_rejects_invalid_days(days: str) -> None:
    result = CliRunner().invoke(cli, ["cert", "status", "--check-expiry", days])

    assert result.exit_code == 2
    assert "Invalid value for '--check-expiry'" in result.stderr
