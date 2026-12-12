"""Earlier spellings of CLI commands and options fail with the current spelling."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.cli.main import cli

REMOVED = [
    (["trust"], "config trust"),
    (["lint"], "config lint"),
    (["install-hook"], "hook install"),
    (["inspect", "routes"], "config routes"),
    (["inspect", "session", "example"], "session show"),
    (["inspect", "token", "<PRIVYX_EMAIL_1>"], "session token"),
    (["inspect", "regex", "EMAIL"], "detect --entity NAME"),
    (["pipe"], "mask --stream"),
    (["pipe", "--restore", "--session", "example"], "unmask --stream"),
    (["config", "--show"], "config show"),
    (["config", "--sources"], "config show --sources"),
    (["config", "--schema"], "config schema"),
    (["config", "--path"], "config path"),
    (["config", "migrate"], "with Privyx 0.3.5"),
    (["detect", "-c", "config.yaml", "alice@example.com"], "-c FILE COMMAND"),
    (["detect", "--config", "config.yaml", "alice@example.com"], "--config FILE COMMAND"),
    (["detect", "--preset", "demo", "alice@example.com"], "--preset NAME COMMAND"),
    (["run", "--dry-run", "codex", "-c", "config.yaml"], "-c FILE COMMAND"),
    (["run", "--dry-run", "codex", "-cconfig.yaml"], "-c FILE COMMAND"),
    (["run", "--dry-run", "codex", "-c"], "-c FILE COMMAND"),
]


@pytest.mark.parametrize(("args", "replacement"), REMOVED)
def test_removed_cli_name_names_its_replacement(args: list[str], replacement: str) -> None:
    result = CliRunner().invoke(cli, args)

    assert result.exit_code == 2, result.output
    assert replacement in result.stderr


def test_run_accepts_a_provider_name_that_looks_like_an_option(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "providers: {-custom: {type: openai, base_url: https://example.com/v1}}\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli, ["-c", str(config), "run", "--dry-run", "--provider", "-custom", "codex"]
    )

    assert result.exit_code == 0, result.output
    assert "example.com/v1" in result.output


@pytest.mark.parametrize(
    ("args", "replacement"),
    [
        (["-c", "config.yaml"], "-c FILE COMMAND"),
        (["--config=config.yaml"], "--config FILE COMMAND"),
        (["--preset", "demo"], "--preset NAME COMMAND"),
        ([], ""),
    ],
)
def test_mcp_wrap_separates_wrapper_and_server_options(
    monkeypatch: pytest.MonkeyPatch, args: list[str], replacement: str
) -> None:
    calls = []

    async def server(app, command, session_id):
        calls.append(command)
        return 0

    monkeypatch.setattr("privyx.mcp.wrap", server)
    command = ["example-mcp", "-c", "server.yaml", "--preset", "demo"]
    result = CliRunner().invoke(cli, ["mcp", "wrap", *args, "--", *command])

    if replacement:
        assert result.exit_code == 2, result.output
        assert replacement in result.stderr
        assert calls == []
    else:
        assert result.exit_code == 0, result.output
        assert calls == [tuple(command)]
