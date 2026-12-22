"""The ``privyx`` command: its global options, and where each subcommand lives.

Each subcommand lives in its own module under ``privyx.cli.commands`` and is
imported only when it runs: ``privyx --help`` lists them from
:data:`COMMANDS`, which holds the line it shows for each, so it imports none
of them, nor the libraries they use.
"""

from __future__ import annotations

import importlib
import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import click

from privyx.version import __version__

#: Each command, in the order ``privyx --help`` lists them: where it is, and
#: its line there.
COMMANDS: dict[str, tuple[str, str]] = {
    "run": ("privyx.cli.commands.run:run", "Run TARGET with its traffic routed through Privyx."),
    "proxy": ("privyx.cli.commands.proxy:proxy", "Start the privacy proxy server."),
    "cert": (
        "privyx.cli.commands.cert:cert",
        "Manage the forward proxy CA and export its public certificate.",
    ),
    "mask": ("privyx.cli.commands.mask:mask", "Replace sensitive values with tokens, reversibly."),
    "unmask": (
        "privyx.cli.commands.mask:unmask",
        "Put the original values back, from a --map file or a --session id.",
    ),
    "detect": (
        "privyx.cli.commands.detect:detect",
        "Detect sensitive entities in text, or check a regex.",
    ),
    "scan": (
        "privyx.cli.commands.scan:scan",
        "Find names and secrets in a workspace for Privyx to mask.",
    ),
    "doctor": ("privyx.cli.commands.doctor:doctor", "Run diagnostic checks system-wide."),
    "config": (
        "privyx.cli.commands.config:config",
        "Show, change, and check the configuration.",
    ),
    "session": ("privyx.cli.commands.session:session", "List, show, and prune vault sessions."),
    "audit": ("privyx.cli.commands.audit:audit", "Summarize and follow the audit trail."),
    "hook": (
        "privyx.cli.commands.hook:hook",
        "Git hooks that stop a commit holding a secret or a Privyx placeholder.",
    ),
    "mcp": ("privyx.cli.commands.mcp:mcp", "Use Privyx with MCP servers (stdio)."),
    "features": (
        "privyx.cli.commands.features:features",
        "List the optional features, and switch them on or off.",
    ),
    "plugin": ("privyx.cli.commands.plugin:plugin", "List or create plugins."),
}


class LazyGroup(click.Group):
    """A group whose commands are imported when one runs, not when they are listed."""

    def __init__(
        self,
        *args: Any,
        lazy: Mapping[str, tuple[str, str]],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.lazy = lazy

    def list_commands(self, ctx: click.Context) -> list[str]:
        return list(self.lazy)

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        entry = self.lazy.get(cmd_name)
        if entry is None:
            return None
        where, _ = entry
        module, _, name = where.partition(":")
        command: click.Command = getattr(importlib.import_module(module), name)
        return command

    def resolve_command(
        self, ctx: click.Context, args: list[str]
    ) -> tuple[str | None, click.Command | None, list[str]]:
        name, *rest = args
        replacement = {
            "trust": "config trust",
            "lint": "config lint",
            "install-hook": "hook install",
            "pipe": "unmask --stream" if "--restore" in rest else "mask --stream",
        }.get(name)
        if name == "inspect":
            replacement = {
                "routes": "config routes",
                "session": "session show",
                "token": "session token",
                "regex": "detect --entity NAME or privyx detect --pattern REGEX",
            }.get(rest[0] if rest else "", "config routes, session, or detect")
        if replacement:
            ctx.fail(f"No such command {name!r}. Use 'privyx {replacement}'.")
        if name == "config" and rest[:1] == ["migrate"]:
            ctx.fail(
                "No such command 'config migrate'. Run 'privyx config migrate' with Privyx 0.3.5."
            )
        return super().resolve_command(ctx, args)

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except (click.NoSuchOption, click.BadOptionUsage) as exc:
            from privyx.cli._options import GLOBAL_OPTIONS

            replacement = GLOBAL_OPTIONS.get(exc.option_name)
            if exc.ctx is not None and exc.ctx.command_path == f"{ctx.command_path} config":
                replacement = {
                    "--show": "config show",
                    "--sources": "config show --sources",
                    "--schema": "config schema",
                    "--path": "config path",
                }.get(exc.option_name, replacement)
            if replacement:
                message = exc.format_message().rstrip(".")
                raise click.UsageError(f"{message}. Use 'privyx {replacement}'.", exc.ctx) from exc
            raise

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        with formatter.section("Commands"):
            formatter.write_dl([(name, line) for name, (_, line) in self.lazy.items()])


@click.group(cls=LazyGroup, lazy=COMMANDS)
@click.version_option(version=__version__, prog_name="privyx")
@click.option("--config", "-c", "config_path", default=None, help="Read this config file alone.")
@click.option(
    "--preset",
    "presets",
    multiple=True,
    help="Apply the settings of this preset under `presets` (repeatable; later ones win).",
)
@click.pass_context
def cli(ctx: click.Context, config_path: str | None, presets: tuple[str, ...]) -> None:
    """Privyx — AI data privacy gateway."""
    from privyx.cli._options import choose_presets, use_config

    if config_path is not None:
        use_config(ctx, config_path)
    if presets:
        choose_presets(ctx, presets)
    # The plugin groups defer migration until Click has selected a generator.
    if ctx.invoked_subcommand != "plugin":
        _adopt_earlier_files()


def _adopt_earlier_files() -> None:
    """Move what earlier versions kept outside ``~/.privyx`` into it.

    The anchor secret, so pseudonyms stay what they were, and the audit trail
    of ``privyx run``.  A file ``~/.privyx`` already has is never replaced.
    """
    home = os.path.expanduser("~")
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    state = os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")
    for earlier, name in (
        (Path(config, "privyx", "anchor.key"), "anchor.key"),
        (Path(state, "privyx", "audit.log"), "audit.log"),
    ):
        target = Path(home, ".privyx", name)
        if not earlier.is_file() or target.exists():
            continue
        from privyx.security.keys import make_private_dir

        try:
            make_private_dir(target.parent)
            shutil.move(earlier, target)
        except OSError:
            continue  # stays where it was
        click.echo(f"Moved {earlier} to {target}", err=True)


if __name__ == "__main__":
    cli()
