"""Options, messages, and stdio handling the commands share."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

import click

GLOBAL_OPTIONS = {
    "-c": "-c FILE COMMAND",
    "--config": "--config FILE COMMAND",
    "--preset": "--preset NAME COMMAND",
}


def reject_global_options[F: Callable[..., Any]](fn: F) -> F:
    """Reject misplaced global options on commands that forward unknown arguments."""

    def reject(ctx: click.Context, param: click.Parameter, value: str | None) -> None:
        if value is not None and isinstance(param, click.Option):
            raise click.NoSuchOption(param.opts[0], ctx=ctx)

    for option in GLOBAL_OPTIONS:
        fn = click.option(option, hidden=True, expose_value=False, is_eager=True, callback=reject)(
            fn
        )
    return fn


def use_config(ctx: click.Context, path: str) -> None:
    """Read config file ``path`` alone in the command ``ctx`` runs, as ``-c`` does.

    It is passed on as ``PRIVYX_CONFIG``, restored when the command ends.
    """
    previous = os.environ.get("PRIVYX_CONFIG")

    def restore() -> None:
        if previous is None:
            os.environ.pop("PRIVYX_CONFIG", None)
        else:
            os.environ["PRIVYX_CONFIG"] = previous

    ctx.call_on_close(restore)
    # Keep symlinks intact: relative includes use the given config's parent.
    os.environ["PRIVYX_CONFIG"] = str(Path(path).absolute())


def choose_presets(ctx: click.Context, presets: tuple[str, ...]) -> None:
    """Apply ``presets`` in every config the command ``ctx`` runs reads, as ``--preset`` does."""
    from privyx.config import CHOSEN_PRESETS

    token = CHOSEN_PRESETS.set(presets)
    ctx.call_on_close(lambda: CHOSEN_PRESETS.reset(token))


def fail(exc: Exception) -> NoReturn:
    """Say ``exc`` on stderr as the error, and exit with status 1."""
    click.echo(f"Error: {exc}", err=True)
    sys.exit(1)


def json_option[F: Callable[..., Any]](fn: F) -> F:
    """``--json``: write the data as JSON, for a program to read."""
    return click.option("--json", "as_json", is_flag=True, help="Write the result as JSON.")(fn)


def interrupt(signum: int, frame: Any) -> NoReturn:
    """A SIGINT handler that raises at once, even inside a blocking read or write."""
    raise KeyboardInterrupt


def drop_stdout() -> None:
    """Send what is left in stdout's buffer nowhere.

    Python flushes it at exit, which would fail again on a closed pipe, or
    block on a full one that nobody reads.
    """
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
