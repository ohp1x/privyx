"""Manage the forward proxy certificate authority without changing OS trust."""

from __future__ import annotations

import json
import sys
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import click

from privyx.cli._options import json_option, report_diagnostics

if TYPE_CHECKING:
    from privyx.security import ForwardCAStatus


@click.group()
def cert() -> None:
    """Manage the forward proxy CA and export its public certificate."""


def _operate(action: str) -> ForwardCAStatus:
    from importlib.util import find_spec

    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        if find_spec("cryptography") is None:
            raise click.ClickException("CA management requires the privyx[forward] extra")
        from privyx.security import ForwardCA, ForwardCAError

        app = Privyx()
        ca_dir = (
            app.config.get("proxy.forward.ca_dir")
            if action == "status"
            else app.settings.proxy.forward.ca_dir
        )
        ca = ForwardCA(Path(ca_dir).expanduser())
        try:
            if action == "init":
                return ca.init()
            if action == "rotate":
                return ca.rotate()
            status = ca.status()
        except ForwardCAError as exc:
            raise click.ClickException(str(exc)) from None
    except PrivyxError as exc:
        raise click.ClickException(str(exc)) from None
    if status is None:
        raise click.ClickException("No forward CA. Run 'privyx cert init'.")
    return status


def _status(status: ForwardCAStatus) -> None:
    click.echo(f"SHA-256 fingerprint: {status.fingerprint}")
    click.echo(f"Valid from: {status.not_before.isoformat()}")
    click.echo(f"Valid through: {status.not_after.isoformat()}")


@cert.command()
def init() -> None:
    """Create the local CA if it does not exist."""
    _status(_operate("init"))


@cert.command()
@json_option
@click.option(
    "--check-expiry",
    type=click.IntRange(min=0),
    metavar="DAYS",
    help="Exit 1 if the CA expires within DAYS (inclusive) or has already expired.",
)
def status(as_json: bool, check_expiry: int | None) -> None:
    """Show the current public certificate's fingerprint and validity."""
    with report_diagnostics() if as_json else nullcontext():
        current = _operate("status")
    if as_json:
        click.echo(
            json.dumps(
                {
                    "fingerprint": current.fingerprint,
                    "not_before": current.not_before.isoformat(),
                    "not_after": current.not_after.isoformat(),
                },
                indent=2,
            )
        )
    else:
        _status(current)
    if check_expiry is not None:
        remaining = current.not_after - datetime.now(UTC)
        # Every possible remaining lifetime fits in timedelta's range.
        threshold = timedelta(days=min(check_expiry, timedelta.max.days))
        if remaining <= threshold:
            sys.exit(1)


@cert.command()
def export() -> None:
    """Write only the public CA certificate in PEM format to stdout."""
    with report_diagnostics():
        current = _operate("status")
    click.echo(current.public_pem, nl=False)


@cert.command()
@click.confirmation_option(prompt="Replace the forward CA? Existing clients will lose trust")
def rotate() -> None:
    """Create a new CA after stopping the forward proxy."""
    _status(_operate("rotate"))
