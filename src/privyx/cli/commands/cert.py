"""Manage the forward proxy certificate authority without changing OS trust."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import click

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

        ca = ForwardCA(Path(Privyx().settings.proxy.forward.ca_dir).expanduser())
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
def status() -> None:
    """Show the current public certificate's fingerprint and validity."""
    _status(_operate("status"))


@cert.command()
def export() -> None:
    """Write only the public CA certificate in PEM format to stdout."""
    click.echo(_operate("status").public_pem, nl=False)


@cert.command()
@click.confirmation_option(prompt="Replace the forward CA? Existing clients will lose trust")
def rotate() -> None:
    """Create a new CA after stopping the forward proxy."""
    _status(_operate("rotate"))
