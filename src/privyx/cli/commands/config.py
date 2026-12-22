"""`privyx config` — show, change, and check the configuration."""

from __future__ import annotations

import json
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Protocol, cast

import click

from privyx.cli._options import fail, json_option, report_diagnostics


class _ConfigLint(Protocol):
    checked: list[str]
    unchecked: list[str]
    warnings: list[str]
    terms: int
    spellings: int
    samples: int
    leaks: int
    advice: dict[str, list[Any]]


@click.group("config", invoke_without_command=True)
@click.pass_context
def config(ctx: click.Context) -> None:
    """Show, change, and check the configuration.

    Without a command, a summary of the settings in use.
    """
    if ctx.invoked_subcommand is None:
        _summary()


def _summary() -> None:
    from privyx.app import Privyx
    from privyx.core import PrivyxError
    from privyx.providers import resolve_base_url
    from privyx.security import redact
    from privyx.version import __version__

    try:
        settings = Privyx().settings
    except PrivyxError as exc:
        fail(exc)
    click.echo(f"Privyx {__version__}")
    click.echo(f"  Server: {settings.server.host}:{settings.server.port}")
    if settings.proxy.mode == "forward":
        click.echo("  Mode: forward")
        click.echo("  Upstream: per request")
    else:
        click.echo(f"  Upstream: {redact(resolve_base_url(settings), 'url')}")
        click.echo(f"  Provider: {settings.provider.type}")
    click.echo(f"  Vault: {settings.vault.type}")
    click.echo(f"  Session: {settings.session.strategy}")
    click.echo(f"  Detectors: {settings.detector_type}")
    click.echo(f"  Policy: {settings.policy.type}")
    click.echo(f"  Operator: {settings.operator.type}")


@config.command("show")
@click.option(
    "--sources",
    "with_sources",
    is_flag=True,
    help="Pair each setting with the layer it comes from.",
)
def show_cmd(with_sources: bool) -> None:
    """Show the settings in use as JSON, secrets masked."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError
    from privyx.security import redact

    try:
        loaded = Privyx().config.show()
    except PrivyxError as exc:
        fail(exc)
    values = redact(loaded.settings.model_dump(mode="json"))
    shown = _with_sources(values, loaded.sources) if with_sources else values
    click.echo(json.dumps(shown, indent=2))


def _with_sources(
    values: dict[str, Any], origins: dict[str, str], prefix: str = ""
) -> dict[str, Any]:
    """Pair redacted fields with their winning layer; model-only defaults have no origin."""
    result: dict[str, Any] = {}
    for key, value in values.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and value:
            result.update(_with_sources(value, origins, path + "."))
        else:
            result[path] = {"value": value, "source": origins.get(path, "defaults")}
    return result


@config.command("get")
@click.argument("key")
@json_option
def get(key: str, as_json: bool) -> None:
    """Show the value of KEY, such as server.port; secrets masked."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        value = Privyx().config.get(key, masked=True)
    except PrivyxError as exc:
        fail(exc)
    click.echo(_shown(value, as_json))


def _shown(value: Any, as_json: bool) -> str:
    if as_json or isinstance(value, dict | list):
        return json.dumps(value, indent=2 if isinstance(value, dict | list) else None)
    return "" if value is None else str(value).lower() if isinstance(value, bool) else str(value)


@config.command("explain")
@click.argument("key")
@json_option
def explain(key: str, as_json: bool) -> None:
    """Show KEY's value, where it comes from, its default, and its variables."""
    from dataclasses import asdict

    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        found = Privyx().config.explain(key)
    except PrivyxError as exc:
        fail(exc)
    if as_json:
        click.echo(json.dumps(asdict(found), indent=2))
        return
    click.echo(f"{found.key} = {_shown(found.value, False)}")
    click.echo(f"  source:  {found.source}")
    click.echo(f"  default: {_shown(found.default, False)}")
    env = found.env or "none: write it in a config file"
    if found.aliases:
        env += f" (also {', '.join(found.aliases)})"
    click.echo(f"  env:     {env}")
    for where in found.written:
        click.echo(f"  written: {where}")


def _scope(project: bool, file: Path | None) -> dict[str, Any]:
    return {"scope": "project" if project else "user", "file": file}


_PROJECT = click.option(
    "--project", is_flag=True, help="Write .privyx/settings.yaml here, not ~/.privyx/settings.yaml."
)
_FILE = click.option(
    "--file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write this file instead (needed with --config); one written by hand is backed up.",
)


@config.command("set")
@click.argument("key")
@click.argument("value")
@_PROJECT
@_FILE
def set_cmd(key: str, value: str, project: bool, file: Path | None) -> None:
    """Set KEY to VALUE in the settings file Privyx manages.

    VALUE is read by the type of the setting: `8001` for a port is a number,
    `[a, b]` a list.  It applies from the next start.  Config files written
    by hand are not changed, the managed one wins over them, unless named
    with --file: that one loses its comments, and is backed up first.
    """
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        changed = Privyx().config.set(key, value, **_scope(project, file))
    except PrivyxError as exc:
        fail(exc)
    click.echo(f"Set {changed.key} in {changed.file}")
    _report(changed)


@config.command("unset")
@click.argument("key")
@_PROJECT
@_FILE
def unset(key: str, project: bool, file: Path | None) -> None:
    """Remove KEY from the settings file Privyx manages."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        changed = Privyx().config.unset(key, **_scope(project, file))
    except PrivyxError as exc:
        fail(exc)
    click.echo(f"Removed {changed.key} from {changed.file}")
    _report(changed)


def _report(changed: Any) -> None:
    if changed.backup is not None:
        click.echo(
            f"  {changed.file} was rewritten without its comments; it was kept as {changed.backup}",
            err=True,
        )
    for where in changed.below:
        click.echo(f"  {where} also writes {changed.key}; the value from here is used")
    for where in changed.above:
        click.echo(f"  {where} also writes {changed.key}, and its value is used")


@config.command("path")
def path() -> None:
    """Show the config files in use, lowest precedence first."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        files = Privyx().config.files()
    except PrivyxError as exc:
        fail(exc)
    click.echo("\n".join(str(p) for p in files) or "defaults")


@config.command("schema")
def schema() -> None:
    """Print the JSON Schema of a config file, with the plugins' types."""
    from privyx.app import Privyx

    click.echo(json.dumps(Privyx().config.schema(), indent=2))


@config.command("validate")
@click.argument(
    "file", required=False, type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
def validate(file: Path | None) -> None:
    """Check the configuration, or FILE alone, and show its warnings."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        warnings = Privyx().config.validate(file)
    except PrivyxError as exc:
        fail(exc)
    for warning in warnings:
        click.echo(f"Warning: {warning}", err=True)
    click.echo("valid")


@config.command("edit")
@click.option("--project", is_flag=True, help="Edit this directory's config file instead.")
def edit(project: bool) -> None:
    """Open your config file in $EDITOR, then check it."""
    import os

    from privyx.app import Privyx
    from privyx.config import find_local_configs, is_trusted, trust
    from privyx.core import PrivyxError
    from privyx.security.keys import make_private_dir

    named = os.environ.get("PRIVYX_CONFIG")
    if named:
        target = Path(named)
    elif project:
        local = [p for p in find_local_configs() if p.name != "settings.yaml"]
        target = local[-1] if local else Path("privyx.yaml")
    else:
        target = Path.home() / ".privyx" / "config.yaml"
    trusted = project and target.exists() and is_trusted(target)
    make_private_dir(target.parent)
    click.edit(filename=str(target))
    if trusted:
        trust(target)  # your own edit
    try:
        warnings = Privyx().config.validate()
    except PrivyxError as exc:
        fail(exc)
    for warning in warnings:
        click.echo(f"Warning: {warning}", err=True)


@config.command("trust")
def trust() -> None:
    """Trust this directory's privyx.yaml and .privyx/ config files.

    A config file found in the working directory can load plugins and choose
    the upstream, so Privyx reads one only after you trust it here, and again
    after each change to it.
    """
    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        paths = Privyx().config.trust()
    except PrivyxError as exc:
        fail(exc)
    for trusted in paths:
        click.echo(f"Trusted {trusted}")


class _LintCommand(click.Command):
    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        private = False
        tokens = iter(args)
        for arg in tokens:
            if arg == "--":
                break
            if arg == "--expect-file" or arg.startswith("--expect-file="):
                private = True
                break
            if arg in ("--file", "--expect"):
                next(tokens, None)
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            if private:
                raise click.UsageError("Invalid lint arguments", ctx) from None
            raise


@config.command("lint", cls=_LintCommand)
@click.argument("text", required=False)
@click.option("--stdin", "use_stdin", is_flag=True, help="Read text from stdin")
@click.option(
    "--file", "file_path", metavar="PATH", type=click.Path(path_type=Path, dir_okay=False),
    help="Read text from a UTF-8 file",
)
@click.option("--expect", metavar="VALUE", help="Check every literal VALUE in the input")
@click.option(
    "--expect-file", type=click.Path(path_type=Path), help="Read literals from a UTF-8 JSON array"
)
@json_option
def lint(
    text: str | None,
    use_stdin: bool,
    file_path: Path | None,
    expect: str | None,
    expect_file: Path | None,
    as_json: bool,
) -> None:
    """Show spellings of your terms and built-in values that are not masked.

    --expect checks each literal occurrence in the input without adding it to the detector.

    Each term in the config is tried in other spellings (DB_JOHN, JOHN__SMITH,
    john%20smith, zero-width and fullwidth characters), and a few fake built-in
    values inside identifiers (host_10.0.0.1), through the configured regex
    detectors and policy.  A detector option is suggested only when a retry
    with it masks the value.  Terms from another file that no detector uses
    are reported first.  Exits 1 when a spelling is not fully masked.
    """
    import asyncio

    from privyx.app import Privyx
    from privyx.cli._private_lint import lint_findings, private_lint
    from privyx.core import PrivyxError

    if sum((text is not None, use_stdin, file_path is not None)) > 1:
        raise click.UsageError("Provide exactly one of TEXT, --stdin, or --file")
    if expect_file is not None and expect is not None:
        raise click.UsageError("Choose one of --expect or --expect-file")
    if expect_file is not None and text is None and not use_stdin and file_path is None:
        raise click.UsageError("--expect-file requires TEXT, --stdin, or --file")
    if expect is not None and not expect:
        raise click.UsageError("--expect VALUE must not be empty")
    if expect is not None and text is None and not use_stdin and file_path is None:
        raise click.UsageError("--expect requires TEXT, --stdin, or --file")
    input_text: str | None
    if file_path is not None:
        try:
            input_text = file_path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise click.UsageError("Cannot read --file as UTF-8 text") from exc
    else:
        try:
            input_text = sys.stdin.read() if use_stdin else text
        except (OSError, UnicodeError):
            if expect_file is not None:
                raise click.UsageError("Cannot read --stdin as text") from None
            raise
    if expect is not None and expect not in (input_text or ""):
        raise click.UsageError("--expect VALUE was not found in the input")
    if expect_file is not None:
        try:
            values = json.loads(expect_file.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            raise click.UsageError("Cannot read --expect-file as UTF-8 JSON") from None
        if not isinstance(values, list) or not values or not all(
            isinstance(value, str) and value for value in values
        ):
            raise click.UsageError("--expect-file requires a nonempty array of nonempty strings")
        literals = list(dict.fromkeys(values))
        if any(value not in (input_text or "") for value in literals):
            raise click.UsageError("An --expect-file value was not found in the input")
        assert input_text is not None
        try:
            findings = private_lint(input_text, literals)
        except Exception:
            raise click.ClickException("Could not check the input") from None
    elif input_text is not None:
        try:
            with report_diagnostics() if as_json else nullcontext():
                findings = lint_findings(input_text, expect)
        except PrivyxError as exc:
            fail(exc)
    if input_text is not None:
        if as_json:
            click.echo(json.dumps({"findings": findings, "leaks": len(findings)}, indent=2))
        else:
            for finding in findings:
                start, end = finding["start"], finding["end"]
                sample = (
                    f"{input_text[start:end]!r}  " if expect_file is None else ""
                )
                click.echo(
                    f"  {start}:{end}  {finding['state']:<7} "
                    f"{finding['entity']:<14} {sample}{finding['reason']}"
                )
            click.echo(
                "No leaks found."
                if not findings
                else f"Found {len(findings)} leak(s)."
            )
        sys.exit(1 if findings else 0)
    try:
        with report_diagnostics() if as_json else nullcontext():
            found = cast(_ConfigLint, asyncio.run(Privyx().diagnostics.lint()))
    except PrivyxError as exc:
        fail(exc)
    if as_json:
        counts = {
            "checked": len(found.checked),
            "unchecked": len(found.unchecked),
            "warnings": len(found.warnings),
            "terms": found.terms,
            "spellings": found.spellings,
            "samples": found.samples,
            "leaks": found.leaks,
        }
        click.echo(json.dumps(counts, indent=2))
        sys.exit(1 if found.leaks else 0)
    for warning in found.warnings:
        click.echo(f"warning: {warning}")
    for detector in found.unchecked:
        click.echo(f"Not checked: detector {detector}")
    if not found.checked:
        click.echo("No regex detector to check.")
        return
    for advice, missed in found.advice.items():
        click.echo(advice)
        for item in missed:
            click.echo(f"  {item.state:<7} {item.entity:<14} {item.text!r}")
    click.echo(
        f"Checked {_count(found.spellings, 'spelling')} of {_count(found.terms, 'term')} "
        f"and {_count(found.samples, 'built-in value')}: "
        + (f"{found.leaks} not fully masked." if found.leaks else "all masked.")
    )
    sys.exit(1 if found.leaks else 0)


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'s' * (n != 1)}"


@config.command("routes")
@json_option
@click.option("--check", metavar="URL", help="Preview the forward route for one URL offline.")
def routes(as_json: bool, check: str | None) -> None:
    """Show which request paths are masked, and with which wire schema."""
    from privyx.app import Privyx
    from privyx.core import PrivyxError
    from privyx.security import redact

    try:
        with report_diagnostics() if as_json else nullcontext():
            app = Privyx()
            if check is not None:
                decision, dialect = app.config.check_forward_route(check)
            else:
                found = app.config.routes()
                mapping = app.settings.provider.path_mapping
    except PrivyxError as exc:
        fail(exc)
    if check is not None:
        if as_json:
            preview = {"decision": decision, "scope": "routing"}
            if dialect is not None:
                preview["dialect"] = dialect
            click.echo(json.dumps(preview, indent=2))
        else:
            detail = f" ({dialect})" if dialect is not None else ""
            click.echo(f"{decision}{detail}\nRouting only.")
        return
    prefix = (
        mapping.strip_prefix if found.mode == "transparent" and mapping.mode == "prefix" else ""
    )
    if as_json:
        report = {
            "mode": found.mode,
            "routes": [{"path": path, "dialect": kind} for path, kind in found.routes.items()],
            "other": found.other_action,
        }
        if prefix:
            report["strip_prefix"] = prefix
        click.echo(json.dumps(report, indent=2))
        return
    click.echo(f"Mode: {found.mode}  Upstream: {redact(found.upstream, 'url')}")
    click.echo("")
    if prefix:
        click.echo(
            f"Requests outside prefix {prefix!r} return 404 before route matching. "
            "Routes and the action for other paths apply only within the prefix."
        )
        click.echo("")
    width = max(len("PATH"), *(len(p) for p in found.routes)) if found.routes else len("PATH")
    click.echo(f"{'PATH':<{width}}  SCHEMA")
    for route, kind in found.routes.items():
        click.echo(f"{route:<{width}}  {kind}")
    click.echo("")
    click.echo(f"Other paths: {found.other}")
