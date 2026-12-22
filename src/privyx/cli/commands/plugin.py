"""`privyx plugin` — inspect and create plugins."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from string import Template

import click

from privyx.cli._options import json_option
from privyx.cli.main import _adopt_earlier_files


@click.group()
@click.pass_context
def plugin(ctx: click.Context) -> None:
    """List or create plugins."""
    if ctx.invoked_subcommand != "new":
        _adopt_earlier_files()


@plugin.command("list")
@json_option
def list_plugins(as_json: bool) -> None:
    """List the plugins the config loads, what each adds, and the ones installed.

    An installed package is listed from its `privyx.plugins` entry point, and
    never loaded unless the config names it in `plugins.modules`.
    """
    from dataclasses import asdict

    from privyx.app import Privyx
    from privyx.core import PrivyxError

    try:
        found = Privyx().plugins.list()
    except PrivyxError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)
    if as_json:
        click.echo(json.dumps(asdict(found), indent=2))
        return
    loaded = ", ".join(f"{name} ({where})" for where, name in found.loaded)
    click.echo(f"plugins: {loaded or 'none loaded'}")
    for added in found.components:
        extends = f"   extends {added.extends}" if added.extends else ""
        click.echo(f"  {added.kind:<9} {added.name:<15} {added.source}{extends}")
    for name, value in found.installed:
        if not any(value.split(":")[0] == loaded_name for _, loaded_name in found.loaded):
            click.echo(f"installed, not loaded: {name} ({value})")


@plugin.group("new")
@click.pass_context
def new(ctx: click.Context) -> None:
    """Create a starter plugin."""
    if ctx.invoked_subcommand != "secret":
        _adopt_earlier_files()


@new.command("detector")
@click.option(
    "--name",
    required=True,
    help="Name for the detector and its directory, using lowercase words joined by underscores.",
)
def new_detector(name: str) -> None:
    """Create a detector plugin, a sample config, and a runnable test."""
    from privyx.app import Privyx
    from privyx.detectors import Detector

    _validate_name(name)
    if Privyx().registry(Detector).is_builtin(name):
        raise click.BadParameter(f"{name!r} is a built-in detector", param_hint="--name")

    destination = Path(name)
    files = {
        "detector.py": _DETECTOR.substitute(name=name, entity=name.upper()),
        "privyx.yaml": f"plugins:\n  paths: [./detector.py]\n\ndetectors:\n  {name!r}: {{}}\n",
        "test_detector.py": _DETECTOR_TEST,
    }
    _write_project(destination, files)
    click.echo(f"Created detector plugin in {destination}/")


@new.command("operator")
@click.option("--name", required=True, help="Name for the operator and its directory.")
def new_operator(name: str) -> None:
    """Create a one-way operator plugin, a sample config, and a runnable test."""
    from privyx.app import Privyx
    from privyx.operators import Operator

    _validate_name(name)
    if Privyx().registry(Operator).is_builtin(name):
        raise click.BadParameter(f"{name!r} is a built-in operator", param_hint="--name")

    files = {
        "sample_operator.py": _OPERATOR.substitute(name=name),
        "privyx.yaml": (
            f"plugins:\n  paths: [./sample_operator.py]\n\n"
            f"operator:\n  type: {name!r}\n  text: '[HIDDEN]'\n"
        ),
        "test_operator.py": _OPERATOR_TEST,
    }
    _write_project(Path(name), files)
    click.echo(f"Created operator plugin in {name}/")


def _validate_name(name: str) -> None:
    if re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", name) is None:
        raise click.BadParameter(
            "must start with a lowercase ASCII letter and use only lowercase ASCII letters "
            "and digits, with single underscores as separators",
            param_hint="--name",
        )


def _write_project(destination: Path, files: dict[str, str]) -> None:
    try:
        destination.mkdir()
    except FileExistsError as exc:
        raise click.ClickException(f"{destination} already exists") from exc
    except OSError as exc:
        raise click.ClickException(f"could not create {destination}: {exc.strerror}") from exc

    try:
        with ExitStack() as cleanup:
            cleanup.callback(destination.rmdir)
            for filename, content in files.items():
                path = destination / filename
                with path.open("x", encoding="utf-8") as file:
                    cleanup.callback(path.unlink)
                    file.write(content)
            cleanup.pop_all()
    except OSError as exc:
        raise click.ClickException(f"could not write {destination}: {exc}") from exc


@new.command("provider")
@click.option(
    "--name",
    required=True,
    help="Name for the provider and its directory, using lowercase words joined by underscores.",
)
def new_provider(name: str) -> None:
    """Create a provider plugin, a sample config, and a runnable test."""
    from privyx.app import Privyx
    from privyx.providers import Provider

    if re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", name) is None:
        raise click.BadParameter(
            "must start with a lowercase ASCII letter and use only lowercase ASCII letters "
            "and digits, with single underscores as separators",
            param_hint="--name",
        )
    if Privyx().registry(Provider).is_builtin(name):
        raise click.BadParameter(f"{name!r} is a built-in provider", param_hint="--name")

    destination = Path(name)
    files = {
        "provider.py": _PROVIDER.substitute(name=name),
        "privyx.yaml": f"plugins:\n  paths: [./provider.py]\n\nprovider:\n  type: {name}\n",
        "test_provider.py": _PROVIDER_TEST,
    }
    try:
        destination.mkdir()
    except FileExistsError as exc:
        raise click.ClickException(f"{destination} already exists") from exc
    except OSError as exc:
        raise click.ClickException(f"could not create {destination}: {exc.strerror}") from exc

    try:
        with ExitStack() as cleanup:
            cleanup.callback(destination.rmdir)
            for filename, content in files.items():
                path = destination / filename
                with path.open("x", encoding="utf-8") as file:
                    cleanup.callback(path.unlink)
                    file.write(content)
            cleanup.pop_all()
    except OSError as exc:
        raise click.ClickException(f"could not write {destination}: {exc}") from exc

    click.echo(f"Created provider plugin in {destination}/")


@new.command("policy")
@click.option(
    "--name",
    required=True,
    help="Name for the policy and its directory, using lowercase words joined by underscores.",
)
def new_policy(name: str) -> None:
    """Create a policy plugin, a sample config, and a runnable test."""
    from privyx.app import Privyx
    from privyx.policies import Policy

    if re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", name) is None:
        raise click.BadParameter(
            "must start with a lowercase ASCII letter and use only lowercase ASCII letters "
            "and digits, with single underscores as separators",
            param_hint="--name",
        )
    if Privyx().registry(Policy).is_builtin(name):
        raise click.BadParameter(f"{name!r} is a built-in policy", param_hint="--name")

    destination = Path(name)
    if destination.exists() or destination.is_symlink():
        raise click.ClickException(f"{destination} already exists")
    files = {
        "policy.py": _POLICY.substitute(name=name),
        "privyx.yaml": (
            f"plugins:\n  paths: [./policy.py]\n\npolicy:\n  type: {name}\n  excluded: []\n"
        ),
        "test_policy.py": _POLICY_TEST,
    }
    temporary = Path(tempfile.mkdtemp(prefix=f".{name}-", dir=destination.parent))
    try:
        for filename, content in files.items():
            (temporary / filename).write_text(content, encoding="utf-8")
        os.rename(temporary, destination)
    except OSError as exc:
        shutil.rmtree(temporary, ignore_errors=True)
        raise click.ClickException(f"could not write {destination}: {exc}") from exc
    click.echo(f"Created policy plugin in {destination}/")


_DETECTOR = Template(r"""import re

from privyx import Privyx
from privyx.core import Context, Detection
from privyx.detectors import Detector

# Replace this pattern with the format your detector should recognize.
_PATTERN = re.compile(r"\bDEMO-[0-9]{4}\b")


class SampleDetector(Detector):
    name = "$name"

    def detect_sync(self, text: str, context: Context) -> Detection:
        result = Detection()
        for match in _PATTERN.finditer(text):
            result.add(match.start(), match.end(), "$entity", match.group())
        return result


def setup(app: Privyx) -> None:
    app.add(SampleDetector)
""")

_DETECTOR_TEST = """from detector import SampleDetector

from privyx.core import Context
from privyx.testing import DetectorSuite


class TestSampleDetector(DetectorSuite):
    component = SampleDetector
    samples = {"Order DEMO-1234": ["DEMO-1234"]}

    def test_incomplete_id_is_ignored(self) -> None:
        assert not self.create().detect_sync("Order DEMO-123", Context()).spans
"""


_PROVIDER = Template(r"""from privyx import Privyx
from privyx.providers import GenericProvider


class SampleProvider(GenericProvider):
    name = "$name"
    default_url = "https://provider.example.com/v1"


def setup(app: Privyx) -> None:
    app.add(SampleProvider)
""")

_PROVIDER_TEST = """from provider import SampleProvider

from privyx.testing import ProviderSuite


class TestSampleProvider(ProviderSuite):
    component = SampleProvider
    options = {"api_key": "test-key"}
"""

_POLICY = Template(r"""from privyx import Privyx
from privyx.core import Context, Detection
from privyx.policies import Policy


class SamplePolicy(Policy):
    name = "$name"

    class Options(Policy.Options):
        excluded: list[str] = []

    options: Options

    def decide_sync(self, detection: Detection, context: Context) -> Detection:
        return Detection(
            [span for span in detection.spans if span.entity_type not in self.options.excluded],
            detection.cacheable,
        )


def setup(app: Privyx) -> None:
    app.add(SamplePolicy)
""")

_POLICY_TEST = """from privyx.testing import PolicySuite

from policy import SamplePolicy


class TestSamplePolicy(PolicySuite):
    component = SamplePolicy
    options = {"excluded": ["PHONE"]}
"""


_OPERATOR = Template("""from privyx import Privyx
from privyx.operators import RedactOperator


class SampleOperator(RedactOperator):
    # Originals cannot be restored after replacement.

    name = "$name"
    uses_anchor = False

    class Options(RedactOperator.Options):
        # RedactOperator uses this value as its fixed_text.
        text: str = "[HIDDEN]"


def setup(app: Privyx) -> None:
    app.add(SampleOperator)
""")

_OPERATOR_TEST = """from privyx.testing import OperatorSuite
from sample_operator import SampleOperator


class TestSampleOperator(OperatorSuite):
    component = SampleOperator
    options = {"text": "[PRIVATE]"}

    def test_configured_marker(self) -> None:
        assert self.create().fixed_text == "[PRIVATE]"
"""


@new.command("secret")
@click.option("--name", required=True, help="Scheme for the resolver and name of its directory.")
def new_secret(name: str) -> None:
    """Create an environment-backed secret resolver, a sample config, and an offline test."""
    from privyx.app import Privyx
    from privyx.secrets import RESERVED_SCHEMES, SecretResolver

    if re.fullmatch(r"[a-z][a-z0-9]*", name) is None:
        raise click.BadParameter(
            "use a lowercase ASCII letter followed by lowercase ASCII letters or digits",
            param_hint="--name",
        )
    if name in RESERVED_SCHEMES or Privyx().registry(SecretResolver).is_builtin(name):
        raise click.BadParameter(f"{name!r} is a reserved or built-in scheme", param_hint="--name")

    _write_project(
        Path(name),
        {
            "secret.py": _SECRET.substitute(name=name, prefix=name.upper()),
            "privyx.yaml": (
                f"plugins:\n  paths: [./secret.py]\n\nsecrets:\n  {name!r}: {{}}\n\n"
                f"provider:\n  api_key: {name}://TOKEN\n"
            ),
            "test_secret.py": _SECRET_TEST.substitute(name=name, prefix=name.upper()),
        },
    )
    click.echo(f"Created secret plugin in {name}/")


_SECRET = Template("""import os

from privyx import Privyx
from privyx.core import ConfigError
from privyx.secrets import SecretResolver


class SampleResolver(SecretResolver):
    name = "$name"

    class Options(SecretResolver.Options):
        prefix: str = "${prefix}_SECRET_"

    options: Options

    def resolve(self, reference: str, path: str) -> str:
        variable = self.options.prefix + reference.removeprefix("$name://")
        value = os.environ.get(variable)
        if value is None:
            raise ConfigError(f"{path}: environment variable is not set")
        return value


def setup(app: Privyx) -> None:
    app.add(SampleResolver)
""")

_SECRET_TEST = Template("""import pytest
from secret import SampleResolver

from privyx.testing import SecretResolverSuite


class TestSampleResolver(SecretResolverSuite):
    component = SampleResolver
    reference = "$name://TOKEN"
    secret = "offline-example"
    broken = "$name://MISSING"

    @pytest.fixture(autouse=True)
    def _environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("${prefix}_SECRET_TOKEN", self.secret)
        monkeypatch.delenv("${prefix}_SECRET_MISSING", raising=False)
""")
