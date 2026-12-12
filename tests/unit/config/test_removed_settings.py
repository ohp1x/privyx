"""The 0.3 config names rejected by the loader."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from privyx import load_config
from privyx.app import Privyx
from privyx.core import ConfigError
from privyx.operators import Operator

# Each case supplies a complete value for a single removed setting.
REMOVED = [
    ("host", "0.0.0.0", "server.host"),
    ("port", 8001, "server.port"),
    ("tls", {"certfile": "cert.pem", "keyfile": "key.pem"}, "server.tls"),
    ("log_level", "debug", "log.level"),
    ("logging", "json", "log.format"),
    ("log_file", "debug.log", "log.file"),
    ("detector", {"terms": {"PERSON": ["Alice"]}}, "detectors.regex"),
    ("detector", [{"patterns": {"CODE": "CODE-[0-9]+"}}], "detectors.regex"),
    ("detectors.own.type", "yaml", "'regex' with 'builtins: false'"),
    ("proxy.directive", True, "features.directive"),
    ("proxy.cache_control", True, "features.cache_control"),
    ("audit.enabled", False, "features.audit.enabled"),
    ("audit.path", "audit.log", "features.audit.path"),
    ("audit.prices", {"acme": {"input": 3, "output": 15}}, "features.audit.prices"),
    ("audit.tap", True, "proxy.tap"),
    ("audit.tap_dir", "taps", "proxy.tap_dir"),
    ("tracing", {"enabled": True}, "features.tracing"),
    ("upstream_url", "https://example.com", "provider.base_url"),
    ("proxy.forward_client_auth", False, "provider.forward_client_auth"),
    ("proxy.path_mapping", {"mode": "prefix"}, "provider.path_mapping"),
    ("proxy.timeout", 42, "provider.timeout"),
    ("proxy.connect_timeout", 12, "provider.connect_timeout"),
    ("proxy.max_connections", 24, "provider.max_connections"),
    ("provider.openai_api_key", "openai-example", "providers.openai.api_key"),
    ("provider.anthropic_api_key", "anthropic-example", "providers.anthropic.api_key"),
    ("provider.google_api_key", "google-example", "providers.google.api_key"),
    ("token.id_length", 8, "operator.id_length"),
    ("operator.length", 8, "operator.id_length"),
    ("operator.token", "[REMOVED]", "operator.text"),
    ("operator.type", "hash", "'pseudonym' with 'anchor.secret'"),
    ("anchor.type", "pasp", "'hmac'"),
]


def _setting(path: str, value: object) -> dict:
    for part in reversed(path.split(".")):
        value = {part: value}
    assert isinstance(value, dict)
    return value


@pytest.mark.parametrize("context", ["", "presets.demo.", "agents.codex.privyx."])
@pytest.mark.parametrize(("key", "value", "replacement"), REMOVED)
def test_removed_setting_names_its_replacement(
    tmp_path: Path, key: str, value: object, replacement: str, context: str
) -> None:
    if context.startswith("presets.") and key.startswith("provider."):
        pytest.skip("presets cannot select the upstream provider")
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump(_setting(context + key, value)), encoding="utf-8")

    with pytest.raises(ConfigError, match="unknown setting") as error:
        load_config(config)

    assert repr(context + key) in str(error.value)
    assert replacement in str(error.value)


@pytest.mark.parametrize("adapter", ["codex", "auto"])
def test_agent_adapter_names_its_replacement(tmp_path: Path, adapter: str) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump({"agents": {"work": {"command": "codex", "adapter": adapter}}}),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="unknown setting 'agents.work.adapter'.*'type'"):
        load_config(config)


_PLUGIN = """\
from privyx.agents import Agent
from privyx.core import TransformResult
from privyx.detectors import RegexDetector
from privyx.operators import Operator


class Acme(Operator):
    name = "acme"
    uses_anchor = False

    class Options(Operator.Options):
        length: int = 3
        token: str = "acme-default"
        yaml: str = ""

    async def pseudonymize(self, text, detection, session, context):
        return TransformResult(text=text, transformations=[])

    async def deanonymize(self, text, session, context):
        return TransformResult(text=text, transformations=[])


class Other(Acme):
    name = "other"


class YamlDetector(RegexDetector):
    name = "yaml"


class ReleaseAgent(Agent):
    name = "release-agent"

    class Options(Agent.Options):
        adapter: str = ""

    def argv(self, base_url, argv, endpoint):
        return argv


def setup(app):
    app.add(Acme)
    app.add(Other)
    app.add(YamlDetector)
    app.add(ReleaseAgent)
"""


@pytest.mark.parametrize("switch", [False, True])
def test_plugins_own_their_names_and_options(tmp_path: Path, switch: bool) -> None:
    plugin = tmp_path / "plug.py"
    plugin.write_text(_PLUGIN, encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "plugins": {"paths": [str(plugin)]},
                "detectors": {"own": {"type": "yaml"}},
                "operator": {"type": "acme", "length": 4, "token": "own", "yaml": "own"},
                "agents": {"work": {"type": "release-agent", "command": "acme", "adapter": "own"}},
                "presets": {"other": {"operator": {"type": "other"}}},
            }
        ),
        encoding="utf-8",
    )
    app = Privyx(config)
    settings = app._read(config, presets=["other"] if switch else []).settings
    options = settings.operator.model_dump(exclude={"type"})
    operator = app.registry(Operator).build(settings.operator.type, options)

    assert settings.detectors["own"].type == "yaml"
    assert settings.agents["work"].model_extra == {"adapter": "own"}
    assert operator.options.model_dump() == (
        {"length": 3, "token": "acme-default", "yaml": ""}
        if switch
        else {"length": 4, "token": "own", "yaml": "own"}
    )


@pytest.mark.parametrize(
    ("base", "agent", "presets", "expected"),
    [
        ("acme", None, [], (None, None)),
        ("acme", None, ["options"], (8, "preset")),
        ("acme", "codex", [], (9, "profile")),
        ("pseudonym", None, ["use-plugin", "options"], (8, "preset")),
        ("pseudonym", "codex", [], (9, "profile")),
    ],
)
def test_partial_operator_options_follow_the_selected_plugin(
    tmp_path: Path, base: str, agent: str | None, presets: list[str], expected: tuple
) -> None:
    plugin = tmp_path / "plug.py"
    plugin.write_text(_PLUGIN, encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "plugins": {"paths": [str(plugin)]},
                "operator": {"type": base},
                "presets": {
                    "use-plugin": {"operator": {"type": "acme"}},
                    "options": {"operator": {"length": 8, "token": "preset"}},
                },
                "agents": {
                    "codex": {
                        "presets": ["use-plugin"],
                        "privyx": {"operator": {"length": 9, "token": "profile"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    app = Privyx(config)
    operator = app._read(config, agent=agent, presets=presets).settings.operator
    options = operator.model_dump()

    assert operator.type == "acme"
    assert (options.get("length"), options.get("token")) == expected
    if base == "pseudonym":
        with pytest.raises(ConfigError, match=r"presets\.options\.operator\.length.*id_length"):
            app._read(config, presets=["options"])


@pytest.mark.parametrize("registered", [False, True])
def test_an_include_cannot_hide_a_removed_detector_type(tmp_path: Path, registered: bool) -> None:
    base = tmp_path / "base.yaml"
    base.write_text("detectors: {own: {type: yaml}}\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("include: base.yaml\ndetectors: {own: {type: regex}}\n", encoding="utf-8")

    if registered:
        plugin = tmp_path / "plug.py"
        plugin.write_text(_PLUGIN, encoding="utf-8")
        config.write_text(
            config.read_text(encoding="utf-8") + f"plugins: {{paths: ['{plugin}']}}\n",
            encoding="utf-8",
        )
        assert Privyx(config).settings.detectors["own"].type == "regex"
    else:
        with pytest.raises(ConfigError, match=r"detectors\.own\.type.*builtins: false"):
            load_config(config)
