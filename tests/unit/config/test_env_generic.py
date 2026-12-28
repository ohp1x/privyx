"""``PRIVYX_<PATH>``: a variable for every setting, beside the names of earlier versions."""

from __future__ import annotations

from pathlib import Path

import pytest

from privyx import load_config
from privyx.app import read_config
from privyx.core import ConfigError


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRIVYX_CONFIG", raising=False)
    monkeypatch.setenv("PRIVYX_NO_DISCOVERY", "1")


def test_a_path_with_double_underscores_sets_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVYX_SERVER__PORT", "8001")
    monkeypatch.setenv("PRIVYX_FEATURES__DIRECTIVE", "true")
    monkeypatch.setenv("PRIVYX_LOG__LEVEL", "debug")
    monkeypatch.setenv("PRIVYX_VAULT__TTL", "60")
    sources: dict[str, str] = {}

    loaded = read_config()
    sources = loaded.sources
    settings = loaded.settings

    assert settings.server.port == 8001  # read by the type of the setting
    assert settings.features["directive"].enabled is True
    assert settings.log.level == "debug"
    assert settings.vault.model_dump()["ttl"] == 60  # an option of the vault's type
    assert sources["server.port"] == "environment"


def test_a_name_matches_whatever_its_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVYX_server__Port", "8002")
    assert load_config().server.port == 8002


def test_text_stays_text_where_text_is_wanted(monkeypatch: pytest.MonkeyPatch) -> None:
    # YAML would read NO as false.
    monkeypatch.setenv("PRIVYX_TOKEN__NAMESPACE", "NO")
    assert load_config().token.namespace == "NO"


def test_a_list_or_a_mapping_is_read_as_yaml_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVYX_DETECTORS__REGEX__TERMS", "{PERSON: [john smith, alice]}")
    monkeypatch.setenv("PRIVYX_PLUGINS__MODULES", "[]")

    settings = load_config()

    assert settings.detectors["regex"].model_dump()["terms"] == {"PERSON": ["john smith", "alice"]}
    assert settings.plugins.modules == []


def test_an_entry_the_config_has_is_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("detectors:\n  presidio:\n    language: en\n", encoding="utf-8")
    monkeypatch.setenv("PRIVYX_DETECTORS__PRESIDIO__LANGUAGE", "id")
    monkeypatch.setenv("PRIVYX_AGENTS__CLAUDE__COMMAND", "my-claude")

    settings = load_config(config)

    assert settings.detectors["presidio"].model_dump()["language"] == "id"
    assert settings.agents["claude"].command == "my-claude"


@pytest.mark.parametrize(
    ("variable", "message"),
    [
        ("PRIVYX_SERVR__PORT", "no setting 'servr' (did you mean 'server'?)"),
        ("PRIVYX_SERVER__PROT", "no setting 'server.prot' (did you mean 'server.port'?)"),
        (
            "PRIVYX_DETECTORS__PRESIDIO__LANGUAGE",
            "'detectors' has no entry 'presidio'; add it in a config file",
        ),
        ("PRIVYX_SERVER__PORT__X", "'server.port' is a value"),
    ],
)
def test_a_name_that_is_no_setting_is_refused(
    monkeypatch: pytest.MonkeyPatch, variable: str, message: str
) -> None:
    monkeypatch.setenv(variable, "sk-" + "secret-value")

    with pytest.raises(ConfigError, match=f"{variable} names no setting") as caught:
        load_config()

    assert message in str(caught.value)
    assert "secret-value" not in str(caught.value)


@pytest.mark.parametrize(
    ("alias", "generic", "same"),
    [
        (("PRIVYX_PORT", "8001"), ("PRIVYX_SERVER__PORT", "8001"), True),
        (("PRIVYX_PORT", "8001"), ("PRIVYX_SERVER__PORT", "8002"), False),
        (("PRIVYX_AUDIT_ENABLED", "1"), ("PRIVYX_FEATURES__AUDIT__ENABLED", "true"), True),
        (("PRIVYX_AUDIT_ENABLED", "0"), ("PRIVYX_FEATURES__AUDIT__ENABLED", "true"), False),
    ],
)
def test_an_alias_and_the_generic_name_must_agree(
    monkeypatch: pytest.MonkeyPatch,
    alias: tuple[str, str],
    generic: tuple[str, str],
    same: bool,
) -> None:
    monkeypatch.setenv(*alias)
    monkeypatch.setenv(*generic)

    if same:
        load_config()
        return
    with pytest.raises(ConfigError, match=f"{alias[0]} and {generic[0]} set .* different values"):
        load_config()


def test_the_provider_url_follows_the_provider_the_environment_picks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_PROVIDER", "openai")
    monkeypatch.setenv("PRIVYX_PROVIDER__BASE_URL", "https://router.example.com/v1")
    monkeypatch.setenv("PRIVYX_PROVIDER__TIMEOUT", "30")

    settings = load_config()

    assert settings.provider.type == "openai"
    assert settings.provider.base_url == "https://router.example.com/v1"
    assert settings.provider.timeout == 30


def test_harvest_takes_a_name_without_double_underscores(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVYX_HARVEST", "true")
    monkeypatch.setenv("PRIVYX_TEST_SOMETHING_ELSE", "x")  # not a setting: left alone
    assert load_config().harvest is True


@pytest.mark.parametrize(
    ("env", "section", "key", "value"),
    [
        (
            {"PRIVYX_VAULT__TYPE": "sqlite", "PRIVYX_VAULT__DSN": "sqlite+aiosqlite:///x.db"},
            "vault",
            "dsn",
            "sqlite+aiosqlite:///x.db",
        ),
        (
            {"PRIVYX_VAULT": "sqlite", "PRIVYX_VAULT__DSN": "sqlite+aiosqlite:///x.db"},
            "vault",
            "dsn",
            "sqlite+aiosqlite:///x.db",
        ),
        (
            {"PRIVYX_VAULT": "redis", "PRIVYX_VAULT__REDIS_URL": "redis://localhost:6379/0"},
            "vault",
            "redis_url",
            "redis://localhost:6379/0",
        ),
        (
            {"PRIVYX_OPERATOR__TYPE": "redact", "PRIVYX_OPERATOR__TEXT": "[HIDDEN]"},
            "operator",
            "text",
            "[HIDDEN]",
        ),
    ],
)
def test_an_option_of_a_type_the_environment_sets_is_a_setting(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], section: str, key: str, value: str
) -> None:
    for name, text in env.items():
        monkeypatch.setenv(name, text)

    assert getattr(load_config(), section).model_dump()[key] == value


def test_an_option_the_type_from_the_environment_lacks_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_VAULT", "memory")
    monkeypatch.setenv("PRIVYX_VAULT__DSN", "sqlite+aiosqlite:///x.db")

    with pytest.raises(ConfigError, match="PRIVYX_VAULT__DSN names no setting"):
        load_config()


def test_both_names_of_a_type_must_agree_with_its_option_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_VAULT", "memory")
    monkeypatch.setenv("PRIVYX_VAULT__TYPE", "sqlite")
    monkeypatch.setenv("PRIVYX_VAULT__DSN", "sqlite+aiosqlite:///x.db")

    with pytest.raises(ConfigError, match="PRIVYX_VAULT and PRIVYX_VAULT__TYPE"):
        load_config()


def test_a_type_from_the_environment_keeps_a_reference_in_a_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        "agents:\n  other:\n    command: acme\n    env_vars: [ACME_URL]\n"
        "    env: {ACME_KEY: '${NOT_SET_HERE}'}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PRIVYX_VAULT__TYPE", "sqlite")
    monkeypatch.setenv("PRIVYX_VAULT__DSN", "sqlite+aiosqlite:///x.db")

    assert load_config(path).vault.model_dump()["dsn"] == "sqlite+aiosqlite:///x.db"


@pytest.mark.parametrize(
    ("alias", "path", "value"),
    [
        ("HOST", "SERVER__HOST", "0.0.0.0"),
        ("PORT", "SERVER__PORT", "8001"),
        ("SSL_CERTFILE", "SERVER__TLS__CERTFILE", "cert.pem"),
        ("SSL_KEYFILE", "SERVER__TLS__KEYFILE", "key.pem"),
        ("SSL_KEYFILE_PASSWORD", "SERVER__TLS__KEYFILE_PASSWORD", "example"),
        ("SSL_CA_CERTS", "SERVER__TLS__CA_CERTS", "ca.pem"),
        ("TLS_CERTFILE", "SERVER__TLS__CERTFILE", "cert.pem"),
        ("TLS_KEYFILE", "SERVER__TLS__KEYFILE", "key.pem"),
        ("TLS_KEYFILE_PASSWORD", "SERVER__TLS__KEYFILE_PASSWORD", "example"),
        ("TLS_CA_CERTS", "SERVER__TLS__CA_CERTS", "ca.pem"),
        ("LOG_LEVEL", "LOG__LEVEL", "debug"),
        ("LOGGING", "LOG__FORMAT", "json"),
        ("LOG_FILE", "LOG__FILE", "example.log"),
        ("API_KEY", "PROVIDER__API_KEY", "example-key"),
        ("UPSTREAM_URL", "PROVIDER__BASE_URL", "https://example.com"),
        ("OPENAI_API_KEY", "PROVIDERS__OPENAI__API_KEY", "example-key"),
        ("ANTHROPIC_API_KEY", "PROVIDERS__ANTHROPIC__API_KEY", "example-key"),
        ("GOOGLE_API_KEY", "PROVIDERS__GOOGLE__API_KEY", "example-key"),
        ("VAULT", "VAULT__TYPE", "redis"),
        ("VAULT_DSN", "VAULT__DSN", "sqlite+aiosqlite:///example.db"),
        ("REDIS_URL", "VAULT__REDIS_URL", "redis://localhost:6379/0"),
        ("VAULT_TTL", "VAULT__TTL", "60"),
        ("ANCHOR_SECRET", "ANCHOR__SECRET", "example-secret"),
        ("SESSION_STRATEGY", "SESSION__STRATEGY", "client"),
        ("ENCRYPT_KEY", "OPERATOR__KEY", "ab" * 32),
        ("TOKEN_FORMAT", "TOKEN__FORMAT", "[[{type}:{id}]]"),
        ("TOKEN_NAMESPACE", "TOKEN__NAMESPACE", "ACME"),
        ("DETECTOR_CACHE", "DETECTORS__REGEX__CACHE", "false"),
        ("AUDIT_ENABLED", "FEATURES__AUDIT__ENABLED", "false"),
        ("AUDIT_PATH", "FEATURES__AUDIT__PATH", "audit.log"),
        ("PLUGIN_PATHS", "PLUGINS__PATHS", "plugin.py"),
        ("PLUGIN_MODULES", "PLUGINS__MODULES", "example_plugin"),
    ],
)
def test_each_env_alias_matches_its_generic_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, alias: str, path: str, value: str
) -> None:
    monkeypatch.chdir(tmp_path)
    if alias == "ENCRYPT_KEY":
        monkeypatch.setenv("PRIVYX_OPERATOR__TYPE", "encrypt")
    if alias == "VAULT_DSN":
        monkeypatch.setenv("PRIVYX_VAULT__TYPE", "sqlite")
    if alias == "REDIS_URL":
        monkeypatch.setenv("PRIVYX_VAULT__TYPE", "redis")
    if alias.startswith("PLUGIN_"):
        (tmp_path / "plugin.py").write_text("def setup(app): pass\n", encoding="utf-8")
        (tmp_path / "example_plugin.py").write_text("def setup(app): pass\n", encoding="utf-8")
        monkeypatch.syspath_prepend(str(tmp_path))
    alias_name, generic_name = f"PRIVYX_{alias}", f"PRIVYX_{path}"
    generic_value = f"[{value}]" if alias.startswith("PLUGIN_") else value

    monkeypatch.setenv(alias_name, value)
    old = read_config()
    assert old.warnings == []
    monkeypatch.delenv(alias_name)

    monkeypatch.setenv(generic_name, generic_value)
    new = read_config()
    assert new.warnings == []
    assert new.settings.model_dump() == old.settings.model_dump()
    assert new.sources == old.sources

    monkeypatch.setenv(alias_name, value)
    monkeypatch.setenv(generic_name, "true" if value == "false" else "different")
    with pytest.raises(
        ConfigError, match=f"{alias_name} and {generic_name} set .* different values"
    ):
        read_config()


def test_env_provider_and_agent_selection_match_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = tmp_path / "config.yaml"
    agents = '{"codex": {"command": "my-codex"}}'
    config.write_text(f"provider: anthropic\nagents: {agents}\n", encoding="utf-8")
    expected = read_config(config)

    monkeypatch.setenv("PRIVYX_PROVIDER", "anthropic")
    monkeypatch.setenv("PRIVYX_AGENTS", agents)
    loaded = read_config()

    assert expected.warnings == loaded.warnings == []
    assert expected.settings.model_dump() == loaded.settings.model_dump()


@pytest.mark.parametrize("name", ["max_in_flight", "max_body_bytes"])
def test_server_limit_from_text_sources(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "limit.yaml"
    file.write_text(f'server: {{{name}: "${{LIMIT:-2}}"}}\n')
    assert getattr(load_config(file).server, name) == 2
    monkeypatch.setenv(f"PRIVYX_SERVER__{name.upper()}", "3")
    assert getattr(load_config(file).server, name) == 3


def test_server_config_round_trip(tmp_path: Path) -> None:
    from privyx.app import Privyx
    from privyx.config.schema import ServerConfig

    config = Privyx().config
    path = tmp_path / "server.yaml"
    for name in ("max_in_flight", "max_body_bytes"):
        assert config.get(f"server.{name}") is None
        assert config.explain(f"server.{name}").value is None
        assert name not in config.get("server")
    config.set("server", config.get("server"), file=path)
    assert load_config(path).server == ServerConfig()
    for server in [ServerConfig(), ServerConfig(max_in_flight=2, max_body_bytes=1024)]:
        assert ServerConfig.model_validate(server.model_dump()) == server
