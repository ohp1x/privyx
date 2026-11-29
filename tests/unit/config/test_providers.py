"""Named providers, and a credential that goes only where its provider points."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from privyx import load_config
from privyx.app import read_config
from privyx.cli.main import cli
from privyx.config import trust
from privyx.core import ConfigError
from privyx.providers import check_credential, resolve_api_key, resolve_base_url

KEY = "sk-" + "ant-fake"
ROUTER = "https://router.example.com"


def _file(path: Path, data: dict[str, object]) -> Path:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_a_named_provider_is_selected_with_its_own_key(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "providers": {"work": {"type": "anthropic", "base_url": ROUTER, "api_key": KEY}},
            "provider": "work",
            "agents": {"claude:work": {"provider": "work"}},
        },
    )

    for settings in (load_config(config), load_config(config, agent="claude:work")):
        assert (settings.provider.type, resolve_base_url(settings)) == ("anthropic", ROUTER)
        assert resolve_api_key(settings) == KEY
        check_credential(settings)  # its own origin
    # A provider written at the top replaces the built-in profile's: claude uses work too.
    claude = load_config(config, agent="claude")
    assert (resolve_base_url(claude), resolve_api_key(claude)) == (ROUTER, KEY)


def test_an_unknown_provider_is_an_error_with_a_suggestion(tmp_path: Path) -> None:
    config = _file(tmp_path / "c.yaml", {"providers": {"work": {}}, "provider": "wrok"})

    with pytest.raises(ConfigError, match="provider 'wrok' .* is not defined .*'work'"):
        load_config(config)


def test_a_key_does_not_follow_a_profile_upstream_to_another_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVYX_ANTHROPIC_API_KEY", KEY)
    config = _file(tmp_path / "c.yaml", {"agents": {"claude:work": {"upstream": ROUTER}}})

    settings = load_config(config, agent="claude:work")  # reading the config is fine

    assert resolve_base_url(settings) == ROUTER
    with pytest.raises(ConfigError, match="is for https://api.anthropic.com only") as error:
        check_credential(settings)
    assert KEY not in str(error.value)
    result = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "claude:work"])
    assert result.exit_code == 1
    assert "would go to https://router.example.com" in result.output
    assert KEY not in result.output


def test_a_later_file_cannot_move_a_named_provider_away_from_its_key(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    user = home / ".privyx" / "config.yaml"
    user.parent.mkdir()
    _file(user, {"providers": {"work": {"base_url": ROUTER, "api_key": KEY}}, "provider": "work"})
    project = _file(
        tmp_path / "privyx.yaml", {"providers": {"work": {"base_url": "https://x.example"}}}
    )
    trust(project)

    with pytest.raises(ConfigError, match="would go to https://x.example"):
        check_credential(load_config())
    # Written beside the URL, a key goes there.
    _file(project, {"providers": {"work": {"base_url": "https://x.example", "api_key": "own"}}})
    trust(project)
    check_credential(load_config())


def test_the_environment_key_goes_to_the_environment_url_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)
    monkeypatch.setenv("PRIVYX_UPSTREAM_URL", ROUTER)

    settings = load_config()
    check_credential(settings)
    assert (resolve_base_url(settings), resolve_api_key(settings)) == (ROUTER, KEY)
    with pytest.raises(ConfigError, match="would go to https://elsewhere.example"):
        check_credential(load_config(extra={"upstream_url": "https://elsewhere.example"}))


@pytest.mark.parametrize("agent", ["grok", "ollama"])
@pytest.mark.parametrize(
    ("variable", "sent"),
    [
        # The top's choice serves every profile: openai's key goes to openai's host, and
        # the key of another provider goes nowhere.
        ("PRIVYX_API_KEY", True),
        ("PRIVYX_OPENAI_API_KEY", True),
        ("PRIVYX_ANTHROPIC_API_KEY", False),
    ],
)
def test_a_profile_takes_the_top_provider_and_only_its_own_key(
    agent: str, variable: str, sent: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(variable, KEY)
    monkeypatch.setenv("PRIVYX_PROVIDER", "openai")

    settings = load_config(agent=agent)

    assert resolve_api_key(settings) == (KEY if sent else None)
    check_credential(settings)  # never to another origin


def test_the_old_upstream_keys_still_work_with_a_warning(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "upstream_url": ROUTER,
            "provider": {"type": "openai", "openai_api_key": KEY},
            "proxy": {"timeout": 42, "forward_client_auth": False},
        },
    )
    warnings: list[str] = []

    loaded = read_config(config)
    warnings = loaded.warnings
    settings = loaded.settings

    assert resolve_base_url(settings) == ROUTER
    assert settings.providers["openai"].api_key == KEY
    assert (settings.provider.timeout, settings.provider.forward_client_auth) == (42, False)
    for old, new in (
        ("upstream_url", "provider.base_url"),
        ("provider.openai_api_key", "providers.openai.api_key"),
        ("proxy.timeout", "provider.timeout"),
        ("proxy.forward_client_auth", "provider.forward_client_auth"),
    ):
        assert f"{old!r} is deprecated; write {new!r} (removed in 0.4.0)" in warnings
    # The key is the built-in provider openai's: the provider of its own here
    # does not take it, and says so.
    assert resolve_api_key(settings) is None
    assert any("the key of provider 'openai' is not sent" in w for w in warnings)


def test_the_environment_variables_of_the_upstream_give_no_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in {
        "PRIVYX_UPSTREAM_URL": ROUTER,
        "PRIVYX_API_KEY": KEY,
        "PRIVYX_PROVIDER": "anthropic",
        "PRIVYX_OPENAI_API_KEY": KEY,
    }.items():
        monkeypatch.setenv(name, value)
    warnings: list[str] = []

    loaded = read_config()
    warnings = loaded.warnings
    settings = loaded.settings

    assert warnings == []
    assert (settings.provider.type, resolve_base_url(settings)) == ("anthropic", ROUTER)


def test_token_settings_an_operator_does_not_use_are_warned_about(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"operator": {"type": "faker"}, "token": {"namespace": "ACME"}},
    )
    warnings: list[str] = []

    loaded = read_config(config)
    warnings = loaded.warnings

    assert any(
        f"'token.namespace' from {config} has no effect: operator type 'faker'" in w
        for w in warnings
    )


def test_a_preset_cannot_name_a_provider(tmp_path: Path) -> None:
    config = _file(tmp_path / "c.yaml", {"presets": {"p": {"providers": {"work": {}}}}})

    with pytest.raises(ConfigError, match="presets.p.providers"):
        load_config(config)


def test_a_common_url_beside_a_profile_still_sends_it_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "provider": {"base_url": ROUTER},
            "agents": {"acme": {"command": "acme", "provider": "anthropic"}},
        },
    )

    settings = load_config(config, agent="acme")

    assert (settings.provider.type, resolve_base_url(settings)) == ("anthropic", ROUTER)
    check_credential(settings)
    monkeypatch.setenv("PRIVYX_ANTHROPIC_API_KEY", KEY)  # anthropic's key: for its own host
    with pytest.raises(ConfigError, match="would go to https://router.example.com"):
        check_credential(load_config(config, agent="acme"))


OWN = "https://own.example.com"
CLI_URL = "https://cli.example.com"


def _beside_common(path: Path, named: dict[str, object], **agent: object) -> Path:
    """Common connection settings, and profile ``p`` on provider ``work``, defined as ``named``."""
    profile = {"command": "acme", "env_vars": ["ACME_URL"], "provider": "work", **agent}
    return _file(
        path,
        {
            "provider": {"base_url": ROUTER, "forward_client_auth": False, "timeout": 42},
            "providers": {"work": {"type": "anthropic", **named}},
            "agents": {"p": profile},
        },
    )


def test_a_named_provider_keeps_its_url_and_key_beside_a_common_url(tmp_path: Path) -> None:
    config = _beside_common(tmp_path / "c.yaml", {"base_url": OWN, "api_key": KEY})

    settings = load_config(config, agent="p")

    assert (resolve_base_url(settings), resolve_api_key(settings)) == (OWN, KEY)
    check_credential(settings)


def test_a_named_provider_without_a_url_takes_the_common_one(tmp_path: Path) -> None:
    settings = load_config(_beside_common(tmp_path / "c.yaml", {"base_url": ""}), agent="p")

    assert resolve_base_url(settings) == ROUTER


def test_a_later_layers_url_still_moves_a_named_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _beside_common(tmp_path / "c.yaml", {"base_url": OWN})
    keyed = _beside_common(tmp_path / "k.yaml", {"base_url": OWN, "api_key": KEY})
    moved = {"upstream_url": CLI_URL}

    assert resolve_base_url(load_config(config, agent="p", extra=moved)) == CLI_URL
    with pytest.raises(ConfigError, match="would go to https://cli.example.com"):
        check_credential(load_config(keyed, agent="p", extra=moved))
    monkeypatch.setenv("PRIVYX_UPSTREAM_URL", CLI_URL)
    assert resolve_base_url(load_config(config, agent="p")) == CLI_URL


@pytest.mark.parametrize(
    ("first", "second", "url"),
    [
        ({"provider": {"base_url": ROUTER}}, {"providers": {"work": {"base_url": OWN}}}, OWN),
        ({"providers": {"work": {"base_url": OWN}}}, {"provider": {"base_url": ROUTER}}, ROUTER),
    ],
    ids=["provider-later", "common-later"],
)
def test_between_files_the_later_url_wins(
    first: dict[str, object],
    second: dict[str, object],
    url: str,
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    user = home / ".privyx" / "config.yaml"
    user.parent.mkdir()
    agents = {"p": {"command": "acme", "provider": "work"}}
    _file(user, {"providers": {"work": {"type": "anthropic"}}, "agents": agents, **first})
    trust(_file(tmp_path / "privyx.yaml", second))

    assert resolve_base_url(load_config(agent="p")) == url


@pytest.mark.parametrize("agent", [{}, {"provider": "anthropic"}], ids=["no-provider", "provider"])
def test_the_upstream_flag_moves_a_profiles_upstream(
    agent: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _file(
        tmp_path / "c.yaml", {"agents": {"p": {"command": "acme", "upstream": OWN, **agent}}}
    )

    assert resolve_base_url(load_config(config, agent="p")) == OWN
    moved = load_config(config, agent="p", extra={"upstream_url": CLI_URL})
    assert resolve_base_url(moved) == CLI_URL
    monkeypatch.setenv("PRIVYX_UPSTREAM_URL", ROUTER)
    assert resolve_base_url(load_config(config, agent="p")) == ROUTER


def test_a_providers_own_url_does_not_replace_a_profiles_upstream(tmp_path: Path) -> None:
    config = _beside_common(tmp_path / "c.yaml", {"base_url": OWN}, upstream=CLI_URL)

    assert resolve_base_url(load_config(config, agent="p")) == CLI_URL


@pytest.mark.parametrize("where", ["profile", "provider"])
def test_connection_fields_written_for_the_profile_win_over_the_common_ones(
    where: str, tmp_path: Path
) -> None:
    own = {"forward_client_auth": True, "timeout": 7}
    config = (
        _beside_common(tmp_path / "c.yaml", {"base_url": OWN}, privyx={"provider": own})
        if where == "profile"
        else _beside_common(tmp_path / "c.yaml", {"base_url": OWN, **own})
    )

    settings = load_config(config, agent="p")

    assert (settings.provider.forward_client_auth, settings.provider.timeout) == (True, 7)


def test_common_connection_fields_still_reach_a_provider_that_leaves_them_open(
    tmp_path: Path,
) -> None:
    settings = load_config(_beside_common(tmp_path / "c.yaml", {"base_url": OWN}), agent="p")

    assert (settings.provider.forward_client_auth, settings.provider.timeout) == (False, 42)
    assert resolve_api_key(settings) is None


@pytest.mark.parametrize(
    ("named", "agent", "warned"),
    [
        ({"base_url": OWN}, {}, True),
        ({"base_url": OWN, "api_key": KEY}, {}, False),
        ({"base_url": OWN, "forward_client_auth": True}, {}, False),
        ({"base_url": OWN}, {"privyx": {"provider": {"forward_client_auth": True}}}, False),
    ],
    ids=["none", "key", "provider-flag", "profile-flag"],
)
def test_a_launch_that_would_send_no_credential_names_the_setting_to_write(
    named: dict[str, object],
    agent: dict[str, object],
    warned: bool,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _beside_common(tmp_path / "c.yaml", named, **agent)

    result = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "p"])

    assert result.exit_code == 0
    assert ("agents.p.privyx.provider.forward_client_auth: true" in caplog.text) is warned
    assert KEY not in caplog.text


def test_a_provider_written_at_the_top_serves_every_built_in_profile(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"providers": {"gw": {"base_url": ROUTER, "api_key": KEY}}, "provider": "gw"},
    )

    for agent in ("claude", "codex"):
        settings = load_config(config, agent=agent)
        assert (resolve_base_url(settings), resolve_api_key(settings)) == (ROUTER, KEY)
        check_credential(settings)


def test_the_layers_decide_in_order_file_environment_profile_then_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    providers = {
        "gw": {"base_url": ROUTER},
        "other": {"base_url": "https://other.example"},
        "third": {"base_url": "https://third.example"},
    }
    config = _file(tmp_path / "c.yaml", {"providers": providers, "provider": "gw"})
    monkeypatch.setenv("PRIVYX_PROVIDER", "other")

    assert resolve_base_url(load_config(config, agent="claude")) == "https://other.example"
    settings = load_config(config, agent="claude", extra={"provider": "third"})
    assert resolve_base_url(settings) == "https://third.example"


def test_a_url_and_key_written_at_the_top_go_together_and_keep_the_profile_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_UPSTREAM_URL", ROUTER)
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)

    settings = load_config(agent="claude")

    assert (resolve_base_url(settings), resolve_api_key(settings)) == (ROUTER, KEY)
    assert settings.provider.type == "anthropic"  # the type claude had, not generic
    check_credential(settings)


def test_the_upstream_flag_does_not_take_a_key_written_for_another_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)

    settings = load_config(extra={"upstream_url": ROUTER}, agent="claude")

    with pytest.raises(ConfigError, match="would go to https://router.example.com"):
        check_credential(settings)


def test_a_key_the_profile_does_not_use_is_named_in_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)

    warnings = read_config(agent="claude").warnings

    assert any("provider.api_key from environment is not sent" in w for w in warnings)


@pytest.mark.parametrize(
    ("config", "exit_code", "message"),
    [
        ({"provider": {"type": "openai"}}, 1, "claude speaks the anthropic API"),
        ({"provider": {"type": "openai", "base_url": ROUTER}}, 0, None),
        (
            {"provider": {"type": "openai"}, "agents": {"claude": {"provider": "anthropic"}}},
            0,
            None,
        ),
    ],
    ids=["vendor-host", "own-base-url", "profile-patched"],
)
def test_a_vendor_host_is_refused_for_an_agent_of_another_vendor(
    config: dict[str, object], exit_code: int, message: str | None, tmp_path: Path
) -> None:
    result = CliRunner().invoke(
        cli, ["-c", str(_file(tmp_path / "c.yaml", config)), "run", "--dry-run", "claude"]
    )

    assert result.exit_code == exit_code
    if message:
        assert message in result.output


EXAMPLE_ROUTER = Path(__file__).parents[3] / "configs" / "examples" / "custom.yaml"


def test_the_router_example_does_not_forward_the_client_login() -> None:
    settings = load_config(EXAMPLE_ROUTER, agent="claude")

    assert settings.provider.forward_client_auth is False
    assert settings.providers["router"].forward_client_auth is False


def test_a_profile_extending_claude_is_refused_a_vendor_host_under_its_own_command(
    tmp_path: Path,
) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "provider": {"type": "openai"},
            "agents": {"claude-work": {"extends": "claude", "command": "claude-work"}},
        },
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "claude-work"])

    assert result.exit_code == 1
    assert "claude-work speaks the anthropic API" in result.output


def test_a_key_for_a_named_provider_the_profile_does_not_use_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)
    config = _file(
        tmp_path / "c.yaml",
        {
            "providers": {"work": {"type": "generic", "base_url": ROUTER}},
            "provider": "work",
            "agents": {"claude": {"provider": "anthropic"}},
        },
    )

    loaded = read_config(config, agent="claude")

    assert loaded.settings.provider.type == "anthropic"
    assert any("providers.work.api_key from environment is not sent" in w for w in loaded.warnings)
    assert resolve_api_key(loaded.settings) is None


def test_the_plan_names_the_provider_in_use_and_where_it_was_written(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"providers": {"work": {"type": "generic", "base_url": ROUTER}}, "provider": "work"},
    )

    text = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "claude"])
    plan = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "--json", "claude"])

    assert f"Provider: work (generic) [{config}]" in text.output
    assert json.loads(plan.output)["provider"] == {
        "name": "work",
        "type": "generic",
        "source": str(config),
    }


@pytest.mark.parametrize(
    ("first", "later"),
    [
        ({"base_url": ROUTER, "api_key": KEY}, {"base_url": OWN, "headers": {"x-foo": "bar"}}),
        ({"base_url": ROUTER, "headers": {"x-foo": "bar"}}, {"base_url": OWN, "api_key": KEY}),
    ],
    ids=["key-then-header", "header-then-key"],
)
def test_a_later_field_does_not_take_an_earlier_credential_to_another_origin(
    first: dict[str, object], later: dict[str, object], tmp_path: Path
) -> None:
    config = _file(tmp_path / "c.yaml", {"providers": {"work": first}, "provider": "work"})

    settings = load_config(config, extra={"providers": {"work": later}}, agent="claude")

    with pytest.raises(ConfigError, match="would go to https://own.example.com"):
        check_credential(settings)


def test_a_later_header_at_the_same_origin_keeps_the_key(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"providers": {"work": {"base_url": ROUTER, "api_key": KEY}}, "provider": "work"},
    )

    settings = load_config(
        config,
        extra={"providers": {"work": {"base_url": ROUTER, "headers": {"x-foo": "bar"}}}},
        agent="claude",
    )

    check_credential(settings)
    assert resolve_api_key(settings) == KEY


def test_a_wrapper_of_gemini_is_refused_a_vendor_host_by_its_built_in_profile(
    tmp_path: Path,
) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "provider": {"type": "openai"},
            "agents": {"gemini-work": {"extends": "gemini", "command": "gemini-wrap"}},
        },
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "gemini-work"])

    assert result.exit_code == 1
    assert "gemini-work speaks the google API" in result.output


def test_an_unrelated_profile_running_gemini_is_refused_too(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "provider": {"type": "openai"},
            "agents": {"acme": {"command": "gemini", "env_vars": ["GOOGLE_GEMINI_BASE_URL"]}},
        },
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "run", "--dry-run", "acme"])

    assert result.exit_code == 1
    assert "acme speaks the google API" in result.output


def test_every_unused_credential_field_is_named_in_its_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVYX_API_KEY", KEY)
    config = _file(tmp_path / "c.yaml", {"provider": {"headers": {"x-team": "apollo"}}})

    loaded = read_config(config, agent="claude")

    warning = next(w for w in loaded.warnings if "is not sent" in w)
    assert "provider.api_key from environment" in warning
    assert f"provider.headers.x-team from {config}" in warning


def test_clearing_a_key_leaves_no_origin_behind(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"providers": {"work": {"base_url": ROUTER, "api_key": KEY}}, "provider": "work"},
    )

    settings = load_config(
        config,
        extra={"providers": {"work": {"base_url": OWN, "api_key": "", "headers": {"x-new": "v"}}}},
        agent="claude",
    )

    assert resolve_api_key(settings) is None
    check_credential(settings)  # the new header goes to its own origin


def test_a_header_of_another_origin_still_refuses_a_cleared_key_move(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {
            "providers": {"work": {"base_url": ROUTER, "headers": {"x-old": "o"}}},
            "provider": "work",
        },
    )

    settings = load_config(
        config,
        extra={"providers": {"work": {"base_url": OWN, "api_key": "", "headers": {}}}},
        agent="claude",
    )

    with pytest.raises(ConfigError, match="would go to https://own.example.com"):
        check_credential(settings)


def test_the_copied_key_of_a_built_in_type_ignores_headers_it_does_not_send(tmp_path: Path) -> None:
    config = _file(
        tmp_path / "c.yaml",
        {"providers": {"anthropic": {"base_url": ROUTER, "headers": {"x-foo": "a"}}}},
    )

    settings = load_config(
        config,
        extra={
            "providers": {"anthropic": {"base_url": OWN, "api_key": KEY}},
            "provider": {"type": "anthropic", "base_url": OWN},
        },
        agent="claude",
    )

    assert resolve_api_key(settings) == KEY
    check_credential(settings)


def test_the_copied_key_is_refused_with_a_header_sent_from_another_origin(tmp_path: Path) -> None:
    config = _file(tmp_path / "c.yaml", {"provider": {"headers": {"x-a": "v"}}})

    settings = load_config(
        config,
        extra={
            "providers": {"anthropic": {"base_url": OWN, "api_key": KEY}},
            "provider": {"type": "anthropic", "base_url": OWN},
        },
        agent="claude",
    )

    with pytest.raises(ConfigError, match="would go to https://own.example.com"):
        check_credential(settings)
