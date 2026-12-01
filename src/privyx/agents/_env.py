"""The ``env`` type: a tool that reads its base URL from environment variables."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping
from pathlib import Path

from pydantic import field_validator

from privyx.agents._base import Agent, Endpoint, LaunchContext
from privyx.config.defaults import DEFAULT_AGENTS
from privyx.config.schema import env_names

#: Where a signed-in Grok Build sends chat when nothing else names an endpoint.
_GROK_CHAT_PROXY = "https://cli-chat-proxy.grok.com/v1"
_GROK_API_KEYS = ("XAI_API_KEY", "GROK_CODE_XAI_API_KEY")

#: For a command with no profile: the base-URL variables most tools read, by
#: provider type, and the path the proxy URL ends in for them.
FALLBACK_ENV: dict[str, tuple[tuple[str, ...], str]] = {
    "openai": (("OPENAI_BASE_URL", "OPENAI_API_BASE"), "/v1"),
    "anthropic": (("ANTHROPIC_BASE_URL",), ""),
    "google": (("GOOGLE_GEMINI_BASE_URL",), ""),
}


#: The vendor API of the built-in profiles of type ``env`` that name one vendor.
_COMMAND_VENDOR = {"openai": "openai", "grok": "openai", "gemini": "google"}


class EnvAgent(Agent):
    """A tool pointed at the proxy by ``env_vars`` alone.

    Its own endpoint is the first of ``endpoint_env`` that is set.  A
    multi-provider tool, whose destination cannot be told without reading its
    configuration, names none.
    """

    name = "env"

    class Options(Agent.Options):
        #: Variables that may hold the tool's own endpoint, in order; empty
        #: means those of the built-in profile named like the command's file.
        endpoint_env: list[str] = []

        _names = field_validator("endpoint_env")(env_names)

    options: Options

    def vendor_api(self, profile: str, command: str) -> str | None:
        return _COMMAND_VENDOR.get(profile) or _COMMAND_VENDOR.get(Path(command).name)

    def endpoint(self, launch: LaunchContext) -> Endpoint | None:
        keys = self.endpoint_env(launch.command)
        # Grok Build's session path ignores the public-API variable. Which of
        # the two it will call depends on the login, not on which is set first.
        if "GROK_CLI_CHAT_PROXY_BASE_URL" in keys:
            return _grok_endpoint(launch.environment)
        for key in keys:
            if value := launch.environment.get(key):
                return Endpoint(value, f"environment {key}")
        return None

    def endpoint_env(self, command: str) -> list[str]:
        """``endpoint_env``, or that of the built-in profile named like ``command``'s file.

        A plain ``command: aider``, with no ``extends``, relies on the latter.
        """
        if self.options.endpoint_env:
            return self.options.endpoint_env
        builtin = DEFAULT_AGENTS.get(Path(command).name, {}).get("endpoint_env", [])
        return list(builtin) if isinstance(builtin, list) else []


def _grok_endpoint(environment: Mapping[str, str]) -> Endpoint | None:
    """Where this Grok Build will send the conversation.

    A stored session, and a launch with no API key, both use the chat proxy.
    The public API is the fallback only when a key is set and no session is
    stored. An explicit URL wins over that default: the chat-proxy variable
    and ``~/.grok/config.toml`` for the session path, then the public-API
    variable for the key.
    """
    if _grok_session() or not any(environment.get(name) for name in _GROK_API_KEYS):
        if chat := environment.get("GROK_CLI_CHAT_PROXY_BASE_URL"):
            return Endpoint(chat, "environment GROK_CLI_CHAT_PROXY_BASE_URL")
        if chat := _grok_configured("cli_chat_proxy_base_url"):
            return Endpoint(chat, "Grok config endpoints.cli_chat_proxy_base_url")
        return Endpoint(_GROK_CHAT_PROXY, "Grok Build session")
    if environment.get("GROK_XAI_API_BASE_URL"):
        return Endpoint(environment["GROK_XAI_API_BASE_URL"], "environment GROK_XAI_API_BASE_URL")
    if api := _grok_configured("xai_api_base_url"):
        return Endpoint(api, "Grok config endpoints.xai_api_base_url")
    return None


def _grok_configured(key: str) -> str:
    """One ``[endpoints]`` URL from ``~/.grok/config.toml``, or empty."""
    path = Path.home() / ".grok" / "config.toml"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return ""
    endpoints = data.get("endpoints")
    value = endpoints.get(key) if isinstance(endpoints, dict) else None
    return value.strip() if isinstance(value, str) else ""


def _grok_session() -> bool:
    """Whether ``~/.grok/auth.json`` holds a login. The tokens are not read out."""
    path = Path.home() / ".grok" / "auth.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return False
    return isinstance(data, dict) and bool(data)
