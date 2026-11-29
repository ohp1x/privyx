"""The ``env`` type: a tool that reads its base URL from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import field_validator

from privyx.agents._base import Agent, Endpoint, LaunchContext
from privyx.config.defaults import DEFAULT_AGENTS
from privyx.config.schema import env_names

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
        for key in self.endpoint_env(launch.command):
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
