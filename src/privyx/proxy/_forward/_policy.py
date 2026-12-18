"""Exact origin rules and request targets for the forward listener."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from privyx.config.schema import Settings

from privyx.config import ForwardOrigin, absolute_target, safe_path

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_TRANSITION = tuple(
    map(ipaddress.IPv6Network, ("64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16"))
)


def public_address(address: _Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return public_address(address.ipv4_mapped)
        if address.scope_id is not None or any(address in network for network in _TRANSITION):
            return False
    return address.is_global and not address.is_multicast and not address.is_reserved


def policy(
    settings: Settings,
) -> tuple[dict[ForwardOrigin, dict[str, str]], frozenset[ForwardOrigin]]:
    """Compile the configured origins into the same route map the pipeline uses."""
    from privyx.config.defaults import DEFAULT_BASE_URLS, DEFAULT_PROVIDERS
    from privyx.config.schema import ForwardOriginConfig
    from privyx.core import ConfigError

    config = settings.proxy.forward
    builtins: dict[str, list[Literal["openai", "responses", "anthropic", "gemini"]]] = {
        "openai": ["openai", "responses"],
        "anthropic": ["anthropic"],
        "google": ["gemini"],
        "xai": ["openai", "responses"],
    }
    protected: dict[ForwardOrigin, dict[str, str]] = {}
    entries = list(config.protect)
    try:
        blocked = {ForwardOrigin.configured(value) for value in config.block}
        bypass = {ForwardOrigin.configured(value) for value in config.bypass} - blocked
        for provider in config.providers:
            spec = DEFAULT_PROVIDERS[provider]
            base = str(spec.get("base_url") or DEFAULT_BASE_URLS[str(spec["type"])])
            origin, _, _ = absolute_target(base)
            entries.append(ForwardOriginConfig(origin=origin.url, dialects=builtins[provider]))
        for entry in entries:
            origin = ForwardOrigin.configured(entry.origin)
            prefix = entry.path_prefix
            if origin in blocked:
                continue
            routes = protected.setdefault(origin, {})
            for path, dialect in settings.proxy.routes.items():
                if dialect not in entry.dialects:
                    continue
                variants: tuple[str, ...] = (path,)
                if dialect == "gemini" and path.startswith("/*/"):
                    variants = tuple(
                        f"/{version}{path[2:]}" for version in ("v1", "v1beta", "v1alpha")
                    )
                for variant in variants:
                    route = prefix + variant
                    if route in routes and routes[route] != dialect:
                        raise ValueError("Conflicting Protect routes")
                    if not safe_path(route.replace("*", "model")):
                        raise ValueError("Invalid Protect route")
                    routes[route] = dialect
    except ValueError as exc:
        raise ConfigError(f"Invalid proxy.forward policy: {exc}") from None
    if any(origin.scheme != "https" for origin in bypass):
        raise ConfigError("proxy.forward.bypass allows HTTPS origins only")
    if protected.keys() & bypass:
        raise ConfigError("An origin cannot be both Protect and Bypass")
    if any(not routes for routes in protected.values()):
        raise ConfigError("Each Protect origin needs a route in proxy.routes")
    return protected, frozenset(bypass)


def validate(
    settings: Settings,
) -> tuple[dict[ForwardOrigin, dict[str, str]], frozenset[ForwardOrigin]]:
    from privyx.core import ConfigError

    config = settings.proxy.forward
    auth = config.auth
    if settings.server.host not in {"127.0.0.1", "::1"}:
        raise ConfigError("Forward mode requires server.host to be 127.0.0.1 or ::1")
    if settings.server.workers != 1 or any(settings.server.tls.model_dump().values()):
        raise ConfigError("Forward mode requires one worker and does not use server.tls")
    if settings.upstream_url:
        raise ConfigError("Forward mode does not use --upstream or upstream_url")
    if not settings.provider.forward_client_auth:
        raise ConfigError("Forward mode requires request-scoped client authentication")
    if (
        settings.proxy.tap
        or not settings.proxy.dlp_check
        or settings.session.strategy != "ephemeral"
    ):
        raise ConfigError(
            "Forward mode requires DLP and ephemeral sessions with proxy.tap disabled"
        )
    if not (auth.username.isascii() and auth.username.isprintable() and ":" not in auth.username):
        raise ConfigError("Forward mode requires a printable ASCII proxy username without a colon")
    if not (
        0 < len(auth.username) <= 128
        and 16 <= len(auth.password) <= 256
        and auth.password.isascii()
        and auth.password.isprintable()
    ):
        raise ConfigError(
            "Set proxy.forward.auth.password to a private 16–256 character ASCII secret"
        )
    if not settings.active_detectors or any(
        entry.type not in {"regex", "presidio", "local_ner"}
        for entry in settings.active_detectors.values()
    ):
        raise ConfigError(
            "Forward mode requires an enabled built-in local detector "
            "(regex, presidio, or local_ner)"
        )
    if settings.plugins.enabled and (settings.plugins.paths or settings.plugins.modules):
        raise ConfigError("Forward mode does not load plugins")
    if any(
        value.enabled and name not in {"audit", "metrics"}
        for name, value in settings.features.items()
    ):
        raise ConfigError("Forward mode supports the audit and metrics features only")
    protected, bypass = policy(settings)
    if any(origin.scheme == "https" for origin in protected) and not config.tls_interception:
        raise ConfigError("HTTPS Protect requires proxy.forward.tls_interception: true")
    return protected, bypass


def require_extra() -> None:
    from importlib.util import find_spec

    from privyx.core import ConfigError

    if any(find_spec(module) is None for module in ("h11", "httpcore", "certifi", "cryptography")):
        raise ConfigError("Forward mode requires the privyx[forward] extra")
