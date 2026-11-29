"""Which provider a config selects, and where its credential may go.

A config names upstream connections under ``providers`` and selects one with
``provider: NAME``, or defines one of its own with a mapping there (the
inline one); a later layer's choice wins.  A profile selects its own with
``agents.<p>.provider``: a choice at the top in a later layer replaces it, and
one in the same layer does not.  A built-in profile's provider is the lowest
choice of all, so a provider written at the top replaces it, and so does a URL
written there.  A profile's own choice is moved, not replaced, by a URL written
at the top: its provider's credential stays with its own URL.  ``--provider``
picks one over everything.

A credential field (``api_key``, or one header) belongs to the definition it
is written in, and goes only to the ``base_url`` that definition had when that
field was written, or to its type's default.  A later layer that moves the URL
without rewriting the field leaves the field where it was.  ``PRIVYX_API_KEY`` and the common
``provider`` mapping belong to the provider selected above the profiles; a
profile that selects another one does not take them.  A destination from
elsewhere (a profile's ``upstream``, a common ``base_url`` while a profile
selects another provider) moves the requests, never the credential: the
provider refuses to start then (:func:`privyx.providers.check_credential`).
Until 0.4.0, the key of the built-in provider ``openai``, ``anthropic``, or
``google`` still goes first, as in 0.2, from a top-level provider of that
type whose requests go to the same origin as that key, with a warning.

What the top carries to a profile's provider fills what that provider leaves
open.  A field the provider or the profile writes, in the same layer or a
later one, is theirs; only a later layer's value at the top (``--upstream``,
``PRIVYX_UPSTREAM_URL``) moves it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from privyx.config._keys import leaves
from privyx.config.defaults import DEFAULT_BASE_URLS
from privyx.core import ConfigError

#: The fields that say where requests go, and how: a destination from
#: elsewhere carries them, never the credential.
_DESTINATION = (
    "base_url",
    "forward_client_auth",
    "path_mapping",
    "timeout",
    "connect_timeout",
    "max_connections",
)

#: The provider types that had a key setting of their own on the provider.
_TYPE_KEYS = ("openai", "anthropic", "google")

#: The layers whose profiles are built in: their provider is the lowest choice.
_BUILT_IN = ("defaults", "plugin defaults", "run defaults")

#: Operators that issue placeholder tokens, which ``token.*`` shapes.
TOKEN_OPERATORS = frozenset({"pseudonym", "hash", "encrypt"})


@dataclass
class Resolved:
    """The provider a config selects, as the loader hands it to the settings."""

    #: The definition in use, with a destination from elsewhere applied.
    provider: dict[str, Any]
    #: The named definitions, as written.
    providers: dict[str, dict[str, Any]]
    #: Where requests go when that is not the provider's own ``base_url``.
    upstream_url: str
    #: The ``base_url`` and ``type`` each credential field in use was written
    #: with; empty when the provider holds none, and it goes to its own URL.
    homes: tuple[tuple[str, str], ...] = ()
    #: Dotted setting paths, each with the layer that set it.
    sources: dict[str, str] = field(default_factory=dict)
    #: Settings that have no effect, said without their values.
    warnings: list[str] = field(default_factory=list)
    #: The name of the provider in use, ``""`` for the inline one.
    name: str = ""


def resolve_provider(
    layers: Sequence[tuple[str, Mapping[str, Any]]],
    projections: Mapping[str, Mapping[str, Any]],
    merge: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]],
    *,
    profile_layer: str = "",
) -> Resolved:
    """The provider ``layers`` select, and the home of its credential.

    Args:
        layers: The config's layers, lowest first.
        projections: The selected profile's ``provider`` and ``upstream``, by
            the layer each comes from.
        merge: Merges a definition with a layer's mapping for it.
        profile_layer: The layer of the profile's own ``privyx`` settings,
            whose ``provider`` is the profile's provider.

    Raises:
        ConfigError: If a provider named is not defined.
    """
    defs: dict[str, dict[str, Any]] = {"": {}}  # "" is the inline definition
    written: dict[str, dict[str, str]] = {"": {}}  # each definition's keys, and their layer
    # Each definition's credential fields, and the base_url and type each was written with.
    cred_home: dict[str, dict[str, tuple[str, str]]] = {}
    top = effective = ""
    named_at = ""
    dest: dict[str, Any] = {}
    dest_sources: dict[str, str] = {}
    # dest's URL is the profile's `upstream`: its provider's own URL does not replace it.
    pinned = False

    def settle(mapping: Mapping[str, Any]) -> None:
        """Let what ``mapping`` writes of the provider in use replace what the top carried."""
        for key in _DESTINATION:
            if _given(mapping, key) and not (key == "base_url" and pinned):
                dest.pop(key, None)
                dest_sources.pop(key, None)

    def edit(name: str, mapping: Mapping[str, Any], source: str) -> tuple[list[str], list[str]]:
        """Merge ``mapping`` into definition ``name``: the credential fields it wrote, and
        those it emptied.  An emptied field no longer has the origin it was written with.
        """
        defs[name] = merge(defs.get(name, {}), dict(mapping))
        paths = written.setdefault(name, {})
        for leaf in leaves(mapping):
            paths[".".join(leaf)] = source
        wrote: list[str] = []
        emptied: list[str] = []
        if "api_key" in mapping:
            (wrote if mapping["api_key"] else emptied).append("api_key")
        headers = mapping.get("headers")
        if isinstance(headers, dict):
            for key, value in headers.items():
                (wrote if value else emptied).append(f"headers.{key}")
        for field_name in emptied:
            cred_home.get(name, {}).pop(field_name, None)
        return wrote, emptied

    # Each top-level credential field, by the provider it was written for, and its layer.
    carried: dict[str, dict[str, str]] = {}
    for source, data in layers:
        keyed: dict[str, list[str]] = {}
        value = data.get("provider")
        own = source == profile_layer  # the profile's settings: its provider is theirs
        if isinstance(value, str) or (isinstance(value, dict) and "type" in value and not own):
            chosen = value if isinstance(value, str) else ""
            if not own:
                top = chosen
            # A choice in a later layer replaces the profile's, a built-in one too.
            effective = chosen
            named_at = source
            dest, dest_sources, pinned = {}, {}, False
        # The profile's own choice, above the layer's common one; the layer's
        # common URL below still sends it there, unless the profile has one too.
        projection = projections.get(source, {})
        if "provider" in projection:
            effective = str(projection["provider"])
            named_at = source
            dest, dest_sources, pinned = {}, {}, False
        for name, mapping in (data.get("providers") or {}).items():
            if not isinstance(mapping, dict):
                continue
            wrote, _ = edit(str(name), mapping, source)
            if wrote:
                keyed.setdefault(str(name), []).extend(wrote)
            if str(name) == effective:
                settle(mapping)
        url = data.get("upstream_url")
        if isinstance(value, dict) or url:
            mapping = dict(value) if isinstance(value, dict) else {}
            if url:
                mapping["base_url"] = url
            if not own and named_at in _BUILT_IN and _given(mapping, "base_url"):
                # A built-in profile takes a destination written at the top, with its provider.
                # Without a type of its own, that provider keeps the type the profile had.
                kept = defs.get(effective, {}).get("type")
                if kept and not _given(mapping, "type"):
                    mapping["type"] = kept
                effective, named_at = top, source
                dest, dest_sources, pinned = {}, {}, False
            target = effective if own else top
            wrote, emptied = edit(target, mapping, source)
            if wrote:
                keyed.setdefault(target, []).extend(wrote)
            if not own:
                carried.setdefault(target, {}).update(dict.fromkeys(wrote, source))
                for field_name in emptied:
                    carried.get(target, {}).pop(field_name, None)
            if target == effective:
                # A later layer's URL at the top moves a profile's `upstream` too.
                pinned = pinned and (own or not _given(mapping, "base_url"))
                settle(mapping)
            else:
                # The profile's provider goes there, without this credential,
                # and keeps what this layer writes for it.
                mine = (data.get("providers") or {}).get(effective)
                mine = mine if isinstance(mine, dict) else {}
                moved = {
                    key: mapping[key]
                    for key in _DESTINATION
                    if key in mapping and not _given(mine, key)
                }
                dest.update(moved)
                dest_sources.update(dict.fromkeys(moved, source))
                pinned = pinned and "base_url" not in moved
        if "upstream" in projection:
            dest["base_url"] = projection["upstream"]
            dest_sources["base_url"] = source
            pinned = True
        for name, fields in keyed.items():
            definition = defs[name]
            where = (str(definition.get("base_url") or ""), str(definition.get("type") or ""))
            for field_name in fields:
                cred_home.setdefault(name, {})[field_name] = where

    if effective not in defs:
        import difflib

        named = sorted(name for name in defs if name)
        match = difflib.get_close_matches(effective, named, n=1)
        hint = f" (did you mean {match[0]!r}?)" if match else ""
        raise ConfigError(
            f"provider {effective!r} from {named_at} is not defined{hint}; "
            f"define it under 'providers' (defined: {', '.join(named)})"
        )
    definition = defs[effective]
    base = str(definition.get("base_url") or "")
    provider = {key: value for key, value in definition.items() if key != "base_url"}
    provider.update({key: value for key, value in dest.items() if key != "base_url"})
    provider["base_url"] = base
    sources = {f"provider.{path}": src for path, src in written.get(effective, {}).items()}
    for key, src in dest_sources.items():
        if key != "base_url":
            sources.update({f"provider.{'.'.join(leaf)}": src for leaf in leaves({key: dest[key]})})
    sources["provider.type"] = named_at  # where the provider in use was chosen
    for name, paths in written.items():
        if name:
            sources.update({f"providers.{name}.{path}": src for path, src in paths.items()})
    upstream = str(dest.get("base_url") or "")
    if upstream:
        sources["upstream_url"] = dest_sources["base_url"]
    held = _held(definition)
    owners = _origins(cred_home.get(effective, {})) if held else ()
    warnings = []
    kind = str(definition.get("type") or "")
    typed = defs.get(kind, {}) if not effective and kind in _TYPE_KEYS else {}
    # The key copied from providers.<type> goes only to the origin it was written with;
    # the headers the provider in use sends are checked on their own, below.
    kind_key = cred_home.get(kind, {}).get("api_key")
    if typed.get("api_key") and kind_key and _reach(upstream or base, kind) == _reach(*kind_key):
        # 0.2 sent provider.<type>_api_key (PRIVYX_<TYPE>_API_KEY) before
        # provider.api_key: kept where that key may go, until 0.4.0.
        if definition.get("api_key"):
            sent = " in place of its own, which is deprecated: from 0.4.0 it sends its own"
        else:
            sent = f", which is deprecated: write 'provider: {kind}' (removed in 0.4.0)"
        warnings.append(
            f"the top-level provider of type {kind!r} sends the key of provider {kind!r}{sent}"
        )
        provider["api_key"] = typed["api_key"]
        sources["provider.api_key"] = written[kind]["api_key"]
        owners = tuple(dict.fromkeys((*owners, kind_key)))
    elif not held and _held(typed):
        warnings.append(
            f"the key of provider {kind!r} is not sent: the provider in use is the top-level "
            f"one of type {kind!r}; select the named one with 'provider: {kind}', or give the "
            "top-level one a key of its own"
        )
    for name, carried_fields in carried.items():
        if name == effective or not carried_fields:
            continue
        where_set = f"providers.{name}" if name else "provider"
        setting = ", ".join(
            f"{where_set}.{field_name} from {src}"
            for field_name, src in sorted(carried_fields.items())
        )
        if name:
            advice = (
                f"select {name!r} with 'provider' to send it, or give the key under the "
                "provider in use"
            )
        else:
            advice = "write its URL beside it (PRIVYX_UPSTREAM_URL) to send it"
        warnings.append(
            f"{setting} is not sent: the profile uses provider {effective!r} from {named_at}; "
            f"{advice}"
        )
    return Resolved(
        provider=provider,
        providers={name: definition for name, definition in defs.items() if name},
        upstream_url=upstream,
        homes=owners,
        sources=sources,
        warnings=warnings,
        name=effective,
    )


def token_warnings(merged: Mapping[str, Any], sources: Mapping[str, str]) -> list[str]:
    """A warning for each ``token`` setting an operator that issues no token leaves unused."""
    operator = merged.get("operator")
    kind = operator.get("type") if isinstance(operator, dict) else None
    if not isinstance(kind, str) or kind in TOKEN_OPERATORS:
        return []
    token = merged.get("token")
    return [
        f"'token.{key}' from {sources[f'token.{key}']} has no effect: operator type {kind!r} "
        "writes no placeholder tokens"
        for key in (token if isinstance(token, dict) else {})
        if sources.get(f"token.{key}", "defaults") != "defaults"
    ]


def origin(url: str) -> str:
    """``scheme://host[:port]`` of ``url``, its default port left out, lowercased."""
    parts = urlsplit(url if "://" in url else f"http://{url}")
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    default = {"http": 80, "https": 443}.get(parts.scheme.lower())
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme.lower()}://{shown}" + (f":{port}" if port and port != default else "")


def _reach(base: str, kind: str) -> str:
    """The origin a provider of type ``kind`` with ``base_url`` ``base`` sends to."""
    return origin(base or DEFAULT_BASE_URLS.get(kind, DEFAULT_BASE_URLS["generic"]))


def _origins(fields: Mapping[str, tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """The distinct base URLs and types a definition's credential fields were written with."""
    return tuple(dict.fromkeys(fields.values()))


def _given(mapping: Mapping[str, Any], key: str) -> bool:
    """Whether ``mapping`` gives ``key`` a value: an empty one leaves it open."""
    return mapping.get(key) not in (None, "")


def _held(definition: Mapping[str, Any]) -> bool:
    """Whether ``definition`` holds a credential: a key, or a header, whose name says nothing."""
    headers = definition.get("headers")
    return bool(definition.get("api_key")) or (isinstance(headers, dict) and any(headers.values()))
