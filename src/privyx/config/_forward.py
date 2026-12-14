"""Canonical origin and path syntax shared by forward settings and transport."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

Scheme = Literal["http", "https"]
_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
_AUTHORITY = re.compile(r"([a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?\Z")
_PATH = re.compile(r"/(?:[A-Za-z0-9._~:-]+/)*[A-Za-z0-9._~:-]*\Z")


@dataclass(frozen=True, slots=True)
class ForwardOrigin:
    scheme: Scheme
    host: str
    port: int

    @property
    def url(self) -> str:
        port = "" if self.port == (443 if self.scheme == "https" else 80) else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}"

    @classmethod
    def authority(cls, text: str, scheme: Scheme, *, connect: bool = False) -> ForwardOrigin:
        match = _AUTHORITY.fullmatch(text)
        if match is None or (connect and match[2] is None):
            raise ValueError("Invalid authority")
        host = match[1].lower()
        port = int(match[2]) if match[2] is not None else (443 if scheme == "https" else 80)
        if (
            not _HOST.fullmatch(host)
            or len(host) > 253
            or host.rsplit(".", 1)[1].isdigit()
            or host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
            or not 1 <= port <= 65535
        ):
            raise ValueError("Invalid authority")
        return cls(scheme, host, port)

    @classmethod
    def configured(cls, text: str) -> ForwardOrigin:
        origin, path, query = absolute_target(text)
        if path != "/" or query or "?" in text:
            raise ValueError("Configure an origin without a path or query")
        return origin


def absolute_target(target: str) -> tuple[ForwardOrigin, str, str]:
    # urlsplit normalizes whitespace. Reject it before deriving an origin.
    if any(ord(char) <= 32 or ord(char) >= 127 for char in target) or "#" in target:
        raise ValueError("Invalid target")
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("Expected an absolute HTTP target")
    scheme: Scheme = "https" if parts.scheme == "https" else "http"
    return ForwardOrigin.authority(parts.netloc, scheme), parts.path or "/", parts.query


def origin_target(target: str) -> tuple[str, str]:
    path, _, query = target.partition("?")
    if "#" in target or not safe_path(path):
        raise ValueError("Invalid request path")
    return path, query


def safe_path(path: str) -> bool:
    return bool(_PATH.fullmatch(path)) and not {".", ".."}.intersection(path.split("/"))
