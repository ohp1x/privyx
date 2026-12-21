"""Opt in with pytest_plugins = ["privyx.testing.pytest"]."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from privyx import Privyx


@pytest.fixture
def privyx_masking() -> Callable[[str | Path, str, Sequence[tuple[str, str]]], None]:
    """Check one synthetic chat prompt against (entity type, value) pairs in order."""

    def check(config: str | Path, prompt: str, expected: Sequence[tuple[str, str]]) -> None:
        try:
            asyncio.run(_check(config, prompt, expected))
            return
        except Exception:
            pass
        # A chained exception can include the entire request in pytest reports.
        pytest.fail("chat exchange failed", pytrace=False)

    return check


def _contains(data: Any, value: str) -> bool:
    if isinstance(data, dict):
        return any(value in key or _contains(item, value) for key, item in data.items())
    if isinstance(data, list):
        return any(_contains(item, value) for item in data)
    return isinstance(data, str) and value in data


async def _check(config: str | Path, prompt: str, expected: Sequence[tuple[str, str]]) -> None:
    if not expected:
        pytest.fail("expected at least one token", pytrace=False)
    app = Privyx(
        config,
        provider={"type": "generic", "base_url": "https://upstream.invalid", "api_key": "mock"},
        vault={"type": "memory"},
        anchor={"secret": ""},
    )
    if any(
        (detector.type or name) == "llm" for name, detector in app.settings.active_detectors.items()
    ):
        pytest.fail("offline check requires the LLM detector to be disabled", pytrace=False)
    received: list[dict[str, Any]] = []

    def echo(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        received.append(payload)
        message = {"role": "assistant", "content": payload["messages"][0]["content"]}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(echo)) as upstream,
        app.engine() as engine,
        app.chat_transport(upstream_client=upstream) as transport,
        httpx.AsyncClient(transport=transport) as client,
    ):
        response = await client.post(
            "https://privyx.invalid/v1/chat/completions",
            json={"model": "mock", "messages": [{"role": "user", "content": prompt}]},
        )

    if len(received) != 1:
        pytest.fail(f"upstream calls expected 1, got {len(received)}", pytrace=False)
    if any(_contains(received, value) for _, value in expected):
        pytest.fail("upstream leak", pytrace=False)
    masked = received[0]["messages"][0]["content"]
    tokens = list(engine.codec.finditer(masked))
    if len(tokens) != len(expected):
        pytest.fail(f"token count expected {len(expected)}, got {len(tokens)}", pytrace=False)
    for match, (kind, value) in reversed(list(zip(tokens, expected, strict=True))):
        if match.token.type != kind:
            pytest.fail("token type mismatch", pytrace=False)
        masked = masked[: match.start] + value + masked[match.end :]
    if masked != prompt:
        pytest.fail("upstream token positions mismatch", pytrace=False)
    if not response.is_success or response.json()["choices"][0]["message"]["content"] != prompt:
        pytest.fail("restore mismatch", pytrace=False)
