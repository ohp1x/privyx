"""The selected SDK's client package must not change the ordinary HTTPX contract."""

from __future__ import annotations

import builtins
import gzip
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from privyx import Privyx

EMAIL = "alice@example.com"


@pytest.mark.parametrize("legacy_anthropic", [False, True])
async def test_ordinary_sdk_needs_no_optional_http_client_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_anthropic: bool
) -> None:
    class Client:
        def __init__(self, *, http_client: httpx.AsyncClient) -> None:
            assert isinstance(http_client, httpx.AsyncClient)
            self.http = http_client

        async def close(self) -> None:
            await self.http.aclose()

    if legacy_anthropic:
        # The older SDK declared httpx.AsyncClient rather than HTTPX2.
        Client.__module__ = "anthropic"

    real_import = builtins.__import__

    def no_optional(name, *args, **kwargs):
        assert name.partition(".")[0] not in {"httpx2", "anthropic", "openai"}
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_optional)
    endpoint = "https://upstream.invalid/v1/messages"
    config = tmp_path / "config.yaml"
    config.write_text("{}\n", encoding="utf-8")
    app = Privyx(
        config,
        provider={"type": "anthropic", "base_url": endpoint},
        vault={"type": "memory"},
        anchor={"secret": ""},
        features={"audit": False, "tracing": False, "directive": False},
    )

    def upstream(request: httpx.Request) -> httpx.Response:
        assert request.url == endpoint and EMAIL.encode() not in request.content
        token = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"content": [{"type": "text", "text": token}]})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(upstream), trust_env=False
    ) as borrowed:
        async with app.sdk_client(Client, upstream_client=borrowed) as client:
            response = await client.http.post(
                "https://privyx.invalid/v1/messages",
                json={"model": "fixture", "messages": [{"role": "user", "content": EMAIL}]},
            )
            assert response.json()["content"][0]["text"] == EMAIL
        assert client.http.is_closed and not borrowed.is_closed


async def test_httpx2_adapter_preserves_raw_headers_status_and_streaming() -> None:
    httpx2 = pytest.importorskip("httpx2")
    from privyx.app._httpx2 import _client

    closed: list[str] = []
    read: list[int] = []

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for i, chunk in enumerate((b"one", b"two")):
                read.append(i)
                yield chunk

        async def aclose(self) -> None:
            closed.append("stream")

    class Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            assert request.method == "POST" and request.url.path == "/v1/messages"
            assert request.headers.get_list("x-repeat") == ["first", "second"]
            assert await request.aread() == b"body"
            return httpx.Response(
                207,
                headers=[(b"x-reply", b"first"), (b"x-reply", b"second")],
                stream=Stream(),
            )

        async def aclose(self) -> None:
            closed.append("transport")

    async with _client(Transport()) as client:
        assert isinstance(client, httpx2.AsyncClient)
        async with client.stream(
            "POST",
            "https://privyx.invalid/v1/messages",
            headers=[("x-repeat", "first"), ("x-repeat", "second")],
            content=b"body",
        ) as response:
            assert response.status_code == 207
            assert response.headers.get_list("x-reply") == ["first", "second"]
            assert not read
            stream = response.aiter_raw()
            assert await anext(stream) == b"one"
            assert read == [0]
            await stream.aclose()
        assert closed == ["stream"]
    assert closed == ["stream", "transport"]


async def test_httpx2_adapter_does_not_decode_batch_response_twice() -> None:
    pytest.importorskip("httpx2")
    from privyx.app._httpx2 import _client

    class Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"content-encoding": "gzip"}, content=gzip.compress(b"body")
            )

    async with _client(Transport()) as client:
        response = await client.get("https://privyx.invalid")
        assert response.content == b"body"
