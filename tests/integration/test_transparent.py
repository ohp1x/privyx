"""Integration tests for the transparent (drop-in) reverse proxy.

The upstream is an :class:`httpx.MockTransport` that echoes the request's last
user message back as the assistant reply, so a round-trip that returns the
original PII proves the request was pseudonymized upstream and the response
restored on the way back.  A capture list lets tests assert what the upstream
actually received.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import json
import logging
import sys
import zlib
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import zstandard

from privyx.agents import builtin_metadata
from privyx.anchors import HMACAnchor
from privyx.app._serve import build_pipeline
from privyx.config.schema import Settings
from privyx.core import DetectorError, Exchange
from privyx.detectors import RegexDetector
from privyx.engine import PrivacyEngine
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.providers import GenericProvider
from privyx.proxy import Pipeline
from privyx.streaming import SSEDecoder
from privyx.testing import audit_to, opened
from privyx.vaults import MemoryVault

#: The request keys and headers in which the built-in agents' clients describe their machine.
AGENTS = dict(zip(("metadata_keys", "masked_headers"), builtin_metadata(), strict=True))


EMAIL = "alice@example.com"
EMAIL2 = "bob@example.org"


def _engine() -> PrivacyEngine:
    return PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )


def _chunks(text: str, size: int = 4) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)] or [""]


def _mock_client(capture: list[httpx.Request] | None = None) -> httpx.AsyncClient:
    """An httpx client whose upstream echoes the last user message back."""

    def handler(request: httpx.Request) -> httpx.Response:
        if capture is not None:
            capture.append(request)
        path = request.url.path
        body = json.loads(request.content) if request.content else {}

        if path == "/v1/chat/completions":
            if request.method == "HEAD":
                return httpx.Response(
                    200, headers={"content-type": "application/json", "content-length": "20"}
                )
            content = body["messages"][-1]["content"]
            if body.get("stream"):
                frames = (
                    "".join(
                        f"data: {json.dumps({'choices': [{'delta': {'content': part}}]})}\n\n"
                        for part in _chunks(content)
                    )
                    + "data: [DONE]\n\n"
                )
                return httpx.Response(
                    200, headers={"content-type": "text/event-stream"}, content=frames.encode()
                )
            return httpx.Response(
                200,
                json={"choices": [{"message": {"role": "assistant", "content": content}}]},
                headers={"x-request-id": "req-1"},
            )

        if path == "/v1/messages":
            content = body["messages"][-1]["content"]
            return httpx.Response(200, json={"content": [{"type": "text", "text": content}]})

        if path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "gpt-x <PRIVYX_EMAIL_9>"}]})

        return httpx.Response(404, json={"error": "not found"})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def _post_json(proxy: Pipeline, path: str, payload: dict[str, Any]) -> Any:
    return await proxy.handle(
        Exchange(
            method="POST",
            path=path,
            headers={"content-type": "application/json"},
            body=json.dumps(payload).encode(),
        )
    )


# --------------------------------------------------------------------------


async def test_openai_batch_round_trip_and_headers() -> None:
    engine = _engine()
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client())

    result = await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    )

    assert result.status_code == 200
    data = json.loads(result.body)
    assert data["choices"][0]["message"]["content"] == f"mail {EMAIL}"
    assert "x-privyx-session" in result.headers
    assert result.headers.get("x-request-id") == "req-1"  # upstream header preserved


async def test_upstream_receives_pseudonym_not_pii() -> None:
    engine = _engine()
    capture: list[httpx.Request] = []
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(capture))

    await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    )

    sent = capture[0].content.decode()
    assert EMAIL not in sent
    assert "<PRIVYX_" in sent


@pytest.mark.parametrize("chunk_size", [1, 4096])
@pytest.mark.parametrize("split", [1, 6, -1])
async def test_openai_stream_restores_interleaved_choices(chunk_size: int, split: int) -> None:
    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        token = body["messages"][-1]["content"]
        assert body["n"] == 2 and token != EMAIL
        assert EMAIL not in request.content.decode()

        def choice(index: int, text: str, finish: str | None = None) -> dict[str, Any]:
            return {"index": index, "delta": {"content": text}, "finish_reason": finish}

        batches = [
            [choice(0, token[:split]), choice(1, "choice ")],
            [choice(1, "one", "stop")],
            [choice(0, token[split:], "stop")],
        ]
        data = "".join(f"data: {json.dumps({'choices': batch})}\n\n" for batch in batches)
        wire = (data + "data: [DONE]\n\n").encode()

        async def chunks() -> AsyncIterator[bytes]:
            for i in range(0, len(wire), chunk_size):
                yield wire[i : i + chunk_size]

        return httpx.Response(200, content=chunks(), headers={"content-type": "text/event-stream"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        proxy = Pipeline(_engine(), origin="https://up.test", client=client)
        response = await _post_json(
            proxy,
            "/v1/chat/completions",
            {"stream": True, "n": 2, "messages": [{"role": "user", "content": EMAIL}]},
        )
        assert response.status_code == 200 and response.stream is not None
        events = SSEDecoder().feed("".join([part async for part in response.stream]))
    assert events[-1].data == "[DONE]"
    text = ["", ""]
    finished: list[int] = []
    for event in events[:-1]:
        for choice in json.loads(event.data)["choices"]:
            index = choice["index"]
            assert index not in finished
            text[index] += choice["delta"].get("content", "")
            if choice.get("finish_reason"):
                finished.append(index)
    assert text == [EMAIL, "choice one"]
    assert finished == [1, 0]


async def test_openai_stream_round_trip_done_last() -> None:
    engine = _engine()
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client())

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json"},
            body=json.dumps(
                {"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
            ).encode(),
        )
    )

    assert result.stream is not None
    assert result.media_type == "text/event-stream"
    out = "".join([chunk async for chunk in result.stream])
    assert "<PRIVYX_" not in out
    assert EMAIL in out
    assert out.rstrip().endswith("data: [DONE]")


async def test_anthropic_batch_round_trip() -> None:
    engine = _engine()
    capture: list[httpx.Request] = []
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(capture))

    result = await _post_json(
        proxy,
        "v1/messages",
        {"system": f"op {EMAIL}", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    )

    data = json.loads(result.body)
    assert data["content"][0]["text"] == f"mail {EMAIL}"
    sent = capture[0].content.decode()
    assert EMAIL not in sent  # both system and message pseudonymized


@pytest.mark.parametrize("stream", [False, True], ids=["batch", "stream"])
async def test_a_token_id_written_on_its_own_is_restored(stream: bool) -> None:
    """A model sometimes keeps only a token's id; an anchor's is long enough to stand alone."""
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=await opened(PseudonymOperator(), anchor=HMACAnchor(secret="test-secret")),
        vault=MemoryVault(),
    )
    capture: list[httpx.Request] = []
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(capture))

    async def ask(content: str) -> str:
        result = await proxy.handle(
            Exchange(
                method="POST",
                path="v1/chat/completions",
                headers={"content-type": "application/json", "x-privyx-session": "s1"},
                body=json.dumps(
                    {"stream": stream, "messages": [{"role": "user", "content": content}]}
                ).encode(),
            )
        )
        if result.stream is None:
            return result.body.decode()
        return "".join([chunk async for chunk in result.stream])

    await ask(f"mail {EMAIL}")
    token = json.loads(capture[0].content)["messages"][0]["content"].removeprefix("mail ")
    ident = token.strip("<>").rpartition("_")[2]
    assert len(ident) == 16

    out = await ask(f"look up {ident}")  # the upstream echoes it: the id and nothing else

    assert ident not in out
    assert EMAIL in out


async def test_concurrent_requests_use_isolated_sessions() -> None:
    """Two callers must not share a pseudonym map (the veilstream single-session bug)."""
    engine = _engine()
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client())

    async def call(email: str) -> str:
        result = await _post_json(
            proxy,
            "v1/chat/completions",
            {"messages": [{"role": "user", "content": f"mail {email}"}]},
        )
        return json.loads(result.body)["choices"][0]["message"]["content"]

    first, second = await asyncio.gather(call(EMAIL), call(EMAIL2))

    assert first == f"mail {EMAIL}"
    assert second == f"mail {EMAIL2}"


async def test_a_path_that_repeats_v1_is_masked_before_the_upstream_answers_404() -> None:
    """What an Anthropic client calls when its base URL ends in ``/v1``."""
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    result = await _post_json(
        proxy, "v1/v1/messages", {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    )

    assert result.status_code == 404
    assert capture[0].url.path == "/v1/v1/messages"
    sent = capture[0].content.decode()
    assert EMAIL not in sent
    assert "<PRIVYX_" in sent


async def test_non_chat_path_is_forwarded_verbatim() -> None:
    engine = _engine()
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client())

    result = await proxy.handle(Exchange(method="GET", path="v1/models", headers={}, body=b""))

    assert result.stream is not None  # nothing to restore: relayed as it arrives
    data = json.loads(b"".join([chunk async for chunk in result.stream]))
    # Token-shaped text on an unrouted path is not transformed.
    assert data["data"][0]["id"] == "gpt-x <PRIVYX_EMAIL_9>"


async def test_unrouted_path_refused_without_passthrough() -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(
        _engine(), origin="https://up.test", client=_mock_client(capture), passthrough_unknown=False
    )

    refused = await _post_json(proxy, "v1/files", {"purpose": "fine-tune"})
    routed = await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": EMAIL}]}
    )

    assert refused.status_code == 403
    assert "passthrough_unknown" in json.loads(refused.body)["error"]["message"]
    assert routed.status_code == 200
    assert [r.url.path for r in capture] == ["/v1/chat/completions"]  # nothing leaked


async def test_websocket_upgrade_is_refused_with_426() -> None:
    """A WebSocket could not be relayed, so its frames could not be masked.

    Codex opens ``/v1/responses`` as one first.  ``426`` makes it fall back to
    HTTP at once; on another status it retries for seconds before it does.
    """
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    refused = await proxy.handle(
        Exchange(
            method="GET",
            path="v1/responses",
            headers={"Connection": "Upgrade", "Upgrade": "websocket"},
            body=b"",
        )
    )

    assert refused.status_code == 426
    assert "WebSocket" in json.loads(refused.body or b"{}")["error"]["message"]
    assert capture == []  # not forwarded as a plain GET


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("application/json", f"mail {EMAIL}"),
        ("application/json", json.dumps([{"role": "user", "content": EMAIL}])),
        ("application/x-www-form-urlencoded", f"mail={EMAIL}"),
    ],
    ids=["not-json", "array", "form"],
)
async def test_a_routed_body_that_is_not_a_json_object_is_never_forwarded(
    content_type: str, body: str
) -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": content_type},
            body=body.encode(),
        )
    )

    assert result.status_code == 400
    assert json.loads(result.body)["error"]["type"] == "privyx_invalid_request"
    assert not capture


async def test_a_json_body_is_masked_whatever_its_content_type() -> None:
    # `curl -d` sends application/x-www-form-urlencoded unless told otherwise.
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=json.dumps({"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}).encode(),
        )
    )

    assert result.status_code == 200
    assert EMAIL not in capture[-1].content.decode()


async def test_responses_forwards_an_option_word_that_was_also_masked() -> None:
    sent = []

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"output": []})

    engine = _engine()
    engine.dlp_check = True
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        proxy = Pipeline(engine, origin="https://up.test", client=client)
        call = {"type": "function_call_output", "call_id": "call_1"}
        payload = {
            "input": [{**call, "output": "anchor:\n  secret: auto\n"}],
            "reasoning": {"summary": "auto"},
        }
        result = await _post_json(proxy, "v1/responses", payload)
    assert result.status_code == 200
    [body] = sent
    assert body["input"][0]["output"] == "anchor:\n  secret: <PRIVYX_SECRET_1>\n"
    assert body["reasoning"] == {"summary": "auto"}


async def test_zstd_without_decoder_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))
    compressed = _compress("zstd", b'{"input":"hello"}')
    monkeypatch.setitem(sys.modules, "zstandard", None)
    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/responses",
            headers={"content-encoding": "zstd"},
            body=compressed,
        )
    )
    assert result.status_code == 400
    assert not capture


def _compress(encoding: str, raw: bytes) -> bytes:
    if encoding == "gzip":
        return gzip.compress(raw)
    if encoding == "deflate":
        return zlib.compress(raw)
    return zstandard.ZstdCompressor(write_content_size=False, write_checksum=True).compress(raw)


@pytest.mark.parametrize("encoding", ["gzip", "deflate", "zstd"])
async def test_a_compressed_json_body_is_decoded_and_masked(encoding: str) -> None:
    capture: list[httpx.Request] = []
    engine = _engine()
    engine.dlp_check = True
    # The incoming encoding is not forwarded, even when the body masks that word.
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(capture))
    raw = json.dumps(
        {"messages": [{"role": "user", "content": f"DB_PASSWORD={encoding}\nmail {EMAIL}"}]}
    ).encode()

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "content-encoding": encoding},
            body=_compress(encoding, raw),
        )
    )

    assert result.status_code == 200
    sent = capture[-1]
    assert "content-encoding" not in {name.lower() for name in sent.headers}
    forwarded = sent.content.decode()
    assert EMAIL not in forwarded
    assert encoding not in forwarded
    assert json.loads(forwarded)["messages"][-1]["role"] == "user"


@pytest.mark.parametrize("encoding", ["gzip", "deflate", "zstd"])
@pytest.mark.parametrize("malformation", ["truncated", "trailing data"])
async def test_a_malformed_compression_stream_is_never_forwarded(
    encoding: str, malformation: str
) -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))
    raw = json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode()
    compressed = _compress(encoding, raw)
    body = compressed[:-1] if malformation == "truncated" else compressed + b"extra"

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "content-encoding": encoding},
            body=body,
        )
    )

    assert result.status_code == 400
    assert json.loads(result.body)["error"]["type"] == "privyx_invalid_request"
    assert not capture


@pytest.mark.parametrize("raw", [b"[]", b""])
async def test_a_compressed_body_that_is_not_an_object_is_never_forwarded(raw: bytes) -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "content-encoding": "zstd"},
            body=zstandard.ZstdCompressor().compress(raw),
        )
    )

    assert result.status_code == 400
    assert json.loads(result.body)["error"]["type"] == "privyx_invalid_request"
    assert not capture


@pytest.mark.parametrize("write_content_size", [False, True])
async def test_a_compressed_body_past_the_decode_limit_is_never_forwarded(
    monkeypatch: pytest.MonkeyPatch, write_content_size: bool
) -> None:
    monkeypatch.setattr("privyx.proxy._pipeline._MAX_DECODED_BODY", 2048)
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))
    raw = json.dumps({"messages": [{"role": "user", "content": "a" * 4000}]}).encode()
    # A 1 KiB window fits under the cap, so only the decoded length can refuse it.
    params = zstandard.ZstdCompressionParameters.from_level(
        1, window_log=10, write_content_size=write_content_size
    )
    body = zstandard.ZstdCompressor(compression_params=params).compress(raw)

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "content-encoding": "zstd"},
            body=body,
        )
    )

    assert result.status_code == 400
    assert not capture


async def test_an_unsupported_content_encoding_is_never_forwarded() -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))
    raw = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode()

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "content-encoding": "br"},
            body=raw,
        )
    )

    assert result.status_code == 400
    assert not capture


def _codex_metadata() -> str:
    """Codex's turn metadata: JSON with the workspace path as a key."""
    return json.dumps({"turn_id": "t-1", "workspaces": {f"/home/{EMAIL}/app": {}}})


async def test_codex_turn_metadata_header_is_masked_with_the_body() -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture), **AGENTS)
    metadata = _codex_metadata()
    payload = {"input": f"mail {EMAIL}", "client_metadata": {"x-codex-turn-metadata": metadata}}

    await proxy.handle(
        Exchange(
            method="POST",
            path="v1/responses",
            headers={"content-type": "application/json", "X-Codex-Turn-Metadata": metadata},
            body=json.dumps(payload).encode(),
        )
    )

    sent = capture[0]
    body = json.loads(sent.content)
    token = body["input"].removeprefix("mail ")
    assert token.startswith("<PRIVYX_EMAIL_")
    # One value, one token: in the input, the body's copy, and the header.
    assert sent.headers["x-codex-turn-metadata"] == body["client_metadata"]["x-codex-turn-metadata"]
    assert list(json.loads(sent.headers["x-codex-turn-metadata"])["workspaces"]) == [
        f"/home/{token}/app"
    ]


async def test_a_pipeline_built_without_agents_masks_the_built_in_metadata() -> None:
    capture: list[httpx.Request] = []
    settings = Settings(provider={"base_url": "https://up.test"})
    proxy = build_pipeline(settings, _engine(), GenericProvider())
    await proxy.close()
    proxy._client = _mock_client(capture)

    await proxy.handle(
        Exchange("GET", "v1/models", {"x-codex-turn-metadata": _codex_metadata()}, b"")
    )

    assert EMAIL not in capture[0].headers["x-codex-turn-metadata"]


@pytest.mark.parametrize("path", ["v1/responses", "v1/models"], ids=["routed", "unrouted"])
async def test_codex_turn_metadata_header_is_masked_without_a_body(path: str) -> None:
    # A request without a body carries the header too.
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture), **AGENTS)

    await proxy.handle(
        Exchange(
            method="GET", path=path, headers={"x-codex-turn-metadata": _codex_metadata()}, body=b""
        )
    )

    sent = capture[0].headers["x-codex-turn-metadata"]
    assert EMAIL not in sent
    assert list(json.loads(sent)["workspaces"])[0].startswith("/home/<PRIVYX_EMAIL_")
    assert capture[0].content == b""


@pytest.mark.parametrize("path", ["v1/responses", "v1/models"], ids=["routed", "unrouted"])
async def test_query_params_are_masked_in_forwarded_request(path: str) -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    query = [("user", EMAIL), ("limit", "10")]
    await proxy.handle(Exchange(method="GET", path=path, headers={}, body=b"", query=query))

    sent_req = capture[0]
    sent_params = dict(sent_req.url.params)
    assert EMAIL not in sent_params["user"]
    assert sent_params["user"].startswith("<PRIVYX_EMAIL_")
    assert sent_params["limit"] == "10"


async def test_query_params_masked_with_body_in_same_session() -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    query = [("user", EMAIL)]
    body = {"messages": [{"role": "user", "content": f"hello {EMAIL}"}]}
    await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json"},
            body=json.dumps(body).encode(),
            query=query,
        )
    )

    sent_req = capture[0]
    sent_params = dict(sent_req.url.params)
    sent_body = json.loads(sent_req.content.decode())

    token = sent_params["user"]
    assert token.startswith("<PRIVYX_EMAIL_")
    assert sent_body["messages"][0]["content"] == f"hello {token}"


async def test_auth_query_params_are_not_masked() -> None:
    # Native Gemini endpoints send ?key=AIza... which must be forwarded unchanged.
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))

    api_key = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW"
    query = [("key", api_key), ("q", EMAIL)]
    await proxy.handle(
        Exchange(
            method="POST",
            path="v1beta/models/gemini-pro:generateContent",
            headers={"content-type": "application/json"},
            body=b"{}",
            query=query,
        )
    )

    sent_req = capture[0]
    sent_params = dict(sent_req.url.params)
    assert sent_params["key"] == api_key
    assert EMAIL not in sent_params["q"]
    assert sent_params["q"].startswith("<PRIVYX_EMAIL_")


@pytest.mark.parametrize(
    "options",
    [{"api_key": "configured-key"}, {"forward_client_auth": False}],
    ids=["key", "no-auth"],
)
async def test_the_clients_query_key_is_dropped_with_its_headers(options: dict[str, Any]) -> None:
    capture: list[httpx.Request] = []
    key = options.get("api_key")
    proxy = Pipeline(
        _engine(),
        GenericProvider(api_key=key) if key else None,
        origin="https://up.test",
        client=_mock_client(capture),
        forward_client_auth=options.get("forward_client_auth", True),
    )

    await proxy.handle(
        Exchange(
            method="POST",
            path="v1beta/models/gemini-pro:generateContent",
            headers={"content-type": "application/json", "x-goog-api-key": "client-key"},
            body=b"{}",
            query=[("key", "client-key"), ("alt", "sse")],
        )
    )

    sent = capture[0]
    assert dict(sent.url.params) == {"alt": "sse"}
    assert sent.headers.get("x-goog-api-key") == options.get("api_key")


class _BrokenDetector:
    name = "broken"

    async def detect(self, text: str, context: Any) -> Any:
        raise DetectorError("boom")


async def test_a_header_that_cannot_be_masked_is_never_forwarded() -> None:
    capture: list[httpx.Request] = []
    engine = PrivacyEngine(
        detector=_BrokenDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(capture), **AGENTS)

    result = await proxy.handle(
        Exchange(
            method="GET",
            path="v1/responses",
            headers={"x-codex-turn-metadata": _codex_metadata()},
            body=b"",
        )
    )

    assert result.status_code == 503
    assert json.loads(result.body)["error"]["type"] == "privyx_scan_failed"
    assert not capture


def _audited_proxy(buf: io.StringIO, client: httpx.AsyncClient) -> Pipeline:
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        audit=audit,
    )
    return Pipeline(engine, origin="https://up.test", client=client, audit=audit)


async def test_audit_trail_records_request_without_pii() -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    # Two PII-bearing message leaves in one request: the per-leaf transforms must
    # aggregate into a single session.transform line.
    await _post_json(
        proxy,
        "v1/chat/completions",
        {
            "messages": [
                {"role": "user", "content": f"mail {EMAIL}"},
                {"role": "user", "content": f"cc {EMAIL2}"},
            ]
        },
    )

    written = buf.getvalue()
    assert EMAIL not in written and EMAIL2 not in written  # never any payload content

    records = [json.loads(line) for line in written.splitlines() if line]

    transforms = [r for r in records if r["event"] == "session.transform"]
    assert len(transforms) == 1  # aggregated, not one line per leaf
    assert transforms[0]["entity_counts"] == {"EMAIL": 2}
    assert transforms[0]["transformations"] == 2

    request = next(r for r in records if r["event"] == "proxy.request")
    assert request["method"] == "POST"
    assert request["path"] == "/v1/chat/completions"
    assert request["schema"] == "openai"
    assert request["status"] == 200
    assert request["stream"] is False
    assert request["upstream"] == "up.test"
    assert isinstance(request["duration_ms"], int | float)
    assert 0 <= request["transform_ms"] <= request["duration_ms"]

    response = next(r for r in records if r["event"] == "proxy.response")
    assert response["stream"] is False
    assert response["bytes"] > 0
    assert response["restored"] >= 1

    # Every event of the exchange shares one non-null request_id.
    request_ids = {r["request_id"] for r in records}
    assert request_ids == {request["request_id"]}
    assert request["request_id"] is not None


async def test_transform_ms_is_left_out_when_nothing_was_masked() -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    await proxy.handle(Exchange(method="GET", path="v1/models", headers={}, body=b""))

    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    request = next(r for r in records if r["event"] == "proxy.request")
    assert "transform_ms" not in request


async def test_streaming_audit_records_restore_and_response() -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json"},
            body=json.dumps(
                {"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
            ).encode(),
        )
    )
    # The response/restore events are emitted only once the stream is fully drained.
    assert result.stream is not None
    _ = "".join([chunk async for chunk in result.stream])

    written = buf.getvalue()
    assert EMAIL not in written

    records = [json.loads(line) for line in written.splitlines() if line]
    restore = next(r for r in records if r["event"] == "session.restore")
    assert restore["transformations"] >= 1

    response = next(r for r in records if r["event"] == "proxy.response")
    assert response["stream"] is True
    assert response["frames"] > 0
    assert response["restored"] >= 1

    # request_id ties the streamed response back to its request.
    request = next(r for r in records if r["event"] == "proxy.request")
    assert response["request_id"] == request["request_id"]
    assert restore["request_id"] == request["request_id"]


async def test_ephemeral_batch_session_is_deleted() -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    result = await _post_json(
        proxy,
        "v1/chat/completions",
        {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    )
    sid = result.headers["x-privyx-session"]

    assert await proxy._engine.vault.get(sid) is None  # noqa: SLF001
    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    deleted = next(r for r in records if r["event"] == "session.deleted")
    assert deleted["session_id"] == sid
    assert deleted["reason"] == "ephemeral_request_complete"
    assert deleted["mapping_count"] == 1


async def test_ephemeral_stream_session_is_deleted_after_drain() -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json"},
            body=json.dumps(
                {"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
            ).encode(),
        )
    )
    sid = result.headers["x-privyx-session"]
    assert result.stream is not None
    _ = "".join([chunk async for chunk in result.stream])

    assert await proxy._engine.vault.get(sid) is None  # noqa: SLF001
    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    assert any(r["event"] == "session.deleted" and r["session_id"] == sid for r in records)


@pytest.mark.parametrize("pulled", [0, 1], ids=["before-first-chunk", "after-first-chunk"])
async def test_ephemeral_stream_session_is_deleted_when_closed_early(pulled: int) -> None:
    buf = io.StringIO()
    proxy = _audited_proxy(buf, _mock_client())

    result = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json"},
            body=json.dumps(
                {"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
            ).encode(),
        )
    )
    sid = result.headers["x-privyx-session"]
    assert result.stream is not None
    for _ in range(pulled):
        await anext(result.stream)
    await result.stream.aclose()

    assert await proxy._engine.vault.get(sid) is None  # noqa: SLF001
    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    deleted = [r for r in records if r["event"] == "session.deleted"]
    assert [r["session_id"] for r in deleted] == [sid]  # once, however it was closed


async def test_sticky_session_is_retained_and_not_deleted() -> None:
    buf = io.StringIO()
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        audit=audit,
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(), audit=audit)

    _ = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "x-privyx-session": "ses_sticky_1"},
            body=json.dumps({"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}).encode(),
        )
    )
    second = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "x-privyx-session": "ses_sticky_1"},
            body=json.dumps({"messages": [{"role": "user", "content": f"again {EMAIL}"}]}).encode(),
        )
    )

    assert second.headers["x-privyx-session"] == "ses_sticky_1"
    assert await engine.vault.get("ses_sticky_1") is not None
    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    assert not any(r["event"] == "session.deleted" for r in records)


async def test_upstream_failure_records_proxy_error() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {EMAIL}")  # message carries PII

    buf = io.StringIO()
    client = httpx.AsyncClient(transport=httpx.MockTransport(boom))
    proxy = _audited_proxy(buf, client)

    result = await _post_json(
        proxy,
        "v1/chat/completions",
        {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    )

    assert result.status_code == 502
    assert EMAIL not in result.body.decode()  # the class is named, never the message
    written = buf.getvalue()
    assert EMAIL not in written  # the exception message must not leak into the trail

    records = [json.loads(line) for line in written.splitlines() if line]
    error = next(r for r in records if r["event"] == "proxy.error")
    assert error["phase"] == "upstream"
    assert error["error_type"] == "ConnectError"
    assert error["request_id"] is not None


@pytest.mark.parametrize(
    ("failure", "status", "kind"),
    [
        (httpx.ConnectError, 502, "unreachable"),
        (httpx.RemoteProtocolError, 502, "unreachable"),
        (httpx.ConnectTimeout, 504, "timeout"),
        (httpx.ReadTimeout, 504, "timeout"),
        (httpx.PoolTimeout, 503, "busy"),
    ],
)
async def test_no_upstream_response_is_named_by_status_and_type(
    failure: type[Exception], status: int, kind: str, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise failure("")  # a timeout's message is empty

    client = httpx.AsyncClient(transport=httpx.MockTransport(fail))
    proxy = Pipeline(_engine(), origin="https://up.test", client=client)

    result = await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": EMAIL}]}
    )

    error = json.loads(result.body)["error"]
    assert result.status_code == status
    assert result.media_type == "application/json"
    assert error["type"] == f"privyx_upstream_{kind}"
    assert error["message"].endswith(f"({failure.__name__})")
    assert result.headers.get("retry-after") == ("10" if status == 503 else None)
    # Expected conditions: one WARNING line, the traceback only at DEBUG.
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING and r.exc_info]


@pytest.mark.parametrize(
    ("failure", "status", "kind"),
    [(httpx.ReadTimeout, 504, "timeout"), (httpx.RemoteProtocolError, 502, "unreachable")],
)
async def test_a_batch_body_that_fails_after_its_headers_is_answered_like_no_response(
    failure: type[Exception], status: int, kind: str
) -> None:
    closed: list[bool] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            raise failure("")
            yield b""  # an async generator

        async def aclose(self) -> None:
            closed.append(True)

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=Body())

    buf = io.StringIO()
    proxy = _audited_proxy(buf, httpx.AsyncClient(transport=httpx.MockTransport(upstream)))

    result = await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": EMAIL}]}
    )

    assert result.status_code == status
    assert json.loads(result.body)["error"]["type"] == f"privyx_upstream_{kind}"
    records = [json.loads(line) for line in buf.getvalue().splitlines()]
    events = [(r["event"], r.get("phase")) for r in records]
    assert events.index(("proxy.error", "upstream")) > events.index(("proxy.request", None))
    assert closed


async def test_session_header_reused_across_requests() -> None:
    engine = _engine()
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client())

    first = await _post_json(
        proxy, "v1/chat/completions", {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    )
    sid = first.headers["x-privyx-session"]

    reused = await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers={"content-type": "application/json", "x-privyx-session": sid},
            body=json.dumps({"messages": [{"role": "user", "content": f"again {EMAIL}"}]}).encode(),
        )
    )

    assert reused.headers["x-privyx-session"] == sid


# -- session strategies (header-less clients) -------------------------------


def _auth_headers() -> dict[str, str]:
    return {"content-type": "application/json", "authorization": "Bearer sk-test"}


async def _turn(proxy: Pipeline, messages: list[dict[str, Any]]) -> Any:
    """POST a chat turn with a credential but no x-privyx-session header."""
    return await proxy.handle(
        Exchange(
            method="POST",
            path="v1/chat/completions",
            headers=_auth_headers(),
            body=json.dumps({"messages": messages}).encode(),
        )
    )


async def test_conversation_strategy_reuses_one_session_across_turns() -> None:
    buf = io.StringIO()
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        audit=audit,
    )
    proxy = Pipeline(
        engine,
        origin="https://up.test",
        client=_mock_client(),
        audit=audit,
        session_strategy="conversation",
    )

    first = await _turn(proxy, [{"role": "user", "content": f"mail {EMAIL}"}])
    second = await _turn(
        proxy,
        [
            {"role": "user", "content": f"mail {EMAIL}"},  # same opening line
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "and one more thing"},
        ],
    )

    # Same conversation → one reused session across both turns.
    assert first.headers["x-privyx-session"] == second.headers["x-privyx-session"]

    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    created = [r for r in records if r["event"] == "session.created"]
    assert len(created) == 1
    assert created[0]["source"] == "conversation"


async def test_conversation_strategy_isolates_distinct_conversations() -> None:
    engine = _engine()
    proxy = Pipeline(
        engine, origin="https://up.test", client=_mock_client(), session_strategy="conversation"
    )

    a = await _turn(proxy, [{"role": "user", "content": "topic one"}])
    b = await _turn(proxy, [{"role": "user", "content": "topic two"}])

    assert a.headers["x-privyx-session"] != b.headers["x-privyx-session"]


async def test_default_strategy_is_ephemeral_and_audited() -> None:
    buf = io.StringIO()
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        audit=audit,
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_mock_client(), audit=audit)

    a = await _turn(proxy, [{"role": "user", "content": f"mail {EMAIL}"}])
    b = await _turn(proxy, [{"role": "user", "content": f"mail {EMAIL}"}])

    # No continuity by default: a fresh session per request.
    assert a.headers["x-privyx-session"] != b.headers["x-privyx-session"]
    records = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    created = [r for r in records if r["event"] == "session.created"]
    assert len(created) == 2
    assert {r["source"] for r in created} == {"ephemeral"}


async def test_head_method_returns_empty_body() -> None:
    capture: list[httpx.Request] = []
    proxy = Pipeline(_engine(), origin="https://up.test", client=_mock_client(capture))
    response = await proxy.handle(
        Exchange(method="HEAD", path="/v1/chat/completions", headers={}, body=b"")
    )
    assert response.status_code == 200
    assert response.body == b""
    assert response.stream is None
    assert response.headers.get("content-length") == "20"
    assert len(capture) == 1
    assert capture[0].method == "HEAD"


@pytest.mark.parametrize(
    ("routes", "path", "route"),
    [
        (None, "/v1/chat/completions", "/v1/chat/completions"),
        (None, "/v1/v1/chat/completions", "/v1/chat/completions"),
        (None, f"/v1beta/models/{EMAIL}:generateContent", "/*/models/*:generateContent"),
        (None, f"/models/{EMAIL}:generateContent", "/*/models/*:generateContent"),
        (
            {"/projects/*/messages": "anthropic"},
            "/projects/apollo/messages",
            "/projects/*/messages",
        ),
    ],
    ids=["exact", "repeated-v1", "gemini", "versionless", "custom"],
)
async def test_the_audit_trail_records_the_route_not_the_path(
    routes: dict[str, str] | None, path: str, route: str
) -> None:
    buf = io.StringIO()
    audit = audit_to(buf)
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={}))
    )
    proxy = Pipeline(
        PrivacyEngine(
            detector=RegexDetector(),
            policy=DefaultPolicy(),
            operator=PseudonymOperator(),
            vault=MemoryVault(),
            audit=audit,
        ),
        origin="https://up.test",
        client=client,
        audit=audit,
        routes=routes,
    )

    await proxy.handle(Exchange(method="POST", path=path, headers={}, body=b'{"messages":[]}'))

    records = [json.loads(line) for line in buf.getvalue().splitlines()]
    assert next(r for r in records if r["event"] == "proxy.request")["path"] == route
    assert EMAIL not in buf.getvalue() and "apollo" not in buf.getvalue()
