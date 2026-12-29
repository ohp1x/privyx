"""Ollama's native API through the transparent proxy.

The mock upstream speaks Ollama: ``/api/chat`` and ``/api/generate`` echo the
last user text back, as JSON lines cut into small pieces when ``stream`` is not
``false`` (Ollama's default), else as one JSON object; the chat reply ends with
a tool call that repeats the text.  ``/api/embed`` returns a vector.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from privyx.config.schema import Settings
from privyx.core import Exchange
from privyx.detectors import RegexDetector
from privyx.engine import PrivacyEngine
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.proxy import Pipeline
from privyx.vaults import MemoryVault

EMAIL = "alice@example.com"


def _upstream(
    capture: list[httpx.Request], content_type: str = "application/x-ndjson"
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        capture.append(request)
        body = json.loads(request.content)
        if request.url.path == "/api/embed":
            return httpx.Response(200, json={"model": body["model"], "embeddings": [[0.1, 0.2]]})
        chat = request.url.path == "/api/chat"
        text = body["messages"][-1]["content"] if chat else body["prompt"]
        call = {"function": {"name": "note", "arguments": {"name": text}}}
        if body.get("stream") is False:
            message = {"role": "assistant", "content": text, "tool_calls": [call]}
            whole = {"message": message} if chat else {"response": text}
            return httpx.Response(200, json={"model": "llama3.2", **whole, "done": True})
        lines: list[dict[str, Any]] = []
        for i in range(0, len(text), 4):
            piece = text[i : i + 4]
            field = (
                {"message": {"role": "assistant", "content": piece}}
                if chat
                else {"response": piece}
            )
            lines.append({"model": "llama3.2", **field, "done": False})
        if chat:
            message = {"role": "assistant", "content": "", "tool_calls": [call]}
            lines.append({"model": "llama3.2", "message": message, "done": False})
        end = {"message": {"role": "assistant", "content": ""}} if chat else {"response": ""}
        lines.append({"model": "llama3.2", **end, "done": True, "eval_count": 3})
        content = "".join(json.dumps(line) + "\n" for line in lines).encode()
        return httpx.Response(
            200, headers={"content-type": content_type}, content=content
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _engine() -> PrivacyEngine:
    return PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )


async def _send(
    path: str, body: dict[str, Any], content_type: str = "application/x-ndjson"
) -> tuple[Any, str, httpx.Request]:
    capture: list[httpx.Request] = []
    proxy = Pipeline(
        _engine(),
        origin="http://ollama.test:11434",
        client=_upstream(capture, content_type),
    )
    response = await proxy.handle(
        Exchange(
            method="POST",
            path=path,
            headers={"content-type": "application/json"},
            body=json.dumps(body).encode(),
        )
    )
    data = response.body
    if data is None:
        assert response.stream is not None
        data = b"".join([c.encode() if isinstance(c, str) else c async for c in response.stream])
    sent = capture[0]
    assert EMAIL not in sent.content.decode()
    return response, data.decode(), sent


def _chat_body(**extra: Any) -> dict[str, Any]:
    return {
        "model": "llama3.2",
        "messages": [{"role": "user", "content": f"mail {EMAIL}"}],
        **extra,
    }


async def test_chat_stream_is_restored_line_by_line() -> None:
    response, body, sent = await _send("api/chat", _chat_body())

    assert response.media_type == "application/x-ndjson"
    assert "<PRIVYX_EMAIL_1>" in sent.content.decode()
    lines = [json.loads(line) for line in body.splitlines()]
    assert "".join(line["message"]["content"] for line in lines) == f"mail {EMAIL}"
    calls = [c for line in lines for c in line["message"].get("tool_calls", [])]
    assert calls == [{"function": {"name": "note", "arguments": {"name": f"mail {EMAIL}"}}}]
    assert lines[-1]["done"] is True


async def test_chat_without_stream_is_restored_whole() -> None:
    _, body, _ = await _send("api/chat", _chat_body(stream=False))

    message = json.loads(body)["message"]
    assert message["content"] == f"mail {EMAIL}"
    assert message["tool_calls"][0]["function"]["arguments"] == {"name": f"mail {EMAIL}"}


async def test_generate_stream_is_restored() -> None:
    _, body, _ = await _send("api/generate", {"model": "llama3.2", "prompt": f"mail {EMAIL}"})

    lines = [json.loads(line) for line in body.splitlines()]
    assert "".join(line["response"] for line in lines) == f"mail {EMAIL}"


@pytest.mark.parametrize(
    "content_type", ["APPLICATION/X-NDJSON; Charset=UTF-8", "Application/X-NdJson"]
)
async def test_mixed_case_ndjson_content_type_is_classified_and_restored(
    content_type: str,
) -> None:
    response, body, sent = await _send(
        "api/generate", {"model": "llama3.2", "prompt": f"mail {EMAIL}"}, content_type
    )

    assert response.media_type == "application/x-ndjson"
    assert EMAIL not in sent.content.decode()
    assert "<PRIVYX_" not in body
    lines = [json.loads(line) for line in body.splitlines()]
    assert "".join(line["response"] for line in lines) == "mail alice@example.com"


async def test_embed_input_is_masked() -> None:
    _, body, sent = await _send("api/embed", {"model": "all-minilm", "input": [f"hi {EMAIL}"]})

    assert json.loads(sent.content)["input"] == ["hi <PRIVYX_EMAIL_1>"]
    assert json.loads(body)["embeddings"] == [[0.1, 0.2]]


def test_the_gateway_does_not_serve_ollama_paths() -> None:
    pytest.importorskip("fastapi")
    from privyx.app._build import build_provider
    from privyx.proxy import Pipeline

    for provider in ("generic", "google"):
        settings = Settings(provider={"type": provider})
        gateway = Pipeline(
            _engine(),
            build_provider(settings),
            gateway=True,
            routes=dict(settings.proxy.routes),
            session_strategy=settings.session.strategy,
        )
        assert "ollama" not in gateway.routes.values()
