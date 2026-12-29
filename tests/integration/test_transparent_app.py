"""End-to-end tests for the transparent proxy through its ASGI app.

These drive :func:`create_transparent_app` with an in-process ASGI transport, so
the FastAPI catch-all route, ``/health``, and the ``Reply`` →
``Response``/``StreamingResponse`` conversion are all exercised — the layer the
direct ``Pipeline.handle`` tests skip.  The upstream is still a mock.
"""

from __future__ import annotations

import io
import json
import logging
import re
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

import httpx  # noqa: E402

from privyx.core import DetectorError, VaultError  # noqa: E402
from privyx.detectors import RegexDetector  # noqa: E402
from privyx.engine import PrivacyEngine  # noqa: E402
from privyx.features import AuditTrail, Metrics  # noqa: E402
from privyx.observability.audit import AuditLogger  # noqa: E402
from privyx.operators._pseudonym import PseudonymOperator  # noqa: E402
from privyx.policies import DefaultPolicy  # noqa: E402
from privyx.proxy import Pipeline  # noqa: E402
from privyx.proxy._asgi import create_app  # noqa: E402
from privyx.testing import (
    audit_to,
    listening,  # noqa: E402
)
from privyx.vaults import MemoryVault  # noqa: E402

EMAIL = "alice@example.com"


def _engine() -> PrivacyEngine:
    return PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )


def _upstream(
    seen: list[bytes] | None = None, stream_content_type: str = "text/event-stream"
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.content)
        body = json.loads(request.content) if request.content else {}
        if request.url.path == "/v1/messages/count_tokens":
            return httpx.Response(200, json={"input_tokens": 12})
        if request.url.path == "/v1/responses":
            return _responses_reply(body)
        if request.url.path == "/v1/chat/completions":
            if request.method == "HEAD":
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json", "content-length": "42"},
                )
            content = body["messages"][-1]["content"]
            if body.get("stream"):
                frames = (
                    f"data: {json.dumps({'choices': [{'delta': {'content': content}}]})}\n\n"
                    "data: [DONE]\n\n"
                )
                return httpx.Response(
                    200, headers={"content-type": stream_content_type}, content=frames.encode()
                )
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": content}}]},
                headers={"x-request-id": "req-42"},
            )
        if request.url.path in ("/v1/embeddings", "/embeddings"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [{"object": "embedding", "embedding": [0.1, -0.2, 0.3], "index": 0}],
                    "model": body.get("model", ""),
                },
            )
        if request.url.path in ("/v1/completions", "/completions"):
            return httpx.Response(
                200,
                json={
                    "id": "cmpl-test",
                    "object": "text_completion",
                    "choices": [{"text": body.get("prompt", ""), "index": 0}],
                },
            )
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m <PRIVYX_EMAIL_9>"}]})
        return httpx.Response(404, json={"error": "nope"})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _responses_reply(body: dict[str, Any]) -> httpx.Response:
    """Echo the last input_text as a Responses message, batch or streamed."""
    text = body["input"][-1]["content"][0]["text"]
    item = {
        "type": "message",
        "id": "msg_1",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}],
    }
    if not body.get("stream"):
        return httpx.Response(200, json={"id": "resp_1", "object": "response", "output": [item]})
    ids = {"item_id": "msg_1", "output_index": 0, "content_index": 0}
    half = len(text) - 6  # splits the token across two deltas
    events = [
        {"type": "response.output_text.delta", "delta": text[:half], **ids},
        {"type": "response.output_text.delta", "delta": text[half:], **ids},
        {"type": "response.output_text.done", "text": text, **ids},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": {"id": "resp_1", "output": [item]}},
    ]
    frames = "".join(f"event: {ev['type']}\ndata: {json.dumps(ev)}\n\n" for ev in events)
    return httpx.Response(
        200, headers={"content-type": "text/event-stream"}, content=frames.encode()
    )


def _app(seen: list[bytes] | None = None, stream_content_type: str = "text/event-stream") -> Any:
    engine = _engine()
    proxy = Pipeline(
        engine, origin="https://up.test", client=_upstream(seen, stream_content_type)
    )
    return create_app(proxy)


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://proxy.test")


async def test_health() -> None:
    async with _client(_app()) as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_chat_paths_without_v1_are_masked() -> None:
    """The OpenAI SDK calls these when its base URL lacks /v1; they are not forwarded as is."""
    seen: list[tuple[str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.content))
        return httpx.Response(200, json={})

    engine = _engine()
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    proxy = Pipeline(engine, origin="https://up.test", client=upstream)
    async with _client(create_app(proxy)) as client:
        chat = {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
        await client.post("/chat/completions", json=chat)
        await client.post("/responses", json={"input": f"mail {EMAIL}"})

    assert [path for path, _ in seen] == ["/chat/completions", "/responses"]
    for _, body in seen:
        assert EMAIL.encode() not in body
        assert b"PRIVYX_EMAIL" in body


@pytest.mark.parametrize(
    "content_type",
    ["TEXT/EVENT-STREAM; Charset=UTF-8", "text/Event-Stream; charset=UTF-8"],
)
async def test_mixed_case_sse_content_type_is_classified_and_restored(content_type: str) -> None:
    """Valid case variants still stream through the transparent ASGI app."""
    seen: list[bytes] = []
    async with _client(_app(seen, content_type)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert EMAIL in response.text
    assert "<PRIVYX_" not in response.text
    assert EMAIL.encode() not in seen[0]


async def _metrics(buf: io.StringIO | None = None) -> tuple[AuditLogger, Metrics]:
    """An audit logger writing to ``buf``, and the metrics feature hearing it."""
    metrics = Metrics()
    return audit_to(buf, events=await listening(metrics)), metrics


async def test_metrics_count_proxied_exchanges() -> None:
    audit, metrics = await _metrics()
    proxy = Pipeline(_engine(), origin="https://up.test", client=_upstream(), audit=audit)
    async with _client(create_app(proxy, metrics=metrics)) as client:
        await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )
        response = await client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert 'privyx_audit_events_total{event="proxy.response"} 1' in response.text


async def test_a_trail_that_cannot_write_fails_no_request(tmp_path: Path) -> None:
    class FullDisk(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(28, "No space left on device")

    trail, metrics = AuditTrail(path=str(tmp_path / "audit.log")), Metrics()
    events = await listening(trail, metrics)
    await trail.close()
    trail._writer = FullDisk()  # the disk filled up after the start
    audit = AuditLogger(events=events)
    proxy = Pipeline(_engine(), origin="https://up.test", client=_upstream(), audit=audit)
    async with _client(create_app(proxy, metrics=metrics)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )
        text = (await client.get("/metrics")).text

    assert response.status_code == 200
    assert EMAIL in response.text
    failed = sum(metrics.stats.events.values())  # every record of the exchange
    assert failed > 0
    assert f"privyx_audit_write_failures_total {failed}" in text


class _BrokenDetector:
    name = "broken"

    async def detect(self, text: str, context: Any) -> Any:
        raise DetectorError(f"boom while reading {text}")


async def test_a_masking_failure_is_a_503_audited_and_never_forwarded() -> None:
    seen: list[bytes] = []
    buf = io.StringIO()
    audit, metrics = await _metrics(buf)
    vault = MemoryVault()
    engine = PrivacyEngine(
        detector=_BrokenDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=vault,
        audit=audit,
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen), audit=audit)
    async with _client(create_app(proxy, metrics=metrics)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )
        text = (await client.get("/metrics")).text

    assert response.status_code == 503
    assert response.json()["error"]["type"] == "privyx_scan_failed"
    assert EMAIL not in response.text  # the exception message is not echoed
    assert seen == []  # fail-closed: nothing reached the upstream
    errors = [json.loads(line) for line in buf.getvalue().splitlines() if "proxy.error" in line]
    assert [(e["phase"], e["error_type"]) for e in errors] == [("transform", "DetectorError")]
    assert 'privyx_proxy_errors_total{phase="transform"} 1' in text
    assert await vault.list_sessions() == []  # the ephemeral session was cleaned up


async def test_a_leak_found_by_dlp_check_is_a_422_never_forwarded() -> None:
    seen: list[bytes] = []
    buf = io.StringIO()
    audit = audit_to(buf)
    engine = _engine()
    engine.dlp_check = True
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen), audit=audit)
    async with _client(create_app(proxy)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}], "user": EMAIL},
        )

    assert response.status_code == 422
    assert response.json()["error"]["type"] == "privyx_leak_blocked"
    assert EMAIL not in response.text
    assert seen == []
    errors = [json.loads(line) for line in buf.getvalue().splitlines() if "proxy.error" in line]
    assert [(e["phase"], e["error_type"]) for e in errors] == [("transform", "LeakError")]


async def test_dlp_check_forwards_a_copy_in_masked_text_masked() -> None:
    seen: list[bytes] = []
    engine = _engine()
    engine.dlp_check = True
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen))
    env = "PWD=/home/alice/apollo\nAPP_ROOT=/home/alice/apollo"  # `env` output in a turn
    async with _client(create_app(proxy)) as client:
        response = await client.post(
            "/v1/chat/completions", json={"messages": [{"role": "user", "content": env}]}
        )

    assert response.status_code == 200
    sent = json.loads(seen[0])["messages"][0]["content"]
    assert "/home/alice" not in sent
    assert len(set(re.findall(r"<PRIVYX_SECRET_\w+>", sent))) == 1


async def test_directive_reaches_the_upstream_in_the_system_prompt() -> None:
    from privyx.features import Directive
    from privyx.testing import listening

    seen: list[bytes] = []
    engine = _engine()
    events = await listening(Directive())
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen), events=events)
    async with _client(create_app(proxy)) as client:
        await client.post(
            "/v1/messages",
            json={"system": "be brief", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )

    sent = json.loads(seen[0])
    assert sent["system"].startswith("be brief\n\nPrivacy notice from the Privyx proxy")


async def test_dlp_check_finds_a_masked_value_in_a_query_parameter_name() -> None:
    seen: list[bytes] = []
    engine = _engine()
    engine.dlp_check = True
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen))
    async with _client(create_app(proxy)) as client:
        response = await client.post(
            "/v1/chat/completions?alice%40example.com=1",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )

    assert response.status_code == 422
    assert seen == []


def _flaky_vault(method: str) -> MemoryVault:
    """A vault whose ``method`` fails, like a Redis that stops answering."""
    vault = MemoryVault()

    async def flaky(*args: Any) -> Any:
        raise VaultError("redis vault: Timeout reading from socket")

    setattr(vault, method, flaky)
    return vault


@pytest.mark.parametrize(
    "method",
    [
        "get",  # looking the session up
        "create",  # creating it
        "save",  # saving the request's pseudonyms
    ],
)
async def test_a_vault_failure_is_a_503_audited(
    method: str, caplog: pytest.LogCaptureFixture
) -> None:
    seen: list[bytes] = []
    buf = io.StringIO()
    audit, metrics = await _metrics(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=_flaky_vault(method),
        audit=audit,
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(seen), audit=audit)
    async with _client(create_app(proxy, metrics=metrics)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
            headers={"x-privyx-session": "ses_sticky"},  # an ephemeral one skips the vault
        )
        text = (await client.get("/metrics")).text

    assert response.status_code == 503
    assert response.json()["error"]["type"] == "privyx_vault_unavailable"
    assert seen == []
    errors = [json.loads(line) for line in buf.getvalue().splitlines() if "proxy.error" in line]
    assert [(e["phase"], e["error_type"]) for e in errors] == [("vault", "VaultError")]
    assert 'privyx_proxy_errors_total{phase="vault"} 1' in text
    # One WARNING line; the traceback only at DEBUG.
    assert any("session vault" in r.getMessage() for r in caplog.records)
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING and r.exc_info]


@pytest.mark.parametrize("stream", [False, True], ids=["batch", "stream"])
async def test_a_sticky_reply_is_restored_without_the_vault(stream: bool) -> None:
    """Restored with the session the request was masked with: no vault call once it is sent.

    The session deleted or expired meanwhile, or the vault failing then,
    neither leaves tokens in the reply nor fails a request the upstream served.
    """
    vault = MemoryVault()
    expire = vault.delete
    sent = False
    after: list[str] = []

    def failing_once_sent(name: str) -> None:
        real = getattr(vault, name)

        async def call(*args: Any) -> Any:
            if sent:
                after.append(name)
                raise VaultError("redis vault: Timeout reading from socket")
            return await real(*args)

        setattr(vault, name, call)

    for name in ("create", "get", "save", "delete", "list_sessions"):
        failing_once_sent(name)

    async def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal sent
        await expire("ses_sticky")  # while the upstream works
        sent = True
        content = json.loads(request.content)["messages"][-1]["content"]
        if not stream:
            return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})
        frame = json.dumps({"choices": [{"delta": {"content": content}}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=f"data: {frame}\n\ndata: [DONE]\n\n".encode(),
        )

    buf = io.StringIO()
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=vault,
        audit=audit,
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    proxy = Pipeline(engine, origin="https://up.test", client=client, audit=audit)
    async with _client(create_app(proxy)) as app:
        response = await app.post(
            "/v1/chat/completions",
            json={"stream": stream, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
            headers={"x-privyx-session": "ses_sticky"},
        )

    assert response.status_code == 200
    assert EMAIL in response.text and "<PRIVYX_" not in response.text
    assert after == []
    assert "proxy.error" not in buf.getvalue()


@pytest.mark.parametrize("stream", [False, True], ids=["batch", "stream"])
async def test_an_ephemeral_request_never_touches_the_vault(stream: bool) -> None:
    calls: list[str] = []
    vault = MemoryVault()
    for name in ("create", "get", "save", "delete", "list_sessions"):
        setattr(vault, name, lambda *args, _name=name: calls.append(_name))
    buf = io.StringIO()
    audit = audit_to(buf)
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=vault,
        audit=audit,
    )
    proxy = Pipeline(engine, origin="https://up.test", client=_upstream(), audit=audit)
    async with _client(create_app(proxy)) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"stream": stream, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )

    assert calls == []
    assert response.status_code == 200
    assert EMAIL in response.text  # masked and restored with the in-memory mapping
    events = [json.loads(line) for line in buf.getvalue().splitlines() if line]
    lifecycle = [e for e in events if e["event"] in ("session.created", "session.deleted")]
    assert [e["event"] for e in lifecycle] == ["session.created", "session.deleted"]
    assert lifecycle[1]["mapping_count"] == 1


async def test_chat_batch_round_trip_through_app() -> None:
    async with _client(_app()) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == f"mail {EMAIL}"
    assert response.headers["x-request-id"] == "req-42"
    assert "x-privyx-session" in response.headers


async def test_chat_stream_through_app() -> None:
    async with _client(_app()) as client:
        async with client.stream(
            "POST",
            "/v1/chat/completions",
            json={"stream": True, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        ) as response:
            assert response.headers["content-type"].startswith("text/event-stream")
            body = "".join([chunk async for chunk in response.aiter_text()])
    assert "<PRIVYX_" not in body
    assert EMAIL in body
    assert body.rstrip().endswith("data: [DONE]")


async def test_unrouted_path_passthrough_through_app() -> None:
    async with _client(_app()) as client:
        response = await client.get("/v1/models")
    assert response.json()["data"][0]["id"] == "m <PRIVYX_EMAIL_9>"


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
async def test_api_docs_paths_go_to_the_upstream(path: str) -> None:
    async with _client(_app()) as client:
        response = await client.get(path)
    assert response.json() == {"error": "nope"}  # the upstream's answer, not Swagger


async def test_count_tokens_is_pseudonymized() -> None:
    seen: list[bytes] = []
    async with _client(_app(seen)) as client:
        response = await client.post(
            "/v1/messages/count_tokens?beta=true",
            json={"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
        )
    assert response.json() == {"input_tokens": 12}
    assert EMAIL.encode() not in seen[-1] and b"<PRIVYX_EMAIL_" in seen[-1]


def _responses_body(stream: bool) -> dict[str, Any]:
    return {
        "model": "m",
        "stream": stream,
        "instructions": f"help {EMAIL}",
        "input": [{"role": "user", "content": [{"type": "input_text", "text": f"mail {EMAIL}"}]}],
    }


async def test_responses_batch_round_trip() -> None:
    seen: list[bytes] = []
    async with _client(_app(seen)) as client:
        response = await client.post("/v1/responses", json=_responses_body(stream=False))
    assert EMAIL.encode() not in seen[-1]
    assert response.json()["output"][0]["content"][0]["text"] == f"mail {EMAIL}"


async def test_responses_stream_round_trip() -> None:
    seen: list[bytes] = []
    async with _client(_app(seen)) as client:
        async with client.stream(
            "POST", "/v1/responses", json=_responses_body(stream=True)
        ) as response:
            body = "".join([chunk async for chunk in response.aiter_text()])
    assert EMAIL.encode() not in seen[-1]
    assert "<PRIVYX_" not in body
    events = [
        json.loads(line[len("data: ") :]) for line in body.splitlines() if line.startswith("data: ")
    ]
    deltas = [ev["delta"] for ev in events if ev["type"] == "response.output_text.delta"]
    assert "".join(deltas) == f"mail {EMAIL}"
    assert events[-1]["type"] == "response.completed"
    assert events[-1]["response"]["output"][0]["content"][0]["text"] == f"mail {EMAIL}"


def test_head_request_with_test_client() -> None:
    from starlette.testclient import TestClient

    app = _app()
    client = TestClient(app)

    response = client.head("/v1/models")
    assert response.status_code == 200
    assert response.content == b""
    assert "x-privyx-session" in response.headers

    chat_resp = client.head("/v1/chat/completions")
    assert chat_resp.status_code == 200
    assert chat_resp.content == b""
    assert chat_resp.headers.get("content-length") == "42"


async def test_head_request_returns_upstream_status_with_empty_body() -> None:
    async with _client(_app()) as client:
        response = await client.head("/v1/models")
        assert response.status_code == 200
        assert response.content == b""
        assert "x-privyx-session" in response.headers

        chat_resp = await client.head("/v1/chat/completions")
        assert chat_resp.status_code == 200
        assert chat_resp.content == b""
        assert chat_resp.headers.get("content-length") == "42"


@pytest.mark.parametrize("path", ["/v1/embeddings", "/embeddings"])
async def test_transparent_embeddings_masked_without_restore(path: str) -> None:
    seen: list[bytes] = []
    app = _app(seen)
    async with _client(app) as client:
        response = await client.post(
            path,
            json={"model": "text-embedding-3-small", "input": f"Please vectorize {EMAIL}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["object"] == "list"
        assert data["data"][0]["embedding"] == [0.1, -0.2, 0.3]

        # Upstream must receive the masked text, NOT the raw email!
        assert len(seen) == 1
        forwarded = json.loads(seen[0])
        assert forwarded["input"] != f"Please vectorize {EMAIL}"
        assert EMAIL not in forwarded["input"]
        assert "<PRIVYX_EMAIL_" in forwarded["input"]


@pytest.mark.parametrize("path", ["/v1/completions", "/completions"])
async def test_transparent_legacy_completions_masked_and_restored(path: str) -> None:
    seen: list[bytes] = []
    app = _app(seen)
    async with _client(app) as client:
        response = await client.post(
            path,
            json={"model": "gpt-3.5-turbo-instruct", "prompt": f"Write message to {EMAIL}"},
        )
        assert response.status_code == 200
        data = response.json()
        # Response choices[0].text is restored to original email
        assert data["choices"][0]["text"] == f"Write message to {EMAIL}"

        # Upstream must receive masked prompt
        assert len(seen) == 1
        forwarded = json.loads(seen[0])
        assert forwarded["prompt"] != f"Write message to {EMAIL}"
        assert EMAIL not in forwarded["prompt"]
        assert "<PRIVYX_EMAIL_" in forwarded["prompt"]


async def test_transparent_legacy_completions_suffix_is_masked() -> None:
    seen: list[bytes] = []
    async with _client(_app(seen)) as client:
        response = await client.post(
            "/v1/completions", json={"prompt": "Dear", "suffix": f"Reply to {EMAIL}"}
        )
    assert response.status_code == 200
    forwarded = json.loads(seen[0])
    assert EMAIL not in forwarded["suffix"] and "<PRIVYX_EMAIL_" in forwarded["suffix"]


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/v1/embeddings", {"input": [101, 102]}),
        ("/v1/embeddings", {"input": [[101, 102], [103]]}),
        ("/v1/completions", {"prompt": [101, 102]}),
    ],
)
async def test_transparent_token_ids_are_refused(path: str, body: dict[str, Any]) -> None:
    seen: list[bytes] = []
    async with _client(_app(seen)) as client:
        response = await client.post(path, json=body)
    assert response.status_code == 400
    assert "token ids" in response.json()["error"]["message"]
    assert not seen
