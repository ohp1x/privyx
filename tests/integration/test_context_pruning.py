"""Context pruning through the proxy with synthetic Anthropic requests."""

from __future__ import annotations

import io
import json
import traceback
from typing import Any

import httpx
import pytest

from privyx import load_config
from privyx.app._build import build_engine
from privyx.app._serve import build_pipeline
from privyx.core import EventBus, Exchange
from privyx.events import RequestReceived
from privyx.observability import AuditLogger
from privyx.providers import GenericProvider
from privyx.testing import audit_to

REPEATED = "example tool output for alice@example.com\n" * 10
TRACEBACK_FRAMES = (
    "Traceback (most recent call last):\n"
    + '  File "fixture.py", line 12, in example\n    fake_step()\n' * 40
)
TRACEBACK = TRACEBACK_FRAMES + "ValueError: synthetic failure\n"


class StopWork(Exception):
    pass


class _LegacyAudit(AuditLogger):
    def request(
        self,
        *,
        method,
        path,
        schema,
        status,
        session_id,
        stream,
        duration_ms,
        upstream,
        request_id=None,
        transform_ms=None,
    ):
        super().request(
            method=method,
            path=path,
            schema=schema,
            status=status,
            session_id=session_id,
            stream=stream,
            duration_ms=duration_ms,
            upstream=upstream,
            request_id=request_id,
            transform_ms=transform_ms,
        )


class _KeywordAudit(AuditLogger):
    def request(self, **fields: Any) -> None:
        super().request(**fields)


class _FailingAudit(AuditLogger):
    def request(self, **fields: Any) -> None:
        if "pruned_tool_results" in fields:
            raise TypeError("failure inside the audit logger")
        super().request(**fields)


def _round(call: str, name: str, content: Any, *, error: bool = False) -> list[dict[str, Any]]:
    return [
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": call, "name": name, "input": {"path": "fake"}}],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": call,
                    "content": content,
                    "is_error": error,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
        },
    ]


async def _send(
    messages: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    enabled: bool | None = None,
    path: str = "/v1/messages",
    events: EventBus | None = None,
    audit_type: type[AuditLogger] = AuditLogger,
    stream: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    sent = {}
    audit = io.StringIO()

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.update(json.loads(request.content))
        if stream:
            return httpx.Response(
                200,
                text='event: message_stop\ndata: {"type":"message_stop"}\n\n',
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(200, json={"role": "assistant", "content": []})

    settings = load_config(
        extra={
            "proxy": {} if enabled is None else {"context_pruning": enabled},
            "provider": {"type": "generic", "base_url": "https://example.test"},
        }
    )
    engine, close = await build_engine(settings)
    transport = httpx.MockTransport(upstream)
    monkeypatch.setattr(
        "privyx.proxy._pipeline.upstream_client", lambda **_: httpx.AsyncClient(transport=transport)
    )
    audit_events = EventBus()
    audit_to(audit, events=audit_events)
    pipeline = build_pipeline(
        settings,
        engine,
        GenericProvider(base_url="https://example.test"),
        audit_type(events=audit_events),
        events=events,
    )
    try:
        exchange = Exchange(
            "POST", path, {}, json.dumps({"model": "fixture", "messages": messages}).encode()
        )
        reply = await pipeline.handle(exchange)
        assert reply.status_code == 200
        if stream:
            assert reply.stream is not None
            frames = [frame async for frame in reply.stream]
            assert frames
    finally:
        await pipeline.close()
        await close()
    records = [json.loads(line) for line in audit.getvalue().splitlines()]
    assert "alice@example.com" not in audit.getvalue()
    return sent, next(record for record in records if record["event"] == "proxy.request")


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(
    ("enabled", "last", "pruned"),
    [(None, REPEATED, False), (True, "Changed output.", False), (True, REPEATED, True)],
)
async def test_accepts_legacy_audit_logger(
    monkeypatch: pytest.MonkeyPatch,
    stream: bool,
    enabled: bool | None,
    last: str,
    pruned: bool,
) -> None:
    messages = _round("fixture_1", "read_file", REPEATED) + _round("fixture_2", "read_file", last)
    sent, record = await _send(
        messages, monkeypatch, enabled=enabled, audit_type=_LegacyAudit, stream=stream
    )
    assert record["stream"] is stream
    assert "pruned_tool_results" not in record
    old_output = sent["messages"][1]["content"][0]["content"]
    assert (old_output == "[Identical tool output appears later.]") is pruned


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("audit_type", [AuditLogger, _KeywordAudit])
async def test_pruning_reports_count_to_compatible_logger(
    monkeypatch: pytest.MonkeyPatch, stream: bool, audit_type: type[AuditLogger]
) -> None:
    messages = _round("fixture_1", "read_file", REPEATED) + _round(
        "fixture_2", "read_file", REPEATED
    )
    _, record = await _send(
        messages, monkeypatch, enabled=True, audit_type=audit_type, stream=stream
    )
    assert record["stream"] is stream
    assert record["pruned_tool_results"] == 1


async def test_pruning_does_not_retry_an_internal_logger_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    messages = _round("fixture_1", "read_file", REPEATED) + _round(
        "fixture_2", "read_file", REPEATED
    )
    with pytest.raises(TypeError, match="failure inside the audit logger"):
        await _send(messages, monkeypatch, enabled=True, audit_type=_FailingAudit)


@pytest.mark.parametrize("exception", [StopWork, StopIteration])
async def test_prunes_python_traceback_without_an_error_suffix(
    monkeypatch: pytest.MonkeyPatch, exception: type[Exception]
) -> None:
    rendered = TRACEBACK_FRAMES + "".join(
        traceback.format_exception_only(exception("Synthetic failure"))
    )
    messages = _round("fixture_1", "run_check", rendered, error=True) + _round(
        "fixture_2", "read_file", REPEATED
    )
    sent, record = await _send(messages, monkeypatch, enabled=True)
    assert sent["messages"][1]["content"][0]["content"] == "[Oversized Python traceback omitted.]"
    assert record["pruned_tool_results"] == 1


@pytest.mark.parametrize(("size", "expected"), [(32, 1), (1024 * 1024, 0)])
async def test_pruning_caps_effective_body_after_listener(
    monkeypatch: pytest.MonkeyPatch, size: int, expected: int
) -> None:
    messages = _round("fixture_1", "read_file", REPEATED) + _round(
        "fixture_2", "read_file", REPEATED
    )

    def expand(event: RequestReceived) -> None:
        for index in (0, 2):
            event.body["messages"][index]["content"][0]["input"]["path"] = "." * size

    events = EventBus()
    events.add(RequestReceived, expand)
    sent, record = await _send(messages, monkeypatch, enabled=True, events=events)
    assert len(sent["messages"][0]["content"][0]["input"]["path"]) == size
    assert record.get("pruned_tool_results", 0) == expected
    assert (
        sent["messages"][1]["content"][0]["content"] == "[Identical tool output appears later.]"
    ) == bool(expected)


async def test_opt_in_replaces_only_old_text(monkeypatch: pytest.MonkeyPatch) -> None:
    messages = [
        {"role": "user", "content": "Run the checks."},
        *_round("fixture_1", "run_check", REPEATED),
        *_round("fixture_2", "read_file", [{"type": "text", "text": REPEATED}]),
        *_round("fixture_3", "run_check", TRACEBACK, error=True),
        *_round("fixture_4", "run_check", REPEATED),
        *_round("fixture_5", "read_file", [{"type": "text", "text": REPEATED}]),
        *_round("fixture_6", "run_check", TRACEBACK, error=True),
    ]
    parallel_call, parallel_result = _round("fixture_7", "run_check", TRACEBACK, error=True)
    messages[-2]["content"].extend(parallel_call["content"])
    messages[-1]["content"].extend(parallel_result["content"])
    original, baseline = await _send(messages, monkeypatch)
    pruned, record = await _send(messages, monkeypatch, enabled=True)
    assert "pruned_tool_results" not in baseline
    assert record["pruned_tool_results"] == 3
    assert (record["method"], record["path"], record["schema"], record["status"]) == (
        "POST",
        "/v1/messages",
        "anthropic",
        200,
    )
    assert record["request_id"] and record["session_id"]
    assert "alice@example.com" not in json.dumps(pruned)
    assert "alice@example.com" in messages[10]["content"][0]["content"][0]["text"]

    expected = original["messages"]
    expected[2]["content"][0]["content"] = "[Identical tool output appears later.]"
    expected[4]["content"][0]["content"][0]["text"] = "[Identical tool output appears later.]"
    expected[6]["content"][0]["content"] = "[Oversized Python traceback omitted.]"
    assert pruned == original


@pytest.mark.parametrize(
    "case",
    [
        "different",
        "args",
        "mixed",
        "image",
        "unmatched",
        "duplicate",
        "count",
        "bounds",
        "mixed_traceback",
    ],
)
async def test_pruning_skips_unsupported_history(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    messages = _round("fixture_1", "read_file", REPEATED) + _round(
        "fixture_2", "read_file", REPEATED
    )
    path = "/v1/messages"
    if case == "different":
        messages[3]["content"][0]["content"] += "!"
    elif case == "args":
        messages[2]["content"][0]["input"]["path"] = "other"
    elif case == "mixed":
        messages[3]["content"][0]["content"] = [{"type": "text", "text": REPEATED}] * 2
    elif case == "image":
        image = {
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "AA=="},
        }
        messages.extend(_round("fixture_3", "capture_image", [image]))
    elif case == "unmatched":
        messages.extend(_round("fixture_3", "run_check", "example"))
        messages[-1]["content"][0]["tool_use_id"] = "missing"
    elif case == "duplicate":
        messages.extend(_round("fixture_1", "run_check", "example"))
    elif case == "count":
        path += "/count_tokens"
    elif case == "bounds":
        messages.extend({"role": "user", "content": "Continue."} for _ in range(509))
    elif case == "mixed_traceback":
        messages[1]["content"][0].update(content=TRACEBACK + "Other logs", is_error=True)

    original, _ = await _send(messages, monkeypatch, path=path)
    sent, record = await _send(messages, monkeypatch, enabled=True, path=path)
    assert sent == original
    assert "pruned_tool_results" not in record
