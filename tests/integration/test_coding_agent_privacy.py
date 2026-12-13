"""Synthetic coding-agent exchanges through the ASGI app; no CLI or API key needed.

Each content surface has its own canary. The upstream echoes only the tokens
it actually received, as both text and tool arguments, so the checks detect
missing masking, missing restore, and dropped content independently.
"""

from __future__ import annotations

import io
import json
import re
from typing import Any

import httpx
import pytest

from privyx import load_config
from privyx.agents import builtin_metadata
from privyx.app._build import build_engine
from privyx.proxy import Pipeline
from privyx.proxy._asgi import create_app
from privyx.streaming.sse import SSEDecoder
from privyx.testing import audit_to

TOKEN = re.compile(r"<PRIVYX_[A-Z_]+_[A-Za-z0-9]+>")
PATHS = {
    "anthropic": "/v1/messages",
    "responses": "/v1/responses",
    "openai": "/v1/chat/completions",
}
CANARIES = (
    "system-canary@example.test",
    "prompt-canary@example.test",
    "description-canary@example.test",
    "parameter-canary@example.test",
    "typed-source-canary-739",
    "triple-source-canary-482\nsecond-line-canary-815",
    "dotenv-canary-601",
    "shell-canary-918",
    "log-canary-247",
    "machine-canary@example.test",
)
SOURCE = (
    f'password: str = "{CANARIES[4]}"\n'
    f'SECRET_KEY = """{CANARIES[5]}"""\n'
    f"DB_PASSWORD={CANARIES[6]}\n"
    f"2026-10-16T09:49:08.123+08:00 password={CANARIES[8]}\n"
)


def _request(schema: str, stream: bool) -> tuple[dict[str, Any], dict[str, str]]:
    description = {
        "name": "lookup",
        "description": CANARIES[2],
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": CANARIES[3]}},
        },
    }
    command = f"redis-server --requirepass {CANARIES[7]}"
    payload: dict[str, Any] = {"model": "local-test", "stream": stream}
    if schema == "anthropic":
        description["input_schema"] = description.pop("parameters")
        payload.update(
            max_tokens=100,
            system=[{"type": "text", "text": CANARIES[0]}],
            tools=[description],
            safeguards={"cwd": f"/home/{CANARIES[9]}/work"},
            messages=[
                {"role": "user", "content": CANARIES[1]},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "call_1",
                            "name": "lookup",
                            "input": {"command": command},
                        },
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "call_1", "content": SOURCE},
                    ],
                },
            ],
        )
    elif schema == "responses":
        payload.update(
            instructions=CANARIES[0],
            tools=[{"type": "function", **description}],
            input=[
                {"role": "user", "content": [{"type": "input_text", "text": CANARIES[1]}]},
                {
                    "type": "function_call",
                    "call_id": "call_1",
                    "name": "lookup",
                    "arguments": json.dumps({"command": command}),
                },
                {"type": "function_call_output", "call_id": "call_1", "output": SOURCE},
            ],
        )
    else:
        payload.update(
            tools=[{"type": "function", "function": description}],
            messages=[
                {"role": "system", "content": CANARIES[0]},
                {"role": "user", "content": CANARIES[1]},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "lookup",
                                "arguments": json.dumps({"command": command}),
                            },
                        },
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": SOURCE},
            ],
        )
    headers = {"authorization": "Bearer dummy-client-credential"}
    if schema != "anthropic":
        metadata = json.dumps({"workspaces": {f"/home/{CANARIES[9]}/work": {"status": "ok"}}})
        payload["client_metadata"] = {"x-codex-turn-metadata": metadata}
        headers["x-codex-turn-metadata"] = metadata
    return payload, headers


def _reply(schema: str, tokens: list[str], stream: bool) -> httpx.Response:
    text, arguments = " | ".join(tokens), json.dumps({"values": tokens})
    if schema == "anthropic":
        batch = {
            "content": [
                {"type": "text", "text": text},
                {"type": "tool_use", "id": "call_2", "name": "lookup", "input": {"values": tokens}},
            ]
        }
        events = [
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
            *(
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": part},
                }
                for part in _parts(text)
            ),
            {"type": "content_block_stop", "index": 0},
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {
                    "type": "tool_use",
                    "id": "call_2",
                    "name": "lookup",
                    "input": {},
                },
            },
            *(
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "input_json_delta", "partial_json": part},
                }
                for part in _parts(arguments)
            ),
            {"type": "content_block_stop", "index": 1},
            {"type": "message_stop"},
        ]
    elif schema == "responses":
        batch = {
            "output": [
                {"type": "message", "content": [{"type": "output_text", "text": text}]},
                {"type": "function_call", "name": "lookup", "arguments": arguments},
            ]
        }
        events = [
            *(
                {
                    "type": "response.output_text.delta",
                    "item_id": "msg_1",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": part,
                }
                for part in _parts(text)
            ),
            {
                "type": "response.output_text.done",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "text": text,
            },
            *(
                {
                    "type": "response.function_call_arguments.delta",
                    "item_id": "call_2",
                    "output_index": 1,
                    "delta": part,
                }
                for part in _parts(arguments)
            ),
            {
                "type": "response.function_call_arguments.done",
                "item_id": "call_2",
                "output_index": 1,
                "arguments": arguments,
            },
            {"type": "response.completed", "response": batch},
        ]
    else:
        batch = {
            "choices": [
                {
                    "message": {
                        "content": text,
                        "tool_calls": [
                            {
                                "type": "function",
                                "function": {"name": "lookup", "arguments": arguments},
                            },
                        ],
                    }
                }
            ]
        }
        events = [
            *({"choices": [{"delta": {"content": part}}]} for part in _parts(text)),
            *(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_2",
                                        "type": "function",
                                        "function": {
                                            "name": "lookup" if i == 0 else "",
                                            "arguments": part,
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                }
                for i, part in enumerate(_parts(arguments))
            ),
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        ]
    if not stream:
        return httpx.Response(200, json=batch)
    frames = "".join(
        f"event: {event.get('type', 'message')}\ndata: {json.dumps(event)}\n\n" for event in events
    )
    if schema == "openai":
        frames += "data: [DONE]\n\n"
    return httpx.Response(
        200, headers={"content-type": "text/event-stream"}, stream=_Chunks(frames.encode())
    )


def _parts(text: str) -> list[str]:
    return [text[i : i + 5] for i in range(0, len(text), 5)]


class _Chunks(httpx.AsyncByteStream):
    async def __aiter__(self):
        for i in range(0, len(self.content), 17):
            yield self.content[i : i + 17]

    def __init__(self, content: bytes) -> None:
        self.content = content


@pytest.mark.parametrize("schema", PATHS)
@pytest.mark.parametrize("stream", [False, True], ids=["batch", "stream"])
@pytest.mark.parametrize("strategy", ["ephemeral", "conversation"])
async def test_agent_content_is_masked_and_restored(
    schema: str, stream: bool, strategy: str
) -> None:
    audit_file = io.StringIO()
    audit = audit_to(audit_file)
    engine, close = await build_engine(load_config(None), audit=audit)
    seen: list[dict[str, Any]] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        forwarded = {"body": body, "headers": dict(request.headers)}
        serialized = json.dumps(forwarded)
        for canary in CANARIES:
            for line in canary.splitlines():
                assert line not in serialized, f"upstream leak: {line}"
        tokens = list(dict.fromkeys(TOKEN.findall(serialized)))
        assert len(tokens) == len(CANARIES), "each content surface must arrive masked"
        seen.append(body)
        return _reply(schema, tokens, stream)

    keys, headers = builtin_metadata()
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as provider:
            proxy = Pipeline(
                engine,
                origin="https://upstream.test",
                client=provider,
                audit=audit,
                session_strategy=strategy,
                metadata_keys=keys,
                masked_headers=headers,
            )
            app = create_app(proxy)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app), base_url="http://proxy.test"
            ) as client:
                # Resend a second turn to exercise the detection cache and session reuse.
                for _ in range(2):
                    payload, headers = _request(schema, stream)
                    response = await client.post(PATHS[schema], json=payload, headers=headers)
                    assert response.status_code == 200
                    assert "PRIVYX_" not in response.text
                    if stream:
                        events = SSEDecoder().feed(response.text)
                        bodies = [json.loads(e.data) for e in events if e.data != "[DONE]"]
                        if schema == "anthropic":
                            deltas = [
                                b["delta"] for b in bodies if b["type"] == "content_block_delta"
                            ]
                            text = "".join(d.get("text", "") for d in deltas)
                            args = "".join(d.get("partial_json", "") for d in deltas)
                        elif schema == "responses":
                            text = "".join(
                                b["delta"]
                                for b in bodies
                                if b["type"] == "response.output_text.delta"
                            )
                            args = next(
                                b["arguments"]
                                for b in bodies
                                if b["type"] == "response.function_call_arguments.done"
                            )
                        else:
                            deltas = [b["choices"][0]["delta"] for b in bodies]
                            text = "".join(d.get("content", "") for d in deltas)
                            args = "".join(
                                t["function"].get("arguments", "")
                                for d in deltas
                                for t in d.get("tool_calls", [])
                            )
                    else:
                        body = response.json()
                        if schema == "anthropic":
                            text = body["content"][0]["text"]
                            args = json.dumps(body["content"][1]["input"])
                        elif schema == "responses":
                            text = body["output"][0]["content"][0]["text"]
                            args = body["output"][1]["arguments"]
                        else:
                            message = body["choices"][0]["message"]
                            text = message["content"]
                            args = message["tool_calls"][0]["function"]["arguments"]
                    values = json.loads(args)["values"]
                    assert set(values) == set(CANARIES)
                    assert text == " | ".join(values)
                assert len(seen) == 2
                prefix = "system" if schema == "anthropic" else "instructions"
                if schema != "openai":
                    assert seen[0][prefix] == seen[1][prefix]
                assert seen[0]["tools"] == seen[1]["tools"]
        records = [json.loads(line) for line in audit_file.getvalue().splitlines()]
        assert sum(r["event"] == "proxy.response" for r in records) == 2
        assert not any(r["event"] == "proxy.error" for r in records)
        for canary in CANARIES:
            for line in canary.splitlines():
                assert line not in audit_file.getvalue(), "audit must not contain original values"
        if strategy == "ephemeral":
            assert await engine.vault.list_sessions() == []
    finally:
        await close()


NATIVE_PROMPTS = ("first-turn-canary alice@example.test", "second-turn-canary bob@example.test")


def _native_reply(schema: str, wire: str, text: str) -> httpx.Response:
    pieces = [text] if wire == "batch" else _parts(text)
    args = {"query": {"text": text}, "limit": 2}
    if schema == "gemini":
        call = {"functionCall": {"name": "lookup", "args": args}}
        parts = [[{"text": piece}] for piece in pieces]
        if wire == "batch":
            parts[0].append(call)
        else:
            parts.append([call])
        events = [
            {"candidates": [{"index": 0, "content": {"role": "model", "parts": chunk}}]}
            for chunk in parts
        ]
        events[-1]["candidates"][0]["finishReason"] = "STOP"
    else:
        call = {"function": {"name": "lookup", "arguments": args}}
        events = [
            {
                "model": "llama-test",
                "message": {"role": "assistant", "content": piece},
                "done": False,
            }
            for piece in pieces
        ]
        if wire == "ndjson":
            events.append({"model": "llama-test", "message": {"role": "assistant", "content": ""}})
        events[-1]["message"]["tool_calls"] = [call]
        events[-1]["done"] = True

    if wire == "batch":
        return httpx.Response(200, json=events[0])
    if wire == "sse":
        media_type = "text/event-stream"
        body = "".join(f"data: {json.dumps(event)}\r\n\r\n" for event in events)
    elif wire == "ndjson":
        media_type = "application/x-ndjson"
        body = "".join(json.dumps(event) + "\n" for event in events)
    else:
        media_type = "application/json"
        body = json.dumps(events)
    return httpx.Response(200, headers={"content-type": media_type}, stream=_Chunks(body.encode()))


def _native_events(response: httpx.Response, wire: str) -> list[dict[str, Any]]:
    media_type = response.headers["content-type"].split(";", 1)[0]
    if wire == "sse":
        assert media_type == "text/event-stream"
        decoder = SSEDecoder()
        return [json.loads(e.data) for e in decoder.feed(response.text) + decoder.flush()]
    if wire == "ndjson":
        assert media_type == "application/x-ndjson"
        return [json.loads(line) for line in response.text.splitlines()]
    assert media_type == "application/json"
    return [response.json()] if wire == "batch" else response.json()


def _assert_native_audit(
    written: str, session_ids: list[str], schema: str, wire: str, route: str
) -> None:
    for prompt in NATIVE_PROMPTS:
        for word in prompt.split():
            assert word not in written
    assert not TOKEN.search(written)

    envelope = {"schema_version", "time", "ts", "event", "request_id", "session_id"}
    fields = {
        "session.created": {"source"},
        "session.deleted": {"reason", "mapping_count"},
        "session.transform": {"entity_counts", "transformations", "detector_counts"},
        "session.restore": {"transformations"},
        "proxy.request": set(
            "method path schema status stream duration_ms upstream transform_ms".split()
        ),
        "proxy.response": set(
            "status stream restored duration_ms bytes frames model usage".split()
        ),
    }
    exchanges: dict[str, list[dict[str, Any]]] = {}
    for line in written.splitlines():
        record = json.loads(line)
        assert record["event"] in fields
        assert envelope <= record.keys() <= envelope | fields[record["event"]]
        assert record["request_id"]
        exchanges.setdefault(record["request_id"], []).append(record)

    assert len(exchanges) == 2
    stream = wire in {"sse", "ndjson"}
    for sid, records in zip(session_ids, exchanges.values(), strict=True):
        assert {record["session_id"] for record in records} == {sid}
        turn = {record["event"]: record for record in records}
        assert len(turn) == len(records)
        request, response = turn["proxy.request"], turn["proxy.response"]
        assert request["schema"] == schema
        assert request["path"] == route
        assert request["status"] == response["status"] == 200
        assert request["stream"] is response["stream"] is stream
        assert turn["session.transform"]["entity_counts"]["EMAIL"] > 0
        assert turn["session.restore"]["transformations"] == response["restored"] >= 2


@pytest.mark.parametrize("strategy", ["ephemeral", "conversation"])
@pytest.mark.parametrize(
    ("schema", "wire"),
    [
        ("gemini", "batch"),
        ("gemini", "sse"),
        ("gemini", "array"),
        ("ollama", "batch"),
        ("ollama", "ndjson"),
    ],
)
async def test_native_agent_turns_are_masked_and_restored(
    schema: str, wire: str, strategy: str
) -> None:
    audit_file = io.StringIO()
    audit = audit_to(audit_file)
    engine, close = await build_engine(load_config(defaults_only=True), audit=audit)
    session_ids: list[str] = []
    sent_texts: list[str] = []
    history: list[dict[str, Any]] = []
    gemini = schema == "gemini"
    history_key = "contents" if gemini else "messages"
    payload: dict[str, Any] = {history_key: history}
    if gemini:
        method = "generateContent" if wire == "batch" else "streamGenerateContent"
        route = f"/*/models/*:{method}"
        path = f"/v1beta/models/gemini-test:{method}" + ("?alt=sse" if wire == "sse" else "")
    else:
        route = path = "/api/chat"
        payload.update(model="llama-test", stream=wire == "ndjson")

    def upstream(request: httpx.Request) -> httpx.Response:
        assert request.url.raw_path.decode() == path
        assert "x-privyx-session" not in request.headers
        for prompt in NATIVE_PROMPTS:
            assert prompt.split()[-1].encode() not in request.content
        turns = json.loads(request.content)[history_key]
        text = turns[-1]["parts"][0]["text"] if gemini else turns[-1]["content"]
        prefix = NATIVE_PROMPTS[len(sent_texts)].split()[0] + " "
        assert text.startswith(prefix) and TOKEN.fullmatch(text.removeprefix(prefix))
        if sent_texts:
            assert len(turns) == 4
            if gemini:
                first_text = turns[0]["parts"][0]["text"]
                args = turns[1]["parts"][1]["functionCall"]["args"]
            else:
                first_text = turns[0]["content"]
                args = turns[1]["tool_calls"][0]["function"]["arguments"]
            assert args == {"query": {"text": first_text}, "limit": 2}
            assert TOKEN.search(first_text)
            if strategy == "conversation":
                assert first_text == sent_texts[0]
        sent_texts.append(text)
        return _native_reply(schema, wire, text)

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as provider:
            proxy = Pipeline(
                engine,
                origin="https://upstream.test",
                client=provider,
                audit=audit,
                session_strategy=strategy,
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(create_app(proxy)), base_url="http://proxy.test"
            ) as client:
                for prompt in NATIVE_PROMPTS:
                    user = {"parts": [{"text": prompt}]} if gemini else {"content": prompt}
                    history.append({"role": "user", **user})
                    response = await client.post(path, json=payload)
                    assert response.status_code == 200
                    assert not TOKEN.search(response.text)
                    events = _native_events(response, wire)
                    args = {"query": {"text": prompt}, "limit": 2}
                    if gemini:
                        candidates = [event["candidates"][0] for event in events]
                        assert candidates[-1]["finishReason"] == "STOP"
                        parts = [p for c in candidates for p in c["content"]["parts"]]
                        restored = "".join(p.get("text", "") for p in parts)
                        calls = [p for p in parts if "functionCall" in p]
                        assert calls == [{"functionCall": {"name": "lookup", "args": args}}]
                        result = {"functionResponse": {"name": "lookup", "response": {"ok": True}}}
                        history.append({"role": "model", "parts": [{"text": restored}, *calls]})
                        history.append({"role": "user", "parts": [result]})
                    else:
                        assert events[-1]["done"] is True
                        messages = [event["message"] for event in events]
                        restored = "".join(m["content"] for m in messages)
                        calls = [call for m in messages for call in m.get("tool_calls", [])]
                        assert calls == [{"function": {"name": "lookup", "arguments": args}}]
                        history.append(
                            {"role": "assistant", "content": restored, "tool_calls": calls}
                        )
                        history.append({"role": "tool", "tool_name": "lookup", "content": "ok"})
                    assert restored == prompt
                    session_ids.append(response.headers["x-privyx-session"])

        assert len(sent_texts) == 2
        stored = {session.session_id for session in await engine.vault.list_sessions()}
        if strategy == "ephemeral":
            assert len(set(session_ids)) == 2
            assert not stored
        else:
            assert session_ids[0] == session_ids[1]
            assert stored == {session_ids[0]}
        _assert_native_audit(audit_file.getvalue(), session_ids, schema, wire, route)
    finally:
        await close()
