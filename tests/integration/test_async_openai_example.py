"""Exercise the same AsyncOpenAI scenarios over loopback and in memory."""

from __future__ import annotations

import asyncio
import json
import re
import runpy
import socket
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING

import httpx
import pytest
from pydantic import ValidationError

from privyx.core import Exchange, Session
from privyx.engine import PrivacyEngine
from privyx.proxy import Pipeline

if TYPE_CHECKING:
    from openai import AsyncOpenAI

openai = pytest.importorskip("openai")

example = SimpleNamespace(
    **runpy.run_path(str(Path(__file__).parents[2] / "examples" / "async_openai.py"))
)
MESSAGES = [{"role": "user", "content": example.EMAIL}]


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("The in-memory example attempted to use the network")

    for method in ("bind", "connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, method, unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)


@pytest.fixture(params=["loopback", "in-memory"])
def sdk_client(request: pytest.FixtureRequest):
    if request.param == "loopback":
        return example.sdk_client
    request.getfixturevalue("no_network")
    return example.sdk_client_in_memory


class HeldStream:
    """Hold the mock response's terminal events until the SDK receives text."""

    def __init__(self) -> None:
        self.finish = asyncio.Event()
        self.stalled = asyncio.Event()
        self.closed = asyncio.Event()

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        response = await example.mock_upstream(request)
        assert isinstance(response.stream, httpx.AsyncByteStream)
        original = response.stream
        events = aiter(original)

        async def hold() -> AsyncIterator[bytes]:
            try:
                for _ in range(3):  # the prefix and both halves of the placeholder
                    yield await anext(events)
                self.stalled.set()
                await self.finish.wait()
                async for event in events:
                    yield event
            finally:
                await original.aclose()
                self.closed.set()

        response.stream = example.ByteStream(hold())
        return response


@pytest.mark.parametrize(
    ("sdk_client", "parse"),
    [("loopback", False), ("in-memory", False), ("in-memory", True)],
    indirect=["sdk_client"],
)
async def test_concurrent_replies_are_restored_before_validation(sdk_client, parse) -> None:
    originals = [example.CONTACT, {"email": "bob@example.com", "id": 2, "active": False}]
    masked: list[dict[str, str | int | bool]] = []
    both_arrived = asyncio.Event()

    async def upstream(request: httpx.Request) -> httpx.Response:
        assert all(contact["email"].encode() not in request.content for contact in originals)
        if parse:
            schema = example.Contact.model_json_schema()
            schema["additionalProperties"] = False
            assert json.loads(request.content)["response_format"] == {
                "type": "json_schema",
                "json_schema": {"name": "Contact", "strict": True, "schema": schema},
            }
        masked.append(json.loads(json.loads(request.content)["messages"][0]["content"]))
        if len(masked) == len(originals):
            both_arrived.set()
        await both_arrived.wait()
        return await example.mock_upstream(request)

    async with sdk_client(upstream) as client:
        if parse and not hasattr(client.chat.completions, "parse"):
            pytest.skip("SDK lacks chat.completions.parse")

        async def contact_for(contact: dict[str, str | int | bool]) -> dict[str, str | int | bool]:
            if parse:
                reply = await client.chat.completions.parse(
                    model=example.MODEL,
                    messages=[{"role": "user", "content": json.dumps(contact)}],
                    response_format=example.Contact,
                )
                return reply.choices[0].message.parsed.model_dump()
            reply = await client.chat.completions.create(
                model=example.MODEL, messages=[{"role": "user", "content": json.dumps(contact)}]
            )
            return example.Contact.model_validate_json(
                reply.choices[0].message.content, strict=True
            ).model_dump()

        async with asyncio.timeout(10):
            contacts = await asyncio.gather(*(contact_for(contact) for contact in originals))

    assert contacts == originals
    # Both requests use the same placeholder spelling in separate sessions.
    assert len(masked) == 2 and masked[0]["email"] == masked[1]["email"]
    for contact in masked:
        with pytest.raises(ValidationError) as error:
            example.Contact.model_validate_json(json.dumps(contact), strict=True)
        assert [(e["loc"], e["type"]) for e in error.value.errors()] == [
            (("email",), "string_pattern_mismatch")
        ]


async def test_sdk_receives_sse_before_the_upstream_finishes(sdk_client) -> None:
    upstream = HeldStream()
    expected = example.PREFIX + example.EMAIL
    async with sdk_client(upstream) as client, asyncio.timeout(10):
        stream = await client.chat.completions.create(
            model=example.MODEL, messages=MESSAGES, stream=True
        )
        async with stream:
            text = ""
            while text != expected:
                choice = (await anext(stream)).choices[0]
                assert choice.finish_reason is None
                text += choice.delta.content or ""
                assert expected.startswith(text)
            assert not upstream.closed.is_set()
            upstream.finish.set()
            final = [chunk.choices[0] async for chunk in stream]
    assert len(final) == 1 and final[0].finish_reason == "stop" and not final[0].delta.content


@pytest.fixture
def ended_sessions(monkeypatch: pytest.MonkeyPatch) -> asyncio.Queue[Session]:
    ended: asyncio.Queue[Session] = asyncio.Queue()
    end = PrivacyEngine.end_ephemeral_session

    def end_and_record(
        engine: PrivacyEngine, session: Session, *, request_id: str | None = None
    ) -> None:
        end(engine, session, request_id=request_id)
        ended.put_nowait(session)

    monkeypatch.setattr(PrivacyEngine, "end_ephemeral_session", end_and_record)
    return ended


async def cancel_stream(
    sdk: AbstractAsyncContextManager[AsyncOpenAI],
    upstream: HeldStream,
    ended_sessions: asyncio.Queue[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> httpx.AsyncClient:
    upstream_clients: list[httpx.AsyncClient] = []
    handle = Pipeline.handle

    async def record_client(pipeline: Pipeline, exchange: Exchange):
        upstream_clients.append(pipeline._client)
        return await handle(pipeline, exchange)

    monkeypatch.setattr(Pipeline, "handle", record_client)
    async with sdk as client, asyncio.timeout(10):
        stream = await client.chat.completions.create(
            model=example.MODEL, messages=MESSAGES, stream=True
        )
        receiving = asyncio.Event()

        async def consume() -> None:
            async with stream:
                async for chunk in stream:
                    if chunk.choices[0].delta.content == example.PREFIX:
                        receiving.set()

        task = asyncio.create_task(consume())
        try:
            await receiving.wait()
            await upstream.stalled.wait()
            assert ended_sessions.empty()
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert stream.response.is_closed
        await upstream.closed.wait()
        assert not upstream.finish.is_set()
        await ended_sessions.get()
        assert not upstream_clients[0].is_closed

    assert client.is_closed()
    assert ended_sessions.empty()
    return upstream_clients[0]


async def test_cancelled_sdk_stream_releases_owned_resources(
    sdk_client, ended_sessions: asyncio.Queue[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = HeldStream()
    upstream_client = await cancel_stream(
        sdk_client(upstream), upstream, ended_sessions, monkeypatch
    )
    assert upstream_client.is_closed


@pytest.mark.usefixtures("no_network")
async def test_cancelled_sdk_stream_leaves_borrowed_client_usable(
    ended_sessions: asyncio.Queue[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = HeldStream()

    async def respond(request: httpx.Request) -> httpx.Response:
        if json.loads(request.content).get("stream"):
            return await upstream(request)
        return await example.mock_upstream(request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as borrowed:
        sdk = example.sdk_client_in_memory(upstream_client=borrowed)
        assert await cancel_stream(sdk, upstream, ended_sessions, monkeypatch) is borrowed
        assert not borrowed.is_closed
        async with example.sdk_client_in_memory(upstream_client=borrowed) as client:
            reply = await client.chat.completions.create(
                model=example.MODEL,
                messages=[{"role": "user", "content": json.dumps(example.CONTACT)}],
            )
            assert json.loads(reply.choices[0].message.content) == example.CONTACT
        assert not borrowed.is_closed
    assert borrowed.is_closed


@pytest.mark.usefixtures("no_network")
async def test_closing_unread_stream_ends_session(ended_sessions: asyncio.Queue[Session]) -> None:
    responses: list[httpx.Response] = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        response = await example.mock_upstream(request)
        responses.append(response)
        return response

    async with example.sdk_client_in_memory(upstream) as client:
        stream = await client.chat.completions.create(
            model=example.MODEL, messages=MESSAGES, stream=True
        )
        async with stream:
            assert not responses[0].is_closed
            assert ended_sessions.empty()
        assert responses[0].is_closed
        assert not responses[0].is_stream_consumed
        ended_sessions.get_nowait()
        assert ended_sessions.empty()


@pytest.mark.usefixtures("no_network")
async def test_in_memory_transport_refuses_other_routes() -> None:
    async def upstream(request: httpx.Request) -> httpx.Response:
        pytest.fail("An unsupported request reached the upstream")

    async with example.sdk_client_in_memory(upstream) as client:
        with pytest.raises(openai.NotFoundError):
            await client.models.list()
        with pytest.raises(openai.APIStatusError) as error:
            await client.get("/chat/completions", cast_to=object)
        assert error.value.status_code == 405


@pytest.mark.usefixtures("no_network")
async def test_parse_reports_invalid_reply_and_unsupported_schema() -> None:
    calls = 0

    async def invalid_reply(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        response = (await example.mock_upstream(request)).json()
        response["choices"][0]["message"]["content"] = "{}"
        return httpx.Response(200, json=response)

    async with example.sdk_client_in_memory(invalid_reply) as client:
        if not hasattr(client.chat.completions, "parse"):
            pytest.skip("SDK lacks chat.completions.parse")
        messages = [{"role": "user", "content": json.dumps(example.CONTACT)}]
        with pytest.raises(TypeError):
            await client.chat.completions.parse(
                model=example.MODEL, messages=messages, response_format=str
            )
        assert calls == 0
        with pytest.raises(ValidationError) as error:
            await client.chat.completions.parse(
                model=example.MODEL, messages=messages, response_format=example.Contact
            )
        assert {e["loc"] for e in error.value.errors()} == {("email",), ("id",), ("active",)}
        assert calls == 1


@pytest.fixture(scope="module")
def from_openai():
    # urllib3 probes loopback IPv6 on import. Load it before the no-network fixture.
    return pytest.importorskip("instructor").from_openai


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("stream", [False, True], ids=["completed", "streamed"])
async def test_instructor_validates_restored_tool_arguments(stream: bool, from_openai) -> None:
    calls = 0

    async def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        payload = json.loads(request.content)
        assert example.EMAIL.encode() not in request.content
        arguments = payload["messages"][-1]["content"]
        token = json.loads(arguments)["email"]
        assert re.fullmatch(r"<PRIVYX_EMAIL_[0-9A-F]+>", token)
        name = payload["tools"][0]["function"]["name"]
        envelope = {"id": "chatcmpl-test", "model": example.MODEL, "created": 0}

        if not payload.get("stream"):
            call = {
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": arguments,
                },
            }
            message = {"role": "assistant", "content": None, "tool_calls": [call]}
            choice = {"index": 0, "message": message, "finish_reason": "tool_calls"}
            return httpx.Response(
                200, json={**envelope, "object": "chat.completion", "choices": [choice]}
            )

        async def events() -> AsyncIterator[bytes]:
            # Split inside the email placeholder, not between JSON fields.
            cut = arguments.index(token) + len(token) // 2
            first = {
                "index": 0,
                "id": "call_1",
                "type": "function",
                "function": {"name": name, "arguments": arguments[:cut]},
            }
            second = {"index": 0, "function": {"arguments": arguments[cut:]}}
            for delta, finish in [
                ({"tool_calls": [first]}, None),
                ({"tool_calls": [second]}, None),
                ({}, "tool_calls"),
            ]:
                chunk = {
                    **envelope,
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                }
                yield f"data: {json.dumps(chunk)}\n\n".encode()
            yield b"data: [DONE]\n\n"

        return httpx.Response(200, content=events(), headers={"content-type": "text/event-stream"})

    async with example.sdk_client_in_memory(upstream) as sdk:
        client = from_openai(sdk)
        options = {
            "model": example.MODEL,
            "response_model": example.Contact,
            "max_retries": 1,
            "messages": [{"role": "user", "content": json.dumps(example.CONTACT)}],
        }
        if stream:
            contacts = [
                contact async for contact in client.chat.completions.create_partial(**options)
            ]
            assert contacts
            assert all(contact.email in (None, example.EMAIL) for contact in contacts)
            contact = contacts[-1]
        else:
            contact = await client.chat.completions.create(**options)
        assert contact.model_dump() == example.CONTACT
        assert not sdk.is_closed()

    assert sdk.is_closed()
    assert calls == 1
