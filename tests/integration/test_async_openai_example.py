"""Exercise the same SDK and ASGI app as the runnable example."""

from __future__ import annotations

import asyncio
import json
import runpy
from collections.abc import AsyncIterator
from contextlib import aclosing
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import Request
from fastapi.responses import Response, StreamingResponse
from pydantic import ValidationError

from privyx.core import Session
from privyx.engine import PrivacyEngine

pytest.importorskip("openai")

example = SimpleNamespace(
    **runpy.run_path(str(Path(__file__).parents[2] / "examples" / "async_openai.py"))
)
MESSAGES = [{"role": "user", "content": example.EMAIL}]


class HeldStream:
    """Hold the mock response's terminal events until the SDK receives text."""

    def __init__(self) -> None:
        self.finish = asyncio.Event()
        self.closed = asyncio.Event()

    async def __call__(self, request: Request) -> Response:
        self.app = request.app
        response = await example.mock_upstream(request)
        assert isinstance(response, StreamingResponse)
        events = response.body_iterator

        async def hold() -> AsyncIterator[str | bytes]:
            try:
                async with aclosing(events):
                    for _ in range(3):  # the prefix and both halves of the placeholder
                        yield await anext(events)
                    await self.finish.wait()
                    async for event in events:
                        yield event
            finally:
                self.closed.set()

        response.body_iterator = hold()
        return response


async def test_concurrent_replies_are_restored_before_validation() -> None:
    originals = [example.CONTACT, {"email": "bob@example.com", "id": 2, "active": False}]
    masked: list[dict[str, str | int | bool]] = []
    both_arrived = asyncio.Event()

    async def upstream(request: Request) -> Response:
        body = await request.body()
        assert all(contact["email"].encode() not in body for contact in originals)
        masked.append(json.loads((await request.json())["messages"][0]["content"]))
        if len(masked) == len(originals):
            both_arrived.set()
        await both_arrived.wait()
        return await example.mock_upstream(request)

    async with example.sdk_client(upstream) as client:

        async def contact_for(contact: dict[str, str | int | bool]) -> dict[str, str | int | bool]:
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


async def test_sdk_receives_sse_before_the_upstream_finishes() -> None:
    upstream = HeldStream()
    expected = example.PREFIX + example.EMAIL
    async with example.sdk_client(upstream) as client, asyncio.timeout(10):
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


async def test_cancelled_sdk_stream_releases_resources(monkeypatch: pytest.MonkeyPatch) -> None:
    upstream = HeldStream()
    session_ended = asyncio.Event()
    end_session = PrivacyEngine.end_ephemeral_session

    def end_and_record(engine: PrivacyEngine, session: Session, *, request_id: str) -> None:
        end_session(engine, session, request_id=request_id)
        session_ended.set()

    monkeypatch.setattr(PrivacyEngine, "end_ephemeral_session", end_and_record)
    async with example.sdk_client(upstream) as client, asyncio.timeout(10):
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
            upstream_client = upstream.app.state.pipeline._client
            assert not session_ended.is_set()
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert stream.response.is_closed
        await upstream.closed.wait()
        assert not upstream.finish.is_set()
        await session_ended.wait()
        assert not upstream_client.is_closed

    assert client.is_closed()
    assert upstream_client.is_closed
