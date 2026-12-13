"""Use AsyncOpenAI with Privyx and a mock provider in the same process."""

from __future__ import annotations

import asyncio
import json
import re
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from privyx import Privyx

EMAIL = "ana@example.com"
CONTACT = {"email": EMAIL, "id": 1, "active": True}
MODEL = "mock-chat"
PREFIX = "Email: "
MOCK_PATH = "/mock/chat/completions"
CHAT_PATH = "/v1/chat/completions"


class Contact(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    id: int
    active: bool


async def mock_upstream(request: Request) -> Response:
    """Echo the placeholder in either a JSON reply or an SSE stream."""
    payload = await request.json()
    content = payload["messages"][0]["content"]
    contact = None if payload.get("stream") else json.loads(content)
    token = content if contact is None else contact["email"]
    assert re.fullmatch(r"<PRIVYX_EMAIL_[0-9A-F]+>", token), "Expected a masked email"
    envelope = {"id": "chatcmpl-mock", "created": 0, "model": MODEL}
    if contact is not None:
        message = {"role": "assistant", "content": json.dumps(contact)}
        return JSONResponse(
            {
                **envelope,
                "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
            }
        )

    async def events() -> AsyncIterator[str]:
        split = len(token) // 2
        for content in (PREFIX, token[:split], token[split:], None):
            choice = {"index": 0, "delta": {"content": content}, "finish_reason": None}
            if content is None:
                choice = {"index": 0, "delta": {}, "finish_reason": "stop"}
            chunk = {**envelope, "object": "chat.completion.chunk", "choices": [choice]}
            yield f"data: {json.dumps(chunk)}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(events(), media_type="text/event-stream")


@asynccontextmanager
async def sdk_client(
    upstream: Callable[[Request], Awaitable[Response]] = mock_upstream,
) -> AsyncIterator[AsyncOpenAI]:
    # An explicit config skips discovery of the user's files.
    with TemporaryDirectory() as directory, socket.create_server(("127.0.0.1", 0)) as listener:
        config = Path(directory) / "privyx.yaml"
        config.write_text("{}\n", encoding="utf-8")
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        px = Privyx(
            config=config,
            upstream_url="",
            provider={"type": "generic", "base_url": origin + MOCK_PATH, "api_key": "mock-key"},
            proxy={"mode": "gateway", "routes": {CHAT_PATH: "openai"}, "tap": False},
            detectors={"regex": {"enabled": True, "builtins": True, "disable": []}},
            policy={"type": "strict", "allowed": ["EMAIL"]},
            operator={"type": "pseudonym"},
            token={
                "namespace": "PRIVYX",
                "format": "<{namespace}_{type}_{id}>",
                "compact": False,
                "label_format": "",
            },
            anchor={"secret": ""},
            vault={"type": "memory"},
            session={"strategy": "ephemeral"},
            features={"audit": False, "directive": False, "tracing": False},
            plugins={"enabled": False},
        )
        # Both endpoints share the listener. The gateway forwards to the mock route.
        px.router.add_api_route(MOCK_PATH, upstream, methods=["POST"])
        server = uvicorn.Server(
            uvicorn.Config(
                px.asgi(),
                lifespan="on",
                ws="none",
                log_level="warning",
                timeout_graceful_shutdown=5,
            )
        )
        serving = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            # Uvicorn runs Privyx's ASGI startup before serving requests.
            async with asyncio.timeout(10):
                while not server.started:
                    if serving.done():
                        await serving
                        raise RuntimeError("Privyx failed to start")
                    await asyncio.sleep(0.01)
            async with AsyncOpenAI(
                base_url=f"{origin}/v1",
                api_key="mock-key",
                timeout=10,
                max_retries=0,
            ) as client:
                yield client
        finally:
            # Close the SDK first, then let ASGI shutdown close Privyx's resources.
            server.should_exit = True
            await serving


async def main() -> None:
    async with sdk_client() as client:
        reply = await client.chat.completions.create(
            model=MODEL, messages=[{"role": "user", "content": json.dumps(CONTACT)}]
        )
        restored = reply.choices[0].message.content
        assert restored is not None
        contact = Contact.model_validate_json(restored, strict=True)
        assert contact.model_dump() == CONTACT
        print(f"Validated contact: {contact.email}")

        stream = await client.chat.completions.create(
            model=MODEL, messages=[{"role": "user", "content": EMAIL}], stream=True
        )
        parts: list[str] = []
        # Leaving this context also closes the response if the caller is cancelled.
        async with stream:
            async for chunk in stream:
                if chunk.choices and (text := chunk.choices[0].delta.content):
                    parts.append(text)
        assert "".join(parts) == PREFIX + EMAIL
        print("".join(parts))


if __name__ == "__main__":
    asyncio.run(main())
