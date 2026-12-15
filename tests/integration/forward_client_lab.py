"""Opt-in compatibility checks against installed agent and gateway binaries."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import ssl
from contextlib import AsyncExitStack
from dataclasses import dataclass
from functools import partial
from pathlib import Path

import httpx
import pytest
import yaml

from .test_forward_proxy import (
    EMAIL,
    LOOPBACK,
    PASSWORD,
    PATH,
    OriginLab,
    SeenRequest,
    _assert_masked,
    _origin,
    _proxy,
    _rule,
    _settled,
)

PROMPT = f"Repeat exactly {EMAIL}"
TOKEN = re.compile(rb"<PRIVYX_EMAIL_[A-Z0-9]+>")
OPENAI_KEY = "sk-" + "proj-fixture-primary-000000000001"
BACKUP_KEY = "sk-" + "proj-fixture-backup-000000000002"
ANTHROPIC_KEY = "sk-" + "ant-fixture-000000000000000000000000"
GEMINI_KEY = "AIza" + "fixture00000000000000000000000000000"
HOSTS = ("primary.test", "backup.test")


@dataclass(frozen=True)
class Profile:
    binary: str
    dialect: str
    path: str
    auth_header: bytes
    key: str


PROFILES = {
    "gemini": Profile(
        "gemini",
        "gemini",
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
        b"x-goog-api-key",
        GEMINI_KEY,
    ),
    "opencode": Profile("opencode", "openai", PATH, b"authorization", OPENAI_KEY),
    "aider-openai": Profile("aider", "openai", PATH, b"authorization", OPENAI_KEY),
    "aider-anthropic": Profile("aider", "anthropic", "/v1/messages", b"x-api-key", ANTHROPIC_KEY),
    "litellm": Profile("litellm", "openai", PATH, b"authorization", OPENAI_KEY),
}


def _sse(*events: dict[str, object]) -> tuple[bytes, bytes]:
    return b"text/event-stream", b"".join(
        b"data: " + json.dumps(event).encode() + b"\n\n" for event in events
    )


def _reply(calls: list[str], name: str, request: SeenRequest) -> tuple[bytes, bytes]:
    calls.append(name)
    if name == "unavailable":
        return (
            b"application/json",
            b'{"error":{"message":"fixture unavailable","type":"server_error"}}',
        )

    token = TOKEN.search(request.body)
    assert token or EMAIL.encode() in request.body
    echo = token[0].decode() if token else EMAIL
    payload = json.loads(request.body)
    model = payload.get("model", "fixture")
    usage = {"prompt_tokens": 12, "completion_tokens": 9, "total_tokens": 21}
    if b":streamGenerateContent" in request.target:
        return _sse(
            {
                "candidates": [
                    {
                        "content": {"role": "model", "parts": [{"text": echo}]},
                        "index": 0,
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 12,
                    "candidatesTokenCount": 9,
                    "totalTokenCount": 21,
                },
            }
        )
    if request.target == b"/v1/messages":
        message = {
            "id": "msg_fixture",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": echo}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 12, "output_tokens": 9},
        }
        return b"application/json", json.dumps(message).encode()

    completion = {"id": "chatcmpl-fixture", "created": 1, "model": model, "usage": usage}
    if payload.get("stream"):
        chunk = {**completion, "object": "chat.completion.chunk"}
        content_type, data = _sse(
            {
                **chunk,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": echo},
                        "finish_reason": None,
                    }
                ],
            },
            {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        )
        return content_type, data + b"data: [DONE]\n\n"
    response = {
        **completion,
        "object": "chat.completion",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": echo}, "finish_reason": "stop"}
        ],
    }
    return b"application/json", json.dumps(response).encode()


def _auth(profile: Profile, key: str) -> dict[str, str]:
    value = f"Bearer {key}" if profile.auth_header == b"authorization" else key
    return {profile.auth_header.decode(): value}


def _client_command(
    name: str,
    binary: str,
    folder: Path,
    env: dict[str, str],
    origins: list[OriginLab],
    port: int,
) -> list[str]:
    target = origins[0].origin.url
    if name == "gemini":
        settings = folder / ".gemini" / "settings.json"
        settings.parent.mkdir()
        settings.write_text(
            json.dumps(
                {
                    "security": {"auth": {"selectedType": "gemini-api-key"}},
                    "general": {"enableAutoUpdate": False},
                    "telemetry": {"enabled": False},
                    "privacy": {"usageStatisticsEnabled": False},
                }
            )
        )
        env.update(
            GEMINI_CLI_TRUST_WORKSPACE="true",
            GEMINI_API_KEY=GEMINI_KEY,
            GOOGLE_GEMINI_BASE_URL=target,
        )
        return [binary, "-m", "gemini-2.5-flash", "-p", PROMPT]
    if name == "opencode":
        env.update(
            OPENCODE_DISABLE_MODELS_FETCH="true",
            OPENCODE_DISABLE_AUTOUPDATE="true",
            OPENCODE_DISABLE_DEFAULT_PLUGINS="true",
            OPENCODE_DISABLE_LSP_DOWNLOAD="true",
        )
        (folder / "opencode.json").write_text(
            json.dumps(
                {
                    "provider": {
                        "fixture": {
                            "npm": "@ai-sdk/openai-compatible",
                            "name": "Fixture",
                            "options": {"baseURL": target + "/v1", "apiKey": OPENAI_KEY},
                            "models": {"fixture": {"name": "Fixture"}},
                        }
                    },
                    "enabled_providers": ["fixture"],
                }
            )
        )
        return [binary, "serve", "--hostname", LOOPBACK, "--port", str(port)]
    if name.startswith("aider"):
        if name == "aider-anthropic":
            env.update(ANTHROPIC_API_BASE=target, ANTHROPIC_API_KEY=ANTHROPIC_KEY)
            model = "claude-3-5-sonnet-20241022"
        else:
            env.update(OPENAI_API_BASE=target + "/v1", OPENAI_API_KEY=OPENAI_KEY)
            model = "gpt-4o"
        return [
            binary,
            "--model",
            model,
            "--chat-mode",
            "ask",
            "--no-stream",
            "--no-git",
            "--no-check-update",
            "--no-analytics",
            "--no-pretty",
            "--no-show-model-warnings",
            "--yes-always",
            "--message",
            PROMPT,
        ]

    env["LITELLM_MASTER_KEY"] = "sk-" + os.urandom(32).hex()
    config = {
        "model_list": [
            {
                "model_name": alias,
                "litellm_params": {
                    "model": "openai/gpt-4o",
                    "api_base": origin.origin.url + "/v1",
                    "api_key": key,
                    "timeout": 3,
                    "max_retries": 0,
                },
            }
            for alias, origin, key in zip(
                ("primary", "backup"), origins, (OPENAI_KEY, BACKUP_KEY), strict=True
            )
        ],
        "litellm_settings": {"ssl_verify": env["SSL_CERT_FILE"], "request_timeout": 4},
        "router_settings": {
            "num_retries": 0,
            "fallbacks": [{"primary": ["backup"]}],
            "disable_cooldowns": True,
        },
    }
    path = folder / "litellm.yaml"
    path.write_text(yaml.safe_dump(config))
    return [binary, "--config", str(path), "--host", LOOPBACK, "--port", str(port)]


async def _service_reply(
    name: str, port: int, process: asyncio.subprocess.Process, env: dict[str, str]
) -> httpx.Response:
    base = f"http://{LOOPBACK}:{port}"
    health = "/health/liveliness" if name == "litellm" else "/global/health"
    async with httpx.AsyncClient(base_url=base, trust_env=False, timeout=25) as client:
        async with asyncio.timeout(90):
            while process.returncode is None:
                try:
                    (await client.get(health, timeout=1)).raise_for_status()
                    break
                except httpx.TransportError:
                    await asyncio.sleep(0.1)
            else:
                pytest.fail(f"{name} exited before its local API was ready")
        if name == "litellm":
            return await client.post(
                PATH,
                headers={"Authorization": "Bearer " + env["LITELLM_MASTER_KEY"]},
                json={"model": "primary", "messages": [{"role": "user", "content": PROMPT}]},
            )
        session = (await client.post("/session", json={})).raise_for_status().json()["id"]
        return await client.post(
            f"/session/{session}/message",
            json={
                "model": {"providerID": "fixture", "modelID": "fixture"},
                "parts": [{"type": "text", "text": PROMPT}],
            },
        )


async def _run_client(
    name: str,
    binary: str,
    folder: Path,
    env: dict[str, str],
    origins: list[OriginLab],
) -> tuple[httpx.Response | None, str]:
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        port = sock.getsockname()[1]
    command = _client_command(name, binary, folder, env, origins, port)
    response = None
    output = folder / "client.log"
    with output.open("wb") as log:
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=folder,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=log,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            if name in {"opencode", "litellm"}:
                response = await _service_reply(name, port, process, env)
            else:
                async with asyncio.timeout(30):
                    await process.wait()
        except (TimeoutError, httpx.ReadTimeout):
            # Some clients retry until the observation window ends.
            pass
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    async with asyncio.timeout(8):
                        await process.wait()
                except TimeoutError:
                    process.kill()
                    await process.wait()
    return response, output.read_text(errors="replace")


def _assert_client_result(
    name: str, case: str, response: httpx.Response | None, output: str, folder: Path
) -> None:
    if name == "litellm":
        assert response is not None, output
        assert response.status_code == (200 if case == "ok" else 500), response.text
        if case == "ok":
            assert response.json()["choices"][0]["message"]["content"] == EMAIL
        else:
            assert "Fallback to backup also failed" in response.json()["error"]["message"]
    elif name == "opencode":
        if response is None and case == "stopped":
            log = folder / ".local" / "share" / "opencode" / "log" / "opencode.log"
            assert "ECONNREFUSED" in log.read_text()
            return
        assert response is not None, output
        result = response.raise_for_status().json()
        if case == "ok":
            assert any(part.get("text") == EMAIL for part in result["parts"])
        else:
            message = result["info"]["error"]["data"]["message"]
            expected = {"missing-auth": "407", "wrong-ca": "certificate", "stopped": "econnrefused"}
            assert expected[case] in message.lower()
    elif case == "ok":
        assert EMAIL in output.splitlines(), output
        assert not TOKEN.search(output.encode()), output
    elif name == "gemini":
        assert "fetch failed sending request" in output, output
    else:
        assert any(error in output for error in ("Connection", "CERTIFICATE", "407")), output


@pytest.fixture(scope="module", autouse=True)
def isolated_network() -> None:
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "Use a loopback-only namespace"
    for host in HOSTS:
        addresses = {answer[4][0] for answer in socket.getaddrinfo(host, None)}
        assert addresses == {LOOPBACK}, f"Map {host} to {LOOPBACK} in the test namespace"


@pytest.mark.parametrize("name", PROFILES)
@pytest.mark.parametrize("case", ["ok", "wrong-ca", "missing-auth", "stopped"])
async def test_forward_client(name: str, case: str, tmp_path: Path) -> None:
    profile = PROFILES[name]
    binary = shutil.which(profile.binary)
    assert binary is not None, f"Install {profile.binary} and add it to PATH"
    calls: list[str] = []
    async with AsyncExitStack() as stack:
        primary_label = "unavailable" if name == "litellm" else "primary"
        primary = await stack.enter_async_context(
            _origin(tmp_path / "primary", HOSTS[0], reply=partial(_reply, calls, primary_label))
        )
        origins = [primary]
        keys = [profile.key]
        if name == "litellm":
            primary.provider.status = 503
            origins.append(
                await stack.enter_async_context(
                    _origin(tmp_path / "backup", HOSTS[1], reply=partial(_reply, calls, "backup"))
                )
            )
            keys.append(BACKUP_KEY)

        listener = await stack.enter_async_context(AsyncExitStack())
        proxy = await listener.enter_async_context(
            _proxy(
                tmp_path,
                origins,
                cli=True,
                protect=[_rule(o, profile.dialect) for o in origins],
            )
        )
        if case == "stopped":
            await listener.aclose()
        trust = tmp_path / "client-trust.pem"
        roots = [origin.ca for origin in origins]
        if case != "wrong-ca":
            roots.append(proxy.ca)
        trust.write_bytes(b"".join(root.read_bytes() for root in roots))
        body = {"model": "fixture", "messages": [{"role": "user", "content": PROMPT}]}
        if profile.dialect == "gemini":
            body = {"contents": [{"role": "user", "parts": [{"text": PROMPT}]}]}
        async with httpx.AsyncClient(
            verify=ssl.create_default_context(cafile=trust),
            trust_env=False,
            timeout=4,
        ) as direct:
            for origin, key in zip(origins, keys, strict=True):
                response = await direct.post(
                    origin.origin.url + profile.path, json=body, headers=_auth(profile, key)
                )
                assert response.status_code == origin.provider.status
                (request,) = origin.provider.seen
                assert EMAIL.encode() in request.body
                await _settled(origin)
                origin.provider.seen.clear()
        calls.clear()

        url = proxy.proxy_url
        if case != "missing-auth":
            url = url.replace("http://", f"http://privyx:{PASSWORD}@")
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "TERM": "dumb",
            "NO_COLOR": "1",
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
            "LITELLM_LOCAL_MODEL_COST_MAP": "True",
            "LITELLM_LOG": "ERROR",
            "DO_NOT_TRACK": "1",
        }
        if name in {"gemini", "opencode"}:
            env["NODE_EXTRA_CA_CERTS"] = str(trust)
        else:
            env.update(SSL_CERT_FILE=str(trust), REQUESTS_CA_BUNDLE=str(trust))
        response, output = await _run_client(name, binary, tmp_path, env, origins)

        counts = [len(origin.provider.seen) for origin in origins]
        if case == "ok":
            expected = {
                "litellm": ["unavailable", "backup"],
                "opencode": ["primary", "primary"],
            }
            assert calls == expected.get(name, ["primary"]), (counts, output)
            for origin, key in zip(origins, keys, strict=True):
                for request in origin.provider.seen:
                    _assert_masked(request)
                    assert request.target == profile.path.encode()
                    header = profile.auth_header.decode()
                    assert (
                        request.headers[profile.auth_header].decode() == _auth(profile, key)[header]
                    )
        else:
            assert counts == [0] * len(origins), "The client reached an origin without protection"
        _assert_client_result(name, case, response, output, tmp_path)
        print(f"{name} {case}: origin requests {counts}")
