"""Exercise the forward listener and pipeline with synthetic origins on loopback."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import socket
import ssl
import sys
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import h11
import httpx
import pytest
import yaml
from click.testing import CliRunner

from privyx.app import Privyx
from privyx.app._forward import listening
from privyx.cli.main import cli
from privyx.config import ForwardOrigin
from privyx.config.schema import ForwardConfig
from privyx.core import ConfigError, DetectorError
from privyx.detectors import RegexDetector
from privyx.events import RequestEnded
from privyx.proxy import Reply
from privyx.proxy._forward import _server as forward_server
from privyx.proxy._forward._egress import Egress
from privyx.proxy._forward._io import TLSChannel, Write, read_body, read_head

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from privyx.security._forward_ca import ForwardCA  # noqa: E402

HOST = "provider.test"
LOOPBACK = "127.0.0.1"
PATH = "/v1/chat/completions"
IO_TIMEOUT = 10
EMAIL = "alice@example.test"
PROMPT = f"Contact {EMAIL}"
BODY = {"model": "fixture", "messages": [{"role": "user", "content": PROMPT}]}
AUTH = "Bearer sk-" + "proj-fixture-httpx-000000000001"
ALT_AUTH = "Bearer sk-" + "proj-fixture-second-00000000002"
PASSWORD = "synthetic-proxy-password"
BASIC = "Basic " + base64.b64encode(f"privyx:{PASSWORD}".encode()).decode()


def _certificate(
    path: Path, name: str, issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None = None
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer_name, signing_key = (subject, key) if issuer is None else (issuer[0].subject, issuer[1])
    now = datetime.now(UTC)
    is_ca = issuer is None
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), False
        )
        .add_extension(
            x509.KeyUsage(not is_ca, False, False, False, False, is_ca, is_ca, False, False), True
        )
    )
    if not is_ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
    cert = builder.sign(signing_key, hashes.SHA256())
    path.with_suffix(".pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if not is_ca:
        with open(path.with_suffix(".key"), "xb", opener=_private_file) as handle:
            handle.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
    return cert, key


def _private_file(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


class _Server:
    def __init__(self) -> None:
        self.tasks: list[asyncio.Task[None]] = []
        self.idle = asyncio.Event()
        self.idle.set()
        self.active = 0
        self.closed = 0
        self.port = 0

    @asynccontextmanager
    async def listen(self, handler: Any) -> AsyncIterator[None]:
        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                async with asyncio.timeout(IO_TIMEOUT):
                    await handler(reader, writer)
            except (EOFError, h11.RemoteProtocolError, ConnectionError, ssl.SSLError):
                pass
            finally:
                writer.close()
                with suppress(ConnectionError):
                    await writer.wait_closed()
                self.closed += 1
                self.active -= 1
                if not self.active:
                    self.idle.set()

        def accepted(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            self.active += 1
            self.idle.clear()
            self.tasks.append(asyncio.create_task(serve(reader, writer)))

        server = await asyncio.start_server(accepted, LOOPBACK, 0)
        self.port = server.sockets[0].getsockname()[1]
        async with server:
            try:
                yield
            finally:
                server.close()
                for task in self.tasks:
                    if not task.done():
                        task.cancel()
                results = await asyncio.gather(*self.tasks, return_exceptions=True)
                for result in results:
                    if isinstance(result, BaseException) and not isinstance(
                        result, asyncio.CancelledError
                    ):
                        raise result


@dataclass
class SeenRequest:
    method: bytes
    target: bytes
    headers: dict[bytes, bytes]
    body: bytes


FixtureResponse = Callable[[SeenRequest], tuple[bytes, bytes]]
FixtureStream = Callable[[SeenRequest], tuple[list[bytes], list[bytes]]]


class Provider:
    def __init__(
        self,
        context: ssl.SSLContext | None,
        pause: str = "",
        reply: FixtureResponse | None = None,
        stream: FixtureStream | None = None,
    ) -> None:
        self.context = context
        self.reply = reply
        self.stream = stream
        self.finish = asyncio.Event()
        self.status = 200
        self.location = ""
        self.failure: str | None = None
        self.pause = pause
        self.server = _Server()
        self.seen: list[SeenRequest] = []
        self.received = asyncio.Event()
        self.stream_sent = asyncio.Event()
        self.disconnect = asyncio.Event()

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.context is not None:
            tls = TLSChannel(reader, writer, self.context)
            await tls.handshake()
            read, write = tls.read, tls.write
        else:
            read = reader.read

            async def write(data: bytes) -> None:
                writer.write(data)
                await writer.drain()

        conn = h11.Connection(h11.SERVER)
        request = await read_head(conn, read, 16384)
        body = await read_body(conn, read, int(dict(request.headers).get(b"content-length", b"0")))
        seen = SeenRequest(request.method, request.target, dict(request.headers), body)
        self.seen.append(seen)
        self.received.set()
        if self.stream is not None:
            early, final = self.stream(seen)
            await write(
                conn.send(
                    h11.Response(
                        status_code=200,
                        headers=[
                            (b"content-type", b"text/event-stream"),
                            (b"connection", b"close"),
                        ],
                    )
                )
            )
            for event in early:
                await write(conn.send(h11.Data(data=event)))
            self.stream_sent.set()
            async with asyncio.TaskGroup() as group:
                peer = group.create_task(read(1))
                release = group.create_task(self.finish.wait())
                await asyncio.wait((peer, release), return_when=asyncio.FIRST_COMPLETED)
                if peer.done():
                    release.cancel()
                    assert peer.result() == b""
                    self.disconnect.set()
                    return
                peer.cancel()
            for event in final:
                await write(conn.send(h11.Data(data=event)))
            await write(conn.send(h11.EndOfMessage()))
            if self.context is not None:
                await tls.notify_close()
            return
        if self.reply is not None:
            content_type, data = self.reply(seen)
            await write(
                conn.send(
                    h11.Response(
                        status_code=self.status,
                        headers=[
                            (b"connection", b"close"),
                            (b"content-type", content_type),
                            (b"content-length", str(len(data)).encode()),
                        ],
                    )
                )
                + conn.send(h11.Data(data=data))
                + conn.send(h11.EndOfMessage())
            )
            if self.context is not None:
                await tls.notify_close()
            return
        if self.pause == "headers":
            # A request was received, but the provider is still working when its peer leaves.
            assert await read(1) == b""
            self.disconnect.set()
            return
        payload = json.loads(body)
        path = request.target.split(b"?", 1)[0]
        if path.endswith(b"/responses"):
            echo = payload["input"]
            response = {
                "output": [{"type": "message", "content": [{"type": "output_text", "text": echo}]}]
            }
        elif path.endswith(b"/messages"):
            echo = payload["messages"][0]["content"]
            response = {"content": [{"type": "text", "text": echo}]}
        elif b":generateContent" in path:
            echo = payload["contents"][0]["parts"][0]["text"]
            response = {"candidates": [{"content": {"parts": [{"text": echo}]}}]}
        else:
            echo = payload["messages"][0]["content"]
            response = {"choices": [{"message": {"content": echo}}]}
            if payload.get("tools"):
                response["choices"][0]["message"]["tool_calls"] = [
                    {
                        "type": "function",
                        "function": {
                            "name": "lookup",
                            "arguments": json.dumps({"contact": echo}),
                        },
                    }
                ]
        headers = [(b"connection", b"close"), (b"set-cookie", b"fixture=one; Path=/")]
        if self.location:
            headers.append((b"location", self.location.encode()))
        if self.pause in {"sse", "large-sse"}:
            headers.append((b"content-type", b"text/event-stream"))
            await write(conn.send(h11.Response(status_code=200, headers=headers)))
            if self.pause == "large-sse":
                for _ in range(3):
                    with suppress(ConnectionError, ssl.SSLError):
                        await write(conn.send(h11.Data(data=b"data: " + b"x" * 365000 + b"\r\n")))
                return
            # Split the token across events and the event across wire writes.
            at = echo.index("<") + 8
            for text in (echo[:at], echo[at:]):
                frame = {"choices": [{"index": 0, "delta": {"content": text}}]}
                data = b"data: " + json.dumps(frame).encode() + b"\n\n"
                for part in (data[:9], data[9:]):
                    await write(conn.send(h11.Data(data=part)))
            self.stream_sent.set()
            assert await read(1) == b""
            self.disconnect.set()
            return
        data = json.dumps(response if self.failure is None else {"error": self.failure}).encode()
        headers.extend(
            [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]
        )
        await write(conn.send(h11.Response(status_code=self.status, headers=headers)))
        await write(conn.send(h11.Data(data=data)) + conn.send(h11.EndOfMessage()))
        if self.context is not None:
            await tls.notify_close()


@dataclass
class OriginLab:
    origin: ForwardOrigin
    provider: Provider
    ca: Path
    sni: list[str | None]


@asynccontextmanager
async def _origin(
    tmp: Path,
    host: str = HOST,
    *,
    tls: bool = True,
    san: str | None = None,
    pause: str = "",
    reply: FixtureResponse | None = None,
    stream: FixtureStream | None = None,
) -> AsyncIterator[OriginLab]:
    await asyncio.to_thread(tmp.mkdir)
    root = _certificate(tmp / "ca", "Fixture CA")
    _certificate(tmp / "leaf", san or host, root)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if tls else None
    sni: list[str | None] = []
    if context is not None:
        context.load_cert_chain(tmp / "leaf.pem", tmp / "leaf.key")
        context.sni_callback = lambda _tls, name, _context: sni.append(name)
    provider = Provider(context, pause, reply, stream)
    async with provider.server.listen(provider):
        origin = ForwardOrigin("https" if tls else "http", host, provider.server.port)
        yield OriginLab(origin, provider, tmp / "ca.pem", sni)


@dataclass
class ProxyLab:
    proxy_url: str
    port: int
    ca: Path
    audit: Path
    ended: list[RequestEnded]
    resolutions: list[tuple[str, int]]

    def client(self, *, trust: Path | None = None, password: str = PASSWORD) -> httpx.AsyncClient:
        proxy = self.proxy_url.replace("http://", f"http://privyx:{password}@")
        return httpx.AsyncClient(
            proxy=proxy,
            verify=ssl.create_default_context(cafile=trust or self.ca),
            trust_env=False,
            timeout=4,
        )


def _config(tmp: Path, bundle: Path, **forward: Any) -> dict[str, Any]:
    return {
        "server": {"port": 0},
        "log": {"level": "debug", "file": str(tmp / "debug.log")},
        "features": {"audit": {"path": str(tmp / "audit.jsonl")}},
        "proxy": {
            "mode": "forward",
            "forward": {
                "auth": {"password": PASSWORD},
                "ca_dir": str(tmp / "ca-state"),
                "upstream_ca_bundle": str(bundle),
                "tls_interception": True,
                "idle_timeout": 4,
                **forward,
            },
        },
    }


@asynccontextmanager
async def _proxy(
    tmp: Path,
    origins: list[OriginLab],
    *,
    cli: bool = False,
    injected_answers: tuple[str, ...] = (LOOPBACK,),
    **forward: Any,
) -> AsyncIterator[ProxyLab]:
    bundle = tmp / "upstream-bundle.pem"
    bundle.write_bytes(b"".join(origin.ca.read_bytes() for origin in origins))
    config = _config(tmp, bundle, **forward)
    ca = tmp / "client-ca.pem"
    ca.write_bytes(ForwardCA(tmp / "ca-state").init().public_pem)
    ended: list[RequestEnded] = []
    resolutions: list[tuple[str, int]] = []
    allowed = {(origin.origin.host, origin.origin.port) for origin in origins}

    if cli:
        path = tmp / "forward.yaml"
        # The flag, rather than the file, selects forward mode in this test.
        del config["proxy"]["mode"]
        path.write_text(yaml.safe_dump(config))
        # Inject DNS and the loopback address rule only within the test process.
        launch = """
import asyncio
import json
import signal
import sys
from contextlib import asynccontextmanager
from threading import Thread
from privyx.cli.main import cli
from privyx.app import _forward
from privyx.proxy._forward._egress import Egress
allowed = {tuple(target) for target in json.loads(sys.argv.pop(1))}
listen = _forward.listening

async def resolve(host, port):
    assert (host, port) in allowed
    return ("127.0.0.1",)

@asynccontextmanager
async def listen_until_stdin_closes(*args, **kwargs):
    async with listen(*args, **kwargs) as port:
        loop = asyncio.get_running_loop()

        def request_shutdown():
            sys.stdin.buffer.read(1)
            loop.call_soon_threadsafe(signal.raise_signal, signal.SIGINT)

        Thread(target=request_shutdown, daemon=True).start()
        yield port

_forward.Egress = lambda: Egress(resolve, lambda address: str(address) == "127.0.0.1")
_forward.listening = listen_until_stdin_closes
cli()
"""
        trap = _Server()

        async def env_proxy(_reader: asyncio.StreamReader, _writer: asyncio.StreamWriter) -> None:
            pytest.fail("The forward egress used the proxy environment")

        async with trap.listen(env_proxy):
            async with _cli_proxy(tmp, path, ca, launch, allowed, trap.port) as result:
                yield result
        assert trap.closed == 0
        return

    async def resolve(host: str, port: int) -> tuple[str, ...]:
        assert (host, port) in allowed
        resolutions.append((host, port))
        return injected_answers

    app = Privyx(**config)
    app._events.add(RequestEnded, ended.append)
    network = Egress(resolve, lambda address: str(address) == LOOPBACK)
    async with listening(app, app.settings, egress=network) as port:
        yield ProxyLab(
            f"http://{LOOPBACK}:{port}", port, ca, tmp / "audit.jsonl", ended, resolutions
        )


@asynccontextmanager
async def _cli_proxy(
    tmp: Path, path: Path, ca: Path, launch: str, allowed: set[tuple[str, int]], trap_port: int
) -> AsyncIterator[ProxyLab]:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PRIVYX_")}
    proxy = f"http://{LOOPBACK}:{trap_port}"
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        environment[key] = proxy
    environment["NO_PROXY"] = environment["no_proxy"] = ""
    environment["SSL_CERT_FILE"] = str(ca)
    environment["SSLKEYLOGFILE"] = str(tmp / "must-not-write.keys")
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        launch,
        json.dumps(sorted(allowed)),
        "-c",
        str(path),
        "proxy",
        "--forward",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=environment,
    )
    try:
        async with asyncio.timeout(10):
            assert proc.stdout is not None
            while line := await proc.stdout.readline():
                if line.startswith(b"Privyx forward proxy listening on "):
                    url = line.decode().split()[-1]
                    break
            else:
                _, err = await proc.communicate()
                pytest.fail(err.decode())
        yield ProxyLab(url, int(url.rsplit(":", 1)[1]), ca, tmp / "audit.jsonl", [], [])
    finally:
        # Closing stdin asks the child to run its shutdown handler on every OS.
        try:
            async with asyncio.timeout(10):
                _, err = await proc.communicate()
        except TimeoutError:
            if proc.returncode is None:
                proc.kill()
            await proc.communicate()
            raise
        assert proc.returncode == 0, err.decode()
    assert not (tmp / "must-not-write.keys").exists()


def _rule(lab: OriginLab, *dialects: str, prefix: str = "") -> dict[str, Any]:
    return {"origin": lab.origin.url, "dialects": list(dialects), "path_prefix": prefix}


async def _settled(lab: OriginLab) -> None:
    async with asyncio.timeout(2):
        await lab.provider.server.idle.wait()
    assert lab.provider.server.active == 0


def _assert_masked(request: SeenRequest, *, email: str = EMAIL) -> None:
    assert request.method == b"POST"
    assert b"<PRIVYX_EMAIL_" in request.body and email.encode() not in request.body
    assert b"proxy-authorization" not in request.headers
    assert b"x-privyx-session" not in request.headers


@pytest.mark.parametrize("client_name", ["curl", "httpx"])
async def test_entry_point_preserves_original_url_and_auth(
    tmp_path: Path, client_name: str
) -> None:
    async with _origin(tmp_path / "upstream") as origin:
        async with _proxy(tmp_path, [origin], cli=True, protect=[_rule(origin, "openai")]) as lab:
            url = origin.origin.url + PATH
            if client_name == "curl":
                curl = shutil.which("curl")
                if curl is None:
                    pytest.skip("curl is required")
                proc = await asyncio.create_subprocess_exec(
                    curl,
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--proxy",
                    lab.proxy_url,
                    "--noproxy",
                    "",
                    "--proxy-user",
                    f"privyx:{PASSWORD}",
                    "--cacert",
                    str(lab.ca),
                    "--max-time",
                    "5",
                    "--json",
                    json.dumps(BODY),
                    "-H",
                    f"Authorization: {AUTH}",
                    "-H",
                    "X-Privyx-Session: ignored",
                    url,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={},
                )
                data, err = await proc.communicate()
                assert proc.returncode == 0, err
            else:
                async with lab.client() as client:
                    response = await client.post(url, json=BODY, headers={"Authorization": AUTH})
                assert response.status_code == 200
                data = response.content
            assert json.loads(data)["choices"][0]["message"]["content"] == PROMPT
            (request,) = origin.provider.seen
            _assert_masked(request)
            assert request.headers[b"authorization"] == AUTH.encode()
            assert request.headers[b"host"].decode() == origin.origin.url.split("//", 1)[1]
            assert request.target == PATH.encode()
            assert origin.sni == [HOST]
            await _settled(origin)
        for output in (lab.audit, tmp_path / "debug.log"):
            text = output.read_text()
            assert EMAIL not in text and AUTH not in text and PASSWORD not in text


@pytest.mark.parametrize("case", ["fallback", "wrong-ca", "missing-auth", "stopped"])
async def test_gateway_destination_switch_uses_forward_listener(
    tmp_path: Path, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with (
        _origin(tmp_path / "primary", "primary.test") as primary,
        _origin(tmp_path / "backup", "backup.test") as backup,
        AsyncExitStack() as listener,
    ):
        primary.provider.status = 503
        primary.provider.failure = "fixture unavailable"
        destinations = [(primary, AUTH, 503), (backup, ALT_AUTH, 200)]
        lab = await listener.enter_async_context(
            _proxy(
                tmp_path,
                [primary, backup],
                cli=True,
                protect=[_rule(primary, "openai"), _rule(backup, "openai")],
            )
        )
        trust = ssl.create_default_context(cadata=primary.ca.read_text() + backup.ca.read_text())
        if case != "wrong-ca":
            trust.load_verify_locations(cafile=lab.ca)
        proxy = lab.proxy_url
        if case != "missing-auth":
            proxy = proxy.replace("http://", f"http://privyx:{PASSWORD}@")
        if case == "stopped":
            await listener.aclose()

        fixture_targets = {
            (origin.origin.host, origin.origin.port) for origin, _, _ in destinations
        }
        resolve = socket.getaddrinfo

        def resolve_fixture(host: str | bytes, port: int, *args: Any, **kwargs: Any) -> Any:
            name = host.decode("ascii") if isinstance(host, bytes) else host
            if (name, port) in fixture_targets:
                host = LOOPBACK
            return resolve(host, port, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", resolve_fixture)
        async with httpx.AsyncClient(verify=trust, trust_env=False, timeout=4) as direct:
            for origin, key, expected_status in destinations:
                response = await direct.post(
                    origin.origin.url + PATH,
                    headers={"Authorization": key},
                    json=BODY,
                )
                assert response.status_code == expected_status
                (request,) = origin.provider.seen
                assert EMAIL.encode() in request.body
                await _settled(origin)
                origin.provider.seen.clear()

        failures = {
            "wrong-ca": (httpx.ConnectError, "CERTIFICATE_VERIFY_FAILED"),
            "missing-auth": (httpx.ProxyError, "407"),
            "stopped": (httpx.ConnectError, None),
        }
        async with httpx.AsyncClient(
            proxy=proxy, verify=trust, trust_env=False, timeout=4
        ) as client:
            for origin, key, expected_status in destinations:
                url = origin.origin.url + PATH
                headers = {"Authorization": key}
                if case in failures:
                    error, message = failures[case]
                    with pytest.raises(error, match=message):
                        await client.post(url, json=BODY, headers=headers)
                    continue

                # HTTPX switches destinations explicitly after the primary returns 503.
                response = await client.post(url, json=BODY, headers=headers)
                assert response.status_code == expected_status
                (request,) = origin.provider.seen
                _assert_masked(request)
                assert request.target == PATH.encode()
                assert request.headers[b"authorization"] == key.encode()
                if origin is backup:
                    assert response.json()["choices"][0]["message"]["content"] == PROMPT
        if case in failures:
            assert primary.provider.seen == backup.provider.seen == []


async def test_concurrent_accounts_and_five_routes(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "chat") as chat,
        _origin(tmp_path / "other", "other.test") as other,
        _proxy(
            tmp_path,
            [chat, other],
            protect=[
                _rule(chat, "openai", "responses"),
                _rule(other, "openai", prefix="/custom"),
                _rule(other, "anthropic", "gemini"),
            ],
        ) as lab,
        lab.client() as client,
    ):
        gemini_key = "fixture-google-credential"
        second_email = "bob@example.test"
        second = f"Call {second_email}"
        cases = [
            (
                chat,
                PATH,
                {
                    **BODY,
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": "lookup",
                                "description": PROMPT,
                            },
                        }
                    ],
                },
                {"Authorization": AUTH},
            ),
            (chat, "/v1/responses", {"input": PROMPT}, {"Authorization": ALT_AUTH}),
            (
                other,
                "/v1/messages",
                BODY,
                {"X-Api-Key": "fixture-anthropic", "Anthropic-Version": "2023-06-01"},
            ),
            (
                other,
                f"/v1beta/models/fixture:generateContent?key={gemini_key}",
                {
                    "contents": [{"parts": [{"text": PROMPT}]}],
                },
                {},
            ),
            (
                other,
                "/custom" + PATH,
                {"messages": [{"role": "tool", "content": second}]},
                {"Authorization": ALT_AUTH},
            ),
        ]
        replies = await asyncio.gather(
            *(
                client.post(target.origin.url + path, json=body, headers=headers)
                for target, path, body, headers in cases
            )
        )
        for index, ((target, path, _, headers), response) in enumerate(
            zip(cases, replies, strict=True)
        ):
            assert response.status_code == 200, response.text
            assert (second if index == 4 else PROMPT) in response.text
            (request,) = [item for item in target.provider.seen if item.target == path.encode()]
            _assert_masked(request, email=second_email if index == 4 else EMAIL)
            for key, value in headers.items():
                assert request.headers[key.lower().encode()] == value.encode()
            assert b"cookie" not in request.headers
        assert (
            PROMPT
            in replies[0].json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        )
        assert (
            b"description" in chat.provider.seen[0].body
            or b"description" in chat.provider.seen[1].body
        )
        assert len(chat.provider.seen) == 2 and len(other.provider.seen) == 3
        assert len(lab.ended) == 5


@pytest.mark.parametrize(
    "case",
    [
        "cert-ca",
        "cert-san",
        "client-ca",
        "destination",
        "host",
        "route",
        "auth",
        "dns",
        "upgrade",
        "dlp",
        "detector",
    ],
)
async def test_refused_requests_reach_no_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    caplog.set_level("DEBUG")
    if case == "cert-ca":
        _certificate(tmp_path / "unrelated", "Unrelated Test CA")
    if case == "detector":

        async def broken(_self: Any, text: str, _context: Any) -> Any:
            raise DetectorError(f"Synthesis failed while reading {text} {AUTH}")

        monkeypatch.setattr(RegexDetector, "detect", broken)
    async with _origin(
        tmp_path / "upstream", san="wrong.test" if case == "cert-san" else None
    ) as origin:
        async with _proxy(
            tmp_path,
            [origin],
            injected_answers=(LOOPBACK, "192.0.2.1") if case == "dns" else (LOOPBACK,),
            protect=[_rule(origin, "openai")],
            **(
                {"upstream_ca_bundle": str(tmp_path / "unrelated.pem")} if case == "cert-ca" else {}
            ),
        ) as lab:
            headers = {"Authorization": AUTH}
            target = origin.origin.url
            if case == "host":
                headers["Host"] = "other.test"
            if case == "upgrade":
                headers.update({"Connection": "upgrade", "Upgrade": "websocket"})
            if case == "destination":
                target = target.replace(HOST, "denied.test")
            async with lab.client(
                trust=origin.ca if case == "client-ca" else None,
                password="fixture-wrong" if case == "auth" else PASSWORD,
            ) as client:
                payload = {**BODY, "user": EMAIL} if case == "dlp" else BODY
                url = target + ("/v1/unknown" if case == "route" else PATH)
                if case in {"destination", "auth", "dns"}:
                    with pytest.raises(
                        httpx.ProxyError,
                        match={"destination": "403", "auth": "407", "dns": "502"}[case],
                    ):
                        await client.post(url, json=payload, headers=headers)
                elif case == "client-ca":
                    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                        await client.post(url, json=payload, headers=headers)
                else:
                    response = await client.post(url, json=payload, headers=headers)
                    assert (
                        response.status_code
                        == {
                            "cert-ca": 502,
                            "cert-san": 502,
                            "host": 421,
                            "route": 403,
                            "upgrade": 426,
                            "dlp": 422,
                            "detector": 503,
                        }[case]
                    )
                    assert EMAIL not in response.text and AUTH not in response.text
            await _settled(origin)
            assert origin.provider.seen == []
            assert origin.sni == ([HOST] if case in {"cert-ca", "cert-san"} else [])
            if case in {"destination", "auth"}:
                assert lab.resolutions == []
        assert EMAIL not in caplog.text and AUTH not in caplog.text
        audit = lab.audit.read_text(encoding="utf-8")
        assert EMAIL not in audit and AUTH not in audit and PASSWORD not in audit
        decisions = [
            record["event"]
            for line in audit.splitlines()
            if (record := json.loads(line))["event"].startswith("forward.")
        ]
        if case in {"destination", "auth", "dns", "host", "route", "upgrade"}:
            assert decisions == ["forward.block"]
        elif case == "client-ca":
            assert decisions == []
        else:
            assert decisions == ["forward.protect"]


async def test_bypass_keeps_origin_tls(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], bypass=[origin.origin.url]) as lab,
        lab.client(trust=origin.ca) as client,
    ):
        response = await client.post(
            origin.origin.url + PATH, json=BODY, headers={"Authorization": AUTH}
        )
        assert response.status_code == 200
        (request,) = origin.provider.seen
        assert EMAIL.encode() in request.body and request.headers[b"authorization"] == AUTH.encode()
        assert b"proxy-authorization" not in request.headers
        assert origin.sni == [HOST] and lab.ended == []
        await _settled(origin)


async def test_plain_http_protect_and_credential_refusal(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin", tls=False) as origin,
        _proxy(
            tmp_path, [origin], protect=[_rule(origin, "openai")], tls_interception=False
        ) as lab,
        lab.client() as client,
    ):
        url = origin.origin.url + PATH
        denied = await client.post(url, json=BODY, headers={"Authorization": AUTH})
        assert denied.status_code == 403
        assert lab.resolutions == [] and origin.provider.seen == []
        response = await client.post(
            url,
            json=BODY,
            headers={"X-Privyx-Session": EMAIL, "Connection": "X-Drop", "X-Drop": EMAIL},
        )
        assert response.status_code == 200 and PROMPT in response.text
        (request,) = origin.provider.seen
        _assert_masked(request)
        assert request.target == PATH.encode()
        assert b"authorization" not in request.headers and b"x-drop" not in request.headers
        decisions = [
            record["event"]
            for line in lab.audit.read_text(encoding="utf-8").splitlines()
            if (record := json.loads(line))["event"].startswith("forward.")
        ]
        assert decisions == ["forward.block", "forward.protect"]


@asynccontextmanager
async def _socket(
    lab: ProxyLab,
) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
    reader, writer = await asyncio.open_connection(LOOPBACK, lab.port)
    try:
        async with asyncio.timeout(5):
            yield reader, writer
    finally:
        writer.close()
        await writer.wait_closed()


def _connect(origin: ForwardOrigin) -> bytes:
    authority = f"{origin.host}:{origin.port}"
    return (
        f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: {BASIC}\r\n\r\n"
    ).encode()


def _post(origin: ForwardOrigin, *, stream: bool = False) -> bytes:
    data = json.dumps({**BODY, "stream": stream}).encode()
    return (
        f"POST {PATH} HTTP/1.1\r\nHost: {origin.host}:{origin.port}\r\n"
        f"Authorization: {AUTH}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(data)}\r\n\r\n"
    ).encode() + data


async def test_forward_audit_stats_count_requests_tunnels_and_refusals(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "protected") as protected,
        _origin(tmp_path / "bypass") as bypass,
        _proxy(
            tmp_path,
            [protected, bypass],
            protect=[_rule(protected, "openai")],
            bypass=[bypass.origin.url],
        ) as lab,
        lab.client() as client,
        lab.client(trust=bypass.ca) as opaque,
    ):
        async with _socket(lab) as (reader, writer):
            writer.write(_connect(protected.origin))
            await writer.drain()
            assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 ")

        url = protected.origin.url + PATH
        headers = {"Authorization": AUTH}
        assert (await client.post(url, json=BODY, headers=headers)).status_code == 200
        assert (await opaque.post(bypass.origin.url + PATH, json=BODY)).status_code == 200
        assert (
            await client.post(protected.origin.url + "/v1/unknown", json=BODY)
        ).status_code == 403
        with pytest.raises(httpx.ProxyError, match="403"):
            await client.post(url.replace(HOST, "denied.test"), json=BODY)

        assert len(protected.provider.seen) == len(bypass.provider.seen) == 1

    records = [json.loads(line) for line in lab.audit.read_text(encoding="utf-8").splitlines()]
    decisions = [record for record in records if record["event"].startswith("forward.")]
    assert [record["event"] for record in decisions] == [
        "forward.protect",
        "forward.bypass",
        "forward.block",
        "forward.block",
    ]
    for record in decisions:
        assert record.keys() == {
            "event",
            "schema_version",
            "time",
            "ts",
            "request_id",
            "session_id",
        }
        assert record["request_id"] is None and record["session_id"] is None

    args = ["audit", "stats", str(lab.audit)]
    runner = CliRunner()
    result = runner.invoke(cli, [*args, "--json"])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["forward"] == {"protect": 1, "bypass": 1, "block": 2}
    assert summary["events"]["proxy.request"] == summary["events"]["proxy.response"] == 1
    result = runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    assert "Protect 1, Bypass 1, Block 2" in result.output
    assert "Blocked:    0 (unknown route)" in result.output


@pytest.mark.parametrize("tls", [False, True], ids=["http", "https"])
async def test_forward_audit_reply_failure_counts_only_protect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tls: bool
) -> None:
    write_reply = forward_server.write_reply
    failed = False

    async def fail_first_response(conn: h11.Connection, write: Write, reply: Reply) -> None:
        nonlocal failed
        if reply.status_code == 200 and not failed:
            failed = True
            raise ValueError("synthetic response serialization failure")
        await write_reply(conn, write, reply)

    monkeypatch.setattr(forward_server, "write_reply", fail_first_response)
    async with (
        _origin(tmp_path / "origin", tls=tls) as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")], tls_interception=tls) as lab,
        lab.client() as client,
    ):
        url = origin.origin.url + PATH
        assert (await client.post(url, json=BODY)).status_code == 400
        assert failed and len(origin.provider.seen) == 1
        assert (await client.post(origin.origin.url + "/v1/unknown", json=BODY)).status_code == 403
        assert (await client.post(url, json=BODY)).status_code == 200
        assert len(origin.provider.seen) == 2

    decisions = [
        record["event"]
        for line in lab.audit.read_text(encoding="utf-8").splitlines()
        if (record := json.loads(line))["event"].startswith("forward.")
    ]
    assert decisions == ["forward.protect", "forward.block", "forward.protect"]


@pytest.mark.parametrize("prefix", [9, -1], ids=["split", "whole"])
async def test_coalesced_client_hello(tmp_path: Path, prefix: int) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
        _socket(lab) as (reader, writer),
    ):
        tls = TLSChannel(
            reader,
            writer,
            ssl.create_default_context(cafile=lab.ca),
            hostname=HOST,
            server_side=False,
        )
        with pytest.raises(ssl.SSLWantReadError):
            tls.tls.do_handshake()
        hello = tls.outgoing.read()
        prefix = len(hello) if prefix < 0 else prefix
        writer.write(_connect(origin.origin) + hello[:prefix])
        await writer.drain()
        assert await reader.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"
        writer.write(hello[prefix:])
        await writer.drain()
        await tls.handshake()
        await tls.write(_post(origin.origin))
        body = bytearray()
        while data := await tls.read(4096):
            body.extend(data)
        assert PROMPT.encode() in body
        assert tls.peer_closed_tls
        (request,) = origin.provider.seen
        _assert_masked(request)


@pytest.mark.parametrize("pause", ["headers", "sse"])
@pytest.mark.parametrize("shutdown", ["tcp", "close-notify"])
async def test_disconnect_closes_upstream(tmp_path: Path, pause: str, shutdown: str) -> None:
    async with (
        _origin(tmp_path / "origin", pause=pause) as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
    ):
        async with _socket(lab) as (reader, writer):
            writer.write(_connect(origin.origin))
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            tls = TLSChannel(
                reader,
                writer,
                ssl.create_default_context(cafile=lab.ca),
                hostname=HOST,
                server_side=False,
            )
            await tls.handshake()
            await tls.write(_post(origin.origin, stream=True))
            await origin.provider.received.wait()
            if pause == "sse":
                await origin.provider.stream_sent.wait()
                data = bytearray()
                while EMAIL.encode() not in data:
                    chunk = await tls.read(4096)
                    assert chunk
                    data.extend(chunk)
                assert b"text/event-stream" in data
                assert not origin.provider.disconnect.is_set()
            if shutdown == "close-notify":
                await tls.notify_close()
                await origin.provider.disconnect.wait()
        await _settled(origin)
        assert origin.provider.disconnect.is_set()
        (request,) = origin.provider.seen
        _assert_masked(request)
        assert len(lab.ended) == 1


@pytest.mark.parametrize(
    "wire",
    [
        b"Content-Length: 0\r\nContent-Length: 0\r\n",
        b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
        b"Host: denied.test\r\n",
    ],
)
async def test_ambiguous_connect_fails_before_dns(tmp_path: Path, wire: bytes) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
        _socket(lab) as (reader, writer),
    ):
        writer.write(_connect(origin.origin)[:-2] + wire + b"\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"HTTP/1.1 400 ")
        assert lab.resolutions == [] and origin.provider.seen == []


@pytest.mark.parametrize("status", [307, 429])
async def test_provider_status_without_redirect_or_retry(tmp_path: Path, status: int) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _origin(tmp_path / "other", "other.test") as other,
        _proxy(
            tmp_path, [origin, other], protect=[_rule(origin, "openai"), _rule(other, "openai")]
        ) as lab,
        lab.client() as client,
    ):
        origin.provider.status = status
        if status == 307:
            origin.provider.location = other.origin.url + PATH
        if status == 429:
            origin.provider.failure = f"Untrusted provider error: {AUTH} {EMAIL}"
        response = await client.post(
            origin.origin.url + PATH,
            json=BODY,
            follow_redirects=True,
            headers={"Authorization": AUTH},
        )
        assert response.status_code == (502 if status == 307 else 429)
        assert "location" not in response.headers
        assert AUTH not in response.text and EMAIL not in response.text
        assert len(origin.provider.seen) == 1 and other.provider.seen == []


async def test_concurrent_accounts_on_one_origin_and_path(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "one") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
        lab.client() as client,
    ):
        accounts = [(AUTH, "alice@example.test", "First"), (ALT_AUTH, "bob@example.test", "Second")]
        url = origin.origin.url + PATH

        async def post(key: str, email: str, tag: str) -> httpx.Response:
            return await client.post(
                url,
                headers={"Authorization": key},
                json={
                    "messages": [{"role": "user", "content": f"{tag} {email}"}],
                },
            )

        responses = await asyncio.gather(*(post(*account) for account in accounts))
        for (key, email, tag), response in zip(accounts, responses, strict=True):
            assert response.status_code == 200
            assert response.json()["choices"][0]["message"]["content"] == f"{tag} {email}"
            (request,) = [
                request
                for request in origin.provider.seen
                if request.headers[b"authorization"] == key.encode()
            ]
            _assert_masked(request, email=email)
            assert request.target == PATH.encode()
            assert tag.encode() in request.body
            assert b"cookie" not in request.headers
        await post(*accounts[1])
        assert origin.provider.seen[-1].headers[b"authorization"] == ALT_AUTH.encode()
        assert b"cookie" not in origin.provider.seen[-1].headers
        assert len(lab.ended) == 3


async def test_builtin_public_origin_ignores_reverse_provider(tmp_path: Path) -> None:
    root = ForwardCA(tmp_path / "ca-state").init()
    assert root.public_pem
    _certificate(tmp_path / "upstream-bundle", "Independent Origin CA")
    configuration = _config(tmp_path, tmp_path / "upstream-bundle.pem", providers=["openai"])
    configuration["provider"] = {
        "base_url": "https://alternate.example.test",
        "api_key": "fixture-unused",
    }
    app = Privyx(**configuration)
    lookups = []

    async def lookup(host: str, port: int) -> tuple[str, ...]:
        lookups.append((host, port))
        return ()

    async with listening(app, app.settings, egress=Egress(lookup)) as port:
        proxy = httpx.Proxy(f"http://{LOOPBACK}:{port}", auth=("privyx", PASSWORD))
        async with httpx.AsyncClient(proxy=proxy, trust_env=False) as client:
            with pytest.raises(httpx.ProxyError, match="502"):
                await client.post("https://api.openai.com" + PATH, json=BODY)
            with pytest.raises(httpx.ProxyError, match="403"):
                await client.post("https://alternate.example.test" + PATH, json=BODY)
    assert lookups == [("api.openai.com", 443)]


@pytest.mark.parametrize("mode", ["show", "routes", "validate", "lint"])
def test_config_error_never_displays_origin_credentials(tmp_path: Path, mode: str) -> None:
    from click.testing import CliRunner

    from privyx.cli.main import cli

    path = tmp_path / "forward.yaml"
    secret = "forward-origin-secret-canary"
    config = _config(
        tmp_path,
        tmp_path / "bundle.pem",
        bypass=[f"https://alice:{secret}@example.test/?key={secret}"],
    )
    path.write_text(yaml.safe_dump(config))
    result = CliRunner().invoke(cli, ["-c", str(path), "config", mode])
    assert result.exit_code != 0
    assert "origin" in result.output
    assert secret not in result.output


@pytest.mark.parametrize(
    "body",
    [
        b'{"messages":[],"messages":[]}',
        b'{"input":[1,2]}',
        b'{"input":[{"type":"image_generation_call","status":"completed","result":"iVBORw0KGgo="}]}',
        b'{"input":[{"type":"input_image","image_url":"https://example.test"}]}',
    ],
)
async def test_uninspectable_json_never_reaches_origin(tmp_path: Path, body: bytes) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "responses")]) as lab,
        lab.client() as client,
    ):
        response = await client.post(
            origin.origin.url + "/v1/responses",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 400
        assert origin.provider.seen == [] and origin.sni == []


async def test_downstream_close_cancels_inflight_origin_tls(tmp_path: Path) -> None:
    got_client_hello = asyncio.Event()
    got_eof = asyncio.Event()
    stub = _Server()

    async def stalled_tls(reader: asyncio.StreamReader, _writer: asyncio.StreamWriter) -> None:
        assert await reader.read(4096)
        got_client_hello.set()
        while await reader.read(4096):
            pass
        got_eof.set()

    async with stub.listen(stalled_tls):
        root_path = tmp_path / "outbound.pem"
        _certificate(tmp_path / "outbound", "Fixture CA")
        origin = ForwardOrigin("https", HOST, stub.port)
        dummy = OriginLab(origin, Provider(None), root_path, [])
        async with _proxy(tmp_path, [dummy], protect=[_rule(dummy, "openai")]) as lab:
            async with _socket(lab) as (reader, writer):
                writer.write(_connect(origin))
                await writer.drain()
                await reader.readuntil(b"\r\n\r\n")
                tls = TLSChannel(
                    reader,
                    writer,
                    ssl.create_default_context(cafile=lab.ca),
                    hostname=HOST,
                    server_side=False,
                )
                await tls.handshake()
                await tls.write(_post(origin))
                await got_client_hello.wait()
            async with asyncio.timeout(2):
                await got_eof.wait()
            assert len(lab.ended) == 1


@pytest.mark.parametrize("name", ["foreign.test", LOOPBACK])
async def test_rejects_wrong_or_missing_sni(tmp_path: Path, name: str) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
        _socket(lab) as (reader, writer),
    ):
        writer.write(_connect(origin.origin))
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        tls = TLSChannel(
            reader,
            writer,
            ssl.create_default_context(cafile=lab.ca),
            hostname=name,
            server_side=False,
        )
        with pytest.raises(ssl.SSLError, match="UNRECOGNIZED_NAME"):
            await tls.handshake()
        assert origin.provider.seen == [] and origin.sni == []


async def test_refuses_interception_ca_as_origin_trust(tmp_path: Path) -> None:
    ca = ForwardCA(tmp_path / "ca-state").init()
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(ca.public_pem)
    app = Privyx(**_config(tmp_path, bundle, providers=["openai"]))
    with pytest.raises(ConfigError, match="cannot also be trusted as an upstream CA"):
        async with listening(app, app.settings):
            pytest.fail("The listener started with the same root on both TLS hops")


async def test_request_body_limit_is_checked_before_http_egress(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin", tls=False) as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")], max_body_bytes=48) as lab,
        lab.client() as client,
    ):
        response = await client.post(origin.origin.url + PATH, json=BODY)
        assert response.status_code == 413
        assert lab.resolutions == [] and origin.provider.seen == []


async def test_multiline_sse_event_is_bounded(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin", pause="large-sse") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab,
        lab.client() as client,
    ):
        async with client.stream(
            "POST", origin.origin.url + PATH, json={**BODY, "stream": True}
        ) as response:
            assert response.status_code == 200
            with pytest.raises(httpx.RemoteProtocolError):
                await response.aread()
        await _settled(origin)
        (request,) = origin.provider.seen
        _assert_masked(request)
        assert len(lab.ended) == 1


@pytest.mark.parametrize("namespaced", [False, True], ids=["function", "namespace"])
async def test_responses_tool_schema_does_not_enable_image_input(
    tmp_path: Path, namespaced: bool
) -> None:
    declaration = {
        "type": "function",
        "name": "lookup",
        "description": PROMPT,
        "parameters": {"type": "object", "properties": {"image_url": {"type": "string"}}},
    }
    tool: dict[str, Any] = declaration
    if namespaced:
        tool = {
            "type": "namespace",
            "name": "group",
            "tools": [
                {"type": "namespace", "name": "nested", "tools": [declaration]},
            ],
        }
    nested_image = {
        "role": "user",
        "content": [
            {"type": "input_text", "text": PROMPT},
            {"type": "input_image", "image_url": "https://image.example.test/canary.png"},
        ],
    }
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "responses")]) as lab,
        lab.client() as client,
    ):
        url = origin.origin.url + "/v1/responses"
        refused = await client.post(url, json={"input": [nested_image], "tools": [tool]})
        assert refused.status_code == 400
        assert origin.provider.seen == []
        response = await client.post(url, json={"input": PROMPT, "tools": [tool]})
        assert response.status_code == 200 and PROMPT in response.text
        (request,) = origin.provider.seen
        _assert_masked(request)
        forwarded = json.loads(request.body)["tools"][0]
        if namespaced:
            forwarded = forwarded["tools"][0]["tools"][0]
        assert forwarded["parameters"] == declaration["parameters"]
        assert "<PRIVYX_EMAIL_" in forwarded["description"]


async def test_anthropic_messages_allows_only_exact_beta_query(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "anthropic", "openai")]) as lab,
        lab.client() as client,
    ):
        base = origin.origin.url
        for path, status in (
            ("/v1/messages?beta=false", 403),
            ("/v1/messages?beta=true&beta=true", 400),
            ("/v1/messages/count_tokens?beta=true", 403),
            (PATH + "?beta=true", 403),
        ):
            response = await client.post(base + path, json=BODY)
            assert response.status_code == status
        assert origin.provider.seen == []
        response = await client.post(
            base + "/v1/messages?beta=true", json=BODY, headers={"x-api-key": "fixture-anthropic"}
        )
        assert response.status_code == 200 and PROMPT in response.text
        (request,) = origin.provider.seen
        _assert_masked(request)
        assert request.target == b"/v1/messages?beta=true"
        assert request.headers[b"x-api-key"] == b"fixture-anthropic"


@pytest.mark.parametrize("pause", ["headers", "sse"])
async def test_listener_shutdown_closes_active_upstream(tmp_path: Path, pause: str) -> None:
    async with _origin(tmp_path / "origin", pause=pause) as origin:
        stopped = asyncio.Event()
        ready: asyncio.Future[ProxyLab] = asyncio.get_running_loop().create_future()

        async def run() -> None:
            async with _proxy(tmp_path, [origin], protect=[_rule(origin, "openai")]) as lab:
                ready.set_result(lab)
                await stopped.wait()

        task = asyncio.create_task(run())
        try:
            async with asyncio.timeout(3):
                lab = await ready
                async with _socket(lab) as (reader, writer):
                    writer.write(_connect(origin.origin))
                    await writer.drain()
                    await reader.readuntil(b"\r\n\r\n")
                    tls = TLSChannel(
                        reader,
                        writer,
                        ssl.create_default_context(cafile=lab.ca),
                        hostname=HOST,
                        server_side=False,
                    )
                    await tls.handshake()
                    await tls.write(_post(origin.origin, stream=True))
                    await origin.provider.received.wait()
                    if pause == "sse":
                        await origin.provider.stream_sent.wait()
                        data = bytearray()
                        while EMAIL.encode() not in data:
                            chunk = await tls.read(4096)
                            assert chunk
                            data.extend(chunk)
                    stopped.set()
                    await task
                    await origin.provider.disconnect.wait()
                    assert await tls.read(1) == b""
            assert len(lab.ended) == 1
            (request,) = origin.provider.seen
            _assert_masked(request)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def test_listener_sets_tcp_nodelay_before_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    loop = asyncio.get_running_loop()
    wrap = loop.connect_accepted_socket
    enabled: list[bool] = []

    async def record_socket(protocol_factory: Any, sock: socket.socket) -> Any:
        enabled.append(bool(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)))
        return await wrap(protocol_factory, sock)

    monkeypatch.setattr(loop, "connect_accepted_socket", record_socket)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)
    async with asyncio.timeout(3), listener.listen(LOOPBACK, 0) as port:
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            writer.write(b"CONNECT provider.test:443 HTTP/1.1\r\nHost: provider.test\r\n\r\n")
            await writer.drain()
            assert (await reader.read()).startswith(b"HTTP/1.1 407")
            assert enabled == [True]
        finally:
            writer.close()
            await writer.wait_closed()


async def test_listener_closes_socket_if_tcp_nodelay_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    set_option = socket.socket.setsockopt
    rejected: list[socket.socket] = []

    def reject_option(sock: socket.socket, level: int, option: int, value: int) -> None:
        if (level, option) == (socket.IPPROTO_TCP, socket.TCP_NODELAY):
            if sock.getsockname()[1] == port:
                rejected.append(sock)
                raise OSError("Synthetic TCP_NODELAY failure")
        set_option(sock, level, option, value)

    monkeypatch.setattr(socket.socket, "setsockopt", reject_option)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)
    async with asyncio.timeout(3), listener.listen(LOOPBACK, 0) as port:
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            with suppress(ConnectionResetError):
                assert await reader.read(1) == b""
            (accepted,) = rejected
            assert accepted.fileno() == -1
        finally:
            writer.close()
            with suppress(ConnectionResetError):
                await writer.wait_closed()


async def test_listener_shutdown_closes_client_when_handler_cleanup_stalls(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    exited = asyncio.Event()

    async def serve(
        _listener: forward_server.Listener,
        _reader: asyncio.StreamReader,
        _writer: asyncio.StreamWriter,
    ) -> None:
        entered.set()
        try:
            await asyncio.Future()
        finally:
            await release.wait()
            exited.set()

    monkeypatch.setattr(forward_server, "_SHUTDOWN_TIMEOUT", 0.1)
    monkeypatch.setattr(forward_server.Listener, "_serve", serve)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)

    writer = None
    try:
        async with asyncio.timeout(3):
            async with listener.listen(LOOPBACK, 0) as port:
                reader, writer = await asyncio.open_connection(LOOPBACK, port)
                await entered.wait()
            with suppress(ConnectionResetError):
                assert await reader.read(1) == b""
            assert "Forward listener shutdown timed out with 1 client tasks" in caplog.text
            with pytest.raises(OSError):
                await asyncio.open_connection(LOOPBACK, port)
    finally:
        release.set()
        if entered.is_set():
            async with asyncio.timeout(3):
                await exited.wait()
        if writer is not None:
            writer.close()
            with suppress(ConnectionError):
                async with asyncio.timeout(3):
                    await writer.wait_closed()


async def test_listener_closes_socket_if_handler_is_cancelled_before_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()
    create = loop.create_task

    def cancel_handler(coro: Coroutine[Any, Any, Any], **kwargs: Any) -> asyncio.Task[Any]:
        task = create(coro, **kwargs)
        if coro.__name__ == "_serve_socket":
            task.cancel()
        return task

    monkeypatch.setattr(loop, "create_task", cancel_handler)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)
    async with asyncio.timeout(3), listener.listen(LOOPBACK, 0) as port:
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            with suppress(ConnectionResetError):
                assert await reader.read(1) == b""
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()


@pytest.mark.skipif(os.name != "posix", reason="POSIX fixed-port restart")
async def test_listener_restarts_on_the_same_port(monkeypatch: pytest.MonkeyPatch) -> None:
    loop = asyncio.get_running_loop()
    accept = loop.sock_accept
    transient = iter((ConnectionResetError(), ConnectionAbortedError()))

    async def accept_with_transient(sock: socket.socket) -> tuple[socket.socket, Any]:
        if (error := next(transient, None)) is not None:
            raise error
        return await accept(sock)

    monkeypatch.setattr(loop, "sock_accept", accept_with_transient)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)
    async with asyncio.timeout(3):
        async with listener.listen(LOOPBACK, 0) as port:
            with pytest.raises(OSError):
                async with listener.listen(LOOPBACK, port):
                    pytest.fail("Another listener could bind the active port")
            reader, writer = await asyncio.open_connection(LOOPBACK, port)
            try:
                writer.write(b"CONNECT provider.test:443 HTTP/1.1\r\nHost: provider.test\r\n\r\n")
                await writer.drain()
                assert (await reader.read()).startswith(b"HTTP/1.1 407")
            finally:
                writer.close()
                await writer.wait_closed()
        async with listener.listen(LOOPBACK, port) as new_port:
            assert new_port == port


async def test_listener_surfaces_permanent_accept_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def fail_accept(_sock: socket.socket) -> tuple[socket.socket, Any]:
        raise OSError("Synthetic accept failure")

    monkeypatch.setattr(asyncio.get_running_loop(), "sock_accept", fail_accept)
    listener = forward_server.Listener(ForwardConfig(), {}, frozenset(), Egress(), None)
    with pytest.RaisesGroup(
        pytest.RaisesExc(RuntimeError, match="Forward listener failed to accept connections")
    ):
        async with asyncio.timeout(3), listener.listen(LOOPBACK, 0):
            await asyncio.Future()
    assert "Forward listener stopped accepting: OSError" in caplog.text


async def test_forward_routes_have_no_reverse_aliases(tmp_path: Path) -> None:
    async with (
        _origin(tmp_path / "origin") as origin,
        _proxy(tmp_path, [origin], protect=[_rule(origin, "openai", "gemini")]) as lab,
        lab.client() as client,
    ):
        base = origin.origin.url
        malformed = await client.post(base + "/v1" + PATH, json=BODY)
        assert malformed.status_code == 403 and origin.provider.seen == []
        reply = await client.post(base + PATH, json=BODY)
        assert reply.status_code == 200
        wildcard = "/v1beta/models/synthetic:generateContent"
        reply = await client.post(
            base + wildcard, json={"contents": [{"parts": [{"text": PROMPT}]}]}
        )
        assert reply.status_code == 200
        assert [request.target for request in origin.provider.seen] == [
            PATH.encode(),
            wildcard.encode(),
        ]
        for request in origin.provider.seen:
            _assert_masked(request)


async def test_rotated_ca_requires_listener_restart(tmp_path: Path) -> None:
    async with _origin(tmp_path / "origin") as origin:
        args = {"protect": [_rule(origin, "openai")]}
        async with _proxy(tmp_path, [origin], **args) as active:
            updated = ForwardCA(tmp_path / "ca-state").rotate()
            new_ca = tmp_path / "rotated.pem"
            new_ca.write_bytes(updated.public_pem)
            async with active.client(trust=new_ca) as client:
                with pytest.raises(httpx.ProxyError, match="503"):
                    await client.post(origin.origin.url + PATH, json=BODY)
            assert origin.provider.seen == [] and origin.sni == []
        async with _proxy(tmp_path, [origin], **args) as restarted, restarted.client() as client:
            reply = await client.post(origin.origin.url + PATH, json=BODY)
            assert reply.status_code == 200 and PROMPT in reply.text
            (request,) = origin.provider.seen
            _assert_masked(request)
        with pytest.raises(ConfigError, match="cannot also be trusted as an upstream CA"):
            async with _proxy(tmp_path, [origin], **args, upstream_ca_bundle=str(new_ca)):
                pytest.fail("The listener accepted the current root as upstream trust")


@pytest.mark.parametrize(
    "args",
    [
        ["show"],
        ["get", "proxy.forward.protect"],
        ["explain", "proxy.forward.protect"],
        ["routes"],
        ["validate"],
        ["lint"],
    ],
)
def test_bad_path_prefix_is_redacted_before_config_read(tmp_path: Path, args: list[str]) -> None:
    from click.testing import CliRunner

    from privyx.cli.main import cli

    secret = "forward-prefix-secret-canary"
    path = tmp_path / "forward.yaml"
    config = _config(
        tmp_path,
        tmp_path / "bundle.pem",
        protect=[
            {
                "origin": "https://provider.test",
                "dialects": ["openai"],
                "path_prefix": f"https://alice:{secret}@provider.test/key?pass={secret}",
            }
        ],
    )
    path.write_text(yaml.safe_dump(config))
    result = CliRunner().invoke(cli, ["-c", str(path), "config", *args])
    assert result.exit_code == 1 and "path_prefix" in result.output
    assert secret not in result.output


@pytest.mark.parametrize("mode", ["transparent", "gateway", "forward"])
def test_config_lint_resolves_settings_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from click.testing import CliRunner

    from privyx.cli.main import cli

    calls = []
    resolve = Privyx._resolve

    def counted(app: Privyx, merged: dict[str, Any]) -> dict[str, Any]:
        calls.append(merged["proxy"]["mode"])
        return resolve(app, merged)

    monkeypatch.setattr(Privyx, "_resolve", counted)
    path = tmp_path / "settings.yaml"
    settings = _config(tmp_path, tmp_path / "bundle.pem")
    settings["proxy"]["mode"] = mode
    path.write_text(yaml.safe_dump(settings))
    result = CliRunner().invoke(cli, ["-c", str(path), "config", "lint", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["leaks"] == 0
    assert calls == [mode]
