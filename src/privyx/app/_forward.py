"""Open the forward listener with the app's privacy engine and audit lifecycle."""

from __future__ import annotations

import asyncio
import logging
import signal
import ssl
from collections.abc import AsyncIterator, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from hashlib import sha256
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from typing import TYPE_CHECKING

import certifi
import httpx

from privyx.app._build import build_engine
from privyx.config import ForwardOrigin
from privyx.config.schema import Settings
from privyx.core import ConfigError
from privyx.dialects import builtins
from privyx.events import AppStarting, AppStopping
from privyx.proxy import Pipeline
from privyx.proxy._forward._egress import BoundTransport, Egress
from privyx.proxy._forward._policy import validate
from privyx.proxy._forward._server import Listener, Protect

if TYPE_CHECKING:
    from privyx.app import Privyx
    from privyx.security import ForwardCA, ForwardCAStatus


def upstream_context(settings: Settings) -> ssl.SSLContext:
    bundle = settings.proxy.forward.upstream_ca_bundle
    # Use an explicit trust bundle. OpenSSL and HTTPX environment trust are separate.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(
            cafile=Path(bundle).expanduser() if bundle else certifi.where()
        )
    except (ValueError, OSError):
        raise ConfigError("Cannot load proxy.forward.upstream_ca_bundle") from None
    context.hostname_checks_common_name = False
    return context


def load_tls(
    settings: Settings,
    protected: dict[ForwardOrigin, dict[str, str]],
    *,
    cleanup_pending: bool = True,
) -> tuple[ssl.SSLContext, tuple[ForwardCA, str] | None]:
    """Load the upstream trust bundle and any required interception CA."""
    from privyx.security import ForwardCA, ForwardCAError

    ca_status: tuple[ForwardCA, ForwardCAStatus] | None = None
    if any(origin.scheme == "https" for origin in protected):
        try:
            ca = ForwardCA(Path(settings.proxy.forward.ca_dir).expanduser())
            ca_status = ca, ca.load(cleanup_pending=cleanup_pending)
        except ForwardCAError as exc:
            raise ConfigError(str(exc)) from None
    context = upstream_context(settings)
    if ca_status is None:
        return context, None
    ca, status = ca_status
    if any(
        sha256(cert).hexdigest() == status.fingerprint
        for cert in context.get_ca_certs(binary_form=True)
    ):
        raise ConfigError("The forward CA cannot also be trusted as an upstream CA")
    return context, (ca, status.fingerprint)


@contextmanager
def _network_logs() -> Iterator[None]:
    """Third-party wire logs can contain upstream headers or authenticated URLs."""
    names = {
        "httpx",
        "httpcore",
        "httpcore.connection",
        "httpcore.http11",
        "httpcore.http2",
        "httpcore.proxy",
    }
    states = [(logging.getLogger(name), logging.getLogger(name).disabled) for name in names]
    for logger, _ in states:
        logger.disabled = True
    try:
        yield
    finally:
        for logger, disabled in states:
            logger.disabled = disabled


@asynccontextmanager
async def listening(
    app: Privyx, settings: Settings, *, egress: Egress | None = None
) -> AsyncIterator[int]:
    """Serve with optional egress injection for isolated integration tests."""
    routes, bypass = validate(settings)
    config = settings.proxy.forward
    context, certificate = load_tls(settings, routes)
    async with AsyncExitStack() as stack:
        stack.enter_context(_network_logs())
        audit = await stack.enter_async_context(app.features.running(settings))
        engine, close_engine = await build_engine(settings, app, audit=audit)
        stack.push_async_callback(close_engine)
        network = egress or Egress()
        dialects = builtins()
        protected = {}
        for origin, table in routes.items():
            client = await stack.enter_async_context(
                httpx.AsyncClient(
                    transport=BoundTransport(origin, network, context, config.max_connections),
                    trust_env=False,
                    follow_redirects=False,
                    cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
                    headers={"accept-encoding": "identity"},
                    timeout=httpx.Timeout(config.idle_timeout, connect=config.connect_timeout),
                )
            )
            pipeline = Pipeline(
                engine,
                origin=origin.url,
                routes=table,
                dialects=dialects,
                passthrough_unknown=False,
                context_pruning=settings.proxy.context_pruning,
                client=client,
                audit=audit,
                events=app._events,
                forward=True,
            )
            protected[origin] = Protect(table, pipeline)
        await app._events.emit(AppStarting())
        stack.push_async_callback(app._events.emit, AppStopping())
        listener = Listener(config, protected, bypass, network, certificate, audit=audit)
        try:
            async with listener.listen(settings.server.host, settings.server.port) as port:
                yield port
        except OSError:
            raise ConfigError("Cannot bind the forward listener") from None


async def serve(app: Privyx, settings: Settings) -> bool:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = (signal.SIGINT, signal.SIGTERM)
    previous = {sig: signal.getsignal(sig) for sig in signals}
    for sig in signals:
        signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stop.set))
    try:
        async with listening(app, settings) as port:
            host = settings.server.host
            host = f"[{host}]" if ":" in host else host
            print(f"Privyx forward proxy listening on http://{host}:{port}", flush=True)
            await stop.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return False
