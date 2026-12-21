"""Stored session integrity across local workers and independent Redis clients."""

from __future__ import annotations

import asyncio
import io
import json
import multiprocessing
import os
import uuid
from contextlib import aclosing
from pathlib import Path
from typing import Any

import pytest

from privyx.core import Session, VaultError
from privyx.detectors import RegexDetector
from privyx.engine import PrivacyEngine
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.proxy import Pipeline
from privyx.testing import opened
from privyx.vaults import RedisVault, SQLiteVault
from privyx.vaults._redis import redis_client

URL = os.environ.get("PRIVYX_TEST_REDIS_URL", "")
EMAILS = ("ana@example.com", "bob@example.com")


async def _vault(path: Path | None) -> SQLiteVault | RedisVault:
    if path is None:
        return await opened(RedisVault(redis_url=URL, ttl=60))
    return await opened(SQLiteVault(dsn=str(path)))


def _engine(vault: SQLiteVault | RedisVault) -> PrivacyEngine:
    return PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=vault,
    )


async def _mask(engine: PrivacyEngine, sid: str, email: str) -> str:
    async with engine.session_scope(sid, require_existing=True) as session:
        # Without the shared lock both writers can read before either saves.
        await asyncio.sleep(0.05)
        return (await engine.transform(email, session=session, persist=False)).text


def _writer(path: Path | None, sid: str, email: str, ready: Any, results: Any) -> None:
    async def write() -> None:
        vault = await _vault(path)
        try:
            ready.wait(timeout=15)
            token = await _mask(_engine(vault), sid, email)
            results.put((os.getpid(), email, token))
        finally:
            await vault.close()

    asyncio.run(write())


def _parallel_masks(path: Path | None, sid: str) -> dict[str, str]:
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Barrier(2)
    results = ctx.Queue()
    workers = []
    try:
        for email in EMAILS:
            worker = ctx.Process(target=_writer, args=(path, sid, email, ready, results))
            worker.start()
            workers.append(worker)
        for worker in workers:
            worker.join(timeout=30)
            assert worker.exitcode == 0
        rows = [results.get(timeout=2) for _ in workers]
        assert len({pid for pid, _, _ in rows}) == 2
        return {email: token for _, email, token in rows}
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
            worker.close()
        results.close()


async def _check_proxy(
    vault: SQLiteVault | RedisVault, sid: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from .test_transparent_app import _client, _metrics, _upstream, create_app

    save = vault.save
    lost = False

    async def lose_lock(session: Session, *, lock: str | None = None) -> None:
        nonlocal lost
        assert session.session_id == sid and lock
        if isinstance(vault, RedisVault):
            assert await vault._client.expire(f"privyx:lock:{sid}", 0)
        else:
            await vault._execute(
                "DELETE FROM session_locks WHERE session_id = ?", (sid,), commit=True
            )
        lost = True
        await save(session, lock=lock)

    monkeypatch.setattr(vault, "save", lose_lock)
    seen: list[bytes] = []
    buf = io.StringIO()
    audit, metrics = await _metrics(buf)
    body = {"messages": [{"role": "user", "content": "eve@example.com"}]}
    async with _upstream(seen) as upstream:
        proxy = Pipeline(_engine(vault), origin="https://up.test", client=upstream, audit=audit)
        async with _client(create_app(proxy, metrics=metrics)) as client:
            route = "/v1/chat/completions"
            failed = await client.post(route, json=body, headers={"x-privyx-session": sid})
            assert lost
            assert failed.status_code == 503
            assert failed.json()["error"]["type"] == "privyx_vault_unavailable"
            assert seen == []
            errors = [json.loads(s) for s in buf.getvalue().splitlines() if "proxy.error" in s]
            assert [e["phase"] for e in errors] == ["vault"]
            assert (
                'privyx_proxy_errors_total{phase="vault"} 1' in (await client.get("/metrics")).text
            )

            def unexpected(*args: Any, **kwargs: Any) -> None:
                pytest.fail("ephemeral request accessed the stored vault")

            for method in ("lock", "get", "create", "save", "delete", "list_sessions"):
                monkeypatch.setattr(vault, method, unexpected)
            reply = await client.post(route, json=body)
            assert reply.status_code == 200
            assert len(seen) == 1 and b"<PRIVYX_EMAIL_" in seen[0]
            assert b"eve@example.com" not in seen[0]
            assert reply.json()["choices"][0]["message"]["content"] == "eve@example.com"


@pytest.mark.parametrize(
    "topology",
    [
        "sqlite",
        "sqlite-workers",
        pytest.param(
            "redis", marks=pytest.mark.skipif(not URL, reason="PRIVYX_TEST_REDIS_URL not set")
        ),
    ],
)
async def test_stored_session_integrity(
    topology: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = None if topology == "redis" else tmp_path / "sessions.db"
    sid = f"ses_test_{uuid.uuid4().hex}"
    vault = await _vault(path)
    try:
        await vault.create(Session(session_id=sid))
        async with vault.lock(sid) as old_lock:
            stale = await vault.get(sid)
            assert stale is not None

        if topology == "sqlite":
            engine = _engine(vault)
            tokens = {email: await _mask(engine, sid, email) for email in EMAILS}
            await vault.close()
            vault = await _vault(path)
        else:
            tokens = await asyncio.to_thread(_parallel_masks, path, sid)

        assert len(set(tokens.values())) == 2
        assert all(token.startswith("<PRIVYX_EMAIL_") for token in tokens.values())
        async with vault.lock(sid):
            with pytest.raises(VaultError, match="lock expired"):
                await vault.save(stale, lock=old_lock)

        with monkeypatch.context() as patch:
            await _check_proxy(vault, sid, patch)

        if isinstance(vault, RedisVault):
            connection = await vault._client.client_id()
            async with aclosing(redis_client(URL)) as admin:
                assert await admin.client_kill_filter(_id=connection) == 1

        reader = _engine(vault)
        for email in EMAILS:
            assert (await reader.restore(tokens[email], sid)).text == email
        if isinstance(vault, RedisVault):
            assert await vault._client.client_id() != connection
        stored = await vault.get(sid)
        assert stored is not None and len(stored.mapping) == 2
    finally:
        try:
            await vault.delete(sid)
            if isinstance(vault, RedisVault):
                await vault._client.delete(f"privyx:lock:{sid}")
        finally:
            await vault.close()
