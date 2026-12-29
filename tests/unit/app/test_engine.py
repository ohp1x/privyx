"""``app.engine()``: one engine for the contexts open at once, closed by the last."""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import threading
import time
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any

import aiosqlite
import anyio
import pytest
import yaml
from click.testing import CliRunner

import privyx.app._build as build
from privyx import Privyx
from privyx.cli.main import cli
from privyx.core import Session, VaultError
from privyx.engine import PrivacyEngine
from privyx.policies import DefaultPolicy
from privyx.vaults import MemoryVault
from privyx.vaults._sqlite import SQLiteVault

REDIS = os.environ.get("PRIVYX_TEST_REDIS_URL", "")


def _app(tmp_path: Path, vault: dict[str, Any] | None = None) -> Privyx:
    path = tmp_path / "config.yaml"
    vault = vault or {"type": "sqlite", "dsn": f"sqlite+aiosqlite:///{tmp_path / 'v.db'}"}
    path.write_text(yaml.safe_dump({"vault": vault}), encoding="utf-8")
    return Privyx(config=path)


def _cli_mask_worker(
    config: str, value: str, release: Any, events: Any, results: Any
) -> None:
    """Run one CLI mask while exposing its session lock and first transform."""
    original_lock = SQLiteVault.lock
    original_transform = PrivacyEngine.transform
    transformed = False

    def tracking_lock(self: SQLiteVault, session_id: str, *args: Any, **kwargs: Any) -> Any:
        events.put(("lock", os.getpid()))
        return original_lock(self, session_id, *args, **kwargs)

    async def gated_transform(self: PrivacyEngine, *args: Any, **kwargs: Any) -> Any:
        nonlocal transformed
        if not transformed and kwargs.get("session") is not None:
            transformed = True
            events.put(("transform", os.getpid()))
            await asyncio.to_thread(release.wait)
        return await original_transform(self, *args, **kwargs)

    setattr(SQLiteVault, "lock", tracking_lock)  # noqa: B010
    setattr(PrivacyEngine, "transform", gated_transform)  # noqa: B010
    result = CliRunner().invoke(
        cli,
        ["-c", config, "mask", "--session", "shared", "--stdin"],
        input=f"mail {value}",
    )
    results.put((value, result.exit_code, result.stdout, result.stderr))


@pytest.fixture
def builds(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """One item per engine built."""
    original, built = build.build_engine, []

    async def counted(*args: Any, **kwargs: Any) -> Any:
        built.append(1)
        return await original(*args, **kwargs)

    monkeypatch.setattr(build, "build_engine", counted)
    return built


async def test_a_task_keeps_the_engine_after_the_one_that_built_it_leaves(tmp_path: Path) -> None:
    app = _app(tmp_path)
    first_in, second_in = asyncio.Event(), asyncio.Event()

    async def first() -> None:
        async with app.engine():
            first_in.set()
            await second_in.wait()

    task = asyncio.create_task(first())
    await first_in.wait()
    async with app.engine() as engine:
        second_in.set()
        await task
        masked = await engine.transform("write to ana@example.com")

    assert "ana@example.com" not in masked.text
    assert app._engine is None


async def test_tasks_entering_at_once_build_one_engine(tmp_path: Path, builds: list[int]) -> None:
    app = _app(tmp_path)
    seen = []

    async def one() -> None:
        async with app.engine() as engine:
            seen.append(engine)
            await asyncio.sleep(0.01)

    await asyncio.gather(one(), one(), one())

    assert len(builds) == 1
    assert seen[0] is seen[1] is seen[2]


async def test_a_nested_context_leaves_the_engine_to_the_outer_one(
    tmp_path: Path, builds: list[int]
) -> None:
    app = _app(tmp_path)

    async with app.engine() as outer:
        async with app.engine() as inner:
            assert inner is outer
        await outer.transform("write to ana@example.com")  # still open
        await app.masking.mask("write to bob@example.com")  # a service joins it

    assert len(builds) == 1
    assert app._engine is None


@pytest.mark.parametrize(
    "kind",
    [
        "sqlite",
        pytest.param(
            "redis", marks=pytest.mark.skipif(not REDIS, reason="PRIVYX_TEST_REDIS_URL is not set")
        ),
    ],
)
async def test_forty_parallel_masks_all_succeed(tmp_path: Path, kind: str) -> None:
    vault = {"type": "redis", "redis_url": REDIS} if kind == "redis" else None
    app = _app(tmp_path, vault)

    async def one(i: int) -> Any:
        await asyncio.sleep(i * 0.003)  # enter and leave overlapping, not all at once
        return await app.masking.mask(f"write to user{i}@example.com")

    results = await asyncio.gather(*(one(i) for i in range(40)), return_exceptions=True)

    assert [r for r in results if isinstance(r, BaseException)] == []


@pytest.mark.parametrize("secret", ["", "k" * 64], ids=["empty-anchor", "fixed-anchor"])
async def test_shared_session_batch_masks_keep_all_api_mappings(
    tmp_path: Path, secret: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _app(tmp_path, {"type": "sqlite", "dsn": f"sqlite+aiosqlite:///{tmp_path / 'v.db'}"})
    if secret:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            yaml.safe_dump(
                {
                    "vault": {"type": "sqlite", "dsn": f"sqlite+aiosqlite:///{tmp_path / 'v.db'}"},
                    "anchor": {"secret": secret},
                }
            ),
            encoding="utf-8",
        )
        config = Privyx(config=config_path)
    await config.masking.mask("mail seed@example.net", session_id="shared")
    async with config.engine() as engine:
        original_transform = PrivacyEngine.transform
        original_get = engine.vault.get
        first_transform = asyncio.Event()
        second_lock = asyncio.Event()
        release_first = asyncio.Event()
        reads = 0
        lock_calls = 0
        paused = False

        async def blocking_get(session_id: str) -> Session | None:
            nonlocal reads
            if session_id == "shared":
                reads += 1
            return await original_get(session_id)

        original_lock = engine.vault.lock

        def tracking_lock(session_id: str) -> Any:
            nonlocal lock_calls
            lock_calls += 1
            if lock_calls == 2:
                second_lock.set()
            return original_lock(session_id)

        async def gated_transform(self: PrivacyEngine, *args: Any, **kwargs: Any) -> Any:
            nonlocal paused
            if not paused and kwargs.get("session") is not None:
                paused = True
                first_transform.set()
                await release_first.wait()
            return await original_transform(self, *args, **kwargs)

        monkeypatch.setattr(engine.vault, "get", blocking_get)
        monkeypatch.setattr(engine.vault, "lock", tracking_lock)
        monkeypatch.setattr(PrivacyEngine, "transform", gated_transform)
        first_task = asyncio.create_task(
            config.masking.mask("mail ana@example.com", session_id="shared")
        )
        await first_transform.wait()
        second_task = asyncio.create_task(
            config.masking.mask("mail bob@example.org", session_id="shared")
        )
        await asyncio.wait_for(second_lock.wait(), 1)
        assert reads == 1
        release_first.set()
        first, second = await asyncio.gather(first_task, second_task)

    restored = await asyncio.gather(
        config.masking.unmask(first.text, session_id="shared"),
        config.masking.unmask(second.text, session_id="shared"),
    )
    assert restored == ["mail ana@example.com", "mail bob@example.org"]
    async with config.engine() as engine:
        stored = await engine.vault.get("shared")
    assert stored is not None and len(stored.mapping) == 3


@pytest.mark.parametrize("secret", ["", "k" * 64], ids=["empty-anchor", "fixed-anchor"])
def test_shared_session_batch_masks_keep_all_cli_mappings(tmp_path: Path, secret: str) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "vault": {"type": "sqlite", "dsn": f"sqlite+aiosqlite:///{tmp_path / 'v.db'}"},
                "anchor": {"secret": secret},
            }
        ),
        encoding="utf-8",
    )
    config = Privyx(config=config_path)
    asyncio.run(config.masking.mask("mail seed@example.net", session_id="shared"))
    context = multiprocessing.get_context("spawn")
    release = context.Event()
    events = context.Queue()
    results = context.Queue()
    workers = [
        context.Process(
            target=_cli_mask_worker,
            args=(str(tmp_path / "config.yaml"), value, release, events, results),
        )
        for value in ("ana@example.com", "bob@example.org")
    ]
    rows: list[tuple[str, int, str, str]] = []
    try:
        for worker in workers:
            worker.start()
        seen: list[tuple[str, int]] = []
        deadline = time.monotonic() + 10
        while not any(kind == "transform" for kind, _ in seen):
            seen.append(events.get(timeout=max(0.1, deadline - time.monotonic())))
        while (
            sum(kind == "lock" for kind, _ in seen) < 2
            and sum(kind == "transform" for kind, _ in seen) < 2
        ):
            seen.append(events.get(timeout=max(0.1, deadline - time.monotonic())))
        assert sum(kind == "lock" for kind, _ in seen) >= 2, seen
        assert sum(kind == "transform" for kind, _ in seen) == 1, seen
        release.set()
        for worker in workers:
            worker.join(timeout=30)
            assert worker.exitcode == 0
        rows = [results.get(timeout=2) for _ in workers]
    finally:
        release.set()
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
            worker.close()
        results.close()

    assert all(exit_code == 0 for _, exit_code, _, _ in rows)
    assert all("session: shared" in stderr for _, _, _, stderr in rows)
    outputs = [stdout for _, _, stdout, _ in rows]
    assert all("@example." not in output for output in outputs)
    for value, _, output, _ in rows:
        # Restore each token through the CLI, proving both mappings survived.
        restored = CliRunner().invoke(
            cli,
            ["-c", str(tmp_path / "config.yaml"), "unmask", "--session", "shared", "--stdin"],
            input=output,
        )
        assert restored.exit_code == 0
        assert restored.stdout == f"mail {value}\n"


async def test_shared_session_batch_preserves_caller_owned_session(tmp_path: Path) -> None:
    app = _app(tmp_path)
    owned = Session(session_id="owned")
    masked = await app.masking.mask(
        "mail ana@example.com", session=owned, session_id="different"
    )
    assert masked.session is owned
    assert owned.mapping
    async with app.engine() as engine:
        assert await engine.vault.get("different") is None


async def test_shared_session_batch_keeps_generated_session_persistent(tmp_path: Path) -> None:
    app = _app(tmp_path)
    masked = await app.masking.mask("mail ana@example.com")
    assert await app.masking.unmask(masked.text, session_id=masked.session.session_id) == (
        "mail ana@example.com"
    )


async def test_shared_session_batch_jsonl_prevalidation_does_not_create_session(
    tmp_path: Path,
) -> None:
    app = _app(tmp_path)
    with pytest.raises(json.JSONDecodeError):
        await app.masking.mask(
            '{"email":"ana@example.com"}\n{"broken"', fmt="jsonl", session_id="shared"
        )
    async with app.engine() as engine:
        assert await engine.vault.get("shared") is None


async def test_shared_session_batch_propagates_save_failure_without_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path)
    async with app.engine() as engine:
        async def fail(*args: Any, **kwargs: Any) -> None:
            raise VaultError("save failed")

        monkeypatch.setattr(engine.vault, "save", fail)
        with pytest.raises(VaultError, match="save failed"):
            await app.masking.mask("mail ana@example.com", session_id="shared")


async def test_a_failed_build_leaves_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path)
    original = build.build_engine

    async def fails(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("no vault")

    monkeypatch.setattr(build, "build_engine", fails)
    with pytest.raises(RuntimeError, match="no vault"):
        async with app.engine():
            pass
    assert app._engine_users == 0

    monkeypatch.setattr(build, "build_engine", original)
    async with app.engine() as engine:
        await engine.transform("write to ana@example.com")
    assert app._engine_users == 0


async def test_cancelled_build_unwinds_vault_task_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path, {"type": "memory"})
    group = anyio.create_task_group()
    closed = False

    async def open_vault(vault: MemoryVault, services: object) -> None:
        await group.__aenter__()

    async def close_vault(vault: MemoryVault) -> None:
        nonlocal closed
        await group.__aexit__(None, None, None)
        closed = True

    async def cancel_policy(policy: DefaultPolicy, services: object) -> None:
        scope.cancel()
        await anyio.lowlevel.checkpoint()

    monkeypatch.setattr(MemoryVault, "open", open_vault)
    monkeypatch.setattr(MemoryVault, "close", close_vault)
    monkeypatch.setattr(DefaultPolicy, "open", cancel_policy)
    with anyio.CancelScope() as scope:
        await build.build_engine(app.settings, app)
    assert scope.cancelled_caught and closed


async def test_failed_component_setup_restores_task_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path, {"type": "memory"})
    active = ContextVar("vault_open", default=False)
    token: Token[bool] | None = None
    setup_error = RuntimeError("policy setup failed")

    async def open_vault(vault: MemoryVault, services: object) -> None:
        nonlocal token
        token = active.set(True)

    async def close_vault(vault: MemoryVault) -> None:
        assert token is not None
        active.reset(token)

    async def fail_policy(policy: DefaultPolicy, services: object) -> None:
        assert active.get()
        raise setup_error

    monkeypatch.setattr(MemoryVault, "open", open_vault)
    monkeypatch.setattr(MemoryVault, "close", close_vault)
    monkeypatch.setattr(DefaultPolicy, "open", fail_policy)

    async with asyncio.timeout(10):
        with pytest.raises(RuntimeError) as raised:
            await build.build_engine(app.settings, app)
    assert raised.value is setup_error
    assert not active.get()


async def test_a_task_cancelled_while_building_leaves_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path)
    original = build.build_engine
    building = asyncio.Event()

    async def hangs(*args: Any, **kwargs: Any) -> Any:
        building.set()
        await asyncio.Event().wait()

    async def enters() -> None:
        async with app.engine():
            pass

    monkeypatch.setattr(build, "build_engine", hangs)
    task = asyncio.create_task(enters())
    await building.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert app._engine_users == 0

    monkeypatch.setattr(build, "build_engine", original)
    async with app.engine() as engine:
        await engine.transform("write to ana@example.com")


async def test_a_task_cancelled_while_the_vault_opens_closes_its_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path)
    before = set(threading.enumerate())
    preparing = asyncio.Event()
    connections: list[aiosqlite.Connection] = []  # so that only a close can end its thread

    async def hangs(self: aiosqlite.Connection, *args: Any) -> None:
        connections.append(self)
        preparing.set()
        await asyncio.Event().wait()

    async def enters() -> None:
        async with app.engine():
            pass

    with monkeypatch.context() as patch:
        patch.setattr(aiosqlite.Connection, "executescript", hangs)
        task = asyncio.create_task(enters())
        await preparing.wait()
        assert set(threading.enumerate()) - before  # the connection's thread runs
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    try:
        for _ in range(100):
            if not set(threading.enumerate()) - before:
                break
            await asyncio.sleep(0.01)
        assert not set(threading.enumerate()) - before
        assert app._engine_users == 0
    finally:
        await connections[0].close()  # a thread left running would hang the test run


async def test_a_task_cancelled_while_the_engine_closes_still_closes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(tmp_path)
    original = SQLiteVault.close
    closing, release, closed = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def slow(self: SQLiteVault) -> None:
        closing.set()
        await release.wait()
        await original(self)
        closed.set()

    monkeypatch.setattr(SQLiteVault, "close", slow)

    async def enters() -> None:
        async with app.engine():
            pass

    task = asyncio.create_task(enters())
    await closing.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    release.set()
    await asyncio.wait_for(closed.wait(), 2)


def test_one_app_serves_several_event_loops(tmp_path: Path) -> None:
    app = _app(tmp_path)

    async def twice() -> None:
        await asyncio.gather(
            app.masking.mask("write to ana@example.com"),
            app.masking.mask("write to bob@example.com"),
        )

    asyncio.run(twice())
    asyncio.run(twice())

    assert app._engine is None
