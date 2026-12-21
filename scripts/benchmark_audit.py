"""Measure synchronous audit writes with the synthetic conversation request."""

import argparse
import asyncio
import io
import json
import tempfile
import time
from collections import Counter
from contextlib import AsyncExitStack
from pathlib import Path

import httpx
from benchmark import _claude_code_body
from benchmark_requests import digest, metadata, summary

from privyx.app._build import build_engine
from privyx.config.defaults import DEFAULTS
from privyx.config.schema import Settings
from privyx.core import EventBus, Exchange
from privyx.events import AuditEvent, AuditWriteFailed
from privyx.features import AuditTrail
from privyx.proxy import Pipeline
from privyx.testing import audit_to


def close_writer(writer: io.TextIOBase, failures: list[str]) -> None:
    try:
        writer.flush()
    except OSError as exc:
        failures.append(f"flush: {exc}")
    try:
        writer.close()
    except OSError as exc:
        failures.append(f"close: {exc}")


class SlowMemory(io.StringIO):
    def write(self, text: str) -> int:
        time.sleep(0.001)
        return super().write(text)


async def measure(body: bytes, condition: str, concurrency: int, iterations: int):
    expected = json.loads(body)["messages"][0]["content"]
    assert "user0@example.com" in expected

    active = peak = 0

    async def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0)
        assert b"user0@example.com" not in request.content
        masked = json.loads(request.content)["messages"][0]["content"]
        active -= 1
        return httpx.Response(
            200, json={"type": "message", "content": [{"type": "text", "text": masked}]}
        )

    counts = Counter()

    def count(event):
        counts[event.name] += 1

    bus = EventBus()
    bus.add(AuditEvent, count)
    bus.add(AuditWriteFailed, count)
    audit = audit_to(None, events=bus)
    close_failures = []
    async with AsyncExitStack() as stack:
        if condition != "disabled":
            if condition == "file":
                writer = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
            else:
                writer = SlowMemory() if condition == "slow" else io.StringIO()
            trail = AuditTrail()
            stack.callback(close_writer, writer, close_failures)
            trail._writer = writer
            trail._events = bus
            bus.add(AuditEvent, trail.write)
        engine, close = await build_engine(Settings.model_validate(DEFAULTS), audit=audit)
        stack.push_async_callback(close)
        client = await stack.enter_async_context(
            httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        )
        proxy = Pipeline(engine, origin="http://upstream.test", client=client, audit=audit)

        async def send(start):
            response = await proxy.handle(
                Exchange(
                    method="POST",
                    path="v1/messages",
                    headers={"content-type": "application/json", "x-api-key": "synthetic"},
                    body=body,
                )
            )
            elapsed = (time.perf_counter() - start) * 1000
            assert response.status_code == 200
            assert json.loads(response.body)["content"][0]["text"] == expected
            return elapsed

        await send(time.perf_counter())
        counts.clear()
        samples = []
        start = time.perf_counter()
        for offset in range(0, iterations, concurrency):
            arrival = time.perf_counter()
            async with asyncio.TaskGroup() as group:
                tasks = [
                    group.create_task(send(arrival))
                    for _ in range(min(concurrency, iterations - offset))
                ]
            samples.extend(task.result() for task in tasks)
        wall = time.perf_counter() - start
        failures = counts.pop(AuditWriteFailed.name, 0)
        return {
            "condition": condition,
            "concurrency": concurrency,
            "request_ms": summary(samples),
            "wall_seconds": wall,
            "requests_per_second": iterations / wall,
            "events": sum(counts.values()),
            "events_by_name": dict(counts),
            "write_failures": failures,
            "peak_concurrency": peak,
            "close_failures": close_failures,
        }


async def main(args):
    body = _claude_code_body(args.size_kb, "benchmark")
    report = metadata(args)
    report["harness_sha256"][Path(__file__).name] = digest(
        await asyncio.to_thread(Path(__file__).read_bytes)
    )
    report["measurement"].update(
        boundary="batch dispatch to individual Pipeline.handle completion, mock echo upstream",
        cache="exact body prewarmed",
        concurrency=[1, 4],
        slow_write_ms=1,
    )
    rows = []
    report["workloads"]["conversation"] = {"body_sha256": digest(body), "conditions": rows}
    for concurrency in (1, 4):
        for condition in ("disabled", "memory", "file", "slow"):
            row = await measure(body, condition, concurrency, args.iterations)
            rows.append(row)
            print(json.dumps(row), flush=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=20)
    parser.add_argument("--size-kb", type=int, default=4)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.iterations < 4 or args.size_kb < 1:
        parser.error("--iterations must be at least 4 and --size-kb must be positive")
    asyncio.run(main(args))
