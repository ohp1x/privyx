"""Offline Anthropic Messages experiment.

Run with uv run python scripts/benchmark_duplicate_reads.py.

Times cover inspection and replacement on parsed copies. JSON sizes include the marker.
Synthetic plain-string reads do not measure token savings or model response quality.
"""

import json
from collections import Counter
from time import perf_counter_ns

from benchmark_requests import summary

MARKER = "[identical read repeated later]"
SCENARIOS = ("unique", "repeated", "changed", "unmatched")


def fixture(scenario):
    messages = []
    for turn in range(4):
        call = f"read_{turn}"
        path = f"fixture-{turn}.txt" if scenario == "unique" else "fixture.txt"
        use = {"type": "tool_use", "id": call, "name": "read_file", "input": {"path": path}}
        result = {
            "type": "tool_result",
            "tool_use_id": f"missing_{turn}" if scenario == "unmatched" else call,
            "content": "sample line\n" * 256 + (str(turn) if scenario == "changed" else "0"),
        }
        messages.extend(
            [{"role": "assistant", "content": [use]}, {"role": "user", "content": [result]}]
        )
    return {
        "model": "benchmark",
        "max_tokens": 100,
        "tools": [
            {
                "name": "read_file",
                "input_schema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            }
        ],
        "messages": messages,
    }


def replace_older(body):
    uses = {}
    counts = Counter()
    results = []
    for index, message in enumerate(body["messages"]):
        if not isinstance(message["content"], list):
            continue
        for block in message["content"]:
            if block["type"] == "tool_use":
                call = block.get("id")
                counts["use", call] += 1
                if message["role"] == "assistant":
                    uses[call] = index, block
            elif block["type"] == "tool_result":
                call = block.get("tool_use_id")
                counts["result", call] += 1
                if message["role"] == "user":
                    results.append((index, call, block))

    seen = set()
    replaced = 0
    for index, call, block in reversed(results):
        if not call or call not in uses or counts["use", call] != 1 or counts["result", call] != 1:
            continue
        position, use = uses[call]
        args = use.get("input")
        if position + 1 != index or use.get("name") != "read_file" or not isinstance(args, dict):
            continue
        content = block.get("content")
        if (
            not isinstance(args.get("path"), str)
            or not args["path"]
            or block.get("is_error", False) is not False
        ):
            continue
        if not isinstance(content, str) or len(json.dumps(content)) <= len(json.dumps(MARKER)):
            continue
        key = (json.dumps(args, sort_keys=True), content)
        if key in seen:
            block["content"] = MARKER
            replaced += 1
        seen.add(key)
    return replaced


if __name__ == "__main__":
    for scenario in SCENARIOS:
        original = json.dumps(fixture(scenario)).encode()
        samples = []
        for _ in range(1000):
            copy = json.loads(original)
            start = perf_counter_ns()
            count = replace_older(copy)
            samples.append((perf_counter_ns() - start) / 1_000_000)
        elapsed = summary(samples)
        print(
            json.dumps(
                {
                    "scenario": scenario,
                    "iterations": len(samples),
                    "replaced": count,
                    "bytes_before": len(original),
                    "bytes_after": len(json.dumps(copy).encode()),
                    "p50_ms": elapsed["p50"],
                    "p95_ms": elapsed["p95"],
                }
            )
        )
