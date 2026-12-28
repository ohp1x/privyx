"""Replace selected old Anthropic tool output in the masked request."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_MESSAGES = 512
_TRACEBACK_MIN_CHARS = 2048
_DUPLICATE = "[Identical tool output appears later.]"
_TRACEBACK = "[Oversized Python traceback omitted.]"
_PYTHON_TRACEBACK = re.compile(
    r"Traceback \(most recent call last\):\n"
    r'(?:  File "[^"\n]+", line [0-9]+(?:, in [^\n]+)?\n(?:    [^\n]*\n){0,2})+'
    r"(?:[^\W\d]\w*\.)*[^\W\d]\w*(?:: [^\n]*)?\n?"
)


def within_body_limit(payload: dict[str, Any]) -> bool:
    """Measure listener output without serializing the entire body at once."""
    remaining = MAX_BODY_BYTES
    try:
        for chunk in json.JSONEncoder(ensure_ascii=False).iterencode(payload):
            if len(chunk) > remaining:
                return False
            remaining -= len(chunk.encode("utf-8"))
            if remaining < 0:
                return False
    except (TypeError, ValueError, RecursionError):
        return False
    return True


def _pairs(messages: list[Any]) -> list[tuple[int, int, dict[str, Any]]]:
    """Find complete adjacent tool rounds. Any ambiguous pairing cancels pruning."""
    seen: set[str] = set()
    pending: dict[str, dict[str, Any]] = {}
    pairs = []
    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            return []
        role, blocks = message.get("role"), message.get("content")
        if role not in ("assistant", "user") or (pending and role != "user"):
            return []
        if isinstance(blocks, str) and not pending:
            continue
        if not isinstance(blocks, list) or not blocks:
            return []
        text_started = False
        for offset, block in enumerate(blocks):
            if not isinstance(block, dict):
                return []
            kind = block.get("type")
            if role == "assistant" and kind == "tool_use":
                tool_id = block.get("id")
                if not isinstance(tool_id, str) or not tool_id or tool_id in seen:
                    return []
                seen.add(tool_id)
                pending[tool_id] = block
            elif role == "user" and kind == "tool_result" and not text_started:
                tool_id = block.get("tool_use_id")
                if not isinstance(tool_id, str) or tool_id not in pending:
                    return []
                pairs.append((index, offset, pending.pop(tool_id)))
            elif kind == "text" or (
                role == "assistant" and kind in ("thinking", "redacted_thinking")
            ):
                text_started = True
            else:
                return []
        if role == "user" and pending:
            return []
    return [] if pending else pairs


def _text_field(result: dict[str, Any]) -> tuple[dict[str, Any], str] | None:
    if result.keys() - {"type", "tool_use_id", "content", "is_error", "cache_control"}:
        return None
    content = result.get("content")
    if isinstance(content, str):
        return result, "content"
    if isinstance(content, list) and len(content) == 1:
        block = content[0]
        if (
            isinstance(block, dict)
            and block.get("type") == "text"
            and not block.keys() - {"type", "text", "cache_control"}
            and isinstance(block.get("text"), str)
        ):
            return block, "text"
    return None


def prune_context(original: dict[str, Any], masked: dict[str, Any]) -> int:
    """Preserve the newest tool round and replace only old, supported text fields."""
    messages = original.get("messages")
    if not isinstance(messages, list) or len(messages) > _MAX_MESSAGES:
        return 0
    pairs = _pairs(messages)
    if not pairs:
        return 0
    newest = pairs[-1][0]
    retained: dict[tuple[str, str], tuple[int, str, str]] = {}
    replacements = []
    for index, offset, call in reversed(pairs):
        # The masking walk preserves message and block positions.
        raw = messages[index]["content"][offset]
        sent = masked["messages"][index]["content"][offset]
        source, target = _text_field(raw), _text_field(sent)
        error = raw.get("is_error", False)
        if source is None or target is None or not isinstance(error, bool):
            return 0
        name, args = call.get("name"), call.get("input")
        if not isinstance(name, str) or not name or not isinstance(args, dict):
            return 0
        if error is True:
            if index < newest:
                text = source[0][source[1]]
                if len(text) >= _TRACEBACK_MIN_CHARS and _PYTHON_TRACEBACK.fullmatch(text):
                    replacements.append((*target, _TRACEBACK))
            continue

        try:
            key = (name, json.dumps(args, sort_keys=True, allow_nan=False))
        except (TypeError, ValueError, RecursionError):
            return 0
        later = retained.get(key)
        raw_text, sent_text = source[0][source[1]], target[0][target[1]]
        # A masking operator can give different originals the same outgoing text.
        if later is not None and index < later[0] and (raw_text, sent_text) == later[1:]:
            replacements.append((*target, _DUPLICATE))
        else:
            retained[key] = (index, raw_text, sent_text)

    count = 0
    for block, field, marker in replacements:
        if len(block[field]) > len(marker):
            block[field] = marker
            count += 1
    return count
