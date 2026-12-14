"""The JSON subset that can be inspected on forward Protect routes."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from typing import Any

_OPAQUE_TYPES = frozenset(
    {
        "audio",
        "document",
        "file",
        "image",
        "image_generation_call",
        "image_url",
        "input_audio",
        "input_file",
        "input_image",
        "output_audio",
        "redacted_thinking",
        "thinking",
        "video",
    }
)
_OPAQUE_FIELDS = frozenset(
    {
        "file_data",
        "file_id",
        "filedata",
        "file_uri",
        "fileuri",
        "image_url",
        "inline_data",
        "inlinedata",
        "input_audio",
        "thought_signature",
        "thoughtsignature",
    }
)


# An integer marks a list member. Only provider-defined schema positions are exempt.
_SCHEMA_FIELDS: dict[str, set[tuple[str | int, ...]]] = {
    "openai": {
        ("tools", 0, "function", "parameters"),
        ("functions", 0, "parameters"),
        ("response_format", "json_schema", "schema"),
    },
    "responses": {("text", "format", "schema")},
    "anthropic": {("tools", 0, "input_schema"), ("output_config", "format", "schema")},
    "gemini": {
        ("tools", 0, declarations, 0, field)
        for declarations in ("functionDeclarations", "function_declarations")
        for field in (
            "parameters",
            "parametersJsonSchema",
            "parameters_json_schema",
            "response",
            "responseJsonSchema",
            "response_json_schema",
        )
    }
    | {
        (config, field)
        for config in ("generationConfig", "generation_config")
        for field in (
            "responseSchema",
            "response_schema",
            "responseJsonSchema",
            "response_json_schema",
        )
    },
}


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def _constant(_: str) -> None:
    raise ValueError("Unsupported JSON number")


def text_payload(body: bytes, dialect: str) -> dict[str, Any] | None:
    try:
        value = json.loads(
            body.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant
        )
        if not isinstance(value, dict) or not _text_only(value, dialect):
            return None
        return value
    except (RecursionError, ValueError):
        return None


def _text_only(value: Mapping[str, Any], dialect: str) -> bool:
    modalities = value.get("modalities", [])
    if not isinstance(modalities, list) or any(mode != "text" for mode in modalities):
        return False
    declarations = _SCHEMA_FIELDS[dialect]
    responses_schemas = (
        frozenset(map(id, _responses_function_schemas(value.get("tools"))))
        if dialect == "responses"
        else frozenset()
    )

    def inspect(child: Any, path: tuple[str | int, ...], schema: bool) -> bool:
        if len(path) > 48:
            return False
        if isinstance(child, dict):
            schema = schema or path in declarations or id(child) in responses_schemas
            kind = child.get("type")
            if not schema and (
                isinstance(kind, str)
                and kind.lower() in _OPAQUE_TYPES
                or any(key.lower() in _OPAQUE_FIELDS for key in child)
            ):
                return False
            for key, item in child.items():
                if not inspect(item, (*path, key), schema):
                    return False
        elif isinstance(child, list):
            schema = schema or path in declarations
            member = (*path, 0)
            for item in child:
                if not inspect(item, member, schema):
                    return False
        return True

    return inspect(value, (), False)


def _responses_function_schemas(tools: Any, depth: int = 0) -> Iterator[dict[str, Any]]:
    """Find schemas in the Responses tool declaration tree, including namespaces."""
    if not isinstance(tools, list):
        return
    for tool in tools:
        if depth > 24:
            raise ValueError("Tool declarations exceed nesting limit")
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        kind = tool.get("type")
        if kind == "namespace":
            yield from _responses_function_schemas(tool.get("tools"), depth + 1)
        elif kind == "function" and isinstance(parameters := tool.get("parameters"), dict):
            yield parameters
