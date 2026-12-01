"""Unit tests for wire-schema detection and structural transforms."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import pytest

from privyx.agents import builtin_metadata
from privyx.core import LeakError, Session
from privyx.detectors import RegexDetector
from privyx.dialects import AnthropicDialect, Dialect, _anthropic, builtins
from privyx.engine import PrivacyEngine
from privyx.operators._pseudonym import PseudonymOperator
from privyx.policies import DefaultPolicy
from privyx.proxy import _dlp
from privyx.proxy._mask import restore_response, transform_request
from privyx.proxy._routing import detect_schema, matched_route
from privyx.vaults import MemoryVault

EMAIL = "alice@example.com"
PHONE = "+1-555-0142"
ROUTES = {"/v1/chat/completions": "openai", "/v1/messages": "anthropic"}

#: The request keys and headers in which the built-in agents' clients describe their machine.
AGENTS = dict(zip(("metadata_keys", "masked_headers"), builtin_metadata(), strict=True))
#: A new instance of each built-in dialect, by name.
DIALECTS: dict[str, Dialect] = builtins()


def _dialect(name: str | None) -> Dialect | None:
    """The dialect named ``name``, a new one: a dialect keeps state (thinking)."""
    return builtins()[name] if name is not None else None


def _engine() -> PrivacyEngine:
    return PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )


async def _session(engine: PrivacyEngine) -> str:
    return (await engine.get_or_create_session()).session_id


def _mail_request(email: str = EMAIL) -> dict[str, Any]:
    return {"messages": [{"role": "user", "content": f"mail {email}"}]}


class _CopyingVault(MemoryVault):
    """Hands out copies and yields on every call, like sqlite/redis."""

    def __init__(self) -> None:
        super().__init__()
        self.gets = self.saves = 0

    async def get(self, session_id: str) -> Session | None:
        self.gets += 1
        await asyncio.sleep(0)
        session = await super().get(session_id)
        return Session.from_dict(session.to_dict()) if session else None

    async def save(self, session: Session) -> None:
        self.saves += 1
        await asyncio.sleep(0)
        await super().save(Session.from_dict(session.to_dict()))


async def test_transform_request_one_vault_read_and_write_per_request() -> None:
    vault = _CopyingVault()
    engine = PrivacyEngine(
        detector=RegexDetector(), policy=DefaultPolicy(), operator=PseudonymOperator(), vault=vault
    )
    sid = await _session(engine)
    payload = {"messages": [{"role": "user", "content": f"mail u{i}@x.test"} for i in range(50)]}
    vault.gets = vault.saves = 0

    out = await transform_request(payload, engine, sid)

    assert (vault.gets, vault.saves) == (1, 1)
    session = await vault.get(sid)
    assert session is not None and len(session.mapping) == 50
    assert await restore_response(out, engine, sid) == payload


async def test_concurrent_requests_on_one_session_keep_both_mappings() -> None:
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=_CopyingVault(),
    )
    sid = await _session(engine)

    a, b = await asyncio.gather(
        transform_request(_mail_request("a@x.test"), engine, sid),
        transform_request(_mail_request("b@x.test"), engine, sid),
    )

    # Without the session lock both mint the same counter token and the
    # second save drops the first request's mapping.
    assert a != b
    assert (await restore_response(a, engine, sid)) == _mail_request("a@x.test")
    assert (await restore_response(b, engine, sid)) == _mail_request("b@x.test")


def test_detect_schema_normalizes_leading_slash() -> None:
    assert detect_schema("v1/chat/completions", ROUTES) == "openai"
    assert detect_schema("/v1/messages", ROUTES) == "anthropic"
    assert detect_schema("v1/models", ROUTES) is None


def test_detect_schema_matches_a_path_that_repeats_v1() -> None:
    assert detect_schema("v1/v1/messages", ROUTES) == "anthropic"
    assert detect_schema("/v1/v1/chat/completions", ROUTES) == "openai"
    assert detect_schema("v1/v1/models", ROUTES) is None
    assert detect_schema("v1/v1/messages", {**ROUTES, "/v1/v1/messages": "openai"}) == "openai"


async def test_transform_request_openai_str_and_parts_no_mutation() -> None:
    engine = _engine()
    sid = await _session(engine)
    payload = {
        "messages": [
            {"role": "user", "content": f"mail {EMAIL}"},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": f"phone {PHONE}"},
                    {"type": "image", "url": "https://x/y.png"},
                ],
            },
        ]
    }
    original = json.dumps(payload)

    out = await transform_request(payload, engine, sid)

    serialized = json.dumps(out)
    assert EMAIL not in serialized and PHONE not in serialized and "<PRIVYX_" in serialized
    assert out["messages"][1]["content"][1]["url"] == "https://x/y.png"
    assert json.dumps(payload) == original  # caller payload untouched


async def test_transform_request_anthropic_system_list_and_str() -> None:
    engine = _engine()
    sid = await _session(engine)

    listed = await transform_request(
        {"system": [{"type": "text", "text": f"op {EMAIL}"}], "messages": []}, engine, sid
    )
    assert EMAIL not in json.dumps(listed)
    assert "<PRIVYX_" in listed["system"][0]["text"]

    stringy = await transform_request({"system": f"op {EMAIL}", "messages": []}, engine, sid)
    assert EMAIL not in stringy["system"]


async def test_transform_request_covers_echoed_and_tool_fields() -> None:
    """Assistant turns echoed back, and tool results, never reach upstream raw."""
    engine = _engine()
    sid = await _session(engine)
    payload = {
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": f"user is {EMAIL}", "signature": "s"},
                    {"type": "tool_use", "id": "t1", "name": "send", "input": {"to": [EMAIL]}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": f"sent {EMAIL}"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "t2",
                        "content": [{"type": "text", "text": f"file: {EMAIL}"}],
                    },
                ],
            },
            {
                "role": "assistant",
                "content": None,
                "reasoning_content": f"user is {EMAIL}",
                "tool_calls": [
                    {"function": {"name": "a", "arguments": json.dumps({"to": f"x\n{EMAIL}"})}},
                    {"function": {"name": "b", "arguments": f"{{broken {EMAIL}"}},
                ],
            },
        ]
    }

    out = await transform_request(payload, engine, sid)

    assert EMAIL not in json.dumps(out)
    args = out["messages"][2]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(args)["to"].startswith("x\n")  # still valid JSON
    assert out["messages"][0]["content"][0]["signature"] == "s"


async def test_transform_masks_tool_arguments_their_key_says_are_secret() -> None:
    """``{"password": "hunter2"}`` in a tool call is a secret by its key: in an
    Anthropic ``input``, an OpenAI ``arguments`` string, and in a list under the
    key.  Numbers are checked alone, and stay numbers unless masked, also under
    a key that names a secret; a masked one comes back a string."""
    engine = _engine()
    sid = await _session(engine)
    tool_input = {
        "user": {"password": "hunter2"},
        "passwords": ["letmein", ["s3cr3t!"]],
        "card": 4111111111111111,
        "retries": 3,
        "token_limit": 4000,
    }
    payload = {
        "messages": [
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "t1", "name": "login", "input": tool_input}],
            },
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "set",
                            "arguments": json.dumps({"api_key": "abc123", "n": 2}),
                        },
                    }
                ],
            },
        ]
    }

    out = await transform_request(payload, engine, sid)

    sent = json.dumps(out)
    for raw in ("hunter2", "letmein", "s3cr3t!", "4111111111111111", "abc123"):
        assert raw not in sent
    masked = out["messages"][0]["content"][0]["input"]
    assert masked["retries"] == 3
    assert masked["token_limit"] == 4000
    assert masked["card"].startswith("<PRIVYX_CREDIT_CARD_")
    assert json.loads(out["messages"][1]["tool_calls"][0]["function"]["arguments"])["n"] == 2

    back = await restore_response({"content": [{"type": "tool_use", "input": masked}]}, engine, sid)
    assert back["content"][0]["input"] == {**tool_input, "card": "4111111111111111"}


async def test_restore_openai_content_and_tool_arguments() -> None:
    engine = _engine()
    sid = await _session(engine)
    await transform_request(_mail_request(), engine, sid)
    session = await engine.vault.get(sid)
    assert session is not None
    pseudonym = session.pseudonym_for(EMAIL)
    assert pseudonym is not None

    response = {
        "choices": [
            {
                "message": {
                    "content": f"ok {pseudonym}",
                    "tool_calls": [
                        {"function": {"name": "send", "arguments": json.dumps({"to": pseudonym})}}
                    ],
                }
            }
        ]
    }
    out = await restore_response(response, engine, sid)

    message = out["choices"][0]["message"]
    assert message["content"] == f"ok {EMAIL}"
    assert json.loads(message["tool_calls"][0]["function"]["arguments"])["to"] == EMAIL


async def test_restore_anthropic_text_thinking_and_tool_input() -> None:
    engine = _engine()
    sid = await _session(engine)
    await transform_request(_mail_request(), engine, sid)
    session = await engine.vault.get(sid)
    assert session is not None
    pseudonym = session.pseudonym_for(EMAIL)

    response = {
        "content": [
            {"type": "text", "text": f"hi {pseudonym}"},
            {"type": "tool_use", "input": {"to": pseudonym}},
            {"type": "thinking", "thinking": f"mail {pseudonym}", "signature": "sig"},
        ]
    }
    out = await restore_response(response, engine, sid)

    assert out["content"][0]["text"] == f"hi {EMAIL}"
    assert out["content"][1]["input"]["to"] == EMAIL
    assert out["content"][2]["thinking"] == f"mail {EMAIL}"


async def test_restore_unknown_session_is_passthrough() -> None:
    engine = _engine()
    response = {"choices": [{"message": {"content": "<PRIVYX_EMAIL_1>"}}]}
    out = await restore_response(response, engine, "ses_missing")
    assert out["choices"][0]["message"]["content"] == "<PRIVYX_EMAIL_1>"


async def test_restore_openai_shaped_body_on_anthropic_route() -> None:
    # OpenAI-compatible gateways answer /v1/messages with a chat.completion body.
    engine = _engine()
    sid = await _session(engine)
    await transform_request(_mail_request(), engine, sid)
    session = await engine.vault.get(sid)
    assert session is not None
    pseudonym = session.pseudonym_for(EMAIL)

    response = {
        "object": "chat.completion",
        "choices": [{"message": {"content": f"hi {pseudonym}"}}],
    }
    out = await restore_response(response, engine, sid)

    assert out["choices"][0]["message"]["content"] == f"hi {EMAIL}"


# --------------------------------------------------------------------------
# Generic walk: every content leaf in, every leaf out, opaque keys untouched

ARGS = json.dumps({"to": f"x\n{EMAIL}", "name": "Alice"})  # escaped \n right before


def _args_ok(arguments: str) -> None:
    """Still valid JSON, the escape intact, and the address pseudonymized."""
    parsed = json.loads(arguments)
    assert parsed["to"].startswith("x\n<PRIVYX_EMAIL_")


async def _pseudonym(engine: PrivacyEngine, sid: str) -> str:
    await transform_request(_mail_request(), engine, sid)
    session = await engine.vault.get(sid)
    assert session is not None
    pseudonym = session.pseudonym_for(EMAIL)
    assert pseudonym is not None
    return pseudonym


async def test_transform_anthropic_blocks_fail_closed() -> None:
    engine = _engine()
    sid = await _session(engine)
    pdf = {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQK"}
    tools = [{"name": "send", "description": "d", "input_schema": {"type": "object"}}]
    payload = {
        "model": "claude-x",
        "tools": tools,
        "system": [{"type": "text", "text": f"op {EMAIL}", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "document",
                        "source": {"type": "text", "media_type": "text/plain", "data": EMAIL},
                        "title": f"notes of {EMAIL}",
                        "context": f"from {EMAIL}",
                    },
                    {"type": "document", "source": {"type": "content", "content": EMAIL}},
                    {"type": "document", "source": pdf},
                    {
                        "type": "search_result",
                        "source": "https://acme.test/kb",
                        "title": f"about {EMAIL}",
                        "content": [{"type": "text", "text": f"reach {EMAIL}"}],
                    },
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": f"is {EMAIL}", "signature": "sig=="},
                    {"type": "redacted_thinking", "data": "opaque=="},
                    {
                        "type": "text",
                        "text": "see doc",
                        "citations": [
                            {"type": "char_location", "cited_text": EMAIL, "document_index": 0}
                        ],
                    },
                    {
                        "type": "server_tool_use",
                        "id": "srvtoolu_1",
                        "name": "web_search",
                        "input": {"query": EMAIL, "name": "Alice", "type": EMAIL},
                    },
                    {
                        "type": "bash_code_execution_tool_result",
                        "tool_use_id": "srvtoolu_2",
                        "content": {
                            "type": "bash_code_execution_result",
                            "stdout": EMAIL,
                            "stderr": f"no {EMAIL}",
                            "return_code": 0,
                            "content": [],
                        },
                    },
                ],
            },
        ],
    }
    original = json.dumps(payload)

    out = await transform_request(payload, engine, sid)

    assert EMAIL not in json.dumps(out)
    assert json.dumps(payload) == original  # caller payload untouched
    blocks = out["messages"][1]["content"]
    assert out["model"] == "claude-x" and out["tools"] == tools
    assert out["messages"][0]["content"][2]["source"] == pdf  # base64 data byte-identical
    assert blocks[0]["signature"] == "sig==" and blocks[1]["data"] == "opaque=="
    assert blocks[3]["id"] == "srvtoolu_1" and blocks[3]["name"] == "web_search"
    # Inside a tool input nothing is structural: even "type" is user data.
    assert "<PRIVYX_EMAIL_" in blocks[3]["input"]["type"]
    assert out["system"][0]["cache_control"] == {"type": "ephemeral"}


async def test_transform_tool_descriptions_only() -> None:
    engine = _engine()
    sid = await _session(engine)
    # A property *named* "description", with a PII-looking enum it must keep.
    schema = {
        "type": "object",
        "properties": {
            "description": {"type": "string", "description": f"cc {EMAIL}", "enum": [EMAIL]}
        },
        "required": ["description"],
    }
    payload = {
        "tools": [
            {"name": "send", "description": f"mail {EMAIL}", "input_schema": schema},
            {
                "type": "function",
                "function": {"name": "send", "description": f"mail {EMAIL}", "parameters": schema},
            },
        ],
        "messages": [],
    }
    original = json.dumps(payload)

    out = await transform_request(payload, engine, sid)

    assert json.dumps(payload) == original
    anthropic, openai = out["tools"][0], out["tools"][1]["function"]
    for tool, params in ((anthropic, anthropic["input_schema"]), (openai, openai["parameters"])):
        assert tool["name"] == "send"
        assert tool["description"].startswith("mail <PRIVYX_EMAIL_")
        prop = params["properties"]["description"]
        assert prop["description"].startswith("cc <PRIVYX_EMAIL_")
        assert prop["enum"] == [EMAIL] and params["required"] == ["description"]


async def test_transform_numbers_the_cache_prefix_first() -> None:
    # Ephemeral sessions: a fresh session per request.  A value first seen in a
    # later message must not renumber the system prompt (a cache miss per turn).
    system = f"owner {PHONE}"
    turn1 = {"messages": [{"role": "user", "content": f"mail {EMAIL}"}], "system": system}
    turn2 = {
        "messages": [
            *turn1["messages"],
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "cc bob@example.com"},
        ],
        "system": system,
    }
    outs = []
    for payload in (turn1, turn2):
        engine = _engine()
        outs.append(await transform_request(payload, engine, await _session(engine), **AGENTS))

    assert outs[0]["system"] == outs[1]["system"]
    assert list(outs[1]) == ["messages", "system"]  # key order kept


async def test_a_tool_loaded_by_tool_search_does_not_renumber_the_conversation() -> None:
    # Claude Code adds the tool its ToolSearch loads to `tools`, `defer_loading`,
    # and the provider renders it where the `tool_reference` is.  Numbered with
    # `tools`, its values would renumber the system prompt: a cache miss.
    bash = {"name": "Bash", "description": "Run a command", "input_schema": {"type": "object"}}
    lookup = {
        "name": "lookup",
        "description": f"Look up {EMAIL}; escalate to carol@example.net",
        "input_schema": {"type": "object"},
        "defer_loading": True,
    }
    use = {"type": "tool_use", "id": "t1", "name": "ToolSearch", "input": {"query": "lookup"}}
    reference = {"type": "tool_reference", "tool_name": "lookup"}
    history = [
        {"role": "user", "content": f"mail {EMAIL}"},
        {"role": "assistant", "content": [use]},
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [reference]}],
        },
    ]
    system = f"owner {PHONE}"
    turns = [
        {"tools": [bash], "system": system, "messages": history[:1]},
        {"tools": [bash, lookup], "system": system, "messages": history},
        {
            "tools": [bash, lookup],
            "system": system,
            "messages": [*history, {"role": "user", "content": "cc bob@example.com"}],
        },
    ]
    outs = []
    for payload in turns:
        engine = _engine()
        outs.append(await transform_request(payload, engine, await _session(engine), **AGENTS))

    assert outs[0]["system"] == outs[1]["system"] == outs[2]["system"]
    assert outs[0]["messages"][0] == outs[1]["messages"][0] == outs[2]["messages"][0]
    # A value first seen after the tool loaded does not renumber the tool.
    assert outs[1]["tools"] == outs[2]["tools"]
    assert [t["name"] for t in outs[2]["tools"]] == ["Bash", "lookup"]
    token = outs[1]["messages"][0]["content"].removeprefix("mail ")
    assert outs[1]["tools"][1]["description"].startswith(f"Look up {token}; escalate to <")
    assert outs[1]["tools"][1]["defer_loading"] is True


async def test_a_deferred_tool_not_loaded_yet_is_masked_last() -> None:
    # Sent from the first turn for server-side tool search, but rendered nowhere
    # until loaded: masked, without renumbering what comes before it.
    tool = {"name": "lookup", "description": f"Look up {EMAIL}", "defer_loading": True}
    conversation = {"system": f"owner {PHONE}", "messages": [{"role": "user", "content": "hi"}]}
    outs = []
    for payload in ({"tools": [tool], **conversation}, conversation):
        engine = _engine()
        outs.append(await transform_request(payload, engine, await _session(engine), **AGENTS))

    assert outs[0]["system"] == outs[1]["system"]
    assert outs[0]["tools"][0]["description"].startswith("Look up <PRIVYX_EMAIL_")
    assert list(outs[0]) == ["tools", "system", "messages"]


async def test_transform_masks_what_the_client_reports_about_its_machine() -> None:
    engine = _engine()
    sid = await _session(engine)
    # Claude Code's `safeguards`.  In a message `status`, `name`, and `url` are
    # wire structure and skipped; here they hold file names and git remotes.
    context = {
        "permission_mode": "auto",
        "live_cwd": f"/home/{EMAIL}/app",
        "git_state": {
            "status": {"clean": False, "porcelain": f"?? {EMAIL}.txt"},
            "remotes": [{"name": EMAIL, "url": f"https://git.example/{EMAIL}/app.git"}],
        },
    }
    payload = {
        "safeguards": [{"type": "dangerous_tool_use", "classifier_context": context}],
        "messages": [],
    }
    original = json.dumps(payload)

    out = await transform_request(payload, engine, sid, **AGENTS)

    assert EMAIL not in json.dumps(out)
    assert json.dumps(payload) == original  # caller payload untouched
    masked = out["safeguards"][0]["classifier_context"]
    assert out["safeguards"][0]["type"] == "dangerous_tool_use"
    assert masked["permission_mode"] == "auto" and masked["git_state"]["status"]["clean"] is False
    assert masked["live_cwd"].startswith("/home/<PRIVYX_EMAIL_")


async def test_machine_metadata_does_not_renumber_the_conversation() -> None:
    # `safeguards` comes with a session's first request only, and ahead of the
    # messages.  Numbered first, its values would shift every token after them
    # on that one turn: a prompt-cache miss, and an echoed turn that differs.
    conversation = {
        "system": f"owner {PHONE}",
        "messages": [{"role": "user", "content": f"mail {EMAIL}"}],
    }
    context = {"home_dir": "/home/bob@example.com", "live_cwd": f"/srv/{EMAIL}"}
    first = {"safeguards": [{"classifier_context": context}], **conversation}
    outs = []
    for payload in (first, conversation):
        engine = _engine()
        outs.append(await transform_request(payload, engine, await _session(engine), **AGENTS))

    assert outs[0]["system"] == outs[1]["system"]
    assert outs[0]["messages"] == outs[1]["messages"]
    # A value in both places gets one token.
    token = outs[0]["messages"][0]["content"].removeprefix("mail ")
    assert outs[0]["safeguards"][0]["classifier_context"]["live_cwd"] == f"/srv/{token}"
    assert list(outs[0]) == ["safeguards", "system", "messages"]  # key order kept


def _codex_metadata(path: str) -> str:
    """Codex's turn metadata: a JSON string with the workspace path as a key."""
    remotes = {"origin": f"https://git.example{path}.git"}
    workspaces = {path: {"associated_remote_urls": remotes, "has_changes": False}}
    return json.dumps({"session_id": "s-1", "workspaces": workspaces})


async def test_transform_masks_codex_turn_metadata_in_body_and_header() -> None:
    vault = _CopyingVault()
    engine = PrivacyEngine(
        detector=RegexDetector(), policy=DefaultPolicy(), operator=PseudonymOperator(), vault=vault
    )
    sid = await _session(engine)
    metadata = _codex_metadata(f"/home/{EMAIL}/app")
    payload = {
        "client_metadata": {"session_id": "s-1", "x-codex-turn-metadata": metadata},
        "input": f"mail {EMAIL}",
    }
    headers = {"x-codex-turn-metadata": metadata, "authorization": "Bearer key"}
    vault.gets = vault.saves = 0

    out = await transform_request(payload, engine, sid, headers=headers, **AGENTS)

    assert (vault.gets, vault.saves) == (1, 1)  # one session scope for body and header
    token = out["input"].removeprefix("mail ")
    assert token.startswith("<PRIVYX_EMAIL_")
    body_copy = out["client_metadata"]["x-codex-turn-metadata"]
    assert headers == {"x-codex-turn-metadata": body_copy, "authorization": "Bearer key"}
    assert EMAIL not in body_copy
    assert json.loads(body_copy) == json.loads(_codex_metadata(f"/home/{token}/app"))


async def test_metadata_json_escapes_are_decoded_before_masking() -> None:
    # Codex writes /home/josé as /home/josé, which no detector would match.
    engine = PrivacyEngine(
        detector=RegexDetector(
            builtins=False, patterns={"PERSON": "josé"}, underscore_separates_words=False
        ),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )
    sid = await _session(engine)
    metadata = _codex_metadata("/home/josé/zoë")
    assert metadata.isascii() and "jos\\u00e9" in metadata
    headers = {"x-codex-turn-metadata": metadata}
    payload = {"client_metadata": {"x-codex-turn-metadata": metadata}}

    out = await transform_request(payload, engine, sid, headers=headers, **AGENTS)

    header = headers["x-codex-turn-metadata"]
    for masked in (header, out["client_metadata"]["x-codex-turn-metadata"]):
        (path,) = json.loads(masked)["workspaces"]
        assert path.startswith("/home/<PRIVYX_PERSON_") and path.endswith("/zoë")
    assert header.isascii()  # a header value is one line of ASCII


@pytest.mark.parametrize("dlp_check", [False, True])
async def test_echoed_thinking_gets_the_signed_text_back(dlp_check: bool) -> None:
    engine = _engine()
    engine.dlp_check = dlp_check
    anthropic = AnthropicDialect()
    sid = await _session(engine)
    request = await transform_request(_mail_request(), engine, sid, dialect=anthropic)
    token = request["messages"][0]["content"].removeprefix("mail ")
    signed = f"mail {token}; vendor is ops@vendor.test"  # the model's own email
    response = {"content": [{"type": "thinking", "thinking": signed, "signature": "sig-b-1"}]}

    restored = await restore_response(response, engine, sid, dialect=anthropic)
    block = restored["content"][0]
    assert block["thinking"] == f"mail {EMAIL}; vendor is ops@vendor.test"

    echo = {"messages": [*_mail_request()["messages"], {"role": "assistant", "content": [block]}]}
    out = await transform_request(echo, engine, sid, dialect=anthropic)

    assert out["messages"][1]["content"][0]["thinking"] == signed
    assert echo["messages"][1]["content"][0]["thinking"] == block["thinking"]  # no mutation


def test_thinking_store_is_bounded_by_characters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_anthropic, "_THINKING_MAX_CHARS", 1000)
    anthropic = AnthropicDialect()
    for i in range(10):
        anthropic.remember_thinking(f"sig-{i}", "t" * 300)  # 305 characters each

    assert list(anthropic._thinking) == ["sig-7", "sig-8", "sig-9"]  # the oldest go first


def test_remember_thinking_updates_existing_signature() -> None:
    anthropic = AnthropicDialect()
    anthropic.remember_thinking("sig-x", "text1")
    assert anthropic._thinking["sig-x"] == "text1"
    anthropic.remember_thinking("sig-x", "updated text")
    assert anthropic._thinking["sig-x"] == "updated text"
    assert anthropic._thinking_chars == len("sig-x") + len("updated text")


async def test_transform_openai_chat_gaps() -> None:
    engine = _engine()
    sid = await _session(engine)
    payload = {
        "model": "gpt-x",
        "response_format": {"type": "json_schema", "json_schema": {"name": "reply"}},
        "prediction": {"type": "content", "content": f"draft {EMAIL}"},
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": f"mail {EMAIL}"},
                    {"type": "image_url", "image_url": {"url": "https://x.test/a.png"}},
                    {"type": "input_audio", "input_audio": {"data": "UklGRg==", "format": "wav"}},
                ],
            },
            {
                "role": "assistant",
                "content": [{"type": "refusal", "refusal": f"not {EMAIL}"}],
                "refusal": f"no {EMAIL}",
                "reasoning": f"user is {EMAIL}",
                "function_call": {"name": "send", "arguments": ARGS},
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "send", "arguments": ARGS},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": f"sent {EMAIL}"},
        ],
    }

    out = await transform_request(payload, engine, sid)

    assert EMAIL not in json.dumps(out)
    assistant = out["messages"][1]
    _args_ok(assistant["function_call"]["arguments"])
    _args_ok(assistant["tool_calls"][0]["function"]["arguments"])
    assert assistant["tool_calls"][0]["id"] == "call_1"
    assert assistant["function_call"]["name"] == "send"
    assert out["messages"][0]["content"][1]["image_url"] == {"url": "https://x.test/a.png"}
    assert out["messages"][0]["content"][2]["input_audio"]["data"] == "UklGRg=="
    assert out["messages"][2]["tool_call_id"] == "call_1"
    assert out["response_format"] == payload["response_format"]


def _responses_request() -> dict[str, Any]:
    return {
        "model": "gpt-x",
        "instructions": f"assist {EMAIL}",
        "text": {"format": {"type": "text"}},
        "reasoning": {"effort": "high", "summary": "auto"},
        "tools": [{"type": "function", "name": "send", "parameters": {"type": "object"}}],
        "prompt": {"id": "pmpt_1", "variables": {"who": EMAIL}},
        "input": [
            {"type": "message", "role": "developer", "content": f"ctx {EMAIL}"},
            {
                "role": "user",
                "content": [
                    {"type": "input_text", "text": f"mail {EMAIL}"},
                    {"type": "input_image", "image_url": "data:image/png;base64,iVBOR"},
                    {"type": "input_file", "file_data": "JVBERi0=", "filename": "a.pdf"},
                ],
            },
            {
                "type": "reasoning",
                "id": "rs_1",
                "encrypted_content": "gAAAA==",
                "summary": [{"type": "summary_text", "text": f"think {EMAIL}"}],
                "content": [{"type": "reasoning_text", "text": f"raw {EMAIL}"}],
            },
            {
                "type": "message",
                "role": "assistant",
                "id": "msg_1",
                "status": "completed",
                "content": [{"type": "output_text", "text": f"ok {EMAIL}", "annotations": []}],
            },
            {
                "type": "function_call",
                "id": "fc_1",
                "call_id": "call_1",
                "name": "send",
                "arguments": ARGS,
            },
            {"type": "function_call_output", "call_id": "call_1", "output": f"sent {EMAIL}"},
            {
                "type": "custom_tool_call",
                "call_id": "call_2",
                "name": "apply_patch",
                "input": f"*** {EMAIL}",
            },
            {"type": "custom_tool_call_output", "call_id": "call_2", "output": f"done {EMAIL}"},
            {
                "type": "local_shell_call",
                "id": "lsh_1",
                "call_id": "call_3",
                "status": "completed",
                "action": {"type": "exec", "command": ["grep", EMAIL], "env": {}},
            },
            {"type": "local_shell_call_output", "id": "call_3", "output": f"{EMAIL}\n"},
            {
                "type": "shell_call_output",
                "call_id": "call_4",
                "output": [
                    {
                        "stdout": EMAIL,
                        "stderr": f"warn {EMAIL}",
                        "outcome": {"type": "exit", "exit_code": 0},
                    }
                ],
            },
            {
                "type": "apply_patch_call",
                "call_id": "call_5",
                "status": "completed",
                "operation": {"type": "update_file", "path": "a.txt", "diff": f"+{EMAIL}"},
            },
            {
                "type": "mcp_call",
                "id": "mcp_1",
                "name": "lookup",
                "server_label": "crm",
                "arguments": ARGS,
                "output": f"found {EMAIL}",
            },
        ],
    }


async def test_transform_responses_request() -> None:
    engine = _engine()
    sid = await _session(engine)
    payload = _responses_request()

    out = await transform_request(payload, engine, sid)

    assert EMAIL not in json.dumps(out)
    for key in ("model", "text", "reasoning", "tools"):
        assert out[key] == payload[key]  # config, left alone
    items = out["input"]
    assert out["prompt"]["id"] == "pmpt_1"
    assert items[1]["content"][1]["image_url"] == "data:image/png;base64,iVBOR"
    assert items[1]["content"][2]["file_data"] == "JVBERi0="
    assert items[2]["encrypted_content"] == "gAAAA==" and items[2]["id"] == "rs_1"
    assert items[4]["name"] == "send" and items[4]["call_id"] == "call_1"
    _args_ok(items[4]["arguments"])
    _args_ok(items[-1]["arguments"])  # mcp_call

    # The string shorthand is the user message itself.
    shorthand = await transform_request({"input": f"mail {EMAIL}"}, engine, sid)
    assert shorthand["input"].startswith("mail <PRIVYX_EMAIL_")


async def test_restore_walks_every_leaf_of_all_three_shapes() -> None:
    engine = _engine()
    sid = await _session(engine)
    token = await _pseudonym(engine, sid)
    args = json.dumps({"to": f"x\n{token}"})

    anthropic = {
        "id": "msg_1",
        "content": [
            {"type": "text", "text": "cf", "citations": [{"cited_text": token}]},
            {
                "type": "server_tool_use",
                "id": "srvtoolu_1",
                "name": "web_search",
                "input": {"query": token},
            },
            {
                "type": "code_execution_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": {"type": "code_execution_result", "stdout": token, "stderr": token},
            },
            {"type": "thinking", "thinking": token, "signature": token},  # opaque stays
        ],
    }
    chat = {
        "choices": [
            {
                "message": {
                    "refusal": token,
                    "reasoning": token,
                    "function_call": {"name": "send", "arguments": args},
                }
            }
        ],
    }
    responses = {
        "id": "resp_1",
        "object": "response",
        "instructions": f"assist {token}",
        "output": [
            {
                "type": "reasoning",
                "id": "rs_1",
                "summary": [{"type": "summary_text", "text": token}],
            },
            {
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "content": [
                    {"type": "output_text", "text": f"hi {token}", "annotations": []},
                    {"type": "refusal", "refusal": token},
                ],
            },
            {"type": "function_call", "call_id": "call_1", "name": "send", "arguments": args},
            {
                "type": "mcp_call",
                "id": "mcp_1",
                "name": "m",
                "server_label": "crm",
                "arguments": args,
                "output": token,
            },
        ],
    }

    a = await restore_response(anthropic, engine, sid)
    c = await restore_response(chat, engine, sid)
    r = await restore_response(responses, engine, sid)

    assert a["content"][0]["citations"][0]["cited_text"] == EMAIL
    assert a["content"][1]["input"]["query"] == EMAIL
    assert a["content"][2]["content"]["stdout"] == EMAIL
    assert a["content"][3]["signature"] == token
    message = c["choices"][0]["message"]
    assert message["refusal"] == EMAIL and message["reasoning"] == EMAIL
    assert json.loads(message["function_call"]["arguments"])["to"] == f"x\n{EMAIL}"
    assert token not in json.dumps(r)
    assert r["instructions"] == f"assist {EMAIL}"
    assert json.loads(r["output"][2]["arguments"])["to"] == f"x\n{EMAIL}"


# --- dlp_check -----------------------------------------------------------------


def _dlp_engine() -> PrivacyEngine:
    engine = _engine()
    engine.dlp_check = True
    return engine


async def test_dlp_check_refuses_a_masked_value_sent_elsewhere() -> None:
    engine = _dlp_engine()
    payload = {**_mail_request(), "user": EMAIL}  # ``user`` is config: not masked

    with pytest.raises(LeakError):
        await transform_request(payload, engine, await _session(engine))


def _tool_output(output: str, **request: Any) -> dict[str, Any]:
    call = {"type": "function_call_output", "call_id": "call_1", "output": output}
    return {"input": [{"role": "user", "content": "hi"}, call], **request}


def _tool_with(schema: dict[str, Any]) -> dict[str, Any]:
    parameters = {"type": "object", "properties": {"mode": {"type": "string", **schema}}}
    return {"type": "function", "name": "lookup", "parameters": parameters}


@pytest.mark.parametrize(
    "request_options",
    [
        {"reasoning": {"summary": "auto"}},
        {"tool_choice": "auto"},
        {"tool_choice": {"type": "auto"}},
        {"truncation": "auto", "service_tier": "auto"},
        {"tools": [_tool_with({"default": "auto"})]},
        {"tools": [_tool_with({"enum": ["auto", "fixed"]})]},
    ],
)
@pytest.mark.parametrize(
    "output",
    [
        "DB_PASSWORD=auto",
        "anchor:\n  type: hmac\n  secret: auto\n",
        "    12\tanchor.secret: auto",
        "config.yaml:12:anchor.secret: auto",
        "+PRIVYX_ANCHOR_SECRET=auto",
        "Use `anchor.secret: auto` or `PRIVYX_ANCHOR_SECRET=auto`.",
    ],
)
async def test_dlp_check_passes_an_option_word_that_was_also_masked(
    output: str, request_options: dict[str, Any]
) -> None:
    engine = _dlp_engine()
    masked = await transform_request(
        _tool_output(output, **request_options),
        engine,
        await _session(engine),
        dialect=_dialect("responses"),
    )
    assert masked["input"][1]["output"] == output.replace("auto", "<PRIVYX_SECRET_1>")
    assert {key: masked[key] for key in request_options} == request_options


async def test_dlp_check_passes_a_role_that_was_also_masked() -> None:
    engine = _dlp_engine()
    masked = await transform_request(
        _tool_output("DB_PASSWORD=user"),
        engine,
        await _session(engine),
        dialect=_dialect("responses"),
    )
    assert masked["input"][0]["role"] == "user"
    assert masked["input"][1]["output"] == "DB_PASSWORD=<PRIVYX_SECRET_1>"


@pytest.mark.parametrize(
    ("secret", "leaked"),
    [
        # a value that is no option word, wherever it is
        ("hunter2", {"reasoning": {"summary": "hunter2"}}),
        ("hunter2", {"tool_choice": "hunter2"}),
        ("hunter2", {"tools": [_tool_with({"default": "hunter2"})]}),
        ("hunter2", {"input": [{"role": "hunter2", "content": "DB_PASSWORD=hunter2"}]}),
        # an option word that is no option: a key, part of a text, nested, the client's own
        ("auto", {"reasoning": {"auto": "auto"}}),
        ("auto", {"reasoning": {"summary": "auto blue"}}),
        ("auto", {"text": {"format": {"name": "auto"}}}),
        ("auto", {"tool_choice": {"type": "allowed_tools", "tools": ["auto"]}}),
        ("auto", {"user": "auto"}),
        ("auto", {"metadata": {"summary": "auto", "tool_choice": "auto"}}),
        ("auto", {"input": [{"role": "auto", "content": "DB_PASSWORD=auto"}]}),
        ("user", {"reasoning": {"summary": "user"}}),
        ("user", {"metadata": {"role": "user"}}),
    ],
)
async def test_dlp_check_refuses_a_masked_value_that_is_no_option(
    secret: str, leaked: dict[str, Any]
) -> None:
    engine = _dlp_engine()
    payload = {**_tool_output(f"DB_PASSWORD={secret}"), **leaked}
    with pytest.raises(LeakError):
        await transform_request(
            payload, engine, await _session(engine), dialect=_dialect("responses")
        )


async def test_dlp_check_masks_an_option_word_in_tool_arguments() -> None:
    engine = _dlp_engine()
    call = {"type": "tool_use", "id": "t1", "name": "run", "input": {"tool_choice": "auto"}}
    payload = {
        "messages": [
            {"role": "user", "content": "DB_PASSWORD=auto"},
            {"role": "assistant", "content": [call]},
        ],
        "tool_choice": {"type": "auto"},
    }
    masked = await transform_request(
        payload, engine, await _session(engine), dialect=_dialect("anthropic")
    )
    [block] = masked["messages"][1]["content"]
    assert block["input"] == {"tool_choice": "<PRIVYX_SECRET_1>"}
    assert masked["tool_choice"] == {"type": "auto"}


@pytest.mark.parametrize(
    "item",
    [
        {
            "type": "function_call_output",
            "call_id": "call-XYZxVldTTXBlcUdVbWNTbGVsNTlrWmpj-7",
            "output": "done",
        },
        {"type": "reasoning", "encrypted_content": "K57VopL1wgYN9aw0BkmyO4uCe8gM2w+7+0H5Pp4G"},
    ],
)
async def test_dlp_check_refuses_secret_fragments_in_client_supplied_fields(
    item: dict[str, Any],
) -> None:
    engine = _dlp_engine()
    payload = {"input": [{"role": "user", "content": "DB_PASSWORD=7"}, item]}

    with pytest.raises(LeakError):
        await transform_request(
            payload, engine, await _session(engine), dialect=_dialect("responses")
        )


async def test_dlp_check_looks_in_masked_headers_and_params_but_not_auth() -> None:
    engine = _dlp_engine()
    sid = await _session(engine)
    headers = {"authorization": f"Bearer {EMAIL}", "x-codex-turn-metadata": "{}"}
    await transform_request(_mail_request(), engine, sid, headers=headers, params=[("key", EMAIL)])

    with pytest.raises(LeakError):
        await transform_request(
            {**_mail_request(), "metadata": {"tag": f"for {EMAIL}"}}, engine, sid
        )


async def test_dlp_check_forwards_a_thread_id_whose_digit_groups_read_as_a_number() -> None:
    # Codex sends its thread ID in client_metadata, which is masked, and as is in
    # prompt_cache_key and its headers: a number masked in it refused every request.
    engine = _dlp_engine()
    thread = "01a215bc-0812-7345-b678-c24f65bd8be0"
    metadata = {"session_id": thread, "thread_id": thread, "x-codex-window-id": f"{thread}:0"}
    payload = {"client_metadata": metadata, "prompt_cache_key": thread, "input": "hi"}
    headers = {"session-id": thread, "thread-id": thread}

    out = await transform_request(
        payload, engine, await _session(engine), headers=headers, **AGENTS
    )
    assert out == payload


async def test_dlp_check_off_forwards_what_it_does_not_mask() -> None:
    engine = _engine()
    out = await transform_request(
        {**_mail_request(), "user": EMAIL}, engine, await _session(engine)
    )
    assert out["user"] == EMAIL


@pytest.mark.parametrize("dlp_check", [False, True])
async def test_dlp_check_masks_each_copy_of_a_value_masked_by_its_name(dlp_check: bool) -> None:
    engine = _engine()
    engine.dlp_check = dlp_check
    env = "PWD=/home/alice/apollo\nAPP_ROOT=/home/alice/apollo"
    payload = {"messages": [{"role": "user", "content": env}]}

    out = await transform_request(payload, engine, await _session(engine))
    pwd, root = (line.split("=")[1] for line in out["messages"][0]["content"].splitlines())
    assert pwd.startswith("<PRIVYX_SECRET_")
    assert root == (pwd if dlp_check else "/home/alice/apollo")  # off: as in 0.2.0


async def test_dlp_check_masks_a_copy_walked_before_the_value_is_masked() -> None:
    engine = _dlp_engine()
    payload = {
        "system": "Deploy with hunter2-x9 when asked.",  # walked before `messages`
        "messages": [
            {"role": "user", "content": "DB_PASSWORD=hunter2-x9"},
            {"role": "assistant", "content": "Saved hunter2-x9."},  # a restored token
        ],
    }
    sid = await _session(engine)

    out = await transform_request(payload, engine, sid, dialect=_dialect("anthropic"))
    assert "hunter2-x9" not in json.dumps(out)
    assert len(set(re.findall(r"<PRIVYX_SECRET_\w+>", json.dumps(out)))) == 1
    with pytest.raises(LeakError):  # not walked: still refused
        await transform_request(
            {**payload, "user": "hunter2-x9"}, engine, sid, dialect=_dialect("anthropic")
        )


async def test_dlp_check_masks_a_copy_but_not_the_same_word_in_a_token() -> None:
    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        dlp_check=True,
        underscore_separates_words=True,  # `PRIVYX` is a word of `<PRIVYX_SECRET_1>`
    )
    payload = {"messages": [{"role": "user", "content": "DB_PASSWORD=PRIVYX\nAPP=PRIVYX"}]}

    out = await transform_request(payload, engine, await _session(engine))
    assert out["messages"][0]["content"] == "DB_PASSWORD=<PRIVYX_SECRET_1>\nAPP=<PRIVYX_SECRET_1>"


async def test_dlp_check_counts_the_fixed_text_it_writes_for_a_copy() -> None:
    from privyx.operators._redact import RedactOperator

    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=RedactOperator(text="[TED-HIDDEN]"),  # `TED` is in its text: counted, not a leak
        vault=MemoryVault(),
        dlp_check=True,
    )
    payload = {"messages": [{"role": "user", "content": "DB_PASSWORD=TED\nAPP=TED"}]}

    out = await transform_request(payload, engine, await _session(engine))
    assert out["messages"][0]["content"] == "DB_PASSWORD=[TED-HIDDEN]\nAPP=[TED-HIDDEN]"


@pytest.mark.parametrize(
    "operator",
    [{"type": name} for name in ("pseudonym", "redact", "hash", "fpe", "partial", "faker")]
    + [{"type": "encrypt", "key": "ab" * 32}],
)
async def test_dlp_check_masks_a_copy_of_a_credential_glued_to_other_text(
    operator: dict[str, str],
) -> None:
    from privyx.app._build import build_engine
    from privyx.config.schema import Settings

    pytest.importorskip({"faker": "faker", "encrypt": "cryptography"}.get(operator["type"], "re"))
    engine, close = await build_engine(Settings(vault={"type": "memory"}, operator=operator))
    env = "DB_PASSWORD=hunter2-x9\nmysql -phunter2-x9\nPGPASSWORD=postgres\npsql postgresql://db"
    try:
        out = await transform_request(
            {"messages": [{"role": "user", "content": env}]}, engine, await _session(engine)
        )
    finally:
        await close()
    text = out["messages"][0]["content"]
    assert "hunter2-x9" not in text
    assert text.endswith("\npsql postgresql://db")  # `postgres` is a word: no copy in it


async def test_dlp_check_refuses_a_glued_credential_where_it_does_not_mask() -> None:
    engine = _dlp_engine()
    payload = {
        "messages": [{"role": "user", "content": "DB_PASSWORD=hunter2-x9"}],
        "user": "-phunter2-x9",  # config: not masked
    }

    with pytest.raises(LeakError):
        await transform_request(payload, engine, await _session(engine))


def test_only_a_long_credential_with_a_digit_or_symbol_counts_glued() -> None:
    assert _dlp._glued("hunter2-x9", "SECRET")
    assert _dlp._glued("/home/alice/apollo", "SECRET")
    assert not _dlp._glued("postgres", "SECRET")  # letters only: a word of its own
    assert not _dlp._glued("pass-x9", "SECRET")  # shorter than 8
    assert not _dlp._glued("alice-2024", "PERSON")  # not a credential
    assert not _dlp._glued("hunter2-x9", None)  # an operator that names no type


async def test_dlp_check_masks_a_copy_in_headers_and_params_as_they_were_masked() -> None:
    from privyx.operators._fpe import FPEOperator

    engine = PrivacyEngine(
        detector=RegexDetector(),
        policy=DefaultPolicy(),
        operator=FPEOperator(),  # its email is still an email: masked again, it would change
        vault=MemoryVault(),
        dlp_check=True,
    )
    headers = {"x-codex-turn-metadata": json.dumps({"user": EMAIL})}
    params = [("q", EMAIL)]
    payload = {
        "system": "hunter2-x9",
        "messages": [{"role": "user", "content": f"DB_PASSWORD=hunter2-x9 {EMAIL}"}],
    }

    out = await transform_request(
        payload, engine, await _session(engine), headers=headers, params=params, **AGENTS
    )
    fake = out["messages"][0]["content"].split()[-1]
    assert fake != EMAIL
    assert json.loads(headers["x-codex-turn-metadata"]) == {"user": fake}
    assert params == [("q", fake)]


def test_find_leaks_counts_whole_words_only() -> None:
    sent = {"a": ["Bobby", "x Bob y"], "Bob": "z"}
    assert _dlp.find_leaks(sent, {"Bob"}) == {"Bob"}
    assert _dlp.find_leaks("Bobby", {"Bob"}) == set()
    assert _dlp.find_leaks("+1-555-0142x", {"+1-555-0142"}) == set()
    # A masked tool-argument number sent elsewhere as a number.
    assert _dlp.find_leaks({"a": 4111111111111111, "b": True}, {"4111111111111111"}) == {
        "4111111111111111"
    }
    assert _dlp.find_leaks({"a": True}, {"True"}) == set()
    # As the detector has it: with `_` separating words, `Bob` is in `DB_BOB`.
    assert _dlp.find_leaks("DB_Bob", {"Bob"}) == set()
    assert _dlp.find_leaks("DB_Bob", {"Bob"}, underscore=True) == {"Bob"}
    assert _dlp.find_leaks("Bobby", {"Bob"}, underscore=True) == set()


def test_find_leaks_searches_every_string_that_holds_a_value_in_full() -> None:
    assert _dlp.find_leaks(["Bobby", "x", "to Bob", "Bob."], {"Bob"}) == {"Bob"}
    assert _dlp.find_leaks(["Bobby", "x", "Bobbie"], {"Bob"}) == set()
    # A value that holds the \0 the strings are joined with is searched in all of them.
    assert _dlp.find_leaks(["x", "Bob\0Smith"], {"Bob\0Smith"}) == {"Bob\0Smith"}


def test_find_leaks_finds_a_glued_value_inside_a_word() -> None:
    sent = "mysql -phunter2-x9"
    assert _dlp.find_leaks(sent, {"hunter2-x9"}) == set()
    assert _dlp.find_leaks(sent, {"hunter2-x9"}, glued={"hunter2-x9"}) == {"hunter2-x9"}


def test_find_leaks_skips_the_tokens_that_replaced_the_values() -> None:
    from privyx.token.codec import FormatCodec

    sent = "ask <PRIVYX_PERSON_1> or [TED-HIDDEN]"
    codec = FormatCodec.default()
    assert _dlp.find_leaks(sent, {"PERSON", "TED"}, underscore=True) == {"PERSON", "TED"}
    assert _dlp.find_leaks(sent, {"PERSON"}, underscore=True, codec=codec) == set()
    assert _dlp.find_leaks(sent, {"TED"}, fixed="[TED-HIDDEN]") == set()
    assert _dlp.find_leaks(sent + " TED", {"TED"}, fixed="[TED-HIDDEN]") == {"TED"}


def test_find_leaks_still_searches_text_derived_from_a_value() -> None:
    from privyx.token.codec import FormatCodec, LabelCodec

    # A `partial` mask keeps the domain, and a label is a fake value.
    sent = "mail b****@acme.example, ask <PRIVYX_PERSON_1:James Wilson>"
    masked = {"bob@acme.example", "acme.example", "James"}
    assert _dlp.find_leaks(sent, masked, codec=FormatCodec.default()) == {
        "acme.example",
        "James",
    }
    labels = LabelCodec("<{namespace}_{type}_{id}>", "<{namespace}_{type}_{id}:{label}>")
    assert _dlp.find_leaks(sent, masked, codec=labels) == {"acme.example", "James"}
    assert _dlp.find_leaks(sent, {"PERSON"}, underscore=True, codec=labels) == set()


def test_find_leaks_looks_past_fixed_text_only_where_it_stands_as_a_word() -> None:
    # A one-letter redaction marker must not cut a leaked value apart.
    assert _dlp.find_leaks("mail x, cc alex@example.com", {"alex@example.com"}, fixed="x") == {
        "alex@example.com"
    }
    assert _dlp.find_leaks("mail x", {"x"}, fixed="x") == set()
    # Nor a leaked value that holds it.
    assert _dlp.find_leaks("hdr: john x smith", {"john x smith"}, fixed="x") == {"john x smith"}
    # Nor more copies of it than the operator wrote: one is the raw value.
    assert _dlp.find_leaks("Bob, hdr: Bob", {"Bob"}, fixed="Bob", written=2) == set()
    assert _dlp.find_leaks("Bob, hdr: Bob", {"Bob"}, fixed="Bob", written=1) == {"Bob"}


def test_find_leaks_skips_declared_tool_names_only() -> None:
    tools = frozenset({"mcp__acme__search"})
    sent = {"tools": [{"name": "mcp__acme__search"}], "content": [{"name": "mcp__acme__search"}]}
    assert _dlp.find_leaks(sent, {"acme"}, underscore=True) == {"acme"}
    assert _dlp.find_leaks(sent, {"acme"}, underscore=True, tools=tools) == set()
    # Another `name`, such as a message's, is still searched.
    assert _dlp.find_leaks({"name": "acme_bot"}, {"acme"}, underscore=True, tools=tools) == {"acme"}


@pytest.mark.parametrize(
    "tools",
    [
        [{"name": "mcp__acme__search", "input_schema": {"type": "object"}}],
        [{"type": "function", "function": {"name": "mcp__acme__search"}}],
        [{"functionDeclarations": [{"name": "mcp__acme__search"}]}],
    ],
)
async def test_dlp_check_does_not_refuse_a_term_in_a_tool_name(tools: list[Any]) -> None:
    engine = PrivacyEngine(
        detector=RegexDetector(
            builtins=False, patterns={"ORGANIZATION": r"\bacme\b"}, underscore_separates_words=False
        ),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        underscore_separates_words=True,
    )
    engine.dlp_check = True
    sid = await _session(engine)
    call = {"type": "tool_use", "id": "t1", "name": "mcp__acme__search", "input": {}}
    messages = [
        {"role": "user", "content": "search acme"},
        {"role": "assistant", "content": [call]},
    ]
    payload = {"tools": tools, "messages": messages}
    masked = await transform_request(payload, engine, sid)
    assert masked["tools"] == tools
    with pytest.raises(LeakError):
        await transform_request({**payload, "metadata": {"name": "acme"}}, engine, sid)


async def test_dlp_check_does_not_refuse_a_tool_name_of_a_wrapped_gemini_request() -> None:
    engine = PrivacyEngine(
        detector=RegexDetector(
            builtins=False, patterns={"ORGANIZATION": r"\bacme\b"}, underscore_separates_words=False
        ),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
        underscore_separates_words=True,
    )
    engine.dlp_check = True
    sid = await _session(engine)
    call = {"functionCall": {"name": "mcp__acme__search", "args": {}}}
    request = {
        "contents": [
            {"role": "user", "parts": [{"text": "ask acme"}]},
            {"role": "model", "parts": [call]},
        ],
        "tools": [{"functionDeclarations": [{"name": "mcp__acme__search"}]}],
    }
    payload = {"generateContentRequest": request}
    masked = await transform_request(payload, engine, sid, dialect=_dialect("gemini"))
    assert masked["generateContentRequest"]["contents"][1]["parts"][0] == call


async def test_dlp_check_searches_the_descriptions_and_values_of_tools() -> None:
    engine = PrivacyEngine(
        detector=RegexDetector(
            builtins=False, patterns={"ORGANIZATION": r"\bAcme\b"}, underscore_separates_words=False
        ),
        policy=DefaultPolicy(),
        operator=PseudonymOperator(),
        vault=MemoryVault(),
    )
    engine.dlp_check = True
    sid = await _session(engine)
    schema = {"properties": {"Acme": {"title": "Acme Region", "type": "string"}}}
    tools = [{"name": "deploy", "description": "Deploy an Acme service", "input_schema": schema}]
    masked = await transform_request({"tools": tools, "messages": []}, engine, sid)
    assert masked["tools"][0]["input_schema"] == schema
    assert "Acme" not in masked["tools"][0]["description"]
    # A value the schema holds is data, sent as is: still searched.
    for keyword, value in [("default", "Acme"), ("enum", ["Acme", "other"])]:
        valued = {"properties": {"org": {"type": "string", keyword: value}}}
        tool = {**tools[0], "input_schema": valued}
        with pytest.raises(LeakError):
            await transform_request({"tools": [tool], "messages": []}, engine, sid)


async def test_dlp_check_does_not_refuse_a_value_inside_the_redaction_text() -> None:
    from privyx.operators._redact import RedactOperator

    engine = PrivacyEngine(
        detector=RegexDetector(
            builtins=False, patterns={"PERSON": r"\bTED\b"}, underscore_separates_words=False
        ),
        policy=DefaultPolicy(),
        operator=RedactOperator(text="[TED-HIDDEN]"),
        vault=MemoryVault(),
    )
    engine.dlp_check = True
    sid = await _session(engine)
    payload = {"messages": [{"role": "user", "content": "ask TED"}]}
    masked = await transform_request(payload, engine, sid)
    assert masked["messages"][0]["content"] == "ask [TED-HIDDEN]"
    with pytest.raises(LeakError):
        await transform_request({**payload, "user": "TED"}, engine, sid)
    with pytest.raises(LeakError):  # the operator wrote one, not two
        await transform_request({**payload, "user": "[TED-HIDDEN]"}, engine, sid)


async def test_dlp_check_looks_in_every_header_sent_but_the_credentials() -> None:
    engine = _dlp_engine()
    headers = {"authorization": f"Bearer {EMAIL}", "x-user-email": EMAIL}

    with pytest.raises(LeakError):
        await transform_request(_mail_request(), engine, await _session(engine), headers=headers)


@pytest.mark.parametrize("elsewhere", [None, "body", "block", "key", "header", "param"])
async def test_dlp_check_exempts_only_remembered_thinking_text(
    monkeypatch: pytest.MonkeyPatch,
    elsewhere: str | None,
) -> None:
    anthropic = AnthropicDialect()
    anthropic.remember_thinking("sig-1", f"the user is {EMAIL}")
    payload = {
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "client changed this", "signature": "sig-1"}
                ],
            },
            {"role": "user", "content": f"mail {EMAIL}"},
        ]
    }

    block = payload["messages"][0]["content"][0]
    headers = {"x-user-email": EMAIL} if elsewhere == "header" else {}
    params = [(EMAIL, "1")] if elsewhere == "param" else []
    if elsewhere == "body":
        payload["user"] = EMAIL
    elif elsewhere == "block":
        block["name"] = EMAIL  # an opaque field beside the remembered text
    elif elsewhere == "key":
        block[EMAIL] = "value"

    engine = _dlp_engine()
    sid = await _session(engine)
    if elsewhere is not None:
        with pytest.raises(LeakError):
            await transform_request(
                payload, engine, sid, headers=headers, params=params, dialect=anthropic
            )
    else:
        out = await transform_request(payload, engine, sid, dialect=anthropic)
        assert out["messages"][0]["content"][0]["thinking"] == f"the user is {EMAIL}"
        assert EMAIL not in out["messages"][1]["content"]
        assert block["thinking"] == "client changed this"  # no mutation or client text forwarded


@pytest.mark.parametrize("evicted", [False, True])
async def test_dlp_check_does_not_exempt_unknown_thinking(
    monkeypatch: pytest.MonkeyPatch, evicted: bool
) -> None:
    monkeypatch.setattr(_anthropic, "_THINKING_MAX", 1)
    anthropic = AnthropicDialect()
    if evicted:
        anthropic.remember_thinking("unknown", f"the user is {EMAIL}")
        anthropic.remember_thinking("newer", "newer thinking")
    engine = _dlp_engine()
    sid = await _session(engine)
    block = {"type": "thinking", "thinking": f"the user is {EMAIL}", "signature": "unknown"}
    payload = {"messages": [{"role": "assistant", "content": [block]}]}

    out = await transform_request(payload, engine, sid, dialect=anthropic)
    assert EMAIL not in out["messages"][0]["content"][0]["thinking"]

    block["signature"] = EMAIL  # unknown signatures remain part of the DLP scan
    with pytest.raises(LeakError):
        await transform_request(payload, engine, sid, dialect=anthropic)


async def test_dlp_check_looks_in_query_parameter_names() -> None:
    engine = _dlp_engine()
    params: list[tuple[str, Any]] = [(EMAIL, "1")]

    with pytest.raises(LeakError):
        await transform_request(_mail_request(), engine, await _session(engine), params=params)


async def test_the_builtin_agents_metadata_is_masked_without_an_app() -> None:
    """A proxy built directly masks what the built-in agents describe their machine in."""
    from privyx.proxy import Pipeline

    engine = _engine()
    payload = {**_mail_request(), "safeguards": {"cwd": f"/home/{EMAIL}/work"}}
    headers = {"x-codex-turn-metadata": json.dumps({"cwd": f"/home/{EMAIL}/work"})}

    out = await transform_request(
        payload, engine, await _session(engine), headers=headers, dialect=_dialect("anthropic")
    )

    assert EMAIL not in json.dumps(out) + headers["x-codex-turn-metadata"]
    proxy = Pipeline(engine)
    assert {"safeguards", "client_metadata"} <= proxy._metadata_keys  # noqa: SLF001
    assert "x-codex-turn-metadata" in proxy._masked_headers  # noqa: SLF001
    await proxy.close()


def test_matched_route_names_the_route_a_path_means() -> None:
    routes = {
        "/v1/messages": "anthropic",
        "/*/models/*:generateContent": "gemini",
        "/projects/*/messages": "anthropic",
    }

    for path, route in (
        ("/v1/messages", "/v1/messages"),
        ("v1/v1/messages", "/v1/messages"),
        ("/v1beta/models/m:generateContent", "/*/models/*:generateContent"),
        ("/models/m:generateContent", "/*/models/*:generateContent"),
        ("/projects/apollo/messages", "/projects/*/messages"),
    ):
        assert matched_route(path, routes, frozenset({"gemini"})) == route
    assert matched_route("/models/m:generateContent", routes) is None
    assert matched_route("/v1/models", routes) is None
