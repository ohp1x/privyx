---
description: Symptoms you may run into with Privyx, what causes each, and how to fix it.
---

# Troubleshooting

Find the symptom, then the cause. Three commands answer most questions:

```bash
privyx -c my.yaml detect --transform "a sample of your text"   # what would be masked
privyx audit tail FILE --no-follow                             # what happened to recent requests
privyx -c my.yaml doctor                                       # does this configuration work at all
```

## A value is not masked

**Check with `privyx detect`.** It uses the same detector and policy as the
proxy:

```bash
privyx -c my.yaml detect --transform "the text that went out"
```

| What you see | Cause | Fix |
|---|---|---|
| The value is not in the list | No detector knows it. Names, companies, and project terms have no built-in pattern. | Add a [word list or a pattern](../tutorials/custom-terms.md). |
| `detect` finds it, the proxy does not | The proxy runs with another configuration: another `-c` or `PRIVYX_CONFIG`, or a working directory with config files of its own. | Start both the same way; `privyx config path` prints the files in use, or `defaults`. |
| A line `ignoring …/privyx.yaml: not trusted, or changed since` | A config file in the working directory is read only once you have trusted it; until then its settings do not apply. | Run `privyx config trust` in that directory. |
| It is masked as written, but not as `DB_JOHN`, `john%20smith`, or inside an identifier | The term list matches whole words, and the options that widen it are off. | `privyx -c my.yaml config lint` lists the spellings that slip through and the option that masks each. |
| It appears only with `--no-policy` | The `strict` policy filters it out. | Add the entity type to `policy.allowed`. |
| It is masked in chat messages but not elsewhere | The request went to a path without a route, such as a file upload, or the value sits in a field Privyx leaves alone, such as `user` or a URL. | See [Paths without a route](proxy.md#paths-without-a-route) and [Limitations](../security/limitations.md#coverage). |

## The tool does not go through Privyx

After you send the tool a prompt, `privyx audit stats` counts it under
`Requests`. If it does not, the prompt did not reach Privyx, and
`privyx audit tail` shows a
[`run.unproxied`](../observability/audit-events.md#rununproxied) event for
that launch. `privyx run` does not print this on the terminal: no request at
all is also what `--help`, a tool closed before its first prompt, or a model
that pi refused look like. Common causes:

- The tool uses a native configuration source Privyx cannot inspect, such as
  a `model_provider` set only in a project's `.codex/config.toml`.
- Check `run --dry-run` for the effective upstream. Supported native endpoints,
  including Claude's `ANTHROPIC_BASE_URL` settings, are followed automatically
  unless an upstream is explicit. Conflicting Claude `--settings` and file-based
  managed endpoints are rejected before launch; see [routing](cli.md#privyx-run).
- For a tool Privyx does not know, the variable named with `--env-var` is not
  the one the tool reads.

If requests did reach Privyx, but none was forwarded on a masking route, and
one passed through unmasked with a body, or was blocked or failed,
`privyx run` warns when the tool exits:

```text
Warning: 1 request(s) from claude reached Privyx, but none was sent upstream on a masking route (1 passed through unmasked, 0 blocked, 0 failed).
```

Requests passed through unmasked took a path outside `proxy.routes`, and the
tool's model requests may have gone elsewhere: see
[Paths without a route](proxy.md#paths-without-a-route). The audit log's
`proxy.error` events say where failed ones broke. One that failed in
`transform` (masking failed) was refused by Privyx and not sent; one that
failed in `upstream` after passing through was sent unmasked and counts in
both numbers.

## The provider answers 404

Usually the base URL has one `/v1` too many or too few.

| Client | Base URL | Why |
|---|---|---|
| OpenAI SDK and tools built on it | `http://localhost:8000/v1` | The SDK appends `/chat/completions`. |
| Anthropic SDK, Claude Code | `http://localhost:8000` | The SDK appends `/v1/messages` itself. |

An Anthropic client with a base URL ending in `/v1` calls `/v1/v1/messages`.
Privyx masks that request like `/v1/messages`, and the provider answers `404`.
Fix the base URL.

## `502 privyx_upstream_unreachable`

Privyx could not connect to the upstream.

- **No upstream was set.** Without `--upstream`, `PRIVYX_UPSTREAM_URL`, or a
  config file, the upstream is a local default, `http://localhost:20128`.
  The first lines the proxy prints show where requests go:

    ```text
    Privyx transparent proxy listening on http://127.0.0.1:8000
    Upstream origin: http://localhost:20128
    ```

- The host name is misspelled, or the machine has no route to it. In a
  container, `localhost` is the container itself.

## `503 privyx_scan_failed`

A detector failed, so the request was not forwarded. Almost always this is
the [`llm` detector](detection.md#llm-detector): its provider is unreachable,
its key is missing, the model name is not one your account can use, or the
scan took longer than `llm_timeout`.

The audit trail has the class of the error, and the proxy's log one line:

```text
2026-10-02 14:45:16,336 [WARNING] privyx.proxy.transparent: request not forwarded: DetectorError while masking it
```

For the full traceback, set `log.level: debug` and a `log.file`. That file
can then hold original values. To let requests through when the model is
unavailable, at the price of a weaker scan, set `llm_fallback_on_error: true`.

## `503 privyx_vault_unavailable`

The session vault failed: Redis is down or did not answer within five
seconds, or a SQLite call failed. Check `vault.redis_url` or `vault.dsn`, and
that the SQLite file sits on a local disk. `privyx -c my.yaml doctor` writes
and reads a test session and reports what it finds.

## `400 privyx_invalid_request`

The body of a chat request was not a JSON object, so Privyx could not mask it
and did not forward it. With `curl`, send JSON and say so:

```bash
curl http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}'
```

A `gzip`, `deflate`, or `zstd` body must contain one complete stream or frame with no trailing bytes. Privyx decompresses it up to 32 MiB and masks the resulting JSON object. Invalid compressed bodies and unsupported encodings return the same error. Install the `zstd` extra to accept Zstandard bodies.

An embeddings or legacy completions request that sends token ids instead of
text is refused the same way, since Privyx cannot scan ids. LangChain's
`OpenAIEmbeddings` does that by default; pass `check_embedding_ctx_length=False`.

## A launch through `privyx run` gets 401

- A provider written in the config, the environment, or a flag serves every
  agent profile, so an agent with its own login reaches that provider. Run
  `privyx run --dry-run claude`: its `Provider:` line names the provider, where
  it was written, and its `Upstream:` line the URL.
- A warning says a key is not sent: the profile uses another provider than the
  one that holds the key. Select that provider with `provider` or
  `PRIVYX_PROVIDER`, or give the key to the provider the profile uses.
- A launch refused with "speaks the anthropic API" (or openai, or google) would
  send that agent's requests to another vendor's host. Set
  `agents.<name>.provider` to the vendor its API belongs to, or give the
  provider its own `base_url`.

## The provider answers 401

- The client has no key and Privyx holds none. In transparent mode Privyx
  relays the client's key; set one in the client, or `PRIVYX_API_KEY` in
  Privyx.
- Privyx holds the wrong key. A key in Privyx replaces the client's on every
  request.
- A config file says `api_key: $SOME_VARIABLE`. Only `${SOME_VARIABLE}`
  reads the variable; without the braces, the text itself is sent as the key.
- In gateway mode the client's key is never relayed; Privyx needs its own.

## A token shows up in an answer

The client sees `<PRIVYX_EMAIL_4FF5EF825E496E1A>` where a value should be.

| Cause | Fix |
|---|---|
| The model changed the token: translated it, put a space in it, or wrapped it in other characters. Privyx restores a token as written, without one or both outer delimiters, in another case, or as a long id alone, and nothing else. | Try another [token format](masking.md#token-format), and check with your model which one it reproduces reliably. |
| The token comes from another session. With the default `ephemeral` strategy, a token from an earlier request means nothing in the next one. That happens when the provider stores the conversation (`previous_response_id`), or when text with tokens was saved and sent again. | Use a [session](sessions.md#which-session-a-request-uses): the `x-privyx-session` header, or the `client` or `conversation` strategy. |
| The session expired (`vault.ttl`) or lived in a `memory` vault that restarted. | Use a persistent vault, a longer TTL, or an [anchor](masking.md#anchors). |
| The operator is `redact`. | Redaction cannot be restored; that is its purpose. |

## A streamed answer arrives all at once

Something between the client and Privyx buffers the stream, usually a reverse
proxy. For nginx, set `proxy_buffering off`; see
[Deployment](deployment.md#behind-a-reverse-proxy). Privyx itself holds back
only a fragment that could be the start of a token.

## Privyx does not start

| Message | Cause |
|---|---|
| `Error: unknown setting 'detector.term' (did you mean 'terms'?)` | A misspelled key in the config file. |
| `Error: config file not found: my.yaml` | The path given with `-c` or `PRIVYX_CONFIG` does not exist. |
| ``Error: aiosqlite is required. Install with `pip install privyx[sqlite]`.`` | A setting needs an [extra](installation.md#extras) that is not installed. |
| `Error: operator type 'encrypt' requires a key; …` | `PRIVYX_ENCRYPT_KEY` is not set. |
| `Error: cannot write features.audit.path /var/log/privyx/audit.log: Permission denied` | The audit log's directory is not writable; set `features.audit.path` or `PRIVYX_AUDIT_PATH`. |
| `Error: Both --ssl-certfile and --ssl-keyfile are required for HTTPS.` | Only one of the two TLS files was given. |
| `[Errno 98] error while attempting to bind on address ('127.0.0.1', 8000): [errno 98] address already in use` | Another process uses the port; pick one with `--port`. |

## `privyx session list` shows no sessions

- The vault is `memory`. It lives inside the proxy process, so the
  `privyx session` commands, which run as a separate process, cannot see it.
  Use `sqlite` or `redis`.
- The session strategy is `ephemeral`. Such sessions last for one request and
  never reach the vault.
- The command reads another configuration than the proxy. Pass the same `-c`
  and the same `PRIVYX_*` variables.

## `privyx audit` finds no file

```text
Error: no audit trail at /home/dana/.privyx/audit.log yet: the proxy writes it as it serves requests
```

`privyx audit` reads `features.audit.path`, which is `~/.privyx/audit.log` unless the
proxy was given another. Pass the same `-c` and `PRIVYX_AUDIT_PATH`, or name
the file: `privyx audit stats /path/to/audit.log`. When the message says the
audit feature is off, the proxy writes no trail: `privyx features enable audit`
turns it on from the next start. Up to version 0.1.15, `privyx proxy` wrote
`privyx-audit.log` in the directory it ran in.

## Anthropic rejects a turn after a restart

With extended thinking, the provider signs each thinking block, and Privyx
remembers the signed text so that the block still matches when the client
sends it back. That memory lives in the proxy process. After a restart, or on
another instance, a conversation whose thinking contained a masked value can
be rejected by the provider. Start a new conversation, or keep a conversation
on one instance.

## Still stuck

Open a [discussion](https://github.com/ohp1x/privyx/discussions) or an
[issue](https://github.com/ohp1x/privyx/issues) with the output of
`privyx config show` (credentials, word lists, and patterns are masked in
it) and the relevant lines of `privyx audit tail`. Report anything that looks
like a leak [privately](https://github.com/ohp1x/privyx/security/advisories/new).
