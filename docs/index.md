---
description: Privyx is a proxy that masks secrets and personal data in requests to AI providers and restores them in the reply, without changes to your client.
hide:
  - navigation
  - toc
---

# Privyx

**Keep secrets and personal data out of LLM prompts.**

Privyx is a proxy between your tools and an AI provider. It replaces the API
keys, passwords, email addresses, and other sensitive values it detects in a
request with placeholders, and puts the originals back into the reply. The
only thing that changes in your client is its base URL.

[Get started](guide/getting-started.md){ .md-button .md-button--primary }
[How it works](guide/how-it-works.md){ .md-button }

![A terminal: privyx mask replaces a secret key and an email address in a prompt with tokens, and privyx unmask puts the email address back into the model's reply.](assets/demo.gif)

## Try it

=== "A coding agent"

    ```bash
    pip install privyx
    privyx run claude        # or: codex, gemini, opencode, aider, pi
    ```

    Claude Code starts as usual, with its traffic going through Privyx.

=== "An OpenAI or Anthropic client"

    ```bash
    pip install privyx
    privyx proxy --upstream https://api.openai.com
    ```

    ```bash
    export OPENAI_BASE_URL=http://localhost:8000/v1
    ```

=== "Without installing"

    ```bash
    uvx privyx detect --transform "DB_PASSWORD=hunter2, mail dana@acme.example"
    ```

    This only shows what would be masked; nothing is sent anywhere.

The [Quickstart](guide/getting-started.md) walks through each of these.

## What the provider sees

![Your tool sends a request holding an email address and a password. Privyx forwards it with a placeholder in place of each and keeps the mapping in its session vault. The model answers with a tool call on both placeholders, and your tool runs it with the real values.](assets/how-it-works.svg)

The model works with `<PRIVYX_EMAIL_F04C885A31827851>`: it can reason about
it, repeat it, and hand it to a tool. The mapping back to the real value stays with Privyx.

## Pick your path

<div class="grid cards" markdown>

-   **I use a coding agent**

    ---

    Claude Code, Codex, Gemini CLI, or aider reads your `.env`, your logs,
    and your git history. Run it through Privyx with one command.

    [Coding agents](tutorials/coding-agents.md)

-   **I am building an application**

    ---

    Keep your users' data out of the prompts your app sends, with the OpenAI
    or Anthropic SDK or a framework on top of them.

    [An app on the OpenAI or Anthropic SDK](tutorials/sdk-app.md)

-   **I run a gateway for a team**

    ---

    One proxy for everyone: a shared vault, TLS, an audit trail, and metrics.

    [A shared gateway for a team](tutorials/team-gateway.md)

-   **I want to mask files**

    ---

    Logs, JSON, and datasets, masked and restored in a script or in CI,
    without a proxy.

    [Files and logs in a pipeline](tutorials/mask-files.md)

-   **I need my own names masked**

    ---

    People, customers, and codenames have no pattern to recognize. Teach
    Privyx yours with word lists, patterns, or a detector that reads language.

    [Your own names and terms](tutorials/custom-terms.md)

-   **I need detection with code**

    ---

    A checksum, a lookup, a format no pattern can describe: write a detector
    plugin in a few lines of Python.

    [A detector plugin](tutorials/detector-plugin.md)

</div>

## What it does

- **Masks secrets and personal data.** Built-in patterns cover email
  addresses, phone numbers, card numbers, IP addresses, API keys, tokens,
  private keys, and passwords. Add your own [word lists and patterns](guide/detection.md),
  or a detector that understands names: Presidio or an LLM.
- **Restores the reply.** In batch and streaming responses, in reasoning text,
  and in [tool-call arguments](tutorials/sdk-app.md#4-tool-calls), so your tools
  receive real values.
- **Drops in.** It speaks OpenAI Chat Completions and Responses, Anthropic
  Messages, Gemini, and Ollama, so [SDKs, frameworks, and coding tools](integrations/index.md)
  only need a base URL.
- **Wraps coding agents.** [`privyx run`](guide/cli.md#privyx-run) starts a
  proxy, launches Claude Code, Codex,
  [Gemini CLI](providers/google.md#gemini-cli) (with an API key), opencode,
  aider, pi, or any tool with a base-URL variable through it, and cleans up
  afterwards.
- **Checks what slips past.** [`privyx scan`](guide/cli.md#privyx-scan) finds
  the names a project should mask (git authors, remotes, `.env` values),
  [`privyx config lint`](guide/cli.md#privyx-config-lint) lists spellings of your terms that
  would get through, and [`privyx hook install`](guide/cli.md#privyx-hook-install)
  stops a commit holding a secret or a placeholder.
- **Keeps sessions your way.** One mapping per request, per client, or per
  conversation, [in memory, SQLite, or Redis](guide/sessions.md).
- **Shows what it did.** A PII-safe [audit trail](observability/audit-events.md)
  and Prometheus metrics count what was masked, without recording any of it.
- **Fails closed.** A request it cannot mask is [not forwarded](reference/errors.md).
- **Extends.** [Plugins](development/plugins.md) add detectors, operators,
  policies, vaults, and providers.

## What it does not do

Privyx reduces what a provider sees. It does not make a prompt safe by itself:

- Names, organizations, and project terms are only masked once you configure
  a word list or a detector for them.
- Only configured [masking routes](guide/proxy.md#routes) are inspected:
  chat, Responses, legacy completions, embeddings, and supported token-counting
  and compaction requests, including native Gemini and Ollama formats.
  Transparent mode forwards unlisted paths by default.
- Privyx does not inspect images, audio, or other binary content.
- Transparent and gateway modes have no client authentication. Keep them
  on loopback or put an authenticating reverse proxy in front of them.
- [Forward mode](guide/forward-proxy.md) requires proxy credentials on loopback.
  Protect rejects media requests. Bypass tunnels traffic without inspection.

[Limitations](security/limitations.md) has the full list, and the
[threat model](security/threat-model.md) says what Privyx protects against.

## Project

Privyx is open source under the MIT license, on
[GitHub](https://github.com/ohp1x/privyx) and
[PyPI](https://pypi.org/project/privyx/). It is in its `0.1.x` series; the
[changelog](https://github.com/ohp1x/privyx/blob/main/CHANGELOG.md) lists
what each release changed. Questions and ideas are welcome in
[Discussions](https://github.com/ohp1x/privyx/discussions), and security
issues go through a [private report](https://github.com/ohp1x/privyx/security/advisories/new).
