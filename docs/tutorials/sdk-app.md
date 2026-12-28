---
description: Put Privyx between your application and OpenAI or Anthropic. Chat, streaming, tool calls, and per-user sessions with the official Python and Node SDKs.
---

# An app on the OpenAI or Anthropic SDK

Your application puts user data into prompts: a support ticket, a customer
record, a log line. This tutorial routes those requests through Privyx, so the
provider receives placeholders and your code still gets real values back, in
plain replies, in streams, and in tool calls.

**You need:** Privyx [installed](../guide/installation.md), a provider API
key, and the OpenAI or Anthropic SDK for Python or Node. **Time:** fifteen
minutes.

## 1. Start the proxy

=== "OpenAI"

    ```bash
    privyx proxy --upstream https://api.openai.com
    ```

=== "Anthropic"

    ```bash
    privyx proxy --upstream https://api.anthropic.com
    ```

The proxy listens on `http://127.0.0.1:8000` and prints the upstream, the
paths it masks, and its engine settings. Leave it running.

## 2. Point the SDK at it

Only the base URL changes. The SDK still reads your key from the environment,
and Privyx relays it to the provider.

=== "OpenAI · Python"

    ```python
    from openai import OpenAI

    client = OpenAI(base_url="http://localhost:8000/v1")  # the key still comes from OPENAI_API_KEY

    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Write a short greeting to alice@example.com"}],
    )
    print(reply.choices[0].message.content)
    ```

=== "OpenAI · Node"

    ```js
    import OpenAI from "openai";

    const client = new OpenAI({ baseURL: "http://localhost:8000/v1" }); // the key still comes from OPENAI_API_KEY

    const reply = await client.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "Write a short greeting to alice@example.com" }],
    });
    console.log(reply.choices[0].message.content);
    ```

=== "Anthropic · Python"

    ```python
    import anthropic

    client = anthropic.Anthropic(base_url="http://localhost:8000")  # the key still comes from ANTHROPIC_API_KEY

    reply = client.messages.create(
        model="claude-opus-5-5",
        max_tokens=16000,
        messages=[{"role": "user", "content": "Write a short greeting to alice@example.com"}],
    )
    print(next(block.text for block in reply.content if block.type == "text"))
    ```

=== "Anthropic · Node"

    ```js
    import Anthropic from "@anthropic-ai/sdk";

    const client = new Anthropic({ baseURL: "http://localhost:8000" }); // the key still comes from ANTHROPIC_API_KEY

    const reply = await client.messages.create({
      model: "claude-opus-5-5",
      max_tokens: 16000,
      messages: [{ role: "user", content: "Write a short greeting to alice@example.com" }],
    });
    for (const block of reply.content) {
      if (block.type === "text") console.log(block.text);
    }
    ```

The model received `Write a short greeting to <PRIVYX_EMAIL_4FF5EF825E496E1A>` and wrote its
answer around that token. Your program prints a greeting to
`alice@example.com`.

To leave the code untouched, set the base URL in the environment instead:
`OPENAI_BASE_URL=http://localhost:8000/v1` or
`ANTHROPIC_BASE_URL=http://localhost:8000`. The OpenAI URL ends in `/v1`; the
Anthropic one does not.

## 3. Stream the reply

Streaming needs no extra setting. Privyx restores the text as it arrives:

=== "OpenAI · Python"

    ```python
    from openai import OpenAI

    client = OpenAI(base_url="http://localhost:8000/v1")

    stream = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Write a short greeting to alice@example.com"}],
        stream=True,
    )
    for chunk in stream:
        if chunk.choices and chunk.choices[0].delta.content:
            print(chunk.choices[0].delta.content, end="", flush=True)
    print()
    ```

=== "Anthropic · Python"

    ```python
    import anthropic

    client = anthropic.Anthropic(base_url="http://localhost:8000")

    with client.messages.stream(
        model="claude-opus-5-5",
        max_tokens=64000,
        messages=[{"role": "user", "content": "Write a short greeting to alice@example.com"}],
    ) as stream:
        for text in stream.text_stream:
            print(text, end="", flush=True)
    print()
    ```

A provider may cut a token in two, `<PRIVYX_EMA` in one chunk and `IL_1>` in
the next. Privyx holds such a fragment back until the token is complete, so
your interface never shows half a placeholder. Text without tokens passes
through as it comes.

## 4. Tool calls

When the model calls one of your functions, the arguments it writes contain
tokens. Privyx restores them before your code sees the call:

=== "OpenAI · Python"

    ```python
    import json

    from openai import OpenAI

    client = OpenAI(base_url="http://localhost:8000/v1")

    tools = [
        {
            "type": "function",
            "function": {
                "name": "send_email",
                "description": "Send an email to one recipient",
                "parameters": {
                    "type": "object",
                    "properties": {"to": {"type": "string"}},
                    "required": ["to"],
                },
            },
        }
    ]

    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Tell alice@example.com that the build is green"}],
        tools=tools,
    )
    call = reply.choices[0].message.tool_calls[0]
    print(call.function.name, json.loads(call.function.arguments))
    ```

=== "Anthropic · Python"

    ```python
    import anthropic

    client = anthropic.Anthropic(base_url="http://localhost:8000")

    tools = [
        {
            "name": "send_email",
            "description": "Send an email to one recipient",
            "input_schema": {
                "type": "object",
                "properties": {"to": {"type": "string"}},
                "required": ["to"],
            },
        }
    ]

    reply = client.messages.create(
        model="claude-opus-5-5",
        max_tokens=16000,
        messages=[{"role": "user", "content": "Tell alice@example.com that the build is green"}],
        tools=tools,
    )
    call = next(block for block in reply.content if block.type == "tool_use")
    print(call.name, call.input)
    ```

```text
send_email {'to': 'alice@example.com'}
```

The model asked for `send_email` with `<PRIVYX_EMAIL_4FF5EF825E496E1A>`; your function
receives the address. The result you send back in the next request is masked
again like any other message. In a streamed reply, Privyx collects a tool
call's arguments and delivers them restored in one piece, since a half-restored
JSON string would be of no use.

Tool and parameter *descriptions* are masked too. Tool *names*, `enum` values,
and other schema keywords are left as they are, because the provider validates
them.

## 5. The Responses API

OpenAI's Responses API is covered the same way:

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1")

response = client.responses.create(
    model="gpt-4o-mini",
    input="Write a short greeting to alice@example.com",
)
print(response.output_text)
```

If you chain turns with `previous_response_id` and `store: true`, the earlier
turns live at the provider with tokens in them. Use a session, as in the next
step, so those tokens still mean the same values on the next turn.

## 6. One mapping per user or conversation

By default each request gets its own session: its tokens mean something only
for that one request and its reply, and the mapping is gone afterwards. For a
chat application that resends its whole history with every request, that is
enough: the history is masked again each time, with the same tokens in the
same places.

Choose the session yourself when the mapping has to outlive one request:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    default_headers={"x-privyx-session": "user-42"},
)
```

`anthropic.Anthropic` takes the same `default_headers` argument. Privyx
removes the header before it forwards the request.

For a session to survive a restart of the proxy, give it a persistent vault:

```yaml
# privyx.yaml
vault:
  type: sqlite               # needs privyx[sqlite]
  dsn: privyx.db
  ttl: 2592000               # forget a user's mapping after 30 days without a request
```

```bash
privyx -c privyx.yaml proxy --upstream https://api.openai.com
```

After two requests in that session, one naming `alice@example.com` and one
naming the same address and `bob@example.com`:

```console
$ privyx -c privyx.yaml session list
SESSION  LAST ACTIVE          CREATED              MAPPINGS
user-42  2026-10-02T14:38:38  2026-10-02T14:38:38  2

1 session(s) (vault: sqlite)

$ privyx -c privyx.yaml session show user-42
Session: user-42
  Vault:      sqlite
  Created:    2026-10-02T14:38:38
  Updated:    2026-10-02T14:38:38
  Mappings:   2

  <PRIVYX_EMAIL_4FF5EF825E496E1A>  → al*************om
  <PRIVYX_EMAIL_423FB33D92FB967D>  → bo***********om

  (values masked; pass --reveal to show them)
```

Alice kept `<PRIVYX_EMAIL_4FF5EF825E496E1A>` in the second request, and Bob got
a token of his own.

!!! warning "Set the session in your backend"

    Whoever names a session can have its tokens restored. Take the id from
    the user your backend has authenticated, and never let a browser or an
    end user choose it. The vault holds original values, so protect it like
    the data it mirrors; see [Sessions and vault](../guide/sessions.md).

## 7. Keep the provider key in Privyx

So far each client sent its own key. To keep the key in one place, give it to
Privyx; it then replaces whatever key a client sends:

```bash
export PRIVYX_API_KEY=sk-...        # the real provider key
privyx proxy --upstream https://api.openai.com
```

Clients can now use any placeholder as their key. On Anthropic's paths
Privyx sends its key as `x-api-key`, the header that API expects.
[Configuration](../guide/configuration.md#provider-and-providers) has the per-provider
variables and the order in which keys are chosen.

Now anyone who can reach the proxy spends your key. Keep the proxy on
`127.0.0.1` or behind something that authenticates callers; see
[Deployment](../guide/deployment.md).

## 8. Handle errors from Privyx

An error from the provider reaches your code unchanged. When Privyx itself
cannot complete a request, it answers with a status and an `error.type` that
starts with `privyx_`:

```python
import openai

try:
    reply = client.chat.completions.create(...)
except openai.APIStatusError as error:
    if (error.type or "").startswith("privyx_"):
        ...  # for example privyx_upstream_unreachable, with error.status_code 502
    raise
```

The request was not forwarded in most of these cases, which is the point: a
request that could not be masked does not leave. [Errors](../reference/errors.md)
lists every type and status.

## Check what happened

The audit trail is in `~/.privyx/audit.log` unless `features.audit.path` names
another file:

```bash
privyx audit tail --no-follow      # the last exchanges, event by event
privyx audit stats --since 24h     # totals and masked entity types
```

Neither shows content. To see the masked text itself while you develop, use
`privyx detect --transform` on a sample of what your app sends.

## AsyncOpenAI in the same process

From the repository root, run the [async SDK example](https://github.com/ohp1x/privyx/blob/main/examples/async_openai.py).
It uses the optional `providers` extra, a synthetic contact, and a dummy key.

```bash
uv run --extra providers python examples/async_openai.py
```

Both paths use Chat Completions and the same mock upstream. The SDK receives
restored JSON before `model_validate_json` checks the email, integer, and
boolean fields. It also receives the original address in the stream when the
mock splits its placeholder across SSE events.

### Validate a structured reply with the SDK

```bash
uv run --extra providers python examples/async_openai.py --no-server --parse
```

Tested with OpenAI Python 3.73.0 and Pydantic 2.14.4, this example passes
`response_format=Contact` to `await client.chat.completions.parse(...)`.
The mock provider receives the SDK's JSON schema and echoes the email
placeholder without enforcing the schema. Privyx
restores the response before the SDK validates it, so
`reply.choices[0].message.parsed` contains the original email. An invalid
contact raises Pydantic's `ValidationError`.

The raw placeholder fails the pattern on the `email` field. A provider that
enforces this pattern cannot echo the placeholder unchanged. This example
verifies only that restoration precedes SDK validation.

This option requires an SDK exposing `chat.completions.parse`. On older
versions run the example with `--no-server` alone for explicit validation. The parse example
covers a completed Chat Completions reply. Its streaming request uses
`create(stream=True)` separately.

### Validate tool calls with Instructor

If your application uses Instructor, wrap the `AsyncOpenAI` client **after**
opening it with Privyx. Instructor's default tool-calling mode sends the
Pydantic schema as a tool definition. Privyx restores the tool's JSON
arguments before Instructor validates them; no Privyx adapter is needed.

```python
import instructor
from openai import AsyncOpenAI
from pydantic import BaseModel, Field

from privyx import Privyx


class Contact(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


async def read_contact(app: Privyx, model: str, prompt: str) -> Contact:
    async with app.sdk_client(
        AsyncOpenAI, base_url="https://privyx.invalid/v1", api_key="unused"
    ) as sdk:
        client = instructor.from_openai(sdk)
        return await client.chat.completions.create(
            model=model, response_model=Contact,
            messages=[{"role": "user", "content": prompt}],
        )
```

Use a configured OpenAI-compatible provider that supports tool calls. Install
Instructor in the application; Privyx does not import or install it. The SDK
client stays open for the surrounding `async with`. Consume any stream inside
that context.

The offline test uses Instructor 1.18.0 and OpenAI Python 3.73.0. It covers
both `create` and `create_partial` when the provider echoes the placeholder
in the tool arguments. Privyx buffers streamed tool arguments until the call
is complete, so do not expect field-by-field updates while that call is still
arriving. Other Instructor modes and provider-side schema validation are not
covered by this test.

### With a loopback server

Running the example without `--no-server` starts Uvicorn on an ephemeral loopback port. The outer
context closes the SDK client and then shuts down the server. The ASGI lifespan
owns the Privyx engine, pipeline, and upstream HTTP client.

### Without a listening socket

```bash
uv run --extra providers python examples/async_openai.py --no-server
```

Use `Privyx.sdk_client()` with an async SDK that accepts an HTTP client.
Install `privyx[providers]` for the OpenAI or Anthropic SDK, or use the SDK
dependency already installed by your application. Pass the official SDK class:
Privyx uses ordinary HTTPX for OpenAI and older Anthropic clients, and adapts
its in-process transport to HTTPX2 for Anthropic clients that require it.
`Privyx.chat_transport()` continues to yield an ordinary HTTPX transport.

For OpenAI, set `PRIVYX_OPENAI_API_KEY` in the application's environment and
select its built-in provider in `privyx.yaml`.

```yaml
provider: openai
```

```python
from openai import AsyncOpenAI
from privyx import Privyx


async def ask(prompt: str, model: str) -> str | None:
    app = Privyx("privyx.yaml")
    async with app.sdk_client(
        AsyncOpenAI, base_url="https://privyx.invalid/v1", api_key="unused"
    ) as client:
            reply = await client.chat.completions.create(
                model=model, messages=[{"role": "user", "content": prompt}]
            )
            return reply.choices[0].message.content
```

Select the built-in `openai` provider or a `generic` provider for an
OpenAI-compatible service. For a custom upstream, set `provider.base_url` to
the full HTTP(S) endpoint ending in `/chat/completions`. Set its credentials
in the provider configuration. The SDK URL and key above are local placeholders.

The transport accepts `POST /v1/chat/completions` for OpenAI-compatible
providers, `POST /v1/responses` for the OpenAI provider, and `POST /v1/messages`
for the Anthropic provider. It uses a fresh
masking session for each request, including concurrent requests. It uses
the configured engine and provider in gateway mode. Server routes, middleware,
and features such as the proxy audit log are outside this lifecycle.

- Finish in-flight requests and consume or close every stream before closing
  the SDK client. Use `async with stream` so a cancellation also closes the
  upstream response and ends the masking session.
- Close the SDK client inside the transport context. On exit, Privyx closes
  the pipeline, its SDK HTTP client, the provider, and its engine context.
- Pass `upstream_client=client` to lend Privyx an HTTPX client, as the runnable
  mock example does. Keep that client open through the transport context and
  close it yourself after its last use.

## Next steps

- [Your own names and terms](custom-terms.md): the built-in patterns do not
  know your customers' names.
- [Integrations](../integrations/index.md): LangChain, LlamaIndex, LiteLLM, the
  Vercel AI SDK, and other providers.
- [A shared gateway for a team](team-gateway.md): one proxy with Redis, TLS,
  and an audit trail.
- [Limitations](../security/limitations.md): what is not masked, such as
  file uploads and images.
