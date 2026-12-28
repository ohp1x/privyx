---
description: Record each masked exchange before and after masking, watch the diff live with privyx audit watch, and export a session for review without its original values.
---

# Session tap

The [audit trail](audit-events.md) holds counts only. To see what masking did
to a request, turn on the tap: Privyx then writes each masked exchange, before
and after masking, to one file per session.

```yaml
# privyx.yaml
proxy:
  tap: true                # off by default
  tap_dir: ~/.privyx/tap   # the default
```

!!! warning "The tap holds original values"
    Its files hold the requests as the client sent them and the replies as the
    client got them. The directory is created with mode `0700` and each file
    with `0600`. Keep the tap for debugging, and delete its files when you are
    done.

The tap works in transparent mode, the default and the mode `privyx run` uses.
With `tap: false` Privyx creates no tap directory and writes nothing.

## What a file holds

`<tap_dir>/<session id>.jsonl` gets two lines per exchange, sharing the
`time`, `ts`, `request_id`, and `session_id` of the audit events:

| `stage` | Fields |
|---|---|
| `request` | `path`, `schema`; `before` (the body the client sent) and `after` (the body sent upstream) |
| `response` | `status`, `stream`, `aborted` (streams); `upstream` (what the upstream answered) and `restored` (what the client got) |

A batch body is kept as JSON, a stream as its SSE text. A session id the
client chose that is not a plain name is hashed for the file name.

## Watching it live

```bash
privyx audit watch                 # every session
privyx audit watch SESSION_ID      # one session
```

It prints the last records, then each new one as it is written. Each place
that changed is one line, with removed text as `[-...-]` (red) and added text
as `{+...+}` (green):

```text
2026-11-09T14:02:11  request   req_8a7f9b0c1d2e  ses_01a116a0c5ca  /v1/messages
  mail [-alice@example.com-]{+<PRIVYX_EMAIL_4FF5EF825E496E1A>+} about the invoice
2026-11-09T14:02:13  response  req_8a7f9b0c1d2e  ses_01a116a0c5ca  status 200 stream
  Sent to [-<PRIVYX_EMAIL_4FF5EF825E496E1A>-]{+alice@example.com+}.
```

A streamed reply is shown as the text its events carry. `--no-follow` stops
after the last records, and `-n` sets how many come first.

Watch resumes at the beginning if a tap file is replaced or shrunk, and
prints only complete newline-terminated records. It polls file identity and
size, so reuse of the same inode or truncation followed by regrowth past the
previous offset between polls can go undetected.

## Exporting a session for review

```bash
privyx session export SESSION_ID --forensic [-o case.zip]
```

writes a zip archive, owner-only and never over an existing file, with:

| File | Holds |
|---|---|
| `events.jsonl` | The session's audit events. |
| `transcript.jsonl` | From the tap: each request as sent upstream and each reply as the upstream sent it. The `before` and `restored` sides are left out. |
| `summary.json` | Time span, event counts, entity types masked, tokens, errors, and the vault's mapping count. |

The archive is staged privately beside the destination and published only
after writing and closing it successfully. The destination filesystem must
support hard links; an unsupported filesystem fails rather than publishing
an incomplete archive. A failed write leaves a new destination available
for retry. If removing the temporary file itself fails, the error names that
file and indicates whether the complete archive was already published.

An audit event with malformed counts is kept in `events.jsonl` but does not
contribute to the counts in `summary.json`.

The archive holds no original value Privyx masked. It holds what went over
the network, so a value Privyx did not detect is in it as it was sent. Without
the tap, `transcript.jsonl` is empty.
