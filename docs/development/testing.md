---
description: "How Privyx is tested: unit, integration, and property tests, the detection corpus, the request benchmark, and end-to-end runs with real coding agents."
---

# Testing

## Layers

| Layer | Location | Purpose |
|---|---|---|
| Unit | `tests/unit/` | Detectors, engine, operators, vaults, SSE, adapters |
| Integration | `tests/integration/` | End-to-end engine + streaming flows |
| Property | `tests/property/` | Hypothesis property tests |

## Property tests

Every streaming algorithm is tested against random chunk boundaries, as
[design principle 13](../architecture/overview.md#design-principles) requires:

- `test_stream_equivalence.py`: streamed output equals batch output for any
  split.
- `test_chunk_boundaries.py`: a token split at any boundary is restored.
- `test_token_stream.py`: the codec's streaming path equals batch `restore`,
  with every single-boundary split tried.

They guard the streaming hold-back scan against a token that a chunk
boundary splits.

## Detection corpus

`tests/unit/detectors/corpus/` holds text an agent typically reads: a `.env`, a
compose file, Python and TSX code, `git log`, server logs, a README, a shell
session, Kubernetes rollout manifests, Terraform plans, and support incidents. Every value that should be masked is labeled in place as
`⟦TYPE:value⟧`, and every value is fake. `test_detection_eval.py` scans the
files with the installed defaults and scores each entity
type: a detection counts only if it masks exactly a labeled value with the
labeled type. The scores are printed at the end of the test run, and the test
fails when a type's precision or recall drops below its floor in `FLOORS`.

When a change improves a type, raise its floor to the new score. Put a new case
in the file where such text really appears, and split a key-shaped fake with
`·` (`ghp_·…`): it is dropped when the corpus is read, so secret scanners leave
the repository alone.

The corpus also covers typed Python and TypeScript assignments, raw and bytes
string literals, multiline triple-quoted secrets, quoted `.env` values, and
CLI credentials with or without `=`. Negative samples keep type declarations,
environment references, timestamps, and a following CLI flag readable.

Unit tests check exact spans for synthetic examples of every built-in `API_KEY`
family with `underscore_separates_words` enabled and disabled, and cover custom
rules for that entity.

## Name and postal address evaluation

`tests/unit/detectors/name_address_corpus.jsonl` has 32 synthetic English and
Indonesian cases with inline `PERSON` and `POSTAL_ADDRESS` labels. It covers
greetings, short and abbreviated addresses, prose, and negative controls from
prose, code, and logs. Label names without honorifics, and include all supplied
address components and their separators within the address span.

After installing the project dependencies, run the built-in regex baseline
offline.

```bash
uv run --offline --no-sync python scripts/evaluate_name_address.py
```

The optional comparison runs both detectors offline on the same cases after
you install the Presidio extra and model.

```bash
uv sync --locked --extra presidio
uv pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
uv run --offline --no-sync python scripts/evaluate_name_address.py --presidio
```

Presidio uses its English analyzer for both languages, a threshold of 0.35,
and `PERSON` and `LOCATION` recognition. Treat each `LOCATION` as a candidate
postal address. A city alone can therefore be a false positive or a partial
address. Scoring uses detector spans before policy decisions or merging.
Duplicates of the same type and offsets count once. Exact matches require
the labeled type and both character offsets. A boundary error is a false
positive that overlaps a label of the same type. A label without an exact
match also counts as a false negative. Precision or recall with a zero
denominator is `null`.

The JSON report includes counts, precision, recall, boundary errors, the
corpus SHA-256, detector options, and Python, package, and model versions.
It contains no input text or matched values. The comparison requires a
preinstalled model and stops before starting Presidio if it is missing.
The regular test suite checks the scorer without running Presidio for this
evaluation. Structured detection retains its own quality floors.

### Measure masking through the proxy

Use `--masking` to add an offline Chat Completions round trip for each case.
The mock upstream captures the outgoing user message and echoes it as a reply.
Pass entity types after `--masking` to use the strict policy for those types.
With no types listed, the default policy selects all detections.

```bash
uv run --offline --no-sync python scripts/evaluate_name_address.py --masking
uv run --offline --no-sync python scripts/evaluate_name_address.py --presidio --masking PERSON
```

Each run adds masking rows by language and entity. Before- and after-policy
scores use the same exact-span rules as the detector report. A detector miss
has no overlapping candidate of the labeled type. A policy exclusion had
an overlapping candidate before selection and has none afterward. For
Presidio, use its detector type `LOCATION` when selecting address candidates
in the policy.

Visibility counts labeled occurrences in the captured message. A value is
fully visible when all its original characters are sent literally and partly
visible when only some are sent. Exact restoration is measured per reply,
including negative controls, so each entity row repeats its language's reply
failures. Counts are accompanied by unique case IDs.

### Evaluate organization names

Run the separate organization corpus through the same mock upstream and default policy:

```bash
uv run --offline --no-sync python scripts/evaluate_name_address.py --organizations
uv run --offline --no-sync python scripts/evaluate_name_address.py --organizations --presidio
```

Each language has two registered names, two unseen names, one code control and one log control. The report groups exact ORG scores and round-trip counts by language and group, omitting input text and configured terms. The optional Presidio run uses the installed English model for both languages.

In both languages, the built-in regex left all four names fully visible. Explicit terms masked both registered names exactly and left both unseen names fully visible. Neither run produced false positives on code or logs. With the local English model, Presidio matched one unseen English name and one registered Indonesian name exactly. It also masked beyond the boundary of one registered English name and produced one false positive on the English log and two on the Indonesian log. All replies restored exactly and no name was partly visible.

These eight synthetic names support testing a language-appropriate model on a larger held-out corpus with more code and log controls before choosing a detector. Exact matches on registered terms measure list coverage only.

See the [separate holdout results](organization-holdout.md) for the larger bilingual evaluation with frozen terms.

### Reference run

With Privyx 0.4.2, Python 3.12.16, Presidio Analyzer 2.2.366, spaCy 3.8.18, and
`en_core_web_sm` 3.8.0, the built-in regex produced zero predictions in all
four groups. Each group had seven labels, so recall was zero, precision was
undefined, and boundary errors were zero. Presidio scored as follows.

| Language | Entity | TP | FP | FN | Precision | Recall | Boundary errors |
|---|---|---:|---:|---:|---:|---:|---:|
| English | Person | 6 | 3 | 1 | 66.7% | 85.7% | 0 |
| English | Postal address | 0 | 1 | 7 | 0% | 0% | 1 |
| Indonesian | Person | 2 | 23 | 5 | 8.0% | 28.6% | 1 |
| Indonesian | Postal address | 0 | 5 | 7 | 0% | 0% | 1 |

## Coding-agent payloads in CI

`tests/integration/test_coding_agent_privacy.py` sends synthetic Claude Code,
Codex, and OpenAI Chat payloads through the transparent ASGI app into a local
mock upstream. It needs neither an agent CLI nor a provider account, and runs
with the regular test suite.

For Messages, Responses, and Chat Completions, each content surface has a
distinct canary: instructions, prompt, tool and parameter descriptions, echoed
tool arguments, source and log text in tool results, and machine metadata
(including Codex's header). The upstream checks
that all ten values were masked, then echoes their tokens as text and tool
arguments. The client must receive every original value, with no tokens left.
Streaming replies split tokens and JSON arguments across SSE events and split
the encoded events across byte chunks.

Those cases send two requests with batch or streaming replies under both
ephemeral and conversation sessions. They exercise cached detection and
session reuse, check stable instructions and tool descriptions, and verify that
the audit trail holds no canary values.

The same ASGI matrix covers native Gemini (batch, SSE, and JSON arrays) and
Ollama chat (batch and NDJSON) under both session strategies. The second turn
resends the first turn's text and tool call in the conversation history. The
mock checks masking on both turns and echoes masked text into the reply and
its structured tool arguments. The tests check restoration across native
stream chunks, session reuse or cleanup, and a metadata-only audit trail
correlated by request and session.

The real-agent harness below also tests the installed CLI's behavior.

## Running

```bash
uv run pytest                     # all
uv run pytest tests/unit          # unit
uv run pytest tests/property -k stream
```

## Request performance baseline

To measure a change to request performance, compare runs of the focused
benchmark before and after it, on an otherwise idle machine:

```bash
make bench-requests BENCH_ARGS='--iterations 30 --output /tmp/privyx-before.json'
# Make one change, then repeat on the same machine and Python environment.
make bench-requests BENCH_ARGS='--iterations 30 --output /tmp/privyx-after.json'
```

It sends two deterministic synthetic Anthropic Messages workloads through
`Pipeline.handle`: a long conversation and coding-agent tool turns made
from the labeled detection corpus. `--size-kb 400` targets about 400 KiB of
content; JSON framing and escaping increase the wire size, recorded as
`body_bytes`. The mock upstream echoes masked text, and each request must
restore it exactly. This measures sequential, in-process batch requests; it
excludes a listening ASGI server, provider latency, and network costs.

The benchmark uses built-in settings with an in-memory vault, ephemeral
sessions, no anchor, and an in-memory audit writer. It ignores local config
files and `PRIVYX_*` overrides. Payload construction, cache resets, audit parsing,
and output checks are outside the request timer. Each case warms the code path
with one request, then clears the detection cache before every cold sample or
keeps the exact warmed body for every cached sample. It checks cache misses to
ensure the selected mode is actually measured; duplicate leaves within a cold
request can still hit the cache.

JSON output keeps raw request and audit `transform_ms` samples, median p50,
nearest-rank p95, per-sample cache counters, per-entity detection costs, actual
payload size and hash, settings, Python/platform information, dependency
versions, lockfile and harness hashes, and the git revision/dirty diff hash.
Compare only runs with matching workload hashes, settings, parameters, and
environments. Use repeated runs: a p95 from 15 or 30 samples is only a local
diagnostic, and CPU frequency or background work can noticeably move it.

Use `--paired-patterns` to measure `API_KEY` first, then `SECRET`. Each pair
has the same wire size and changes only a synthetic marker in each user turn
or tool result. The coding-agent pairs use synthetic source lines. Before
timing each input, the benchmark checks both target counts on the unique text
leaves. Clean inputs have zero of either target and retain the benchmark
emails. Matching inputs have one finding of the selected type per turn pair.
The workload name identifies the scenario, target and variant in the report.

```bash
for round in 1 2 3; do
  make bench-requests BENCH_ARGS="--paired-patterns --size-kb 400 --iterations 10 --output /tmp/privyx-paired-${round}.json" || break
done
```

Per-pattern timings scan the same unique leaves as the request walker,
including validation and span creation. They identify expensive patterns; their
sum is not the request latency. For call-level profiling, record a separate
cold request after the timed samples:

```bash
make bench-requests BENCH_ARGS='--output /tmp/run.json --profile-dir /tmp/privyx-profiles'
uv run python -c 'import pstats; pstats.Stats("/tmp/privyx-profiles/coding-agent.prof").strip_dirs().sort_stats("tottime").print_stats(20)'
```

Profiler overhead never enters the reported samples. Keep generated JSON reports,
profiles, and local result summaries outside the repository, for example in `/tmp`.
`make bench` retains the broader regex near-miss, many-span, streaming restore,
and vault diagnostics. Timing thresholds are not CI gates; detection corpus,
reference-equivalence, and batch/stream restore tests remain the release checks.

The cache benchmark does not measure concurrent proxy overhead, time to the first
restored chunk, or growth of the cache, the token mapping, and stream buffers
in a long session.

### Synchronous audit write cost

Run the audit comparison on an idle machine. Each condition receives the same
synthetic conversation with a warm detector cache.

```bash
uv run python scripts/benchmark_audit.py --size-kb 4 --iterations 40 --output /tmp/privyx-audit.json
```

The benchmark compares disabled writes, an in-memory stream, a real temporary
file, and a simulated slow memory stream with a 1 ms sleep per write. The file
uses the normal audit write and flush path without fsync. Batches contain one
or four requests. Latency runs from batch dispatch to each response, including
time queued behind synchronous writes. Throughput divides completed requests
by elapsed wall time across all batches. Every mock exchange checks masking and
restoration. Counts cover emitted audit events and observed write failures
during measurement. Setup, warmup and cleanup are outside the timer. The
benchmark never rereads the audit log.

## End-to-end: a real agent (`make e2e`)

`scripts/test-e2e/run.py` runs the real `claude` CLI through `privyx run` (or, with
`--transparent`, through `privyx proxy` on its defaults: ephemeral sessions)
against a local fake Anthropic API. `--agent codex` runs `codex exec` against a
fake Responses API: MCP lookup and a shell read of `notes.txt`, both from
JavaScript in Codex's `exec` tool, then an answer echoing the masked values. SSE deltas split tokens and arguments across frames.
Neither scripted run needs a provider key or account. `make e2e` runs both agents
in both modes, and Claude Code also in its auto permission mode (`--auto`). HOME,
`CLAUDE_CONFIG_DIR`, and `XDG_CONFIG_HOME` all point into a fresh temp dir, so your
own `~/.claude` and `~/.privyx` are left alone, and the anchor key is created
there; `XDG_STATE_HOME` is cleared. The config lists the canary names as
`terms`, and a `patterns` regex covers one of the two PERSON terms, so the other
is masked only when terms and patterns merge. Every other setting is a default.

The script plants canary values everywhere Claude Code gathers context: the
prompt, `CLAUDE.md`, the workspace path, the git branch and log, an MCP server's
instructions, tool description, schema, and output, and a file read through Bash.
The fake upstream plays one agent loop (thinking + a ToolSearch call that loads
the deferred MCP tool → thinking + MCP call → thinking + Bash call → an answer
that echoes every token) and records each request Privyx forwards.
The run fails if:

- a canary shows up in a forwarded request (a **leak**; the JSON path is printed);
- the MCP tool's arguments or Claude's final answer still hold a token (a missed
  **restore**);
- an assistant turn Claude Code echoes back differs from what the upstream sent.
  The provider rejects a `thinking` block whose text no longer matches its
  signature, and the fake thinking includes an email the model wrote itself;
- `system` or `tools` changes between turns (a prompt-cache miss every turn). A
  tool that ToolSearch loads is added with `defer_loading` and does not count;
  the tools sent before it must stay the same.

In auto mode Claude Code adds a `safeguards` block to every request: what its
tool-call classifier sees of the machine, such as the working directory and the
git branch, both of which hold canaries. With `--auto` the run also fails if no
request carried that block, since the run would then check nothing new.

The temp dir is kept after the run: `upstream.jsonl` shows exactly what reached
the provider. Install the latest `claude` and `codex` on PATH (`claude update`,
`codex update`) before running `make e2e`: the harness follows the request
format of their current releases. The separate `Agent CLI compatibility`
workflow installs the latest release of each and runs all six combinations,
only on manual dispatch. Dispatch inputs can pin an older version to find the
release that changed something. It reports CLI versions and retains synthetic
request, audit, and CLI logs for seven days, including failed runs. Ordinary CI continues to run the synthetic protocol tests
without installing either CLI. A nonzero CLI exit always fails the harness.

### Labeled placeholders

```bash
make e2e-labels
```

This repeats the six combinations with `token.label_format` and
`features.directive`: the agents' requests carry labeled placeholders, and the
checks require each to be restored by its id.

The Claude loop includes signed thinking containing an original email. With
the leak check on, as by default, the loop must still complete: Privyx checks
the masked request before reinstating the exact thinking remembered from the
upstream response, preserving its signature.

### A real provider (`--upstream`)

A scripted upstream cannot show what a model does with a token. `--upstream ORIGIN`
keeps the recorder in place and relays each recorded request to a real provider:

```bash
ANTHROPIC_API_KEY=... uv run python scripts/test-e2e/run.py --upstream https://api.anthropic.com
CODEX_API_KEY=... uv run python scripts/test-e2e/run.py --agent codex --upstream https://api.openai.com
```

`ORIGIN` is the provider's address without `/v1`. The credential comes from the
environment (`ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`; `CODEX_API_KEY` for
codex) and is left out of the kept files. `--model` picks the model, and
`--transparent` works as above. These runs call the provider and are billed.

The model writes the loop itself, so the prompt asks it to call the MCP tool, read
the file, and answer on one `Echo:` line. The leak, restore, and `system`/`tools`
checks stay; the echoed-turn check gives way to one that the provider accepted
every turn, and `upstream.jsonl` also holds each reply. A token the model wrote
without its `<` `>`, or as its id alone, is a missed restore; a model that skips the MCP tool or
declines to give the `Echo:` line is reported as a note, not a failure. Beyond its read-only
tools, Claude Code may use only the MCP tool and `cat notes.txt`; codex runs in
its read-only sandbox.

`--agent codex` drives `codex exec` in its read-only sandbox with `CODEX_HOME`
in the temp dir. It works with the scripted upstream by default and with a real
provider via `--upstream`. `system`/`tools` stability is not checked for it, since
some models send those definitions as input items.

Each agent is one file in `scripts/test-e2e/` that exports an `Agent`
(`common.py`): how to configure it, launch it, and point it at a proxy, plus,
optionally, a fake upstream. To add an agent, write its file and list it in
`AGENTS` in `run.py`.

## Hypothesis

Hypothesis generates thousands of cases; failures are automatically shrunk
to minimal counterexamples. See `tests/property/` for examples.
