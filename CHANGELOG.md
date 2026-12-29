# Changelog

All notable changes to Privyx are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.13] - 2026-12-29

### Added

- **CLI:** opt in to per-model usage and priced-only cost estimates across an audit log time window with `audit stats --by-model`
- **Proxy:** set `server.max_body_bytes` to reject oversized HTTP request bodies at the ASGI edge before masking or forwarding
- **Proxy:** opt in to replacing old duplicate Anthropic tool output and oversized Python tracebacks with markers while preserving tool call IDs and turn order

### Changed

- **CLI/Python API:** with no active detectors, `privyx detect --explain` now exits 1 instead of reporting no findings, and `Inspection.explain` raises `ConfigError`. Enable at least one detector to request an explanation

### Fixed

- **CLI:** restart audit watch at the beginning of a replaced tap file, even when the new file has not shrunk
- **Python API:** support the current Anthropic async SDK in `sdk_client` without a listening socket
- **CLI:** refuse mask or unmask output paths that refer to the map file, preventing accidental loss of mappings
- **Masking:** reject lone carriage-return boundaries in CLI and MCP JSON Lines files without leaving sessions or partial output
- **Masking:** preserve embedded Unicode separators and reject malformed record boundaries in the JSON Lines parser
- **CLI:** read forward CA status and export without resolving unrelated secrets; keep PEM output free of diagnostics
- **CLI:** keep the previous `--map` file usable if saving an updated mapping fails; refuse updates to hard-linked maps to prevent their mappings from diverging
- **Proxy:** restore streamed Chat Completions text and tool calls separately for each choice
- **CLI:** `audit stats` skips malformed transform counts without corrupting valid totals
- **CLI:** `detect --transform` and `--explain --transform` reuse one detector result, so the preview agrees with the reported decision
- **Proxy:** count streamed restoration replacements once, including literal operators, and omit discarded restores from totals
- **CLI:** forensic exports publish a complete archive without overwriting evidence, and failed writes leave the destination available for retry
- **CLI:** reject JSON and JSONL formats with `mask --stream` and `unmask --stream` instead of treating structured input as plain text

## [0.4.12] - 2026-12-23

### Added

- **Proxy:** set `server.max_in_flight` to cap concurrent transparent and gateway requests per worker and return HTTP 503 while all slots are occupied
- **CLI:** check multiple expected literals with `config lint --expect-file` without printing input excerpts or passing the literals as command arguments
- **Evaluation:** compare organization masking on 80 held-out English and Indonesian messages with frozen terms and separate code and log controls
- **CLI:** generate an environment-backed secret resolver with a sample config and offline test using `privyx plugin new secret`

## [0.4.11] - 2026-12-22

### Added

- **Evaluation:** measure organization detection, upstream visibility and restoration on synthetic Indonesian and English examples
- **CLI:** generate a one-way operator plugin with a sample config and offline test using `privyx plugin new operator`

### Fixed

- **CLI:** `privyx run codex` now preserves the base URL path of the active Codex provider, including custom providers, without requiring a path mapping

## [0.4.10] - 2026-12-22

### Added

- **Benchmarks:** measure audit write latency and throughput for single and concurrent requests
- **Benchmarks:** compare cold and cached requests with and without synthetic API key or secret findings
- **CLI:** check literal CI fixture values with `config lint --expect` without changing detector terms
- **CLI:** read UTF-8 fixture files with `config lint --file`, including with `--expect`

### Fixed

- **CLI:** `config lint --expect` reports partially or fully exposed occurrences even when they overlap another occurrence

## [0.4.9] - 2026-12-21

### Added

- **Python API:** opt in to a pytest fixture that checks masking and response restoration offline for Chat Completions

## [0.4.8] - 2026-12-21

### Added

- **CLI:** test configured masking on text with `config lint`, including stdin and leak metadata

## [0.4.7] - 2026-12-21

### Added

- **CLI:** generate a minimal provider plugin project with an offline conformance test
- **Python API:** open an async SDK client in process with an opt-in context manager
- **CLI:** opt in to metadata-only warnings before a `privyx run` budget limit is reached
- **Python API:** use OpenAI Responses and Anthropic Messages SDK clients in process with request masking and response restoration

## [0.4.6] - 2026-12-20

### Added

- **Examples:** opt-in pytest and CI examples check masking rules against synthetic fixtures without logging input values
- **Python API:** use async Chat Completions SDK clients in process with request masking and response restoration, including streaming
- **Detection:** opt into offline detection of person names and postal addresses with a locally installed model

### Fixed

- **CLI:** `audit stats` excludes skipped audit records from all totals and the reported period
- **CLI:** `audit tail` in follow mode waits for the final newline of a record already being written at startup
- **CLI:** `detect --explain --transform` prints the masked preview alongside the explanation when there are spans to mask
- **CLI:** `audit stats --since 0s` counts only events timestamped at or after the current time

## [0.4.5] - 2026-12-15

### Added

- **CLI:** `config routes --check URL` previews a forward proxy routing decision offline without displaying the URL
- **CLI:** `audit stats` reports protected forward requests, bypass tunnels, and blocked attempts without recording destinations
- **CLI:** `cert status` supports JSON and an expiry check for scheduling manual forward CA rotation

### Fixed

- **CLI:** `doctor` checks forward proxy configuration and certificate readiness and reports the effective Protect, Bypass and Block rules

## [0.4.4] - 2026-12-15

### Added

- **Proxy:** opt in to an authenticated loopback forward proxy that masks supported provider requests and restores replies while clients keep their original URLs and credentials

## [0.4.3] - 2026-12-14

### Added

- **CLI:** `privyx plugin new policy` creates a working policy plugin with a sample config and offline conformance test
- **Detection:** a synthetic English and Indonesian evaluation compares name and postal address detection with built-in regex and optional Presidio
- **Examples:** use `AsyncOpenAI` with Privyx in the same process to restore ordinary and streamed replies from a mock provider
- **Masking:** an offline evaluation measures name and postal address coverage before and after policy selection, upstream visibility, and exact reply restoration
- **Examples:** stream restored Chat Completions with `AsyncOpenAI` without opening a listening socket
- **CLI:** `privyx plugin new detector` creates a working detector plugin with a sample config and a runnable conformance test

### Fixed

- **CLI:** `config routes` rejects unregistered dialects in transparent mode
- **CLI:** `config routes` and `doctor` explain when a transparent path prefix takes precedence over route matching and passthrough, and `config routes --json` includes the active prefix
- **Python:** the doctor check counts components added in code even when no plugin paths or modules are configured
- **Examples:** keep the structured output example working with an email-shaped token format in the environment

## [0.4.2] - 2026-12-13

### Added

- **CLI:** `detect --json` reports categories and character offsets for scripts without printing detected values
- **CLI:** `privyx config lint --json` reports counts for CI without exposing terms, spellings, or warning text
- **CLI:** add `config routes --json` so scripts can compare effective masking routes and the action for unlisted paths without exposing the upstream URL

### Changed

- **MCP:** speed up the `audit-tail` prompt on large audit trails

### Fixed

- **CLI:** `privyx config explain` shows the source of a group supplied by a single config file in both text and JSON
- **CLI:** `privyx doctor` counts all registered plugin components, including agents, dialects, features, and secret resolvers
- **CLI:** send startup messages from plugins and their child processes to stderr when `detect`, `config lint`, or `config routes` writes a JSON report
- **Python:** restore the four-field result of `app.config.routes()`
- **MCP:** keep the last ten displayable events in file order even if the trail is truncated during an `audit-tail` read
- **Examples:** demonstrate Pydantic validation after restoration with dedicated masking settings

### Security

- **Detection:** with `decode: true`, mask URL passwords when percent encoding hides their separators while preserving the rest of the URL
- **Detection:** when a policy rejects a decoded URL credential, reconsider overlapping matches together with all other detections so the policy's limits still apply

## [0.4.1] - 2026-12-13

### Changed

- **Detection:** speed up scans of new text by skipping the built-in JWT and URL credential patterns when their required markers are absent

## [0.4.0] - 2026-12-13

### Removed

- **Config:** files must use the names introduced in 0.3. Run `privyx config migrate` with Privyx 0.3.5 before upgrading an older config
- **Masking:** use `pseudonym` with `anchor.secret` for stable tokens in place of `hash`, and `hmac` in place of the reserved `pasp` anchor
- **CLI:** use the commands introduced in 0.3 and place `--config` and `--preset` before the command

### Security

- **Provider:** an inline provider uses only its own credentials. Select a named provider to use the corresponding `PRIVYX_<TYPE>_API_KEY`

## [0.3.5] - 2026-12-10

### Security

- **Docker:** the image ships `filelock` 4.3.0 instead of 4.2.5, which the `presidio` extra pulls in and which has 30 published advisories

## [0.3.4] - 2026-12-03

### Security

- **Detection:** the rest of a secret after a symbol is masked where a line starts with its name, as in `DB_PASSWORD: hunter2,blue` and `DB_PASSWORD="hunter2"-blue`: before, `,blue` and `-blue` were sent as they are. So is a value on the line after its quoted JSON key, and one in a YAML block (`password: |`) whose lines are single words, which were not masked at all

## [0.3.3] - 2026-12-01

### Fixed

- **CLI:** `privyx run grok` points `GROK_CLI_CHAT_PROXY_BASE_URL` at the proxy, so a signed-in Grok Build session is masked. Before, only `GROK_XAI_API_BASE_URL` was set, and a session ignores that variable and sends the conversation straight to the chat proxy. With no API key, or with a session in `~/.grok/auth.json`, the upstream is that chat proxy unless its URL is already configured. An `XAI_API_KEY` and no session still uses `https://api.x.ai/v1`
- **Proxy:** decode and mask a complete `gzip`, `deflate`, or `zstd` request body up to 32 MiB. The proxy sends plain JSON and removes the compression header before checking for leaks. `zstd` needs the `zstd` extra
- **Proxy:** the leak check no longer refuses a request because a masked value is also the word of an API option, such as `auto` of `anchor.secret: auto` in tool output and `reasoning.summary: auto`. The masked value stays masked

## [0.3.2] - 2026-11-29

### Changed

- **Config:** a provider written at the top now applies to every agent profile, so `run claude` no longer ignores it; a profile keeps its own choice with `agents.<name>.provider`. A provider of another vendor's type without a `base_url` is refused for an agent of another vendor's API, and `run` names the provider in use.

### Fixed

- **Proxy:** restore pseudonyms inside JSON-formatted Claude replies, including session titles whose tokens use JSON escapes

## [0.3.1] - 2026-11-26

### Added

- **Audit:** with `features.audit.conversation_ref`, each `proxy.request` of Claude Code or Codex carries `conversation_ref`, a keyed hash of the conversation the agent names, never its ID; `privyx audit find --conversation -` lists a conversation's events from that ID on stdin
- **Detection:** the opt-in entity `WALLET_KEY` masks a wallet's private key with a valid checksum (WIF, `xprv…` and the other BIP 32 extended private keys, Nostr `nsec1…`), and a seed phrase of 12 or more BIP 39 words after `seed`, `mnemonic`, or `recovery`
- **Detection:** the opt-in entities `PASSPORT` and `CN_MOBILE`, each next to a word for it, `MAC_ADDRESS`, and `CN_RESIDENT_ID`, held to its check character and a real birth date

### Fixed

- **Detection:** a `context` word in Chinese, Japanese, or Korean script also counts inside a longer word, such as `手机` in `我的手机号码是`; before, it counted only where a space or punctuation set it apart
- **Detection:** groups of digits inside a UUID are no longer masked as `PHONE` or `CREDIT_CARD`. About one Codex session in several hundred has a thread ID of that shape, and `proxy.dlp_check` refused every request of it with 422
- **CLI:** `privyx audit stats` and `audit tail` without an audit trail say where they looked and why it may not be there, instead of `[Errno 2] No such file or directory`
- **CLI:** `privyx detect --explain` gives each reason once; two matches of one pattern over a value printed the same line twice
- **CLI:** the help of `privyx session export`, `prune`, and `show` no longer shows double backticks around names
- **Config:** the error for an invalid value names the file and line, or the environment variable, that gave it, such as `invalid setting 'server.port' (PRIVYX_PORT): …`, without the link to the validation library's docs
- **Config:** a `log.level` that names no level, such as `loud`, is refused when the config loads; before, `privyx proxy` stopped with a traceback

### Security

- **Config:** `~/.privyx`, and a directory Privyx creates for the vault, the audit trail, or the anchor key, is created writable and readable by its owner only, whatever the umask; before, with a umask of `002`, others in the group could replace the config kept there, which can load plugins, or the trust store. `privyx doctor` checks `~/.privyx/settings.yaml` too, and fails when others can write to `~/.privyx` or to a directory holding one of those files
- **Config:** an automatic anchor key that others can read, such as `~/.privyx/anchor.key` restored from a backup with mode `0644`, is made readable by its owner only when Privyx loads it; before, it was used as it was
- **Docker:** `docker-compose.yml` no longer defaults the upstream to `https://api.openai.com`, and the image ignores `DEFAULT_PRIVYX_UPSTREAM_URL`: with `PRIVYX_PROVIDER=anthropic`, or `provider: anthropic` in a mounted config, that default sent the provider's key from `.env` to the OpenAI host. Set `PRIVYX_UPSTREAM_URL` or `PRIVYX_PROVIDER` in `.env`; `PRIVYX_UPSTREAM_URL=https://api.openai.com` keeps the old upstream
- **Detection:** IBANs with correct check digits and their country's length are masked whole, as the new built-in entity `IBAN`; before, a phone number taken from the middle groups left the country code, check digits, and last digits to the provider, and an IBAN written without spaces reached it whole. `detectors.regex.disable: [IBAN]` keeps the old behavior

## [0.3.0] - 2026-11-24

### Added

- **Config:** named upstream connections under `providers`, picked with `provider: NAME` or an agent profile's `provider`; `generic`, `openai`, `anthropic`, `google`, `xai`, and `ollama` are built in. A provider also takes `forward_client_auth`, `path_mapping`, `timeout`, `connect_timeout`, and `max_connections`
- **Config:** `operator.id_length` sets how many hex characters the id of an anchored `pseudonym`, an `encrypt`, or a `hash` token keeps, and `operator.text` what `redact` writes
- **CLI:** `privyx features list` shows the optional features (`audit`, `metrics`, `tracing`, `directive`, `cache_control`, `budget`) and whether the config switches each on; `--events` adds the events each one listens to
- **Plugins:** (experimental) a plugin can add agent types, secret resolvers (`secrets`), API dialects, and features. A feature hears a request before and after it is masked, and may change it, refuse it, or answer it there; it cannot write a credential header, and one that fails refuses the request. `privyx.testing` has a conformance suite for each
- **Config:** the settings are grouped into `server` (`host`, `port`, `tls`, `workers`), `log` (`level`, `format`, `file`), `detectors` (named, each on or off; a `regex` one leaves out the built-in patterns with `builtins: false`), and `features` (such as `features.audit.path` and `features.audit.prices`); the traffic tap is `proxy.tap`
- **Config:** every setting has an environment variable, `PRIVYX_` and its path with `__` between the names, such as `PRIVYX_SERVER__PORT`. A name that is no setting is an error, and so is an older variable given with a different value
- **CLI:** `privyx config` has the subcommands `get`, `set`, `unset`, `explain`, `show`, `path`, `schema`, `validate`, `migrate`, `edit`, `trust`, `lint`, and `routes`. `set` and `unset` write `~/.privyx/settings.yaml`, or `.privyx/settings.yaml` with `--project`, which wins over the files written by hand beside it
- **CLI:** `--json` on `doctor`, `run --dry-run`, `run --list`, `session list`, `audit stats`, `features list`, `plugin list`, `config get`, and `config explain`
- **CLI:** `privyx features enable` and `disable` switch a feature from the next start, `privyx plugin list` names what each plugin adds, `privyx session token` shows what a token stands for, and `privyx detect --pattern` and `--entity` check a regex
- **Proxy:** `server.workers`, or `privyx proxy --workers N`, serves with several processes, on a vault they share (`sqlite` or `redis`); a sqlite vault in memory (`:memory:`, or an empty path), which each process would keep to itself, is refused, and the proxy warns at startup that `GET /metrics` counts only the requests of the worker that answers each scrape
- **Plugins:** (experimental) a listener hears `config.changed` when `privyx config` or `privyx features` writes a setting, with its key and file, never its value
- **Audit:** `GET /metrics` counts the audit records the trail could not write, such as on a full disk, as `privyx_audit_write_failures_total`; the request still goes on and the failure is still logged
- **Plugins:** (experimental) a listener hears `request.ended` when an exchange is over, however it went: replied, failed, refused, or abandoned

### Changed

- **Config:** `PRIVYX_PROVIDER` and `--provider` pick a named provider. `PRIVYX_PROVIDER`, and the `provider` a config file picks, no longer change the provider of a `privyx run` profile that names its own; `--provider` still does
- **CLI:** `privyx run --dry-run` prints the profile's `Type:` where it printed `Adapter:`
- **CLI:** `-c` and `--preset` are written before the command, as in `privyx -c FILE proxy`, and every command takes them
- **CLI:** `privyx --help` and `--version` answer about four times faster, since they no longer load the commands
- **CLI:** `privyx run --dry-run` names a setting by its new path, as in `Source server.host:`

### Deprecated

- **Config:** `upstream_url` (write `provider.base_url`), `provider.openai_api_key`, `anthropic_api_key`, and `google_api_key` (write `providers.<name>.api_key`), `proxy.forward_client_auth`, `path_mapping`, `timeout`, `connect_timeout`, and `max_connections` (write them under `provider`), `token.id_length` and `operator.length` (write `operator.id_length`), `operator.token` (write `operator.text`), operator type `hash` (use `pseudonym` with `anchor.secret`), and an agent profile's `adapter` (write `type`) still work with a warning, and are removed in 0.4.0. The old operator keys apply to the operator type in use, wherever a file, a profile, or a preset picks it, so token ids stay what they were in 0.2
- **Config:** a top-level `provider` of type `openai`, `anthropic`, or `google`, such as `{type: anthropic}`, still sends the key of the built-in provider of that name, such as `PRIVYX_ANTHROPIC_API_KEY`, first, as in 0.2, when its requests go to that provider's host, with a warning until 0.4.0; write `provider: anthropic`
- **Config:** `host`, `port`, `tls`, `log_level`, `logging`, `log_file`, `detector`, detector type `yaml`, `audit`, `tracing`, `proxy.directive`, and `proxy.cache_control` keep working with a warning until 0.4.0. `privyx config migrate` prints a file with the new keys, or as it is when it has none to rename, and `--write` rewrites it, keeping a backup; it leaves an old operator key as written, and names it, when moving it would change what a profile or preset uses
- **CLI:** `privyx pipe` (now `mask --stream` and `unmask --stream`), `install-hook` (`hook install`), `trust` and `lint` (`config trust`, `config lint`), `inspect` (`config routes`, `detect --pattern`, `session show`, `session token`), `config --show`, `--sources`, `--path`, and `--schema`, and `-c` or `--preset` after the command keep working with a warning until 0.4.0

### Removed

- **Python API:** (experimental) the old import paths are gone, such as `privyx.plugins`, `privyx.core.engine`, `privyx.config.loader`, `privyx.privacy`, and `privyx.vault`, and `Privyx.run()` is now `Privyx.serve()`; the upgrade guide lists each old name and its replacement
- **Plugins:** (experimental) classes in a `plugins.paths` file are no longer found by themselves: the file defines `setup(app)` and adds each one with `app.add(cls)`. `on_startup()` and `on_shutdown()` are gone, in a plugin file and on `Privyx`; use `app.on(AppStarting)` and `app.on(AppStopping)`
- **Plugins:** (experimental) the `Base*` classes, `Config`, and `from_config` are gone: a component extends the base class of its kind, such as `privyx.detectors.Detector`, declares `Options`, opens with `open(services)`, and sets its own `name`

### Fixed

- **CLI:** `privyx config routes` and `privyx doctor` show the routes the proxy serves, including the ones a plugin's dialect adds and a gateway's Gemini routes when its provider extends `google`
- **Detection:** a URL password with a symbol in it, such as `p!ss` in `https://alice:p!ss@db.example.com`, is masked as the password alone; before, the host after it was masked with it, as an email address
- **Detection:** the built-in `SECRET` pattern took quadratic time on a long run of assignments to secret-looking names that ends in a call, such as `token=token=…()`, so 100 KB of it in a request froze the proxy, and every other request and stream, for ~9 s; it now scans the same input in ~80 ms and finds the same secrets. A custom `SECRET` pattern with `name` and `value` groups now also leaves an unquoted value followed by `(` unmasked, as the built-in one does
- **Vault:** processes that share a vault and an `anchor.secret` lock a session to save it, as they already did without the secret, so two requests of one session saved at the same moment keep both their values; before, one save could drop the values the other added, and their tokens were no longer restored. Requests of one session in different processes now wait for each other, up to 10 s
- **Proxy:** a reply is restored with the mapping its request was masked with, without reading the session vault again: a session deleted or expired while the upstream answers no longer leaves tokens in the reply, and a vault that fails then no longer turns a reply the upstream already served into a 503. Deleting a session, or its TTL running out, applies to the requests sent after it
- **Proxy:** a reply's upstream response is closed however the reply ends; before, a client that went away before a streamed reply started, a write to the client that failed, or a request cancelled while its batch reply was read left the upstream connection open, and the request's ephemeral session without its `session.deleted` record
- **Proxy:** a batch reply whose body fails after its headers, such as on a read timeout, is answered `504`, or `502` for another failure, as an upstream that sends no response is, with a `proxy.error` event of phase `upstream`; before, the client got a `500` and the audit trail no error
- **Vault:** a `vault.dsn` the sqlite vault does not read, such as `sqlite://:memory:` or `file::memory:`, is refused with the forms it takes; before, it became a file of that name in the working directory
- **Config:** a profile on a named provider sends its requests and the client's token to that provider's `base_url` when a common `provider.base_url` is set beside it; before, they went to the common URL. A URL from a later layer, such as `--upstream` or `PRIVYX_UPSTREAM_URL`, still moves it, and now also moves a profile's `upstream` when the profile names no provider of its own
- **Config:** `forward_client_auth`, `timeout`, and the other connection settings written in a profile's `privyx.provider` or its named provider win over the common ones; before, a common `forward_client_auth: false` made such a profile send no credential. `privyx run` now warns when a launch would send none, and names the setting to write
- **Budget:** a stream that breaks counts the tokens it reported, so an agent whose streams keep failing no longer escapes `max_tokens`, and a launch may stop earlier for it. A broken stream that reported none does not stop the launch
- **CLI:** `privyx session prune` keeps a session used after it was listed, or held by a request at that moment, and reports only the sessions it deleted
- **Proxy:** SSE comments such as keep-alives, the `id` and `retry` of events, an empty `id`, and a block holding only those reach the client on masking routes, also when the text of their event is held back, and a stream on an unmasked route with nothing to restore is relayed byte for byte
- **Docker:** the image's healthcheck passes when the container serves TLS itself, whether `server.tls`, its environment variables, or `--ssl-certfile` set it, and reads the port from `PRIVYX_SERVER__PORT` as well as `PRIVYX_PORT`; before, it called plain HTTP and the container stayed `unhealthy`
- **Proxy:** a reply labelled `text/event-stream` whose body is one JSON document, as some gateways answer a request that asks for no stream, reaches the client restored; before, it arrived empty

### Security

- **Proxy:** a key or header Privyx sends upstream goes only to the `base_url` of the provider it is written for, or to its type's default host; a profile's `upstream`, `--upstream`, a followed agent endpoint, or a later config file that would send it elsewhere stops Privyx at startup, with a hint. `PRIVYX_API_KEY` belongs to the provider picked above the profiles, and `PRIVYX_OPENAI_API_KEY`, `PRIVYX_ANTHROPIC_API_KEY`, and `PRIVYX_GOOGLE_API_KEY` to the built-in provider of that name. Before, a profile's `upstream`, such as a router, received the key of the provider type in effect
- **Detection:** a card number written in groups right after another number, such as `4111-1111-1111-1111` in `row 7 4111-1111-1111-1111` or a card number after a phone number, is masked; before, all of it or its last groups reached the provider unmasked
- **Detection:** a secret assigned inside a value Privyx leaves as it is, such as `client_secret=…` in `TOKEN_URL=https://auth.example.com/cb?client_secret=…`, is masked; before, the whole value reached the provider unmasked
- **Detection:** a phone number written in groups right after another number, such as `0812 3456 7890` in `ref 2026 0812 3456 7890`, is masked whole, together with the numbers before it; before, its last group reached the provider unmasked
- **Proxy:** a cookie an upstream sets is no longer kept and sent on the requests of other clients, which let a provider link them, and each `Set-Cookie` reaches the client as a header of its own instead of one folded line
- **Proxy:** `forward_client_auth: false` also drops the client's `Cookie`; an upstream that authenticates with a cookie needs `forward_client_auth: true`
- **Audit:** the `proxy.request` record and the `http.route` span attribute hold the route the path matched, such as `/*/models/*:generateContent`, instead of the path, so a value in a dynamic segment is no longer recorded; the model stays in `proxy.response`
- **Proxy:** the `client` and `conversation` session strategies tell callers apart by a key in the query string, such as Gemini's `key`, as they do by one in a header; before, callers with different keys there and the same first user message shared a `conversation` session, so each could have the other's tokens restored

## [0.2.4] - 2026-11-25

### Security

- **Proxy:** a cookie an upstream sets is no longer kept and sent on the requests of other clients, which let a provider link them, and each `Set-Cookie` reaches the client as a header of its own instead of one folded line
- **Proxy:** `forward_client_auth: false` also drops the client's `Cookie`; an upstream that authenticates with a cookie needs `forward_client_auth: true`
- **Audit:** the `proxy.request` record and the `http.route` span attribute hold the route the path matched, such as `/*/models/*:generateContent`, instead of the path, so a value in a dynamic segment is no longer recorded; the model stays in `proxy.response`
- **Proxy:** the `client` and `conversation` session strategies tell callers apart by a key in the query string, such as Gemini's `key`, as they do by one in a header; before, callers with different keys there and the same first user message shared a `conversation` session, so each could have the other's tokens restored

## [0.2.3] - 2026-11-20

### Added

- **Config:** the published JSON schema checks a profile's `privyx` settings and each preset as it checks a config file, so an editor completes their keys and flags a misspelled one; before, any key fitted there

### Security

- **CLI:** `privyx run grok` sends xAI Grok Build's own key instead of one of Privyx's own (`PRIVYX_API_KEY`, `PRIVYX_OPENAI_API_KEY`, or the key of the provider type in effect), and `privyx run ollama` sends the Ollama server no such key, also when `PRIVYX_PROVIDER` names a provider type; a key set in the profile's own `privyx` settings is still sent
- **CLI:** a profile that extends a built-in one with a `command` of its own, such as a wrapper script, follows the endpoint the tool reads from its environment, as the built-in profile does; before, its masked requests and the tool's own credentials went to the provider's default host. The new profile field `endpoint_env` names those variables for any other profile

## [0.2.2] - 2026-11-19

### Security

- **CLI:** `privyx run pi` keeps pi's models on Privyx after `/new`, `/resume`, `/fork`, or `/reload`; before, pi showed "Failed to load extension" and sent the rest of the run straight to the provider, unmasked, unless a profile named a pi provider

## [0.2.1] - 2026-11-18

### Added

- **CLI:** `privyx run pi` sends a model of any pi provider through Privyx to that provider, with pi's own key, and a model picked with `/model` too, without a profile. A model whose requests cannot be masked, such as one on Amazon Bedrock, is refused. A profile that names a pi provider in `PRIVYX_PI_PROVIDER`, an upstream, `proxy.mode: gateway`, or an API key or `provider.headers` of Privyx's own keeps sending to one upstream

### Changed

- **CLI:** `privyx run` warns, after the tool exits, only when a request was passed through unmasked with a body, or was blocked or failed. A run with no request, or only requests without a body, such as `--help`, a tool closed before its first prompt, or a model pi refused, is recorded as `run.unproxied` in the audit trail without a line after the shell's prompt
- **Proxy:** `proxy.dlp_check` takes less time on a large request where a masked value also stands inside a longer word, about 10 ms less on a 500 KB coding-agent request with warm caches; what it finds is unchanged

### Fixed

- **CLI:** `privyx run pi` prints why it refused the model pi starts with after pi has closed its screen, and pi exits with status 1; before, the reason vanished with the screen and pi exited with 0
- **CLI:** pi's subcommands, such as `pi list` or `pi install`, work through `privyx run pi` instead of reaching pi as a prompt
- **CLI:** a profile's `budget` counts the Gemini requests that pi sends, whose path has no API version
- **Proxy:** with `proxy.dlp_check`, a value masked by what stands next to it, such as `x` in `DB_PASSWORD=x`, is masked too where it appears again in masked text, as in another line of `env` output or a turn where the model repeats it; before, the request was refused with `422`, and every later request of the conversation with it. A copy where Privyx does not mask is still refused

### Security

- **Proxy:** with `proxy.dlp_check`, a copy of a credential glued to other text, such as `hunter2-x9` in `mysql -phunter2-x9` after `DB_PASSWORD=hunter2-x9`, is masked, or refused where Privyx does not mask; before, it was sent as is. This holds for a credential of 8 or more characters with a digit or symbol in it, so `postgresql` after `PGPASSWORD=postgres` is left as it is
- **Proxy:** a Gemini request whose path has no API version, as pi sends it to a base URL that ends in one, is masked as a Gemini request; before, it matched no route and was passed through unmasked
- **CLI:** `privyx run pi` with `PRIVYX_PI_PROVIDER` refuses a model of that provider whose API Privyx cannot mask, such as Azure OpenAI; before, its requests were passed through unmasked, or, with Azure's endpoint variables set, went to Azure without reaching Privyx
- **CLI:** `privyx run pi` refuses a model whose login names a base URL of its own, as GitHub Copilot's does; before, with `PRIVYX_PI_PROVIDER` naming that provider, pi sent its requests there unmasked

## [0.2.0] - 2026-11-18

### Added

- **Masking:** `PRIVYX_ANCHOR_KEY_PATH` sets where `anchor.secret: auto` keeps the per-user key, `~/.privyx/anchor.key` by default; it takes an absolute path, `~` included
- **Plugins:** an operator that writes the same text for every value can declare it as `fixed_text`, so the leak check does not refuse a request whose masked value is part of that text

### Changed

- **Detection:** `_` separates words by default (`detector.underscore_separates_words: true`), so terms and built-ins are found inside names such as `ACME_API_KEY` or `host_10.0.0.1`; set it to `false` to keep the 0.1 behavior
- **Detection:** terms of several words match their other spellings by default (`detector.term_variants: true`), such as `acme-corp` for `Acme Corp`; set it to `false` to keep the 0.1 behavior
- **Detection:** `terms` and `patterns` for the same entity are matched together by default (`detector.merge_terms: true`) instead of the regex replacing the terms; set it to `false` to keep the 0.1 behavior
- **Detection:** the `regex` detector finds crypto wallets and national IDs by default (`CRYPTO_WALLET`, `ID_NIK`, `ID_NPWP`, `SG_NRIC_FIN`, `MY_NRIC`, `ES_NIF`, `ES_NIE`, `UK_NHS`, `IN_AADHAAR`), each validated by a checksum or structure check; list them under `detector.disable` to keep the 0.1 behavior. `enable` still accepts them
- **Proxy:** the leak check is on by default (`proxy.dlp_check: true`): a masked request that still holds a value it masked elsewhere, such as in a URL or a header, is refused with `422` instead of forwarded; set it to `false` to keep the 0.1 behavior
- **Masking:** every command anchors `pseudonym` tokens by default (`anchor.secret: auto`) with the per-user key in `~/.privyx/anchor.key`, as `privyx run` already did, so the same value gets the same token in every session, such as `<PRIVYX_EMAIL_4FF5EF825E496E1A>` instead of `<PRIVYX_EMAIL_1>`; set `anchor.secret: ""` to keep the 0.1 counters
- **Plugins:** an anchor plugin without a `Config` gets the per-user anchor key as its `secret` unless the config sets one
- **Docker:** the image keeps the per-user anchor key in `/data/anchor.key`, so tokens stay the same across container restarts while the volume is kept
- **Config:** a key given twice in one mapping of a config file is an error instead of a warning; keep one of them
- **Masking:** `operator.length` of the `hash` operator outside 6 to 64 is a configuration error instead of a warning
- **Config:** a setting that its section's `type` does not use, written beside that `type` or with no `type` chosen (such as `vault.redis_url` without `type: redis`), is an error instead of a warning; `terms`, `patterns`, or `enable` from another file that no detector uses still only warn

### Fixed

- **Docker:** Compose passes `PRIVYX_ANCHOR_SECRET` only when it is set, so an `anchor.secret` in a mounted config is no longer replaced by an empty value
- **Proxy:** the leak check no longer refuses a request when a masked term is part of a tool name the request declares, such as `acme` in `mcp__acme__search`, or in a label of a tool definition it sends unchanged, such as a parameter name or title
- **Proxy:** the leak check no longer refuses a request when a masked value is part of its own placeholder or redaction token, such as a term `PERSON` in `<PRIVYX_PERSON_1>` with `_` separating words

## [0.1.41] - 2026-11-25

### Security

- **Proxy:** a cookie an upstream sets is no longer kept and sent on the requests of other clients, which let a provider link them, and each `Set-Cookie` reaches the client as a header of its own instead of one folded line
- **Proxy:** `forward_client_auth: false` also drops the client's `Cookie`; an upstream that authenticates with a cookie needs `forward_client_auth: true`
- **Audit:** the `proxy.request` record and the `http.route` span attribute hold the route the path matched, such as `/*/models/*:generateContent`, instead of the path, so a value in a dynamic segment is no longer recorded; the model stays in `proxy.response`
- **Proxy:** the `client` and `conversation` session strategies tell callers apart by a key in the query string, such as Gemini's `key`, as they do by one in a header; before, callers with different keys there and the same first user message shared a `conversation` session, so each could have the other's tokens restored

## [0.1.40] - 2026-11-20

### Security

- **CLI:** `privyx run grok` sends xAI Grok Build's own key instead of one of Privyx's own (`PRIVYX_API_KEY`, `PRIVYX_OPENAI_API_KEY`, or the key of the provider type in effect), and `privyx run ollama` sends the Ollama server no such key, also when `PRIVYX_PROVIDER` names a provider type; a key set in the profile's own `privyx` settings is still sent
- **CLI:** a profile that extends a built-in one with a `command` of its own, such as a wrapper script, follows the endpoint the tool reads from its environment, as the built-in profile does; before, its masked requests and the tool's own credentials went to the provider's default host. The new profile field `endpoint_env` names those variables for any other profile

## [0.1.39] - 2026-11-17

### Fixed

- **Config:** the Docker image and compose file no longer warn at every start that `vault.dsn` is unused and will be refused: a setting from an environment variable that the chosen type does not use is ignored without a warning

## [0.1.38] - 2026-11-17

### Added

- **Plugins:** `privyx.plugins` exports everything a component needs, from the base classes to `Detection`, `Session`, and `restore`, so a plugin no longer imports from internal modules that may move
- **Plugins:** A plugin can declare its options as a `Config`, checked at startup with a "did you mean" for a misspelled key; a config layer that switches a section to another `type` no longer carries over the plugin options set below it, and with a config that loads plugins, `privyx config --schema` checks their types and options
- **Python API:** `Privyx` (experimental) assembles Privyx in Python: add components, routes, and startup or shutdown hooks in code, then serve the proxy with `px.run()` or take the engine with `px.engine()`. A route that would take a masking route stops startup
- **Plugins:** `plugins.modules` (or `PRIVYX_PLUGIN_MODULES`) loads plugins from installed packages; each module's `setup(px)` adds components, routes, and hooks. Installed packages are never loaded unless named
- **Config:** A setting that its section's `type` does not use, such as `terms` under `detector.type: presidio` or `vault.redis_url` without `type: redis`, warns at startup and in `privyx lint` with the key, type, and file; when written beside the `type`, it is planned to be refused from 0.2.0
- **Detection:** `terms`, `patterns`, or `enable` from one config file that no detector uses, because a file above switches the detector type or sets a detector list, warn that those entities are not masked
- **Config:** The JSON schema, published and from `privyx config --schema`, checks each built-in `type` with its own settings, so an editor offers only the Presidio settings under `detector.type: presidio`
- **Masking:** `token.label_format` (opt-in) writes `pseudonym` tokens with a fake value the model can read, such as `<PRIVYX_PERSON_1:Alice Johnson>`. The placeholder is restored by its id, so a reply that only holds the fake name is left as written; `proxy.directive` explains the labels to the model. Needs `privyx[faker]`

## [0.1.37] - 2026-11-15

### Added

- **CLI:** `privyx lint` lists the spellings of configured terms and built-in values that slip past masking, such as `DB_JOHN` or `john%20smith`, with the detector options that mask them; it exits 1 when one is not fully masked
- **Config:** `token.id_length` sets the id length of anchored `pseudonym` and `encrypt` tokens, from 6 to 64 hex characters; the default stays 16, so existing tokens are unchanged

### Fixed

- **Masking:** Two values whose `hash`, `encrypt`, or anchored `pseudonym` ids collide in a session get distinct tokens, the later one with a longer id, instead of one token restoring as the other value
- **Config:** `operator.length` below 1 is rejected as a configuration error instead of failing on the first masked value; values from 1 to 5 or above 64 warn and will be rejected from 0.2.0
- **CLI:** When a tool's requests to Privyx carried no body, such as a model list or a connection check, the `run` warning says that no model request went through Privyx instead of counting them as passed through unmasked

## [0.1.36] - 2026-11-15

### Added

- **Detection:** `detector.merge_terms: true` matches both word lists and custom regexes for the same entity instead of letting the regex replace the word list; the default remains unchanged
- **Detection:** `detector.disable` also accepts inactive opt-in entities, so a config can opt out before an upgrade enables them by default; listing an entity in both `enable` and `disable` is rejected
- **CLI:** `run --harvest` also masks the local OS username as a person for that run, except short or generic account names; `scan` does not collect it
- **Config:** Presets name sets of Privyx settings under `presets` that an agent profile applies with its `presets` list, or any command with `--preset NAME`, so a combination such as strict routing with debug logging needs no profile or config file of its own. `run --dry-run` shows the presets applied and the settings they decide
- **Proxy:** `proxy.path_mapping.mode: prefix` lets the transparent proxy reach a router or provider whose API sits under a path, such as `https://router.example.com/api/v1`, with masking. The upstream's path is kept and the request path is appended after `strip_prefix` (the agent's `base_path` for `privyx run`); requests outside it are refused

### Fixed

- **Proxy:** DLP no longer rejects echoed Claude thinking whose signature Privyx remembers, preserving the signed text while still blocking leaks elsewhere in the request
- **Config:** An explicitly empty `PRIVYX_ANCHOR_SECRET` disables HMAC anchoring, overriding automatic anchoring in `run` and secrets set in configuration files
- **CLI:** Agent launches follow supported native endpoints when no upstream is explicit, keeping requests and agent credentials on their intended destination through masking. Claude settings that would override proxy routing are rejected before launch
- **Config:** A variable or secret reference in an agent profile's `env`, `args`, or `privyx` settings is resolved only when that profile runs, so an unset variable or a password manager prompt no longer affects every other command, and `config --path` no longer reads variables
- **Config:** The shipped `configs/default.yaml` is now a template that lists every setting with its default value and changes nothing when loaded, and `configs/strict.yaml` no longer sets the provider, upstream, or anchor, so `privyx run` with either reaches the agent's own provider. `strict.yaml` uses the default policy, so your own `terms` and `--harvest` values are masked on top of it, and also enables encoded and look-alike detection. A new `configs/examples/agents.yaml` shows agent profiles
- **CLI:** `privyx run` now warns when no request was forwarded on a masking route, not only when no request arrived at all, so a tool that only lists models through Privyx is no longer taken as masked. The warning and the `run.unproxied` audit event count the requests passed through unmasked, blocked, and failed

### Security

- **Logging:** On POSIX, existing debug log files with permissions beyond `0600` or owned by another user are rejected before writing, preventing original values from being appended to a shared file
- **CLI:** Codex custom providers selected through profile environment references now route through masking instead of calling the upstream directly

## [0.1.35] - 2026-11-13

### Added

- **Masking:** `anchor.secret: auto` lets all commands reuse the same per-user secret as `privyx run`, keeping tokens stable across invocations. Automatic key storage failures now stop the command instead of silently using a temporary secret
- **CLI:** `privyx config --sources` shows each setting's effective value and whether it came from defaults, a configuration file, or the environment, with sensitive values masked
- **CLI:** `privyx -c FILE <command>` selects configuration before any subcommand, including nested commands and hooks; existing subcommand options take precedence

### Fixed

- **CLI:** `privyx doctor` honors the configured detector, policy, and redaction tokens when testing masking, and reports skipped checks when no diagnostic sample applies
- **CLI:** `privyx doctor` removes its test sessions from the vault on success and failure without changing existing sessions
- **CLI:** `privyx doctor` loads configuration once for all checks, avoiding repeated password-manager requests; each invocation reads configuration afresh
- **CLI:** `privyx config --path` lists configuration files without opening a password manager or requiring valid setting values

### Security

- **CLI:** `privyx doctor` masks user credentials, query strings, and fragments when displaying the upstream URL

## [0.1.34] - 2026-11-12

### Added

- **Detection:** `detector.disable` turns off built-in entities of the `regex` detector, such as `CREDIT_CARD`; until now a built-in could only be replaced by a pattern of your own

### Fixed

- **Proxy:** with the default fresh session per request, a tool that Claude Code loads through tool search no longer renumbers the system prompt and history on that turn, which made the turn miss the prompt cache
- **Detection:** a Unix time in milliseconds or microseconds, such as the turn start Codex sends in its metadata, is no longer masked as `CREDIT_CARD` when it happens to pass the Luhn check; in that metadata the token also broke the JSON

## [0.1.33] - 2026-11-12

### Added

- **Detection:** `detector.underscore_separates_words: true` makes `_` separate words, so `terms` and the built-in patterns also match inside `ACME_API_KEY`, `DB_JOHN`, and `host_10.0.0.1`, and the DLP check follows it
- **Detection:** a `patterns` regex that replaces the `terms` of the same entity is reported with a warning when the config is loaded
- **Detection:** `detector.normalize: true` also finds values written in fullwidth or other look-alike compatibility characters, or with a zero-width character inside, and masks them as written

### Changed

- **CLI:** `privyx mcp wrap` checks a JSON number, and a string longer than 256 characters, alone instead of with its key, so `{"token_limit": 4000}` stays a number and `{"password": 123456}` is no longer masked; card numbers and other values found alone are masked as before

### Fixed

- **Detection:** a value assigned to a name that counts or limits a secret, such as `token_count`, `pass_rate`, or `TOKEN_LIMIT`, is no longer masked as `SECRET`
- **Detection:** a value the LLM detector reports inside a longer word, such as `JOHN` in `JOHN_SMITH`, is masked where the model points instead of dropped

### Security

- **Proxy:** a short tool-argument string that only its key marks as sensitive, such as `{"password": "hunter2"}`, is masked instead of sent as is, and numbers in tool arguments are checked too, on their own
- **CLI:** `privyx mask -f json` and `-f jsonl`, and the `privyx mcp serve` sanitize tool, check each short string together with its key, and check numbers, as the proxy does

## [0.1.32] - 2026-11-11

### Added

- **Proxy:** a `*` in a `proxy.routes` path matches any characters except `/`, such as the model name in a Gemini path
- **Providers:** `provider.type: google` sends the key as `x-goog-api-key` and, in gateway mode, posts each Gemini request to the model and method the client called
- **Audit:** Gemini's and Ollama's token usage and model are recorded like other providers'
- **Proxy:** `proxy.directive` adds its instruction to Gemini requests too, last in `systemInstruction`
- **CLI:** `privyx run gemini` launches Gemini CLI through Privyx with an API key; its Google sign-in and Vertex endpoints are refused rather than reached unmasked
- **CLI:** `privyx run ollama:<model>` runs `ollama run <model>` through Privyx, after checking that the local server, or the one `OLLAMA_HOST` names, answers
- **CLI:** the `privyx run` budget counts Gemini and Ollama turns and their tokens

### Security

- **Proxy:** Gemini's native API is masked instead of forwarded as sent: `generateContent`, `streamGenerateContent`, `countTokens`, `embedContent`, and `batchEmbedContents` of every API version and tuned model, and the creation of cached contents, with function calls and streamed replies restored
- **Proxy:** with `proxy.forward_client_auth: false`, or a key Privyx holds, the client's `key` query parameter is dropped like its credential headers, so the client's own key no longer reaches the upstream
- **Proxy:** Ollama's native `/api/chat`, `/api/generate`, `/api/embed`, and `/api/embeddings` are masked instead of forwarded as sent in transparent mode, with tool calls and streamed replies restored

## [0.1.31] - 2026-11-11

### Added

- **CLI:** `privyx mcp serve` runs a local MCP server with tools to scan text, mask files, and check diffs for secrets
- **CLI:** `privyx mcp serve` offers `status` and `audit-tail` prompts, which MCP clients such as Claude Code list as commands, showing vault sessions and audit events without the masked values
- **CLI:** `privyx pipe` masks or restores standard input line by line, writing each line as soon as it is read
- **CLI:** `privyx mcp wrap -- <command>` runs a stdio MCP server, masking what it sends to the client and restoring tokens in what the client sends it

### Fixed

- **Vault:** concurrent SQLite session batches preserve each writer's token mappings
- **Vault:** processes that open a new SQLite vault at the same time no longer fail with "database is locked"
- **Docker:** the image build retries the spaCy model download instead of failing on a temporary GitHub error
- **Hook:** the pre-commit hook checks the text after a lone carriage return in an added line, which it used to let through unchecked

## [0.1.30] - 2026-11-09

### Added

- **Audit:** `proxy.response` events record the token usage the upstream reported, and `privyx audit stats` shows tokens and the prompt cache hit rate
- **CLI:** `privyx session show` shows a session's tokens, prompt cache hit rate, and estimated cost
- **Proxy:** `proxy.cache_control` (off by default) marks a large Anthropic `tools` and `system` prefix for prompt caching when the request marks nothing itself
- **Audit:** `audit.tap` (off by default) records each masked exchange before and after masking, one owner-only file per session
- **CLI:** `privyx audit watch` shows live what masking changed in each exchange, from the tap
- **CLI:** `privyx session export --forensic` writes a session's audit events and masked transcript to a zip archive, without original values
- **Observability:** an OpenTelemetry span per proxied request with the `otel` extra and `tracing.enabled`, with no payload text in any attribute

### Fixed

- **Detectors:** a spaCy model the `presidio` detector cannot download stops startup with a clear error instead of exiting the process
- **Proxy:** a streamed event whose CRLF line ending arrives split across two chunks is no longer cut into two events

## [0.1.29] - 2026-11-09

### Added

- **Proxy:** `proxy.directive` (off by default) tells the model to keep placeholders exactly as written
- **CLI:** an agent profile's `privyx` section sets Privyx options, such as the detector or operator, for that profile only
- **CLI:** an agent profile's `budget` (`max_turns`, `max_tokens`) stops a `privyx run` launch at its limit with a clear error and a `run.budget_exceeded` audit event
- **CLI:** `privyx run --provider openai|anthropic` launches a command without a profile, setting the base-URL variables most tools read
- **CLI:** built-in `opencode` and `grok` profiles for `privyx run`
- **Docs:** setup pages for Cline, Roo Code, Continue, and Cursor

### Changed

- **Config:** a key given twice in one mapping of a config file gets a warning instead of the last one silently winning
- **Config:** a credential written in an agent profile's `env` in a file other users can read gets a warning

### Fixed

- **Proxy:** a placeholder the model wrote with one bracket missing or in another case is restored, when the session issued it

## [0.1.28] - 2026-11-09

### Added

- **CLI:** `privyx scan` finds the git authors, remote owners and names, package names, and `.env` keys of a workspace and adds the ones you keep to `privyx.d/terms.yaml`; `.env` values are never written
- **CLI:** `privyx run --harvest` (or `harvest: true`) also masks the working directory's git authors, remotes, and `.env` values for that run, kept in memory only
- **CLI:** `privyx install-hook` adds git hooks that refuse a commit whose staged changes or message hold a credential or a Privyx placeholder

## [0.1.27] - 2026-11-09

### Added

- **Masking:** `operator.type: partial` hides most of a value and keeps a little context, such as `a****@example.com` or `**** **** **** 1234`, and restores it in replies
- **Masking:** `operator.type: fpe` replaces values with ones that pass format checks from reserved ranges, such as an `example.invalid` address, a `10.x` IP, a UUID, or a Luhn-valid test card number, without the `faker` extra
- **Masking:** `token.compact: true` issues short tokens such as `<E~1>` to save context window; tokens in the configured format are still restored
- **Proxy:** `proxy.dlp_check: true` refuses with `422` a request that still holds, anywhere outside the masked text, a value it masked

## [0.1.26] - 2026-11-08

### Added

- **Detection:** `detector.context` makes an entity count only when one of its words is within five words of the match
- **Detection:** `detector.enable: [CRYPTO_WALLET]` masks Bitcoin, EVM, and Solana wallet addresses; Bitcoin addresses need a valid checksum and Solana ones a word such as `wallet` nearby
- **Detection:** `detector.enable` turns on national IDs that are masked when their checksum or structure checks out: Indonesian NIK and NPWP, Singapore NRIC/FIN, Malaysian MyKad, Spanish DNI and NIE, UK NHS, and Indian Aadhaar numbers
- **Detection:** `detector.term_variants: true` makes a `terms` entry of several words match its other spellings, so `Acme Corp` masks `acme-corp`, `acme_corp`, `ACME_CORP`, and `acme.corp`
- **Detection:** `detector.enable: [HIGH_ENTROPY]` masks random-looking strings such as keys without a known prefix, with `entropy_threshold` to tune it
- **Detection:** `detector.enable: [ASSIGNED_SECRET]` masks a random-looking value assigned to any name in `.env`, YAML, JSON, or code
- **Detection:** `detector.enable: [MRN, ICD10]` masks medical record numbers and ICD-10 diagnosis codes
- **Detection:** `detector.decode: true` also finds values split into string literals or encoded as Base64, hex, or URL escapes, and masks the whole expression

## [0.1.25] - 2026-11-08

### Added

- **Config:** values in a config file can read environment variables with `${NAME}` and `${NAME:-default}`; an unset variable without a default fails at startup
- **Config:** a config file can pull in other files with `include`, globs allowed; its own settings win over the files it includes, and trusting it covers them
- **Config:** a published JSON Schema of the config file, also printed by `privyx config --schema`, gives editors completion and typo checks
- **Config:** a credential setting can name a 1Password item (`op://`) or a keychain entry (`keychain://`, with `privyx[keychain]`) instead of holding the secret
- **Detection:** a custom pattern that can backtrack catastrophically, such as `(\d+)+`, logs a warning at startup
- **CLI:** `privyx inspect routes`, `inspect regex`, and `inspect token` show which paths are masked, whether a pattern is safe and fast, and which session a token belongs to
- **CLI:** `privyx detect --explain` shows which detector and rule found each span and whether the policy masks it

### Fixed

- **Proxy:** `/docs`, `/redoc`, and `/openapi.json` are no longer served by Privyx; the transparent proxy forwards them to the upstream like any other path

## [0.1.24] - 2026-11-08

### Changed

- **Streaming:** restoring a stream skips text that cannot begin a token, cutting the per-chunk overhead by more than half
- **Vault:** SQLite reads through memory-mapped I/O with a larger page cache

### Fixed

- **Vault:** instances sharing a Redis vault without an anchor lock a session while masking it, so they no longer give two values the same token

### Security

- **Proxy:** `/v1/embeddings` and the legacy `/v1/completions` (including `suffix`) are masked instead of forwarded as sent; the `strict` preset now forwards them masked instead of refusing them
- **Proxy:** an embeddings or completions request that sends token ids instead of text is refused with a `400`, since its content cannot be scanned

## [0.1.23] - 2026-11-08

### Added

- **CLI:** run interactive coding agents directly via POSIX exec while supervising the background proxy
- **Audit:** `run.unproxied` event when a `privyx run` tool sends no request through Privyx

### Fixed

- **CLI:** `privyx run codex` routes a custom Codex `model_provider` through the proxy instead of letting it bypass masking

## [0.1.22] - 2026-11-08

### Fixed

- **Detector:** a custom `SECRET` pattern keeps the built-in false-positive checks (`password: str`, `TOKEN_URL`)
- **Proxy:** transparent mode masks query parameter values, except auth parameters such as `key`
- **Proxy:** long reasoning streams no longer slow down as the thinking cache fills
- **Streaming:** a known value at the very end of a response is now restored, like the same value mid-stream

## [0.1.21] - 2026-11-07

### Fixed

- **Security:** SQLite vault database files (`.db`, `-wal`, `-shm`) and audit log files now automatically tighten permissions to owner-only (`0600`) upon opening on POSIX systems, ensuring pre-existing or umask-created world-readable files are locked down
- **CLI:** `privyx doctor` now checks sensitive file permissions (`.db`, audit log, and `anchor.key`), flagging any files readable by group or others with a recommendation to run `chmod 600`
- **Proxy:** transparent proxy now supports the HTTP `HEAD` method across catch-all routing without rejecting requests with `405 Method Not Allowed`, returning upstream headers and status with an empty body
- **CLI:** synchronize `PRIVYX_PI_PROVIDER` dynamically with the effective provider in `build_launch_plan` for `pi` agent instead of locking it to `anthropic`, enabling provider overrides (`privyx run -p openai pi`) and derived profiles while preserving explicit user environment overrides

## [0.1.20] - 2026-10-31

### Added

- **CLI:** an agent profile named `base:variant` inherits from `base` without repeating `extends`, so one tool can keep several endpoints or tokens; `privyx run` now names an unknown profile and suggests its base
- **CLI:** `privyx run pi` launches pi through Privyx with a one-run extension, without changing its `models.json`

## [0.1.19] - 2026-10-17

### Added

- **Benchmark:** `make bench-requests` measures cold and cached long-conversation and coding-agent requests against a mock upstream, saves raw samples and reproducibility metadata as JSON, and profiles individual detector patterns and cold requests
- **CLI:** `doctor` reports masking routes, missing default paths, and unknown-route forwarding; invalid route definitions fail diagnostics
- **Audit:** unknown routes emit `proxy.passthrough` or `proxy.blocked` decisions without paths, query strings, headers, or payloads; `audit stats` shows both counts, and unmatched request paths are redacted

### Changed

- **Detector:** built-in `SECRET` detection searches possible credential-name and CLI-flag starts before applying the same regex and value checks; custom patterns keep their original scan behavior
- **Configuration:** the shipped `strict.yaml` preset refuses unknown routes with `403` instead of forwarding them without body masking

### Fixed

- **Detector:** URL passwords followed by a hostname are no longer misclassified as email addresses; URL credential and API key recall on the expanded corpus reach 1.00, with email precision 0.90

## [0.1.18] - 2026-10-16

### Added

- **CLI:** named `agents` launch profiles configure command, provider, upstream, proxy environment variables, and base path for `privyx run`; global and trusted project settings merge with presets, environment (`PRIVYX_AGENTS`, `PRIVYX_PROVIDER`), and CLI overrides
- **CLI:** `privyx run --dry-run NAME` displays the command, routing, injected URL variables, and configuration sources without starting a tool or proxy or creating files
- **CLI:** profiles support `extends`, default `args`, literal `env`, shell references through `env_from`, and explicit `env`/`claude`/`codex` adapters for wrappers. Inheritance rejects missing parents and cycles; missing environment references fail before startup
- **CLI:** preview and execution share a launch plan with a captured environment and consistent argument ordering; URL injection overrides custom environment values, and custom `PATH` is respected when locating an executable

### Security

- **CLI:** launch command displays mask credential options, JSON settings, config assignments, and URL credentials; configuration dumps also mask agent upstream credentials and URL queries/fragments, and validation errors omit input values
- **CLI:** custom environment values are masked in launch previews and configuration dumps; referenced secret values are never printed, and default argument credentials are redacted from configuration dumps

## [0.1.17] - 2026-10-16

### Added

- **Testing:** coding-agent payloads now run through the transparent ASGI proxy in CI, checking masking, text and tool-argument restore, machine metadata, and a PII-safe audit trail for Messages, Responses, and Chat Completions, in batch and streaming replies with ephemeral and conversation sessions. The detection corpus also checks installed defaults as well as `configs/default.yaml`

### Security

- **Detector:** secrets assigned with a simple type annotation (`password: str = "…"`, `apiKey: string = "…"`) or in a Python triple-quoted string were not masked; their whole values are now masked, including multiline strings
- **Detector:** space-separated CLI credentials (`--password …`, `--api-key …`, Redis `--requirepass …`) are now masked like `--password=…`. Environment references and a following flag are kept. On the expanded detection corpus, `SECRET` precision and recall are both 1.00 (24 labeled values); its previous recall was 0.90

## [0.1.16] - 2026-10-14

### Added

- **Configuration:** `~/.privyx/config.yaml` is read without being named, and so are a working directory's `privyx.yaml` and `.privyx/config.yaml` once `privyx trust` has allowed them; `PRIVYX_NO_DISCOVERY=1` turns this off

### Changed

- **Configuration:** the SQLite vault, the audit trail, and the anchor secret default to `~/.privyx/`; the anchor secret and the audit trail of `privyx run` move there on the first run, while a `privyx.db` or `privyx-audit.log` in a working directory stays where it is and is no longer read by default
- **CLI:** `privyx config --path` prints every config file in use, and `--reload` watches each of them

### Fixed

- **Detector:** `PHONE` no longer masks the seconds and milliseconds of a timestamp (`09:49:08.123`), and `SECRET` no longer masks a subscripted name (`_KEYS: tuple[str, ...]`) or the prefix of a string literal (`r"…"`)
- **Detector:** `SECRET` masks a value written as a bytes or raw string literal (`SECRET_KEY = b"…"`), which went upstream as it was
- **Audit:** a new audit trail file is created readable by its owner only, like the log file; an existing file keeps its mode

## [0.1.15] - 2026-10-03

### Added

- **Docs:** the documentation is reorganized around what a reader wants to do: a quickstart, six tutorials, pages for frameworks and providers, and new pages on proxy modes, deployment, errors, limitations, and troubleshooting. The README is a short front page, and the project has a logo
- **Examples:** `examples/from_config.py` builds the engine from the configuration the CLI reads, and `plugins/detectors/iban.py` is a detector plugin that validates a checksum; the test suite runs both

### Changed

- **Examples:** `examples/openai.py` and `examples/anthropic.py`, which simulate a stream and call no provider, are now `examples/stream_restore_openai.py` and `examples/stream_restore_anthropic.py`

### Fixed

- **CLI:** `privyx run` printed its three lines about the proxy to stdout, ahead of the tool's own output, which broke a pipeline such as `privyx run claude -- -p … --output-format json | jq`; they now go to stderr
- **CLI:** with an IPv6 `host` such as `::1`, `privyx run` gave the tool a URL without brackets (`http://::1:PORT`), which no client can parse; the address is now bracketed
- **Detector:** the `llm` detector's default Anthropic model, `claude-3-5-haiku-latest`, has been retired, so every scan failed unless `llm_model` was set; the default is now `claude-haiku-4-5`
- **Docker:** `.env.example` copied to `.env` unchanged, as the README said to, gave the container a relative audit path it cannot write and a `localhost` upstream, so the proxy could not start; every line in the file is now commented out, and the image's and the compose file's defaults apply
- **Restore:** a token's id that the model wrote on its own (`9F3A1C2B7D4E5F60` for `<PRIVYX_EMAIL_9F3A1C2B7D4E5F60>`) was not restored, so a tool could receive the id in place of the value; an id of 12 characters or more is now restored too, for tokens the session issued

### Security

- **Proxy:** a request to a path that repeats `/v1` (`/v1/v1/messages`, what an Anthropic client calls when its base URL ends in `/v1`) was forwarded unmasked before the provider answered `404`; it is now masked like the route it means

## [0.1.14] - 2026-10-01

### Fixed

- **Restore:** a token the model wrote without its outer delimiters (`PRIVYX_EMAIL_1` for `<PRIVYX_EMAIL_1>`) was not restored, so a tool could receive the token's name in place of the value; that form is now restored too, for tokens the session issued
- **Proxy:** Codex spent 7 to 14 seconds at the start of every run retrying a WebSocket through the transparent proxy before it fell back to HTTP; a WebSocket upgrade is now answered `426`, on which Codex falls back at once

### Security

- **CLI:** `privyx run codex` with a `-c` of your own after a subcommand (`-- exec -c …`) bypassed the proxy and sent every request unmasked: codex then drops the base URL given before the subcommand. `privyx run` now says it again after your arguments

## [0.1.13] - 2026-10-01

### Added

- **Development:** `make e2e` can put a real provider behind its recorder (`--upstream`) and drive Codex as well (`--agent codex`); the script is now `scripts/test-e2e/`, one file per agent

### Security

- **Proxy coverage:** Claude Code's `safeguards` request field (working directory, home, user name, git branch and remotes) reached the provider unmasked; it is now masked like the rest of the request
- **Proxy coverage:** Codex's turn metadata (workspace paths and git remote URLs) reached the provider unmasked, in `client_metadata` and in the `x-codex-turn-metadata` request header; both are now masked, with the tokens the request body uses

## [0.1.12] - 2026-09-30

### Added

- **CLI:** `privyx run` warns when the tool exits without having sent a single request through the proxy, which is what a tool that calls its provider directly, unmasked, looks like
- **Development:** CI also runs the test suite on Python 3.15, with every extra but `presidio`, whose spaCy has no 3.15 build yet, and the package lists 3.15 as supported

### Changed

- **CLI:** `privyx run` writes its audit trail to `~/.local/state/privyx/audit.log` (`$XDG_STATE_HOME`) instead of `privyx-audit.log` in the directory it runs in, usually the project the tool works on, where the file could end up in a commit; `audit.path` and `PRIVYX_AUDIT_PATH` still override it

### Fixed

- **CLI:** `privyx run` dropped the tool's own key or login, so without `PRIVYX_<TYPE>_API_KEY` every request failed with `401` (`x-api-key header is required` for `privyx run claude`). It now follows `proxy.mode` like `privyx proxy`: the transparent proxy by default, which relays the tool's headers and paths (`--upstream` then uses only the URL's origin), or the gateway with `proxy.mode: gateway`. As with `privyx proxy`, a path outside `proxy.routes` is forwarded unmasked; `proxy.passthrough_unknown: false` refuses it
- **CLI:** `privyx run openai` and `privyx run aider` gave the tool a base URL without the `/v1` the OpenAI SDK expects, so every request was answered `404`
- **CLI:** a port outside 0–65535 (`port`, `PRIVYX_PORT`, `--port`) printed three tracebacks once the server tried to bind it; it is now refused at startup with an `Error:` message, and `privyx run` reports a port already in use in one line
- **CLI:** `privyx run` printed Privyx's warnings, such as an unreachable upstream, into the tool's terminal, over its screen; they now go to `log_file` when one is set, and nowhere else
- **CLI:** a `log_file` or `audit.path` that cannot be written stopped `privyx proxy` and `privyx run` with a traceback; it is now a one-line error, and a missing directory for `audit.path` is created

### Security

- **CLI:** `privyx run codex`, and `privyx run claude` when Claude Code's `settings.json` sets `ANTHROPIC_BASE_URL`, bypassed the proxy and sent every request unmasked: codex reads its base URL from its own config, and Claude Code prefers its settings to the environment. `privyx run` now passes the proxy's URL where each tool reads it first (`--settings`, and `-c openai_base_url=…` for codex's built-in OpenAI provider); give a router set in Claude Code's settings to `--upstream`
- **Proxy:** an OpenAI client whose base URL lacks `/v1` (`OPENAI_BASE_URL=http://localhost:8000`) calls `/chat/completions` and `/responses`, which the transparent proxy forwarded unmasked; these paths are now masked like their `/v1` versions
- **Vault:** the `sqlite` vault file with its `-wal` and `-shm` files and the `--map` file of `privyx mask`, which hold original values, were created readable by every local user, as was the anchor key of `privyx run` until its `chmod`; they are now created owner-only (`0600`). Existing files keep their mode (`chmod 600 privyx.db*`)

## [0.1.11] - 2026-09-29

### Changed

- **Config:** a boolean environment variable (`PRIVYX_AUDIT_ENABLED`, `PRIVYX_DETECTOR_CACHE`) that is not `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off` now stops `privyx` at startup instead of reading as false, so a typo such as `treu` no longer turns the audit trail off; an invalid `PRIVYX_PORT` fails too instead of falling back to 8000

### Fixed

- **CLI:** `privyx config` with an invalid configuration printed a traceback; it now prints a one-line `Error:` and exits 1 like the other commands
- **Vault:** creating a `sqlite` session was a read and then a write, so a conversation's 50 parallel first requests recorded 50 `session.created` events for one session, and a create could overwrite a session another request had just saved. It is now one statement, as with `redis`
- **Packaging:** the source distribution no longer ships three leftover test files (`scen.yaml`, `scen-px.log`, `scen-up.log`), and git and Docker builds ignore SQLite's `-wal` and `-shm` files, which hold an open vault's sessions, original values included

## [0.1.10] - 2026-09-29

### Added

- **Config:** `PRIVYX_VAULT_TTL` sets `vault.ttl`, and `docker-compose.yml` sets it to a week, so the `conversation` sessions it keeps in Redis, with their original values, expire after a week without a request instead of piling up forever

### Changed

- **Proxy:** `ephemeral` sessions (the default) no longer go through the vault: each lives in memory for its one request, so with a `sqlite` or `redis` vault a request makes no vault calls instead of six, and the original values it masks are never written to disk or Redis. `client`, `conversation`, and `x-privyx-session` sessions still live in the vault
- **Vault:** the `sqlite` vault writes through a write-ahead log (WAL), which more than halves its disk I/O (a session created, read, saved, read twice, and deleted: ~11 ms → ~4.5 ms), and sweeps expired sessions at most once a minute instead of on every new session. Keep its file on a local disk: WAL does not work on a network file system such as NFS

### Fixed

- **Proxy:** the detection cache kept every text it had scanned, so its 10,000 entries could hold ~500 MB of 50 KB prompts; it now keeps a digest of each text (1,000 such texts: 51 MB → 0.4 MB). The signed thinking text kept to answer echoed thinking blocks is capped at 16 million characters, where 4,096 blocks of 20 KB took 84 MB
- **Vault:** a `vault.dsn` file that is not a SQLite database stopped `privyx` with a traceback and then hung instead of exiting. It now exits with a one-line error, and every failed SQLite call is reported as a vault error
- **Vault:** with redis-py older than 8, a Redis that stopped answering held every request forever; the `redis` vault now gives up after 5 s with any version. The first request after a Redis restart no longer fails, creating a session is atomic, and every failed Redis call is reported as a vault error
- **Proxy:** when the session vault fails (Redis down or not answering, a SQLite error), both modes answer `503` with a `privyx_vault_unavailable` JSON error and record `proxy.error` with `phase: "vault"`, instead of a bare `500`. A stream's session is read before its `200` goes out, so a failure there is a `503` too, not a broken stream

## [0.1.9] - 2026-09-28

### Added

- **Development:** CI also runs the test suite, with every extra, on Python 3.13 and 3.14, which the package now lists as supported alongside 3.12

### Changed

- **Proxy:** a connection to the upstream that cannot be opened (refused, DNS, TLS handshake) is retried twice, 0.5 s and 1 s apart, before the client gets a `502`, so requests that arrive while the upstream restarts go through

### Fixed

- **Proxy:** with more than 100 requests in flight, the rest no longer wait for a free upstream connection and fail with a 500 after 10 s (a 502 in gateway mode): the pool is now unlimited. New settings `proxy.timeout`, `proxy.connect_timeout`, and `proxy.max_connections` set the upstream timeouts and pool size in both modes
- **Proxy:** a response with nothing to restore (a file download, anything on an unrouted path, a body that is not JSON) and an upload on an unrouted path were read whole before being passed on, so a 200 MB download reached the client only after its last byte (6 s instead of 0.005 s) and raised the proxy's memory by 400 MB. Both now stream through
- **Proxy:** stopping `privyx proxy` (SIGTERM, `docker stop`, Ctrl-C, a `--reload` restart) waited for every running request however long it took, so `docker stop` killed it after 10 s and left the sessions of running streams, with their original values, in a sqlite or redis vault. Running requests now get 5 s, then are cut off and their sessions deleted
- **Proxy:** when the upstream sends no response, the client gets a JSON error that says why instead of a bare 500 (transparent) or a 502 with an empty message (gateway): `502` when it cannot be reached, `504` when it times out, `503` with `Retry-After` when all `proxy.max_connections` are busy, and no traceback in the log. The gateway answers a body that is not a JSON object with `400` instead of `500`

### Security

- **Proxy:** a request to a masked path is no longer forwarded unmasked when its `Content-Type` is not JSON (`curl -d` sends a form type) or its body is not a JSON object: in transparent mode a JSON body is now masked whatever its `Content-Type`, and any other body gets a `400`

## [0.1.8] - 2026-09-28

### Fixed

- **Detector:** `CREDIT_CARD` masks only digit runs that pass the Luhn checksum, as every card number does, so millisecond timestamps, long IDs, and a `git log` hash next to its date are no longer masked (precision on the detection corpus 0.58 → 1.00, recall unchanged)
- **Detector:** `IP_ADDRESS` no longer masks addresses that point at no host: loopback (`127.0.0.1`), `0.0.0.0`, the documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and dotted numbers with an octet above 255 such as `999.1.2.300`. Private addresses are still masked (precision on the detection corpus 0.39 → 1.00, recall unchanged)
- **Detector:** `PHONE` no longer masks two bare numbers such as a screen size (`1920 1080`), the seconds and year of a `git log` date (`11 2026`), or an ID (`INV-2026-0042`): two digit groups now need a `+<country>` code, an area code in parentheses, or a leading 0, so a US local number such as `555-0142` is no longer masked. Numbers without separators are now found in E.164 form (`+6281234567890`) and when they start with 08 (`081234567890`) (on the detection corpus, precision 0.58 → 1.00 and recall 0.70 → 1.00)
- **Detector:** `SECRET` no longer masks placeholders and punctuation (`sk-...`, `-` in `${API_KEY:-}`), variables (`api_key=api_key`, `os.environ`), names that describe a secret (`TOKEN_URL`, `token_type`), docstring prose (`api_key: When set, …`), or lower-case `_key` names such as `cache_key` (precision on the detection corpus 0.43 → 1.00, recall unchanged). A config that copied `SECRET` from an older `configs/default.yaml` keeps the old pattern until you remove it

### Security

- **Detector:** values assigned to a secret-looking name (`DB_PASSWORD=…`, `api_key: …`, `"token": "…"`) are now masked without a config file. The `SECRET` pattern lived only in `configs/default.yaml`, which neither `pip install privyx` nor the Docker image loads. With `policy.type: strict` and your own `allowed` list, add `SECRET` to it

## [0.1.7] - 2026-09-28

### Added

- **Audit:** `proxy.request` records `transform_ms`, the part of the time to the upstream's headers spent masking the request, so the trail shows how much of a slow request is Privyx and how much the upstream

### Fixed

- **Proxy:** a request's session is read and written once instead of once per text leaf, so long conversations no longer slow down with the sqlite or redis vault (~1.5 s → ~0.03 s per request at 300 turns). Concurrent requests on one session no longer overwrite each other's pseudonyms
- **Detector:** the built-in `EMAIL` pattern took quadratic time on a long run of letters, digits, or dots without an `@`, so 80 KB of hex or base64 in a request froze the proxy, and every other request and stream, for ~5 s. It now stops at the RFC 5321 lengths and scans the same input in ~10 ms; valid addresses match as before
- **Operators:** masking or restoring a text with thousands of values took quadratic time, because the whole text was rebuilt once per value: 16,000 values in 0.9 MB took ~1 s each way, stalling every other request. The text is now built once (~50 ms each way)
- **Proxy:** a stream the client dropped, such as a Claude Code request cancelled with Esc, left its ephemeral session, with the original values, in a sqlite or redis vault: the deletion was cancelled along with the stream (80 of 80 dropped streams). It is now deleted, and the drop is recorded as `proxy.response` with `aborted: true`, where before no event was written
- **Gateway:** `privyx run` and `privyx proxy --gateway` gave up on the upstream after 60 s and answered 502, so a request whose first byte took longer (a long Claude Code turn, a busy upstream) failed. The gateway now uses the transparent proxy's timeouts: 10 s to connect, 300 s to read or write

### Security

- **Detector:** API keys, JWTs, private keys, `Bearer`/`Basic` credentials, and passwords in URLs are now masked without a config file. Their patterns lived only in `configs/default.yaml`, which neither `pip install privyx` nor the Docker image loads, so `privyx run` and `docker compose up` sent them upstream as-is. With `policy.type: strict` and your own `allowed` list, add `API_KEY`, `JWT`, `PRIVATE_KEY`, `AUTH_TOKEN`, and `URL_CREDENTIAL` to it, or they stay unmasked
- **Docker:** `docker-compose.yml` publishes the proxy on `127.0.0.1` only. It listened on every interface, so anyone on the network could send requests through it, with the upstream key if one was configured. To reach it from other hosts, put an authenticating reverse proxy in front

## [0.1.6] - 2026-09-27

### Added

- **Docs:** the documentation is published at [ohp1x.github.io/privyx](https://ohp1x.github.io/privyx/), built from `docs/` with MkDocs Material on every push to `main`. Pull requests that touch the docs build them with `--strict`, so a broken link or a page missing from the navigation fails the check. `make docs` serves the site locally
- **Docs:** a user guide: getting started, a configuration reference covering every setting and environment variable, detection (built-in patterns, secrets, word lists, Presidio, the LLM detector, policies), masking (operators, token format, anchors), sessions and vaults, a CLI reference, and examples for the OpenAI and Anthropic SDKs, curl, and coding tools. The example scripts and config files are embedded from `examples/` and `configs/`, so the pages show them as they are. Tests fail when a setting, environment variable, or CLI option is missing from its reference page, or when a script in `examples/` stops running

### Changed

- **Packaging:** `pip install privyx` now includes the proxy. FastAPI and uvicorn moved from the `server` extra into the base dependencies, so `privyx proxy` and `privyx run` work without an extra; before, they stopped with "requires privyx[server]", which the README's install line did not mention. The `server` extra is gone; `pip install privyx[server]` still installs everything, with a warning that the extra does not exist. The unused `sse-starlette` dependency is dropped

### Removed

- **Examples:** `examples/transparent_proxy.py`, a stub that proxied nothing and described a TLS-interception design Privyx does not use. `privyx proxy` is the transparent proxy

### Fixed

- **Config:** an unknown setting was ignored without a word, so a typo such as `term:` for `terms:` or `detectors:` for `detector:` left the values it listed unmasked while `privyx doctor` reported the configuration as valid. Unknown settings now stop Privyx at startup with their path and the closest valid name, never their value: `unknown setting 'detector.term' (did you mean 'terms'?)`. A config that carried keys Privyx ignored needs them removed
- **Plugins:** options in a plugin component's section (`detector: {type: license_plate, region: EU}`) never reached its `from_config`, which saw only the settings Privyx itself defines. They are now passed through in every family, providers included
- **Config:** `PRIVYX_DETECTOR_CACHE` replaced a `detector` list with one default regex detector, so the listed detectors (an `llm` or `presidio` detector, `terms`) silently stopped scanning and what only they caught went upstream unmasked. The variable now applies to each listed detector
- **Config:** a `yaml` detector written as a single mapping also detected the five built-in entities, although `yaml` is meant to use only the patterns it is given. The list form was not affected. `privyx config --show` no longer lists the built-in patterns under `detector.patterns`; the `regex` detector still adds them
- **Examples:** `examples/fastapi_gateway.py` passed an `HTTPProxy` to `Gateway`, which takes the provider, and failed with a `TypeError`
- **Docs:** the architecture overview's link to the testing guide was broken, and the streaming docs and several docstrings pointed to a design note that was never part of the repository

## [0.1.5] - 2026-09-27

### Added

- **Security:** `make vulns` checks every locked dependency against known advisories with `pip-audit`. CI runs it on every push and pull request and weekly, so a newly published advisory fails CI without a code change. Dependabot opens weekly update PRs for `uv.lock` (minor and patch grouped into one) and for GitHub Actions

### Changed

- **Detector:** the Anthropic LLM detector allows 4096 output tokens per call (was 1024), so the span list for a dense 4000-character chunk is not cut off, which would now fail the scan
- **Docs:** security issues and Code of Conduct violations are reported through GitHub's private vulnerability reporting. The `security@privyx.io` address the docs gave has no mailbox behind it, so reports sent there were lost

### Fixed

- **Detector:** an LLM reply with no JSON array in it (prose, an empty reply, or an array cut off at the token limit) used to count as "no PII found", so the text went upstream with only the other detectors' masking and no sign of it in the audit trail. It now fails the scan like a timeout: the request fails, or falls back to regex under `llm_fallback_on_error` and is counted as `llm_fallbacks`. An array wrapped in a code fence or prose is still read
- **Detector:** LLM spans are located by the text the model reports, not its character offsets. Models miscount characters, and an offset that still landed inside the text masked the wrong words and let the real value through. Every whole-word occurrence of the reported text, in the same case, is now masked (same case, so a name like "May" does not mask every "may"); reported text that does not occur is dropped. Offsets are used only for a span given without text
- **Proxy:** when masking a request fails (a detector error or timeout, including the LLM detector's fail-closed default), both proxy modes now answer `503` with a `privyx_scan_failed` JSON error and record `proxy.error` with `phase: "transform"`. The request was already never forwarded, but the client got a bare `500`, and neither the audit trail nor `/metrics` showed the failure. The console log gets the exception class only; the traceback goes to `log_file` at `DEBUG`
- **Gateway:** an ephemeral session is deleted even when masking fails part-way. The gateway created it inside the masking step, so after a failure it did not know the id, and any mappings made before the failure stayed in the vault until `vault.ttl` expired them
- **Detector:** entity types from the LLM are normalized: `person` and `phone number` become `PERSON` and `PHONE_NUMBER`, and a type that still cannot go into a token (empty, leading digit, over 64 characters) becomes `PII`. They used to be used verbatim, so `phone number` crashed the request and `person` got tokens separate from `PERSON`
- **CLI:** `privyx audit tail` keeps following when the log is moved away during rotation instead of crashing. The docs now say to rotate the audit log with `copytruncate`, since Privyx keeps the file open

## [0.1.4] - 2026-09-27

### Added

- **CLI:** `privyx audit stats [FILE] [--since 24h]` summarizes the audit log: requests, responses with average duration, errors by phase, sessions created and deleted, entities masked by type, and pseudonyms restored. `privyx audit tail [FILE] [-n N] [--no-follow]` prints recent events one readable line each and follows new ones, surviving a `copytruncate` rotation. `FILE` defaults to `audit.path`
- **Proxy:** `GET /metrics` in both proxy modes serves Prometheus-format counters of audit events, masked entities by type, errors by phase, restored pseudonyms, and response duration. They are counted in memory from startup, so they also work with `audit.enabled: false`. The endpoint needs no key, like `/health`
- **Detector:** `llm_fallback_on_error: true` lets requests through when the LLM detector fails or times out, scanned with the built-in regex patterns instead. It is off by default because the fallback misses what only the LLM catches (names, organizations). Each fallback is logged, and the result is never cached, so the next turn tries the LLM again
- **Audit:** `session.transform` carries `detector_counts` with `llm_calls`, estimated `llm_input_tokens` / `llm_output_tokens`, and `llm_fallbacks`, and is recorded even when the LLM found nothing to mask. `/metrics` serves them as `privyx_detector_counts_total` and `privyx audit stats` prints them. Plugin detectors can report their own counts through `Context.counters`

### Changed

- **Detector:** an LLM scan now fails the request with a `DetectorError` after `llm_timeout` seconds (default 30, covering every chunk), instead of waiting on the SDK's own minutes-long timeout. Raise `llm_timeout` if your scans legitimately take longer
- **Detector:** text longer than `llm_max_chars` (default 4000) is sent to the LLM in overlapping chunks, scanned concurrently, so long prompts no longer rely on one call returning every offset. Each chunk is its own LLM call

## [0.1.3] - 2026-09-27

### Added

- **Docker:** Docker Hub shows `docs/docker.md` as the image overview (quick start, environment variables, volumes, tags), synced by a workflow whenever the page changes. The README's `docker run` example now uses the public Docker Hub image
- **Vault:** `vault.ttl` now applies to the memory and SQLite vaults, not only Redis. A session idle longer than `ttl` seconds is no longer returned, and the SQLite vault deletes expired rows from disk whenever a new session is created, so sticky `client` / `conversation` sessions no longer pile up forever
- **CLI:** `privyx session list` shows every live session (id, last activity, creation time, mapping count, never values); `privyx session prune --older-than 7d [--dry-run]` deletes idle sessions and audits each one as `session.deleted` with `reason: prune`; `privyx session show <id>` replaces `privyx inspect session <id>`, which stays as an alias
- **Plugins:** vaults can implement `list_sessions()` to support `privyx session list` / `prune`. It is optional; a plugin vault without it keeps working and those two commands report that it cannot list sessions

### Changed

- **Vault:** a session's `updated_at` now records its last activity: every transform refreshes it, including one that adds no new mapping. It used to change only when a mapping was added, so a TTL could have expired a conversation that was still in use
- **Config:** `vault.ttl` must be a positive number of seconds. `ttl: 0` is now rejected at load time; Redis already refused it on the first write

### Fixed

- **Docker:** Images are built for `linux/arm64` as well as `linux/amd64`. v0.1.2 shipped amd64 only, so pulling it on Apple Silicon or an ARM server failed with "no matching manifest"
- **Docker:** The image no longer ships pytest, ruff, mypy, and the other development tools. `dev` is an optional extra, so `--all-extras` installed it despite `--no-dev`; the image now installs 14 fewer packages

## [0.1.2] - 2026-09-27

### Added

- **Docker:** Release tags now publish a Docker image to GHCR (`ghcr.io/ohp1x/privyx`), and to Docker Hub when the `DOCKERHUB_USERNAME` repo variable and `DOCKERHUB_TOKEN` secret are set (`DOCKERHUB_NAMESPACE` pushes to an organization instead of that user's namespace). Images are tagged `X.Y.Z` and `X.Y`; `latest` moves only on stable releases, never on rc/alpha/beta/dev tags
- **Config:** `PRIVYX_API_KEY` sets `provider.api_key`, the provider-independent counterpart of `PRIVYX_UPSTREAM_URL`. It works in both proxy modes and with `provider.type: generic`, where no per-provider variable applies
- **Docs:** `docs/providers/google.md` covers Gemini through its OpenAI-compatible endpoint in gateway and transparent mode, and lists what stays unmasked until a native provider lands
- **Development:** `make coverage` runs the suite with `pytest-cov` (terminal summary plus an HTML report in `htmlcov/`), and CI reports coverage on every run
- **Community:** `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), issue forms for bug reports and feature requests (the bug form asks reporters to redact PII and keys, and security reports are routed to the security policy), and a pull request template

### Fixed

- **Proxy:** the transparent proxy resolves its upstream key like the gateway: `PRIVYX_<TYPE>_API_KEY` (`provider.<type>_api_key`) first, then `provider.api_key`. It used to read only `provider.api_key`, so `PRIVYX_OPENAI_API_KEY` / `PRIVYX_ANTHROPIC_API_KEY`, which `configs/default.yaml` pointed at, were ignored and the client's key was relayed instead. If you run the transparent proxy with `provider.type` set and one of those variables exported, that key now replaces the client's
- **Proxy:** `proxy.passthrough_unknown: false` now takes effect. The option was never read, so the transparent proxy forwarded unrouted paths (embeddings, Gemini-native `generateContent`, …) unmasked whatever it was set to. With `false`, it answers them with a 403 and forwards nothing
- **Docs:** the OpenAI and Anthropic provider pages configured `api_key: ${PRIVYX_*_API_KEY}`, which Privyx does not expand. In transparent mode that literal string replaced the client's key and the upstream answered 401. The pages now say where the key comes from

### Security

- **CLI:** `privyx config --show` no longer prints credentials. API keys, `operator.key`, `anchor.secret`, `tls.keyfile_password`, every `provider.headers` value, the values of `detector.patterns`, `detector.terms`, and `detector.llm_instructions` (which spell out what the detector hides; pattern and entity names stay visible), and the password in a URL field (`vault.dsn`, `vault.redis_url`, `provider.base_url`, `upstream_url`) are shown as `***`; unset values stay empty so a missing key is still visible. The upstream URL printed by `privyx config`, `privyx proxy`, and `privyx run` masks its password the same way

## [0.1.1] - 2026-09-27

### Added

- **Detectors:** `detector.type: llm` is now selectable. `LLMDetector` builds a client from the `providers` extra (`openai` or `anthropic` SDK) given `llm_provider` / `llm_model` / `llm_api_key`, or accepts a ready-made `client` for tests and custom endpoints. A missing SDK, an unsupported provider name, or a client the SDK itself refuses to construct (most commonly: no API key found) all fail at startup with a `ConfigError`, matching the `faker`/`encrypt`/`presidio` contract, never mid-request

### Fixed

- **Detectors:** `LLMDetector` could not be instantiated — it extended `BaseDetector`, which requires `detect_sync`, but every LLM call is inherently async, so there was no meaningful sync path (the same reasoning `CompositeDetector` follows by not extending it either). It now implements the `Detector` protocol directly
- **Detectors:** The LLM detector's response parser silently accepted spans with out-of-range offsets — Python slicing does not raise for an out-of-bounds `start`/`end`, it clamps — so a hallucinated offset outside the scanned text used to reach a `Span` unnoticed. Offsets are now validated (`0 <= start < end <= len(text)`) before a span is accepted

## [0.1.0] - 2026-09-26

First release: the privacy pipeline, the streaming proxy, and the CLI that drives them. Every component named in a config is pluggable through a registry, and the core stays free of FastAPI and provider SDKs.

### Added

- **Privacy engine:** `PrivacyEngine` orchestrating detect → policy → operate over a session vault (`core/engine.py`, `core/session.py`, `core/context.py`, `core/result.py`); `core/builder.py` assembles an engine from validated settings, so every knob in `configs/*.yaml` reaches a real component
- **Privacy engine:** Detectors: `regex` (layered over the built-in patterns) and `yaml` (exactly the patterns you list); Presidio and LLM detectors started as placeholders
- **Privacy engine:** Policies: `default` and `strict` (allow-list)
- **Privacy engine:** Operators: `pseudonym`, `redact`, `hash`
- **Privacy engine:** Anchors: `hmac` makes pseudonyms deterministic across sessions — the same value gets the same pseudonym under the same key. An empty `anchor.secret` means no anchoring rather than anchoring with a guessable key
- **Streaming:** `StreamingDeanonymizer`: trie plus hold-back buffer, so a pseudonym split across chunk boundaries is restored before the client sees any of it
- **Streaming:** Stateful `SSEDecoder` alongside the stateless `parse_sse`
- **Streaming:** Stream adapters for OpenAI and Anthropic envelopes, selected by name, with plain SSE as the fallback for custom endpoints; SSE envelope handling is kept separate from text transformation
- **Transport:** Vaults: `memory`, `sqlite` (optional extra), `redis` (optional extra) behind one `Vault` protocol — no pipeline state lives in process memory
- **Transport:** Providers: `generic`, `openai`, `anthropic`, resolved through a registry
- **Transport:** `HTTPProxy` connecting the engine to any provider; FastAPI gateway ships as the optional `[server]` extra
- **CLI:** `privyx proxy` — run the gateway
- **CLI:** `privyx run <tool>` — start a proxy on a free port and launch `claude`, `codex`, `openai`, or `aider` pointed at it
- **CLI:** `privyx detect` — inspect what the *configured* detector and policy see
- **CLI:** `privyx inspect session` — show a session's mapping, masked unless `--reveal`
- **CLI:** `privyx doctor` — checks, each exercising the configured component
- **CLI:** `privyx config` — show the resolved configuration
- **CLI:** `privyx proxy --reload` restarts the server when the config file changes, for tuning detectors and policies without a manual restart. Off by default; it is a restart rather than a hot swap, so in-flight requests finish and an in-memory vault starts empty again
- **CLI:** `privyx mask` / `privyx unmask` — pseudonymize and restore text without the proxy, for use in pipelines or from another project. Input comes from positional arguments, `--stdin`, or `-i FILE` (`-` for stdin); output goes to stdout or `-o FILE`. `-f text|json|jsonl` picks the walk (`auto` guesses from the input file's extension), JSON walks every string leaf and can be narrowed with `--path '$.messages'`, and non-string values are left untouched. The mapping lives either in a self-contained `--map FILE` — no vault, no deployment needed — or in the configured vault under `--session ID`. An existing map file is continued rather than overwritten, so a second document keeps the tokens the first one was given. Because the default vault is `memory`, `mask` warns when neither is in play and the output could never be unmasked
- **Configuration:** Precedence: built-in defaults < YAML file < environment
- **Configuration:** Upstream resolution: `upstream_url` < `provider.base_url` < the provider type's documented default
- **Configuration:** Shipped configs: `default`, `strict`, and examples for OpenAI, Anthropic, and a custom endpoint
- **Proxy:** Native TLS / HTTPS proxy support. The proxy server can now terminate TLS natively using `--ssl-certfile`, `--ssl-keyfile`, `--ssl-keyfile-password`, and `--ssl-ca-certs`, or via the new `tls` section in `config.yaml` / `PRIVYX_SSL_*` (`PRIVYX_TLS_*`) environment variables. When configured, both transparent and gateway proxy modes listen on `https://`
- **Performance:** Turn detection caching. In multi-turn chat sessions, LLM clients re-send the entire conversation history on every request, causing Privyx to redundantly scan past turns with all regex and NLP detectors on every single turn. A new `CachedDetector` implements an in-memory LRU cache (`detector.cache.enabled`, default: `true`, `detector.cache.max_size`, default: 10,000) for entity detections. Repeated text leaves from previous turns hit the cache in ~0.001 ms, speeding up request transformation in long conversations by over 100x. Can be disabled via `detector.cache: false` in YAML or `PRIVYX_DETECTOR_CACHE=false`
- **Proxy coverage:** OpenAI Responses API (`/v1/responses`, `/input_tokens`, `/compact`) is now routed with a new `responses` schema — the wire API Codex CLI speaks. Requests cover `instructions`, `input` (string or items: messages, function / custom / MCP / shell / apply-patch calls and their outputs, reasoning), and prompt variables. Streams restore every string `delta` per item and index, buffer tool-call input until its `.done`, and restore the full text repeated in `*.done`, `output_item.done`, and `response.completed`, keeping the `event:` lines. Works in transparent and gateway modes
- **Proxy coverage:** `session.strategy: conversation` fingerprints a Responses body on the first user message in `input`
- **Proxy coverage:** `scripts/e2e_claude.py` (`make e2e`): runs the real Claude Code CLI through `privyx run`, and with `--transparent` through `privyx proxy` on its defaults, against a recording fake Anthropic API in an isolated temp HOME. It fails on a planted canary reaching the upstream, a placeholder left unrestored, an echoed assistant turn that differs from what the upstream sent, or `system` / `tools` changing between turns
- **Proxy coverage:** Scope is now explicit: `/v1/embeddings`, the legacy `/v1/completions`, and Gemini-native paths are still forwarded verbatim. A gateway serving the default routes now also forwards `/v1/responses` to its single upstream endpoint; the token-counting and compaction routes stay unserved there (404) so a count never becomes a billed completion
- **Audit:** Ephemeral proxy sessions are now deleted from the vault after a batch response completes or a streaming response is drained/cancelled. A new `session.deleted` event records the safe `mapping_count` and reason only, and is written only after deletion succeeds. Header-based and derived `client`/`conversation` sessions remain available for continuity. Cleanup is best-effort: a vault deletion failure does not change a successful response or mask an existing stream/upstream error; it emits `proxy.error` with `phase: cleanup` and the exception class name, without a false deletion event
- **Audit:** New `proxy.response` records the completed exchange — total duration, batch `bytes` or streamed `frames`, and the `restored` count — complementing `proxy.request` (which stays the time-to-first-byte marker). Streaming responses now also emit `session.restore`; previously the streaming path bypassed the restore accounting entirely and recorded nothing
- **Audit:** New `proxy.error` records a failed exchange with a `phase` (`upstream` / `stream` / `response`) and the exception's **class name** — never its message, which could echo payload text. The "counts, not content" guarantee is documented in `docs/observability/audit-events.md`
- **Sessions:** New `session.strategy` (`PRIVYX_SESSION_STRATEGY`) decides how a session is identified when the client sends no `x-privyx-session` header — which Claude Code, codex, aider, and the OpenAI CLI never do, so every request used to become a fresh throwaway session. `ephemeral` (default) still mints one per request; `client` derives a stable session from the client credential (one API key → one session); `conversation` derives it from the credential and the first user message, so one conversation is one reused session while different conversations — even under the same key — stay isolated. Continuity is automatic: the id is derived before `get_or_create_session`, which already reuses a vault session on a hit. So a conversation's turns share one session and one pseudonym map, tokens stay stable across turns, and only the first turn logs `session.created`. Every derived id is keyed on the credential, so two callers can never share a map
- **Sessions:** `session.created` now records a `source` (`header` / `client` / `conversation` / `ephemeral`) next to the existing `client_supplied`, so the audit trail shows how each id was chosen. `get_or_create_session` also tolerates a concurrent create (clients fan out parallel requests at conversation start) instead of failing the race with a `VaultError`
- **Sessions:** `privyx run` is opinionated where the library stays neutral: it defaults to `conversation` and auto-provisions a persisted per-user HMAC anchor secret (`~/.config/privyx/anchor.key`, honoring `$XDG_CONFIG_HOME`), so pseudonyms are stable across turns *and* restarts out of the box. `--session-strategy` overrides the strategy, `--no-anchor` skips provisioning, and a user's own `session.strategy` / `anchor.secret` (config or env) still wins — `load_config` gained a low-precedence `base_extra` channel for exactly these caller defaults. `privyx config` and the proxy startup banner now show the active session strategy
- **Detectors:** A `detector.patterns` regex with a `(?P<value>...)` group masks only that group: `PASSWORD=(?P<value>\S+)` hides the secret but leaves the variable name readable, so a secret can be matched by the name it is assigned to. A match where the group did not take part masks the whole match
- **Detectors:** `detector.terms` takes a literal word list per entity — `PERSON: [ann, bob]` — instead of a hand-written regex. Privyx escapes each term, orders the longest first so a compound term wins over a substring of itself, and adds word boundaries only where the term ends in a word character, so a URL still matches whole. Matching is case-insensitive. `terms` and `patterns` are merged rather than exclusive; when both name the same entity the hand-written regex wins
- **Detectors:** `detector.type: presidio` is now selectable, translating Presidio entity names to the vocabulary the rest of Privyx speaks (`EMAIL_ADDRESS` → `EMAIL`, `PHONE_NUMBER` → `PHONE`, `US_SSN` → `SSN`, …; unlisted types keep their Presidio name). New config: `detector.language`, `detector.model` (default `{language}_core_web_sm`), `detector.entities` (empty → every recognizer), `detector.score_threshold` (default `0.35`). `presidio` is an optional extra (`pip install privyx[presidio]`); a missing package or a missing spaCy model fails at startup with a `ConfigError`, never mid-request, matching the `faker` and `encrypt` contract. Analyzers are cached per `(language, model)` so repeated builds do not reload spaCy. The `llm` detector remains unregistered
- **Detectors:** `detector` also takes a list of configs, run concurrently with their spans pooled — e.g. `regex` with `terms` alongside `presidio`, or two `presidio` languages. Overlaps are resolved after the policy, as for a single detector, so an allowed span is never folded into a dropped one; exact duplicates are collapsed so audit counts are not doubled. An empty list is rejected at startup
- **Operators:** New `FakerOperator` (`operator.type: faker`): replaces each detected span with a *realistic* fake of the same entity type (fake email, name, phone, SSN, …) instead of a token, so a model can reason over plausibly-shaped data. Reversible through the session vault; the same value fakes identically within a session and — via `operator.seed` — across runs, while `operator.locale` selects the Faker locale. Restoration is **literal**: a fake value is ordinary text with no delimiter, so reversal matches the exact substituted strings (leftmost, longest-match) rather than the token codec. Batch and streaming share that matching, so the `stream == batch` property still holds — `StreamRouter` now takes an injectable processor factory, and the transparent proxy and gateway pick the trie recognizer for a literal-restore operator (`stream_restore = "literal"`) and the codec recognizer otherwise. Documented trade-off: a fake value that also appears naturally in a response can be restored by coincidence — unlike the syntactically distinctive `<PRIVYX_…>` tokens. Prefer `pseudonym` when collision-free reversal matters more than realism. `faker` is an optional extra (`pip install privyx[faker]`); selecting it without the package fails at startup with a `ConfigError`, never mid-request
- **Operators:** New `EncryptOperator` (`operator.type: encrypt`): the first operator that keeps **no plaintext at rest**. It stores the AES-256-GCM *ciphertext* of each value in the session vault (not the original) and decrypts on restore, closing the at-rest gap `docs/security/cryptography.md` called out. Encryption is deterministic (SIV-style nonce derived from the value), so the same value maps to the same token — dedup and idempotent writes — while the GCM tag means a corrupted or foreign token is passed through untouched rather than restored to garbage. The token is an ordinary codec token (keyed-HMAC identifier), so streaming reuses the codec recognizer: batch and streaming share one decrypting resolver, and the `stream == batch` property is preserved and property-tested. A new optional `resolve` hook on the shared `restore` helper (and `Operator.build_resolver`) is the seam — no operator hard-codes how the vault value maps back to plaintext. `encrypt` is an optional extra (`pip install privyx[crypto]`) and needs a key (`operator.key` / `PRIVYX_ENCRYPT_KEY`, 64 hex chars); a missing package, a missing key, or a malformed key fails at startup, never mid-request
- **Plugins:** Added a local, opt-in plugin loader configured with `plugins.paths` (or `PRIVYX_PLUGIN_PATHS`); configured files and directories are imported without third-party entry points or `sys.path` mutation. Concrete subclasses of `BaseDetector`, `BaseOperator`, `BasePolicy`, `BaseProvider`, `BaseAnchor`, and `BaseVault` are auto-discovered and registered by their class-level `name`; optional `from_config` factories are supported. Added startup and shutdown lifecycle hooks, duplicate-name detection, and fail-fast `ConfigError` handling for missing paths, import failures, and startup-hook failures. Plugin types are available throughout the builders and CLI commands, while built-in types always take precedence. `privyx doctor` reports loaded plugin families and names. Added the `plugins/detectors/license_plate.py` example, plugin documentation, and loader/registry tests. Vault plugin types are now accepted by config
- **Observability:** New PII-safe audit trail (`observability/audit.py`): `AuditLogger` appends one JSON object per line — `session.created`, `transform`, `restore`, `proxy.request` — to a dedicated file (`audit.path`, default `privyx-audit.log`). It records entity **types and counts** and request metadata, never payload content, original values, or pseudonyms — enforced at the API (the `transform` helper takes a histogram, not spans). Audit events are emitted transport-agnostically: the engine reports privacy events, the transparent proxy and gateway report `proxy.request`. The logger is injected (disabled no-op by default), so `privyx doctor` and unit tests neither open nor write a file. Config: `audit.enabled` / `audit.path` (`PRIVYX_AUDIT_ENABLED`, `PRIVYX_AUDIT_PATH`). Writes are resilient — a failed write is logged and swallowed, never breaking a request
- **Token system:** New `token/` subsystem: a `LogicalToken` (namespace/type/identifier) plus a configurable `FormatCodec` that is the single source of truth for how tokens look in text (`token/model.py`, `token/codec.py`). Token syntax is now configuration (`token.format` / `token.namespace`, `PRIVYX_TOKEN_FORMAT`, `PRIVYX_TOKEN_NAMESPACE`). The default reproduces the existing `<PRIVYX_EMAIL_1>` output; alternatives such as `[[{namespace}:{type}:{id}]]` need no code change
- **Token system:** Streaming reversal is codec-driven (`streaming/recognizer.py`, `TokenStreamProcessor`): tokens split across arbitrary chunk boundaries are reconstructed as logical tokens, with `stream == batch` property-tested
- **Docker:** Docker and Docker Compose configuration. A multi-stage `Dockerfile` (builder + slim runtime, non-root user) and a `docker-compose.yml` wiring Privyx to a Redis-backed vault, so the proxy runs in a container out of the box
- **Tests:** 429 tests: unit, integration, and Hypothesis property tests. The streaming properties compare against the batch operator rather than the streaming path itself, and run over both pseudonym suffix styles — counters and anchor tokens

### Changed

- **Audit:** The audit trail gained a **versioned, correlated envelope** so it can back a long-lived reader (a store, query layer, or dashboard) without reshaping. Every line now carries `schema_version`, a human-readable ISO-8601 `time` (next to the epoch `ts`), and a `request_id` that ties every event of one proxied exchange together. Event names are consistent `<domain>.<action>`: `transform` and `restore` became `session.transform` / `session.restore`, joining `session.created`, `proxy.request`, and the new `proxy.response` / `proxy.error` / `session.deleted` events. **This is a breaking change to the on-disk format**, signalled by `schema_version: 1`
- **Audit:** Per-request aggregation. A request pseudonymizes many text leaves; the trail used to write one `transform` line per leaf. It now records a single `session.transform` (merged `entity_counts`, summed `transformations`) and a single `session.restore` per exchange, so the log reads one row per event that matters. Standalone library / `privyx mask` calls (outside a request) still emit per call
- **Detectors:** The spaCy NLP engine is configured explicitly (`detector.model`) instead of relying on Presidio's default, which quietly expects `en_core_web_lg` to be installed
- **Token system:** Operators build logical tokens and delegate serialization to the codec; `restore` locates tokens via the codec. No operator, the proxy, or storage hard-codes token syntax anymore
- **Token system:** `HashOperator` now emits the one configured token syntax instead of its own `HASH_…` placeholder
- **Observability:** A no-op `transform` or `restore` (zero replacements) is no longer recorded. Most of a proxied request is untouched text — system prompt, every content block, every tool result — and one line per skipped field buried the events that matter; `proxy.request` still records that the call happened

### Removed

- **Audit:** Dropped the redundant `client_supplied` field from `session.created` (its `source` already says how the id was chosen)
- **Token system:** Removed the unused `streaming/frontier.py`

### Fixed

- **Proxy coverage:** Requests are walked in cache-prefix order (`tools`, `system` / `instructions`, then the rest). Without an anchor, a value first seen in a later message used to renumber the system prompt's placeholders, so every turn missed the prompt cache
- **Detectors:** `detector.type: presidio` previously failed with `unknown detector type: presidio` even though the `PresidioDetector` class existed and its docstring told you to enable it via config — `build_detector` only knew `regex`, `yaml`, and plugins
- **Detectors:** An invalid entity name in `detector.patterns` or `detector.terms` is now rejected at startup instead of raising mid-request on the first detection. Names follow the token codec's grammar: a letter, then letters, digits, or underscores
- **Detectors:** The previous `detector` list handling, reachable only from code, merged regex patterns into one detector and silently ignored `presidio` and plugin items
- **CLI:** A config file with invalid YAML now raises a `ConfigError` with the parser's message instead of surfacing a raw `yaml` traceback
- **Observability:** `configure_logging`'s JSON formatter now serializes with `json.dumps` (the old placeholder embedded `%(message)s` in a JSON template, so any quote or newline corrupted the line). Re-configuring is idempotent

### Security

- **Detectors:** `configs/default.yaml` now ships secret patterns — the built-ins previously covered only EMAIL/PHONE/CREDIT_CARD/IP_ADDRESS/SSN, so API keys reached the upstream as-is. Adds `API_KEY` (vendor-prefixed keys: OpenAI, Anthropic, GitHub, AWS, Google, Slack, Stripe, …), `JWT`, `PRIVATE_KEY` (PEM/PGP, even cut off before `END`), `AUTH_TOKEN` (`Bearer`/`Basic`), `URL_CREDENTIAL` (`scheme://user:pass@host`), and `SECRET` (a value assigned to a secret-looking name in `.env`, YAML, JSON, code, query strings, or CLI flags)
- **Proxy coverage:** Many request and response fields bypassed the engine, so real PII reached the upstream or placeholders reached the client. Both directions now share one leaf walk instead of a walker per field. Restore walks *every* string leaf of a response (placeholders only exist because Privyx minted them). Transform walks the content subtrees (`messages`, `system`, `input`, `instructions`, `prompt`, `prediction`) and pseudonymizes every string there except opaque keys — ids and `*_id`, `type`, `role`, `name`, `signature`, `encrypted_*`, base64 `data` / `file_data`, URLs, `media_type`, `cache_control`, `status` — so a field added later is pseudonymized rather than leaked. Tool arguments are walked as parsed JSON, never as one text blob
- **Proxy coverage:** Tool and parameter `description` strings in `tools` are now pseudonymized (Anthropic, Chat, Responses). An MCP server writes them, so they can name a customer or an org, and they were forwarded raw on every turn. Everything else in `tools` (names, `enum`, `pattern`, `default`, `required`) is left untouched
- **Proxy coverage:** An echoed Anthropic `thinking` block now goes back upstream with the exact text the upstream signed. It was re-pseudonymized from the restored copy, and any PII-shaped value the model wrote itself (an email, a name) came back as a new placeholder, so the text no longer matched its signature. The upstream text is remembered by `signature` (per process, 4096 entries) from batch and streamed responses
- **Proxy coverage:** `/v1/messages/count_tokens` is routed with the `anthropic` schema — its body is a full Messages body and was previously forwarded raw, unmasked
- **Proxy coverage:** Anthropic `server_tool_use.input`, `document` blocks (plain-text `source.data`, `source.content`, `title`, `context`), `search_result`, `citations[].cited_text`, and code-execution `stdout` / `stderr` are now pseudonymized and restored; a streamed `citations_delta` is restored
- **Proxy coverage:** OpenAI Chat `refusal` (field and content part), the non-standard `reasoning` field (OpenRouter / vLLM / Ollama), legacy `function_call.arguments`, and `prediction.content` are covered in requests, batch responses, and streams; `reasoning` and `refusal` stream on their own buffers, and `function_call` is buffered like `tool_calls`
- **Proxy coverage:** Streams restore every non-delta event (`message_start`, `content_block_start`, finish/usage chunks, …) leaf by leaf, re-serializing only when something changed
- **Detectors:** Presidio entity names are translated to the vocabulary the rest of Privyx speaks. Without this, `policy: strict` would drop every Presidio span — its allow-list holds `EMAIL`, not `EMAIL_ADDRESS` — and forward the PII untouched

[Unreleased]: https://github.com/ohp1x/privyx/compare/v0.4.13...HEAD
[0.4.13]: https://github.com/ohp1x/privyx/compare/v0.4.12...v0.4.13
[0.4.12]: https://github.com/ohp1x/privyx/compare/v0.4.11...v0.4.12
[0.4.11]: https://github.com/ohp1x/privyx/compare/v0.4.10...v0.4.11
[0.4.10]: https://github.com/ohp1x/privyx/compare/v0.4.9...v0.4.10
[0.4.9]: https://github.com/ohp1x/privyx/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/ohp1x/privyx/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/ohp1x/privyx/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/ohp1x/privyx/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/ohp1x/privyx/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/ohp1x/privyx/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/ohp1x/privyx/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/ohp1x/privyx/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/ohp1x/privyx/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/ohp1x/privyx/compare/v0.3.5...v0.4.0
[0.3.5]: https://github.com/ohp1x/privyx/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/ohp1x/privyx/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/ohp1x/privyx/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/ohp1x/privyx/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/ohp1x/privyx/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/ohp1x/privyx/compare/v0.2.3...v0.3.0
[0.2.4]: https://github.com/ohp1x/privyx/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/ohp1x/privyx/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/ohp1x/privyx/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/ohp1x/privyx/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ohp1x/privyx/compare/v0.1.39...v0.2.0
[0.1.41]: https://github.com/ohp1x/privyx/compare/v0.1.40...v0.1.41
[0.1.40]: https://github.com/ohp1x/privyx/compare/v0.1.39...v0.1.40
[0.1.39]: https://github.com/ohp1x/privyx/compare/v0.1.38...v0.1.39
[0.1.38]: https://github.com/ohp1x/privyx/compare/v0.1.37...v0.1.38
[0.1.37]: https://github.com/ohp1x/privyx/compare/v0.1.36...v0.1.37
[0.1.36]: https://github.com/ohp1x/privyx/compare/v0.1.35...v0.1.36
[0.1.35]: https://github.com/ohp1x/privyx/compare/v0.1.34...v0.1.35
[0.1.34]: https://github.com/ohp1x/privyx/compare/v0.1.33...v0.1.34
[0.1.33]: https://github.com/ohp1x/privyx/compare/v0.1.32...v0.1.33
[0.1.32]: https://github.com/ohp1x/privyx/compare/v0.1.31...v0.1.32
[0.1.31]: https://github.com/ohp1x/privyx/compare/v0.1.30...v0.1.31
[0.1.30]: https://github.com/ohp1x/privyx/compare/v0.1.29...v0.1.30
[0.1.29]: https://github.com/ohp1x/privyx/compare/v0.1.28...v0.1.29
[0.1.28]: https://github.com/ohp1x/privyx/compare/v0.1.27...v0.1.28
[0.1.27]: https://github.com/ohp1x/privyx/compare/v0.1.26...v0.1.27
[0.1.26]: https://github.com/ohp1x/privyx/compare/v0.1.25...v0.1.26
[0.1.25]: https://github.com/ohp1x/privyx/compare/v0.1.24...v0.1.25
[0.1.24]: https://github.com/ohp1x/privyx/compare/v0.1.23...v0.1.24
[0.1.23]: https://github.com/ohp1x/privyx/compare/v0.1.22...v0.1.23
[0.1.22]: https://github.com/ohp1x/privyx/compare/v0.1.21...v0.1.22
[0.1.21]: https://github.com/ohp1x/privyx/compare/v0.1.20...v0.1.21
[0.1.20]: https://github.com/ohp1x/privyx/compare/v0.1.19...v0.1.20
[0.1.19]: https://github.com/ohp1x/privyx/compare/v0.1.18...v0.1.19
[0.1.18]: https://github.com/ohp1x/privyx/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/ohp1x/privyx/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/ohp1x/privyx/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/ohp1x/privyx/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/ohp1x/privyx/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/ohp1x/privyx/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/ohp1x/privyx/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/ohp1x/privyx/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/ohp1x/privyx/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/ohp1x/privyx/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/ohp1x/privyx/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/ohp1x/privyx/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/ohp1x/privyx/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/ohp1x/privyx/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/ohp1x/privyx/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/ohp1x/privyx/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/ohp1x/privyx/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/ohp1x/privyx/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ohp1x/privyx/releases/tag/v0.1.0
