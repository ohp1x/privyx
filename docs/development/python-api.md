---
description: Assemble Privyx in Python with the experimental Privyx class. Add components, routes, and listeners, then serve the proxy, take the engine, or call its services.
---

# Python API

`Privyx` puts the proxy together from a Python file of your own: the same
configuration as `privyx proxy`, plus components, routes, and listeners you add
in code. Serve it, or take only the engine or a service for your program.

!!! note "Experimental"

    `Privyx` and the plugin interface may change in a `0.x` release. Pin the
    version you build on.

```python
--8<-- "examples/privyx_app.py"
```

## Package exports

Import `Privyx`, `Settings`, and `load_config` from `privyx` to assemble an app
or read its settings. The package also exports `PrivacyEngine`, `Session`,
`PrivyxError`, `ConfigError`, and `__version__`. Modules with a leading
underscore are implementation details. See the [public import tests](https://github.com/ohp1x/privyx/blob/main/tests/unit/app/test_plugins.py)
and the [tests that run the Python examples](https://github.com/ohp1x/privyx/blob/main/tests/integration/test_examples.py).

## The class

| Call | Does |
|---|---|
| `Privyx(config=None, **overrides)` | Reads the settings as `privyx proxy` does: `config` is a file read alone, as with `--config`; without it, the usual [config files](../guide/configuration.md#where-settings-come-from). `overrides` win over the files and the environment, as command-line flags do: `Privyx(server={"port": 8080}, detectors={"regex": {"terms": {...}}})`. |
| `app.add(cls)` | Adds a component class, of any [kind](plugins.md#what-can-be-plugged-in), selected by its `name`, with its [`Options`](plugins.md#options) checked as for a plugin. Returns `cls`, so it works as a class decorator. |
| `app.use(module)` | Imports a plugin module and calls its `setup(app)`, once. |
| `app.on(Event, priority=0)` | Decorator for a function, sync or async, called on each [event](plugins.md#events). `AppStarting` and `AppStopping` are emitted as the app is served, never by `app.engine()`. |
| `app.registry(kind)` | The registry of a kind, such as `app.registry(Detector)`. |
| `app.defaults(agents=..., presets=...)` | Adds agent profiles and presets below every config file. |
| `app.router` | A FastAPI `APIRouter` whose routes the proxy serves beside its own. |
| `app.add_middleware(factory, priority=0, **options)` | Wraps the routes with ASGI middleware. Proxy admission is checked before the first body read, proxy dispatch, or response start on a proxy route. |
| `app.settings` | The settings, read once. |
| `app.serve(watch=())` | Serves the proxy with its routes and listeners. In transparent or gateway mode with a single worker, pass paths to return `True` when a watched file changes. |
| `Privyx.wait_for_change(paths)` | Blocks until a watched file changes. |
| `app.asgi()` | The same app for another ASGI server: `uvicorn --factory acme.app:make_app`, where `make_app` returns `Privyx(...).asgi()`. A parent app that mounts it must run its lifespan. |
| `app.engine()` | An async context manager that yields the privacy engine with the components added. Contexts open at once share it, and the last to leave closes it. See [Python library](python-library.md) for its calls. |
| `app.chat_transport(upstream_client=None)` | An async context manager that yields an HTTPX transport for in-process OpenAI Chat Completions, OpenAI Responses, or Anthropic Messages. See [SDK setup and lifecycle](../tutorials/sdk-app.md#without-a-listening-socket). |
| `app.sdk_client(client_type, upstream_client=None, **options)` | An async context manager that creates an async SDK client backed by the in-process transport. The SDK client and its compatible HTTP client (HTTPX or HTTPX2) are owned by the context. |

Components added with `app.add` sit beside those from `plugins.paths` and
`plugins.modules`; two with the same name in one kind stop startup. Each
`Privyx` has registries of its own, so two in one process do not see each
other's components.

The `plugins` check in `app.diagnostics.doctor()` counts non-built-in
components by kind and name, matching `app.plugins.list()`. Components added
in Python count even when `plugins.enabled` is `false`.

## Test masking with pytest

Install pytest alongside Privyx. Save this as `test_chat.py` and run
`python -m pytest -q test_chat.py`. The plugin is opt-in. A synchronous test
needs no async pytest plugin.

```python
pytest_plugins = ["privyx.testing.pytest"]


def test_chat(privyx_masking, tmp_path):
    config = tmp_path / "app.yaml"
    config.write_text("detectors: {regex: {terms: {PROJECT: [apollo]}}}", encoding="utf-8")
    privyx_masking(
        config,
        "Tell ana@example.com about apollo",
        [("EMAIL", "ana@example.com"), ("PROJECT", "apollo")],
    )
```

Pass your application's offline test configuration, a synthetic prompt and
one `(type, value)` pair per token in prompt order, including repeats. Use a
reversible token operator. Types are read as written in the token. Compact
tokens carry only initials, so use full tokens to distinguish entity types
with the same initials.

The fixture runs one non-streaming Chat Completions
request through `chat_transport` with a mock provider, a fresh memory vault
and the anchor disabled. It refuses to open the engine if the built-in LLM
detector is active, including under another name or through an environment
override. The mock intercepts provider traffic only. Use trusted offline
plugins because their setup and network calls run outside the mock.

The mock must receive exactly one request. The fixture checks the entire JSON
body for the listed strings, reads token types, count and positions from the
masked message using the configured format, then checks that the echoed
message restores exactly. Remove the `PROJECT` term to see an `upstream leak`
failure. A missing call or a failed restore also fails the test. Fixture
failures omit the prompt and payload in normal pytest and JUnit reports.
Avoid `--full-trace`, which can reveal test source and arguments. Keep values
out of test names and parameter IDs, which pytest prints independently.

## Services

Each service is an attribute of the app, and experimental like it.

| Service | For |
|---|---|
| `app.masking` | `detect`, `mask`, `unmask`, `mask_document`, and `format_of` |
| `app.sessions` | The vault's sessions: `list`, `get`, `find_token`, `export`, `prune`, with `vault_type` and `persistent` properties |
| `app.features` | Inspect with `list`, `get`, `configured`, and `options`. Manage the lifecycle with `running`, `enable`, and `disable` |
| `app.config` | Inspect with `files`, `show`, `get`, `explain`, `schema`, `routes`, and `check_forward_route`. Edit with `set` and `unset`, check with `validate`, and record trust in local files with `trust` |
| `app.audit` | The audit trail and the tap: `path`, `totals`, `records`, `conversation`, `tap_files`, with `enabled` and `tapping` properties |
| `app.plugins` | `list` shows configured plugins, registered components, and installed packages |
| `app.agents` | Manage launches with `list`, `plan`, `harvest`, `check`, `run`, and `serve` |
| `app.diagnostics` | Run `doctor` and `lint` |
| `app.inspection` | Inspect detection with `spans`, `preview`, and `explain`, and regexes with `patterns` and `check_pattern` |
| `app.workspace` | Use `scan` and `add` for discovered terms. Git hook operations use `codec`, `check_diff`, `check_staged`, `check_message`, and `install_hooks` |

[Python library](python-library.md#mask-without-holding-an-engine) has an
example with `app.masking` and `app.sessions`.

## Routes

`privyx proxy` and `privyx run` serve the routes of `app.router`, in both
proxy modes, before the proxy's own. A handler finds the engine at
`request.app.state.engine` and the settings at `request.app.state.settings`:

```python
from fastapi import Request


@app.router.get("/acme/sessions/{session_id}/count")
async def count(session_id: str, request: Request) -> dict[str, int]:
    session = await request.app.state.engine.vault.get(session_id)
    return {"values": len(session.mapping) if session else 0}
```

- A route that would take a path of `proxy.routes` stops startup: requests
  there must reach masking. A request on a masking path never reaches a
  plugin route either way. The `*` in a Gemini route stands for any segment,
  so `/acme/{item}` is refused for `/acme/cachedContents`; use
  `/acme/items/{item}`.
- `/health` and `/metrics` stay Privyx's.
- Routes are served on the proxy's port without authentication. A route that
  returns a session's mapping returns the original values to anyone who can
  reach the port.
- Add routes before `app.serve()`; one added later is not served.

## From a package

A package does the same in a `setup(app)` function, and the config names it
under `plugins.modules`. See
[Plugins from a package](plugins.md#plugins-from-a-package).

## Limits

- Code added here, like a plugin, runs in the process that sees unmasked
  text.
- `app.serve()` does not reload your code; restart it after a change.
