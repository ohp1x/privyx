"""Diagnostics honor configuration without exposing credentials or leaving sessions."""

from __future__ import annotations

import importlib
import json
import os
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.cli.main import cli
from privyx.core import VaultError

doctor_module = importlib.import_module("privyx.cli.commands.doctor")


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in os.environ:
        if key.startswith("PRIVYX_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("PRIVYX_NO_DISCOVERY", "1")
    monkeypatch.chdir(tmp_path)


MIXED_PLUGIN = """
from privyx.agents import Agent
from privyx.anchors import HMACAnchor
from privyx.detectors import RegexDetector
from privyx.dialects import Dialect
from privyx.features import Feature
from privyx.operators import RedactOperator
from privyx.policies import StrictPolicy
from privyx.providers import GenericProvider
from privyx.secrets import SecretResolver
from privyx.vaults import MemoryVault


class ExampleResolver(SecretResolver):
    name = "example"

    def resolve(self, reference, path):
        raise AssertionError("the example resolver should not be used")


def setup(app):
    for base in (
        Agent,
        HMACAnchor,
        RegexDetector,
        Dialect,
        Feature,
        RedactOperator,
        StrictPolicy,
        GenericProvider,
        MemoryVault,
    ):
        app.add(type("Example", (base,), {"name": "example"}))
    app.add(ExampleResolver)
    app.add(type("SecondDetector", (RegexDetector,), {"name": "second"}))
"""

LISTENER_PLUGIN = """
from privyx.events import AppStarting


def setup(app):
    @app.on(AppStarting)
    async def ready(event):
        pass
"""


@pytest.mark.parametrize("source", [MIXED_PLUGIN, LISTENER_PLUGIN], ids=["mixed", "listener"])
def test_doctor_counts_the_components_plugin_list_shows(tmp_path: Path, source: str) -> None:
    plugin = tmp_path / "example_plugin.py"
    plugin.write_text(source, encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(f"plugins:\n  paths: [{plugin}]\n", encoding="utf-8")
    runner = CliRunner()
    args = ["-c", str(config)]

    listed = runner.invoke(cli, [*args, "plugin", "list", "--json"])
    diagnostic = runner.invoke(cli, [*args, "doctor", "--json"])
    shown = runner.invoke(cli, [*args, "doctor"])

    for result in (listed, diagnostic, shown):
        assert result.exit_code == 0, result.output
    inventory = json.loads(listed.stdout)
    assert inventory["loaded"] == [["plugins.paths", str(plugin)]]
    components = [(item["kind"], item["name"]) for item in inventory["components"]]
    check = next(item for item in json.loads(diagnostic.stdout) if item["name"] == "plugins")
    assert check["ok"] is True
    assert f"✓ plugins: {check['message']}" in shown.stdout

    if source == LISTENER_PLUGIN:
        assert components == []
        assert check["message"] == f"paths {[str(plugin)]} loaded no components"
    else:
        assert {kind for kind, _ in components} == {
            "agent",
            "anchor",
            "detector",
            "dialect",
            "feature",
            "operator",
            "policy",
            "provider",
            "secret",
            "vault",
        }
        assert len(components) == 11
        count, summary = check["message"].split(" — ")
        assert count == f"{len(components)} plugin(s)"
        families: dict[str, list[str]] = {}
        for kind, name in components:
            families.setdefault(kind, []).append(name)
        assert summary == ", ".join(
            f"{kind}: {', '.join(names)}" for kind, names in families.items()
        )


def test_doctor_redacts_url_credentials(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    url = "https://alice:example-password@example.com/v1?key=example-query#example-fragment"
    config.write_text(f"provider:\n  base_url: {url}\n")

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    assert "example.com/v1" in result.output
    for credential in ("alice", "example-password", "example-query", "example-fragment"):
        assert credential not in result.output


@pytest.mark.parametrize("passthrough", [False, True])
@pytest.mark.parametrize("empty_routes", [False, True])
def test_doctor_explains_strip_prefix_in_routes_check(
    tmp_path: Path, passthrough: bool, empty_routes: bool
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "provider:\n"
        "  base_url: https://router.example.com/api\n"
        "  path_mapping: {mode: prefix, strip_prefix: /v1}\n"
        f"proxy:\n  passthrough_unknown: {str(passthrough).lower()}\n"
        + ("  routes: {}\n" if empty_routes else ""),
        encoding="utf-8",
    )
    runner = CliRunner()
    args = ["-c", str(config), "doctor"]

    result = runner.invoke(cli, [*args, "--json"])
    shown = runner.invoke(cli, args)

    assert result.exit_code == shown.exit_code == int(empty_routes), (result.output, shown.output)
    check = next(item for item in json.loads(result.stdout) if item["name"] == "routes")
    assert check["ok"] is not empty_routes
    message = check["message"]
    assert f"{'✗' if empty_routes else '✓'} routes: {message}" in shown.stdout
    assert "outside prefix '/v1' return 404 before route matching" in message
    assert "Routes and the action for unlisted paths apply only within the prefix" in message
    if empty_routes:
        assert "no masking routes configured" in message
    else:
        assert "/api/chat (ollama)" in message
    assert ("WITHOUT body masking" if passthrough else "blocked (403)") in message


def _sessions(db: Path) -> list[tuple[str, str, float]]:
    with sqlite3.connect(db) as connection:
        return connection.execute("SELECT * FROM sessions ORDER BY session_id").fetchall()


@pytest.mark.parametrize("failure", [None, "vault", "proxy", "streaming"])
def test_doctor_cleans_only_its_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str | None
) -> None:
    from privyx.streaming import StreamRouter
    from privyx.vaults._sqlite import SQLiteVault

    config = tmp_path / "config.yaml"
    db = tmp_path / "vault.db"
    config.write_text(f"vault:\n  type: sqlite\n  dsn: {db}\n")
    runner = CliRunner()
    seeded = runner.invoke(
        cli, ["-c", str(config), "mask", "--session", "keep", "alice@example.com"]
    )
    assert seeded.exit_code == 0, seeded.output
    before = _sessions(db)
    assert len(before) == 1

    if failure == "vault":
        save = SQLiteVault.save

        async def fail_save(self, session, **kwargs):
            if "doctor-probe-key" in session.mapping:
                raise VaultError("probe save failed")
            return await save(self, session, **kwargs)

        monkeypatch.setattr(SQLiteVault, "save", fail_save)
    elif failure == "proxy":

        async def fail_request(*args, **kwargs):
            raise RuntimeError("probe request failed")

        monkeypatch.setattr("privyx.proxy._mask.transform_request", fail_request)
    elif failure == "streaming":

        def fail_stream(*args, **kwargs):
            raise RuntimeError("probe stream failed")

        monkeypatch.setattr(StreamRouter, "feed", fail_stream)

    for _ in range(2):
        result = runner.invoke(cli, ["-c", str(config), "doctor"])
        assert result.exit_code == (1 if failure else 0), result.output
        if failure:
            assert f"✗ {failure}:" in result.output
        assert _sessions(db) == before


@pytest.mark.parametrize(
    "contents, exercised",
    [
        (
            "detectors:\n  regex:\n    builtins: false\n    terms:\n      ORGANIZATION: [apollo]\n",
            True,
        ),
        (
            "detectors:\n  regex:\n    builtins: false\n    terms:\n      ORGANIZATION: [apollo]\n"
            "policy:\n  type: strict\n  allowed: [ORGANIZATION]\n",
            True,
        ),
        ("detectors:\n  regex:\n    disable: [EMAIL]\n", False),
        (
            "detectors:\n  regex:\n    builtins: false\n    patterns:\n"
            "      TICKET: 'TCK-[0-9]{4}'\n",
            False,
        ),
        ("policy:\n  type: strict\n  allowed: [ORGANIZATION]\n", False),
    ],
)
def test_doctor_respects_detector_and_policy_scope(
    tmp_path: Path, contents: str, exercised: bool
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(contents)

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    assert "apollo" not in result.output
    if exercised:
        assert "request transformed, 1 mapping(s) vaulted" in result.output
        assert "pseudonym restored across a split chunk" in result.output
    else:
        assert "proxy: skipped:" in result.output
        assert "streaming: skipped:" in result.output


@pytest.mark.parametrize("prefix", ["", "still visible: "])
def test_doctor_still_detects_a_broken_transform(
    monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    async def unchanged(payload, engine, session_id, **kwargs):
        payload["messages"][0]["content"] = prefix + payload["messages"][0]["content"]
        return payload

    monkeypatch.setattr("privyx.proxy._mask.transform_request", unchanged)
    result = CliRunner().invoke(cli, ["doctor"])

    assert result.exit_code == 1
    assert "✗ proxy:" in result.output


def test_doctor_still_detects_a_broken_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    from privyx.streaming import StreamRouter

    monkeypatch.setattr(StreamRouter, "feed", lambda self, chunk: [chunk])
    result = CliRunner().invoke(cli, ["doctor"])

    assert result.exit_code == 1
    assert "✗ streaming:" in result.output


def test_doctor_still_detects_a_broken_builtin_detector(monkeypatch: pytest.MonkeyPatch) -> None:
    from privyx.core import Detection
    from privyx.detectors import RegexDetector

    monkeypatch.setattr(RegexDetector, "detect_sync", lambda *args: Detection())

    result = CliRunner().invoke(cli, ["doctor"])

    assert result.exit_code == 1
    assert "✗ detector: configured detector missed the built-in email sample" in result.output


@pytest.mark.parametrize("term", ['apollo "test"', "apóllo", "apollo\nproject", "PERSON"])
def test_doctor_restores_configured_terms_without_printing_them(tmp_path: Path, term: str) -> None:
    import yaml

    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump({"detectors": {"regex": {"builtins": False, "terms": {"PERSON": [term]}}}})
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    assert "streaming: pseudonym restored across a split chunk" in result.output
    if term != "PERSON":
        assert term not in result.output


@pytest.mark.parametrize("operator", ["redact", "partial", "encrypt"])
def test_doctor_handles_configured_operators(tmp_path: Path, operator: str) -> None:
    config = tmp_path / "config.yaml"
    key = f"  key: '{'ab' * 32}'\n" if operator == "encrypt" else ""
    config.write_text(f"operator:\n  type: {operator}\n{key}")

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    if operator == "redact":
        assert "streaming: skipped: operator" in result.output
    else:
        assert "streaming: pseudonym restored across a split chunk" in result.output


def test_doctor_closes_vaults_when_cleanup_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx.vaults._sqlite import SQLiteVault

    config = tmp_path / "config.yaml"
    config.write_text(f"vault:\n  type: sqlite\n  dsn: {tmp_path / 'vault.db'}\n")
    close = SQLiteVault.close
    closed = []

    async def fail_delete(self, session_id):
        raise VaultError("probe cleanup failed")

    async def record_close(self):
        await close(self)
        closed.append(self)

    monkeypatch.setattr(SQLiteVault, "delete", fail_delete)
    monkeypatch.setattr(SQLiteVault, "close", record_close)

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 1
    assert result.output.count("probe cleanup failed") == 3
    assert len(closed) == 3


@pytest.mark.parametrize("mixed", [False, True])
@pytest.mark.parametrize("allowed", ["PERSON", "EMAIL"])
def test_doctor_never_sends_configured_terms_to_llm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mixed: bool, allowed: str
) -> None:
    import yaml

    term = "apollo-private"
    prompts = []

    class Client:
        async def complete(self, prompt):
            prompts.append(prompt)
            text = prompt.split("TEXT:\n", 1)[1]
            email = "alice@example.com"
            if email in text:
                start = text.index(email)
                return json.dumps([[start, start + len(email), "EMAIL", email]])
            return "[]"

    monkeypatch.setattr("privyx.detectors._llm._load_client", lambda *args: Client())
    local = {"builtins": False, "terms": {"PERSON": [term]}}
    # Unmixed, the terms come from a file below the one that turns them off.
    (tmp_path / "base.yaml").write_text(yaml.safe_dump({"detectors": {"regex": local}}))
    detectors = {"regex": local, "llm": {}} if mixed else {"regex": False, "llm": {}}
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "include": "base.yaml",
                "detectors": detectors,
                "policy": {"type": "strict", "allowed": [allowed]},
            }
        )
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    assert prompts
    assert all(term not in prompt for prompt in prompts)
    if allowed == "EMAIL":
        assert "proxy: request transformed, 1 mapping(s) vaulted" in result.output
        assert "streaming: pseudonym restored across a split chunk" in result.output
    else:
        assert "proxy: skipped:" in result.output
        assert "streaming: skipped:" in result.output


REMOTE_DETECTOR = """
from privyx.core import Detection
from privyx.detectors import Detector

SCANNED = []


class RemoteDetector(Detector):
    name = "remote-example"

    async def detect(self, text, context):
        SCANNED.append(text)
        return Detection()


def setup(app):
    app.add(RemoteDetector)
"""


def test_doctor_never_sends_configured_terms_to_plugin_detector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib
    import sys

    import yaml

    term = "apollo-private"
    (tmp_path / "remote_example_plugin.py").write_text(REMOTE_DETECTOR)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "remote_example_plugin", raising=False)
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "plugins": {"modules": ["remote_example_plugin"]},
                "detectors": {
                    "regex": {"builtins": False, "terms": {"PERSON": [term]}},
                    "remote-example": {},
                },
            }
        )
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == 0, result.output
    scanned = importlib.import_module("remote_example_plugin").SCANNED
    assert scanned
    assert all(term not in text for text in scanned)
    assert "proxy: skipped:" in result.output


@pytest.mark.parametrize("token, expected", [(None, 0), ("[TED-HIDDEN]", 0), ("", 0), ("TED", 1)])
def test_doctor_accounts_for_redaction_token(
    tmp_path: Path, token: str | None, expected: int
) -> None:
    import yaml

    operator = {"type": "redact"}
    if token is not None:
        operator["text"] = token
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "detectors": {"regex": {"builtins": False, "terms": {"PERSON": ["TED"]}}},
                "operator": operator,
            }
        )
    )

    result = CliRunner().invoke(cli, ["-c", str(config), "doctor"])

    assert result.exit_code == expected, result.output
    assert ("✗ proxy:" in result.output) == bool(expected)


def test_doctor_does_not_create_the_anchor_key(tmp_path: Path) -> None:
    from privyx.security.keys import default_anchor_secret_path

    result = CliRunner().invoke(cli, ["doctor"])

    assert "anchor=hmac" in result.output
    assert not default_anchor_secret_path().exists()


@pytest.mark.parametrize(
    ("content", "expected"),
    [(None, "✓ anchor key: "), ("", "✗ anchor key: "), ("k" * 64, "✓ anchor key: ")],
)
def test_doctor_checks_the_anchor_key_without_creating_it(
    content: str | None, expected: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key = tmp_path / "keys" / "anchor.key"
    monkeypatch.setenv("PRIVYX_ANCHOR_KEY_PATH", str(key))
    if content is not None:
        key.parent.mkdir()
        key.write_text(content)

    result = CliRunner().invoke(cli, ["doctor"])

    assert expected in result.output
    assert key.exists() == (content is not None)


def test_doctor_checks_settings_and_folders_others_can_write(home: Path) -> None:
    folder = home / ".privyx"
    folder.mkdir()
    folder.chmod(0o775)
    settings = folder / "settings.yaml"
    settings.write_text("log:\n  level: info\n", encoding="utf-8")
    settings.chmod(0o644)

    result = CliRunner().invoke(cli, ["doctor"])

    assert f"{settings} (0o644): run 'chmod 600 {settings}'" in result.output
    assert f"{folder} (0o775): run 'chmod 700 {folder}'" in result.output
    settings.chmod(0o600)
    folder.chmod(0o755)  # others may read the names in it, not replace the files
    assert "✓ permissions: 1 sensitive file(s) owner-only (0600)" in (
        CliRunner().invoke(cli, ["doctor"]).output
    )


def test_doctor_moves_files_out_of_a_shared_folder_instead_of_closing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared = tmp_path / "shared"  # as /tmp: others must keep writing to it
    shared.mkdir()
    shared.chmod(0o777)
    log = shared / "audit.log"
    log.touch(mode=0o600)
    monkeypatch.setenv("PRIVYX_FEATURES__AUDIT__PATH", str(log))

    result = CliRunner().invoke(cli, ["doctor"])

    assert f"{shared} (0o777) lets others write there: move audit.log to a folder" in result.output
    assert f"chmod 700 {shared}" not in result.output


@pytest.fixture
def forward_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    def no_network(*args, **kwargs):
        pytest.fail("forward doctor opened a listener or contacted an upstream")

    monkeypatch.setattr("socket.socket.bind", no_network)
    monkeypatch.setattr("socket.socket.connect", no_network)
    monkeypatch.setattr("socket.getaddrinfo", no_network)
    return {
        "proxy": {
            "mode": "forward",
            "passthrough_unknown": True,
            "forward": {
                "auth": {"username": "test-user", "password": "example-proxy-password"},
                "ca_dir": str(tmp_path.resolve() / "ca"),
                "protect": [
                    {
                        "origin": "http://llm.example.test:8080",
                        "dialects": ["openai"],
                        "path_prefix": "/api",
                    }
                ],
                "bypass": ["https://assets.example.test", "https://blocked.example.test"],
                "block": ["https://blocked.example.test"],
            },
        }
    }


def _forward_cli(config: dict, *args: str):
    import yaml

    Path("forward.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    return CliRunner().invoke(cli, ["-c", "forward.yaml", *args])


def _forward_checks(config: dict, *, exit_code: int = 0) -> dict:
    result = _forward_cli(config, "doctor", "--json")
    assert result.exit_code == exit_code, result.output
    checks = json.loads(result.stdout)
    assert all(check.keys() == {"name", "ok", "message"} for check in checks)
    auth = config["proxy"]["forward"]["auth"]
    assert all(value not in result.output for value in auth.values())
    return {check["name"]: check for check in checks}


def test_forward_doctor_reports_effective_routes_without_a_ca(forward_config: dict) -> None:
    pytest.importorskip("cryptography")
    found = _forward_checks(forward_config)
    readiness = found["forward readiness"]
    assert readiness["ok"] and "interception CA unnecessary" in readiness["message"]
    assert found["traffic"]["ok"] and "Skipped: configuration only" in found["traffic"]["message"]

    result = _forward_cli(forward_config, "config", "routes", "--json")
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    message = found["routes"]["message"]
    assert found["routes"]["ok"]
    for route in report["routes"]:
        path, dialect = route["path"], route["dialect"]
        assert (path if dialect == "bypass" else f"{path} ({dialect})") in message
    assert "Protect: http://llm.example.test:8080/api/chat/completions (openai)" in message
    assert "Bypass (unmasked HTTPS): https://assets.example.test." in message
    assert (
        "Block: https://blocked.example.test, unlisted origins and unlisted Protect paths"
        in message
    )
    assert report["other"] == "403"
    assert not Path(forward_config["proxy"]["forward"]["ca_dir"]).exists()


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        ("missing extra", "privyx[forward] extra"),
        ("non-loopback", "server.host to be 127.0.0.1 or ::1"),
        ("username", "printable ASCII proxy username"),
        ("password", "private 16–256 character ASCII secret"),
        ("ambiguous origin", "both Protect and Bypass"),
        ("no TLS consent", "tls_interception: true"),
        ("missing CA", "Forward CA is not initialized"),
        ("corrupt CA", "invalid certificate or key"),
        ("missing bundle", "Cannot load proxy.forward.upstream_ca_bundle"),
        ("invalid bundle", "Cannot load proxy.forward.upstream_ca_bundle"),
        ("local CA in bundle", "cannot also be trusted as an upstream CA"),
    ],
)
def test_forward_doctor_reports_startup_errors(
    forward_config: dict, monkeypatch: pytest.MonkeyPatch, failure: str, expected: str
) -> None:
    from privyx.security import ForwardCA

    forward = forward_config["proxy"]["forward"]
    ca_path = Path(forward["ca_dir"])
    bundle = Path("upstream.pem")
    if failure == "missing extra":
        from importlib.util import find_spec

        monkeypatch.setattr(
            "importlib.util.find_spec",
            lambda module: None if module == "cryptography" else find_spec(module),
        )
    else:
        pytest.importorskip("cryptography")

    if failure == "non-loopback":
        forward_config["server"] = {"host": "0.0.0.0"}
    elif failure == "username":
        forward["auth"]["username"] = "user:invalid"
    elif failure == "password":
        forward["auth"]["password"] = "too-short"
    elif failure == "ambiguous origin":
        forward["protect"][0]["origin"] = "https://assets.example.test"
    elif failure in {"no TLS consent", "missing CA", "corrupt CA", "local CA in bundle"}:
        forward["protect"][0]["origin"] = "https://llm.example.test"
        forward["tls_interception"] = failure != "no TLS consent"
        if failure in {"corrupt CA", "local CA in bundle"}:
            root = ForwardCA(ca_path).init()
            if failure == "corrupt CA":
                (ca_path / "root.private.pem").write_bytes(b"damaged-test-material")
            else:
                bundle.write_bytes(root.public_pem)
                forward["upstream_ca_bundle"] = str(bundle)
    elif failure in {"missing bundle", "invalid bundle"}:
        forward["upstream_ca_bundle"] = str(bundle)
        if failure == "invalid bundle":
            bundle.write_bytes(b"invalid-test-bundle")

    before = {path.name: path.read_bytes() for path in ca_path.glob("*")}
    result = _forward_checks(forward_config, exit_code=1)["forward readiness"]
    assert not result["ok"]
    assert expected in result["message"]
    assert "damaged-test-material" not in result["message"]
    assert {path.name: path.read_bytes() for path in ca_path.glob("*")} == before
    assert ca_path.exists() == bool(before)


@pytest.mark.parametrize("valid_staging", [True, False])
def test_forward_doctor_checks_https_staging_without_cleaning(
    forward_config: dict, valid_staging: bool
) -> None:
    from privyx.security import ForwardCA, ForwardCAError

    pytest.importorskip("cryptography")
    forward = forward_config["proxy"]["forward"]
    forward["protect"][0]["origin"] = "https://llm.example.test"
    forward["tls_interception"] = True
    ca_path = Path(forward["ca_dir"])
    ca = ForwardCA(ca_path)
    status = ca.init()
    pending = ca_path / ".root.pending"
    if os.name == "nt" and valid_staging:
        windows = importlib.import_module("privyx.security._forward_ca_windows")
        with windows.open_state(ca_path, create=False) as state:
            with state.open_file(
                pending.name, windows.win32con.GENERIC_WRITE, windows.win32con.CREATE_NEW
            ):
                pass
    else:
        pending.write_bytes(b"interrupted staging fixture")
        if os.name == "posix":
            pending.chmod(0o600 if valid_staging else 0o644)

    staged = pending.read_bytes()
    mode = pending.stat().st_mode
    check = _forward_checks(forward_config, exit_code=int(not valid_staging))["forward readiness"]
    assert check["ok"] is valid_staging
    assert pending.read_bytes() == staged
    assert pending.stat().st_mode == mode
    assert ca.status() == status
    if valid_staging:
        assert "interception CA loaded" in check["message"]
        assert ca.load() == status
        assert not pending.exists()
    else:
        assert "permissions" in check["message"]
        with pytest.raises(ForwardCAError, match="permissions"):
            ca.load()
        assert pending.read_bytes() == staged
