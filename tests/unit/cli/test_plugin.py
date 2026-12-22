"""Generate a detector and exercise it through the public CLI and test suite."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.cli.main import cli

NEW = ["plugin", "new", "detector", "--name"]


@pytest.mark.parametrize("name", ["acme_id", "on"])
def test_new_detector_runs_with_its_config_and_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "privyx.yaml"
    config.write_text("unknown_setting: example\n", encoding="utf-8")
    runner = CliRunner()
    created = runner.invoke(cli, ["-c", str(config), *NEW, name])

    assert created.exit_code == 0, created.output
    assert config.read_text(encoding="utf-8") == "unknown_setting: example\n"
    project = tmp_path / name
    assert {path.name for path in project.iterdir()} == {
        "detector.py",
        "privyx.yaml",
        "test_detector.py",
    }

    monkeypatch.chdir(project)
    flags = ["-c", "privyx.yaml"]
    listed = runner.invoke(cli, [*flags, "plugin", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    inventory = json.loads(listed.stdout)
    assert inventory["loaded"] == [["plugins.paths", "./detector.py"]]
    assert inventory["components"] == [
        {"kind": "detector", "name": name, "source": "detector.py", "extends": None}
    ]

    found = runner.invoke(cli, [*flags, "detect", "--json", "Order DEMO-1234"])
    assert found.exit_code == 0, found.output
    assert json.loads(found.stdout) == {
        "findings": [{"start": 6, "end": 15, "category": name.upper()}]
    }

    clean = runner.invoke(cli, [*flags, "detect", "--json", "Order DEMO-123"])
    assert clean.exit_code == 0, clean.output
    assert json.loads(clean.stdout) == {"findings": []}

    tested = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_detector.py"],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert tested.returncode == 0, tested.stdout + tested.stderr


@pytest.mark.parametrize(
    ("name", "error"),
    [
        ("regex", "built-in detector"),
        ("presidio", "built-in detector"),
        ("llm", "built-in detector"),
        ("", "must start with"),
        ("7acme", "must start with"),
        ("Acme", "must start with"),
        ("acme-id", "must start with"),
        ("acme_", "must start with"),
        ("acme__id", "must start with"),
        ("../outside", "must start with"),
        ("nested/acme", "must start with"),
        (r"nested\acme", "must start with"),
    ],
)
def test_new_detector_refuses_invalid_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, error: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)

    refused = CliRunner().invoke(cli, [*NEW, name])

    assert refused.exit_code != 0
    assert error in refused.stderr
    assert list(project.iterdir()) == []
    assert list(tmp_path.iterdir()) == [project]


def test_new_detector_preserves_edited_files_on_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    created = runner.invoke(cli, [*NEW, "acme_id"])
    assert created.exit_code == 0, created.output

    project = tmp_path / "acme_id"
    detector = project / "detector.py"
    detector.write_text("# A detector under development\n", encoding="utf-8")
    before = {path.name: path.read_bytes() for path in project.iterdir()}

    refused = runner.invoke(cli, [*NEW, "acme_id"])

    assert refused.exit_code != 0
    assert "already exists" in refused.stderr
    assert {path.name: path.read_bytes() for path in project.iterdir()} == before


def test_new_detector_preserves_an_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    file = tmp_path / "acme_id"
    file.write_text("keep this file\n", encoding="utf-8")

    refused = CliRunner().invoke(cli, [*NEW, file.name])

    assert refused.exit_code != 0
    assert "already exists" in refused.stderr
    assert file.read_text(encoding="utf-8") == "keep this file\n"

NEW_PROVIDER = ["plugin", "new", "provider", "--name"]


def test_new_provider_generates_importable_project_and_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, [*NEW_PROVIDER, "acme_provider"])
    assert result.exit_code == 0, result.output
    project = tmp_path / "acme_provider"
    assert {path.name for path in project.iterdir()} == {
        "provider.py",
        "privyx.yaml",
        "test_provider.py",
    }
    tested = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_provider.py"],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert tested.returncode == 0, tested.stdout + tested.stderr


@pytest.mark.parametrize("name", ["generic", "openai", "Acme", "../outside"])
def test_new_provider_refuses_builtin_and_invalid_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.chdir(tmp_path)
    refused = CliRunner().invoke(cli, [*NEW_PROVIDER, name])
    assert refused.exit_code != 0
    assert list(tmp_path.iterdir()) == []


NEW_POLICY = ["plugin", "new", "policy", "--name"]


def test_new_policy_generates_importable_project_and_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, [*NEW_POLICY, "acme"])
    assert result.exit_code == 0, result.output
    project = tmp_path / "acme"
    assert {path.name for path in project.iterdir()} == {
        "policy.py",
        "privyx.yaml",
        "test_policy.py",
    }
    tested = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_policy.py"],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert tested.returncode == 0, tested.stdout + tested.stderr


@pytest.mark.parametrize("name", ["default", "strict", "Acme", "../outside"])
def test_new_policy_refuses_builtin_and_invalid_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.chdir(tmp_path)
    refused = CliRunner().invoke(cli, [*NEW_POLICY, name])
    assert refused.exit_code != 0
    assert list(tmp_path.iterdir()) == []


def test_new_policy_preserves_existing_target_and_cleans_failed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "acme"
    target.write_text("keep\n", encoding="utf-8")
    refused = CliRunner().invoke(cli, [*NEW_POLICY, "acme"])
    assert refused.exit_code != 0
    assert target.read_text(encoding="utf-8") == "keep\n"

    target.unlink()
    original = Path.write_text
    calls = 0

    def fail_after_one(path: Path, *args: object, **kwargs: object) -> int:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_after_one)
    failed = CliRunner().invoke(cli, [*NEW_POLICY, "acme"])
    assert failed.exit_code != 0
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


NEW_OPERATOR = ["plugin", "new", "operator", "--name"]


def test_new_operator_loads_config_and_runs_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    active = tmp_path / "privyx.yaml"
    active.write_text("unknown_setting: example\n")
    created = runner.invoke(cli, ["-c", str(active), *NEW_OPERATOR, "on"])
    assert created.exit_code == 0, created.output
    assert active.read_text() == "unknown_setting: example\n"
    project = tmp_path / "on"
    monkeypatch.chdir(project)
    listed = runner.invoke(cli, ["-c", "privyx.yaml", "plugin", "list", "--json"])
    assert listed.exit_code == 0, listed.output
    assert json.loads(listed.stdout)["components"] == [
        {"kind": "operator", "name": "on", "source": "sample_operator.py", "extends": "redact"}
    ]
    masked = runner.invoke(
        cli, ["-c", "privyx.yaml", "mask", "mail alice@example.com or bob@example.org"]
    )
    assert masked.exit_code == 0, masked.output
    assert masked.stdout.strip() == "mail [HIDDEN] or [HIDDEN]"
    tested = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_operator.py"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert tested.returncode == 0, tested.stdout + tested.stderr


@pytest.mark.parametrize("name", ["redact", "pseudonym", "Acme", "../outside"])
def test_new_operator_refuses_invalid_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.chdir(tmp_path)
    refused = CliRunner().invoke(cli, [*NEW_OPERATOR, name])
    assert refused.exit_code != 0
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("command", [NEW_OPERATOR, ["plugin", "new", "secret", "--name"]])
def test_new_plugin_preserves_target_and_cleans_failed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "acme"
    target.mkdir()
    marker = target / "keep"
    marker.write_text("existing")
    refused = CliRunner().invoke(cli, [*command, "acme"])
    assert "already exists" in refused.stderr
    assert list(target.iterdir()) == [marker]
    assert marker.read_text() == "existing"

    original = Path.open

    def fail_on_config(path: Path, *args: object, **kwargs: object):
        if path.name == "privyx.yaml" and args == ("x",):
            raise OSError("simulated write failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_on_config)
    failed = CliRunner().invoke(cli, [*command, "another"])
    assert "simulated write failure" in failed.stderr
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize("name", ["op", "keychain", "https", "acme_id", "Acme", "../x", "é"])
def test_new_secret_refuses_invalid_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, ["plugin", "new", "secret", "--name", name])
    assert result.exit_code == 2
    assert "--name" in result.stderr
    assert list(tmp_path.iterdir()) == []


def test_new_secret_loads_config_and_runs_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from privyx import load_config

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, ["plugin", "new", "secret", "--name", "on"])
    assert result.exit_code == 0, result.output
    project = tmp_path / "on"
    monkeypatch.chdir(project)
    monkeypatch.setenv("ON_SECRET_TOKEN", "offline-example")
    assert load_config(project / "privyx.yaml").provider.api_key == "offline-example"
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_secret.py"],
        cwd=project, check=True, timeout=60,
    )


@pytest.mark.parametrize(("name", "status"), [("acme", 0), ("bad_name", 2)])
def test_new_secret_preserves_legacy_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, status: int
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    for variable, directory, filename in [
        ("XDG_CONFIG_HOME", "config", "anchor.key"),
        ("XDG_STATE_HOME", "state", "audit.log"),
    ]:
        root = tmp_path / directory
        monkeypatch.setenv(variable, str(root))
        (root / "privyx").mkdir(parents=True)
        (root / "privyx" / filename).write_text("example")

    result = CliRunner().invoke(cli, ["plugin", "new", "secret", "--name", name])

    assert result.exit_code == status, result.output
    assert not (tmp_path / ".privyx").exists()
    assert (tmp_path / "config/privyx/anchor.key").read_text() == "example"
    assert (tmp_path / "state/privyx/audit.log").read_text() == "example"
