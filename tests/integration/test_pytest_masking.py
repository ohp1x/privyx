"""Run the opt-in plugin as an application would, including pytest's failure report."""

import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from privyx.detectors import LLMDetector

pytest_plugins = ["privyx.testing.pytest"]


def test_app_config(privyx_masking, tmp_path: Path, home: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "app.yaml"
    config.write_text(
        """
vault: {type: sqlite, dsn: never.db}
detectors:
  regex:
    terms:
      PROJECT: [apollo]
token:
  format: "[[{namespace}:{type}:{id}]]"
""",
        encoding="utf-8",
    )
    for _ in range(2):
        privyx_masking(
            config,
            "Tell ana@example.com about apollo and apollo",
            [("EMAIL", "ana@example.com"), ("PROJECT", "apollo"), ("PROJECT", "apollo")],
        )
    assert not (tmp_path / "never.db").exists()
    assert not (home / ".privyx").exists()


@pytest.mark.parametrize(
    ("detectors", "override"),
    [
        ("llm: true", None),
        ("scanner: {type: llm}", None),
        ("llm: false", "true"),
        ("llm: true", "false"),
    ],
)
def test_effective_detectors(privyx_masking, tmp_path, monkeypatch, detectors, override):
    def blocked(*args):
        pytest.fail("opened a remote detector or attempted network access")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(LLMDetector, "open", blocked)
    if override:
        monkeypatch.setenv("PRIVYX_DETECTORS__LLM__ENABLED", override)
    config = tmp_path / "app.yaml"
    config.write_text(f"detectors: {{{detectors}}}")
    if override == "false":
        privyx_masking(config, "ana@example.com", [("EMAIL", "ana@example.com")])
    else:
        with pytest.raises(pytest.fail.Exception, match="offline"):
            privyx_masking(config, "ana@example.com", [("EMAIL", "ana@example.com")])


def test_failure_reports(tmp_path: Path) -> None:
    (tmp_path / "app.yaml").write_text("{}")
    (tmp_path / "test_app.py").write_text(
        """
import json
import socket
import pytest
import httpx
from privyx.operators import PseudonymOperator

pytest_plugins = ["privyx.testing.pytest"]

@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def blocked(*args):
        pytest.fail("attempted network access")
    monkeypatch.setattr(socket.socket, "connect", blocked)

def test_restore_error(privyx_masking, monkeypatch):
    async def broken(self, text, session, context):
        raise ValueError(text)
    monkeypatch.setattr(PseudonymOperator, "deanonymize", broken)
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("EMAIL", "ana@example.com")])

def test_transport_error(privyx_masking, monkeypatch):
    async def broken(self, request):
        raise ValueError(request.content.decode())
    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", broken)
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("EMAIL", "ana@example.com")])

def test_leak(privyx_masking):
    privyx_masking("app.yaml", "payload-canary apollo", [("PROJECT", "apollo")])

def test_extra_field(privyx_masking, monkeypatch):
    send = httpx.MockTransport.handle_async_request
    async def leak(self, request):
        payload = json.loads(request.content)
        payload["extra"] = [{"copy": "ana@example.com"}]
        return await send(self, httpx.Request("POST", request.url, json=payload))
    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", leak)
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("EMAIL", "ana@example.com")])

def test_restore(privyx_masking, monkeypatch):
    async def broken(self, text, session, context):
        from privyx.core import TransformResult
        return TransformResult(text=text, transformations=[])
    monkeypatch.setattr(PseudonymOperator, "deanonymize", broken)
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("EMAIL", "ana@example.com")])

def test_skipped(privyx_masking, monkeypatch):
    async def skip(self, request):
        return httpx.Response(200, json={})
    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", skip)
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("EMAIL", "ana@example.com")])

def test_type(privyx_masking):
    privyx_masking("app.yaml", "payload-canary ana@example.com", [("PERSON", "ana@example.com")])

def test_count(privyx_masking):
    privyx_masking("app.yaml", "ana@example.com bob@example.com", [("EMAIL", "ana@example.com")])
"""
    )
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--showlocals", "--junitxml=report.xml"],
        cwd=tmp_path,
        env={**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=60,
    )
    report = result.stdout
    assert result.returncode == pytest.ExitCode.TESTS_FAILED, report
    assert "8 failed" in report
    junit = (tmp_path / "report.xml").read_text(encoding="utf-8")
    for output in (report, junit):
        assert output.count("chat exchange failed") >= 2
        for value in ("apollo", "example.com", "payload-canary", "messages", "<PRIVYX_"):
            assert value not in output
    assert report.count("upstream leak") >= 2
    for stage in (
        "restore mismatch",
        "upstream calls expected 1, got 0",
        "token type",
        "token count",
    ):
        assert stage in report
