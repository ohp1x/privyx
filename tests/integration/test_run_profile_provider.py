"""A provider written in the config reaches a built-in profile, with its key.

The fake ``claude`` sends the client's own login; the upstream accepts only
Privyx's key, so a launch that drops the key answers 401.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

KEY = "sk-" + "ant-fake-router"
CLIENT_LOGIN = "client-login-token"

_AGENT = """\
#!{python}
import json, os, urllib.error, urllib.request
base = os.environ["ANTHROPIC_BASE_URL"]
body = json.dumps({{"model": "test", "max_tokens": 8,
                    "messages": [{{"role": "user", "content": "hello"}}]}}).encode()
request = urllib.request.Request(base + "/v1/messages", data=body, headers={{
    "content-type": "application/json", "anthropic-version": "2023-06-01",
    "x-api-key": "{login}"}})
try:
    with urllib.request.urlopen(request, timeout=30) as response:
        print("STATUS=" + str(response.status))
except urllib.error.HTTPError as error:
    print("STATUS=" + str(error.code))
"""


def _upstream(seen: list[str]) -> ThreadingHTTPServer:
    """A router that answers 200 to Privyx's key and 401 to anything else."""

    class Router(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["content-length"]))
            seen.append(self.headers.get("x-api-key") or "")
            ok = self.headers.get("x-api-key") == KEY
            data = json.dumps(
                {
                    "id": "msg_test",
                    "type": "message",
                    "role": "assistant",
                    "model": "test",
                    "content": [{"type": "text", "text": "ok"}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 1},
                }
            ).encode()
            self.send_response(200 if ok else 401)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: object) -> None:
            pass

    return ThreadingHTTPServer(("127.0.0.1", 0), Router)


@pytest.mark.skipif(os.name != "posix", reason="the fake agent is a POSIX script")
def test_a_written_provider_sends_its_key_from_a_built_in_profile(tmp_path: Path) -> None:
    privyx = shutil.which("privyx")
    if privyx is None:
        pytest.skip("privyx is not installed in this environment")
    seen: list[str] = []
    router = _upstream(seen)
    threading.Thread(target=router.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{router.server_address[1]}"
        config = tmp_path / "privyx.yaml"
        config.write_text(
            yaml.safe_dump({"provider": {"type": "generic", "base_url": url, "api_key": KEY}})
        )
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        agent = bin_dir / "claude"
        agent.write_text(_AGENT.format(python=sys.executable, login=CLIENT_LOGIN))
        agent.chmod(0o755)
        home = tmp_path / "home"
        home.mkdir()
        env = {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(home),
            "PRIVYX_NO_DISCOVERY": "1",
        }

        result = subprocess.run(
            [privyx, "-c", str(config), "run", "claude"],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
    finally:
        router.shutdown()

    assert "STATUS=200" in result.stdout, result.stdout + result.stderr
    assert "  provider generic [" in result.stderr  # the header names the provider in use
    assert seen == [KEY]  # the client's login was replaced, not forwarded
