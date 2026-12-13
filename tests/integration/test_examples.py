"""Every script in ``examples/`` runs.

Nothing else exercises them, and the docs embed them, so one that breaks
(``fastapi_gateway.py`` once did) would go unnoticed and be shown to readers.
"""

from __future__ import annotations

import os
import runpy
from pathlib import Path

import pytest
import uvicorn

EXAMPLES = sorted((Path(__file__).parents[2] / "examples").glob("*.py"))


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.stem)
async def test_example_runs(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def serve(self: uvicorn.Server, *args: object, **kwargs: object) -> None:
        """Return at once instead of listening until Ctrl-C."""

    if path.stem == "fastapi_gateway":
        monkeypatch.setattr(uvicorn.Server, "serve", serve)
    if path.stem == "async_openai":
        pytest.importorskip("openai")
    await runpy.run_path(str(path))["main"]()


@pytest.mark.parametrize("settings", ["file", "environment"])
async def test_structured_output_uses_its_own_masking_settings(
    settings: str, home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    token_format = "{type}_{id}@example.com"
    if settings == "file":
        config = home / "config.yaml"
        config.write_text(
            "detectors: {regex: false}\npolicy: {type: strict, allowed: [PHONE]}\n"
            "operator: {type: redact}\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("PRIVYX_CONFIG", str(config))
    else:
        monkeypatch.setenv("PRIVYX_DETECTORS__REGEX__DISABLE", '["EMAIL"]')
        monkeypatch.setenv("PRIVYX_POLICY__TYPE", "strict")
        monkeypatch.setenv("PRIVYX_POLICY__ALLOWED", '["PHONE"]')
        monkeypatch.setenv("PRIVYX_OPERATOR__TYPE", "redact")
        monkeypatch.setenv("PRIVYX_TOKEN__FORMAT", token_format)

    await runpy.run_path(str(next(p for p in EXAMPLES if p.stem == "structured_output")))["main"]()

    assert capsys.readouterr().out.splitlines() == [
        "Masked JSON rejected at both email fields.",
        "Restored JSON passed strict validation for 2 contacts.",
    ]
    if settings == "environment":
        assert os.environ["PRIVYX_TOKEN__FORMAT"] == token_format
