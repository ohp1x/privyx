"""The detect command explains and previews one selected detector result."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from privyx.app import Privyx
from privyx.cli.main import cli
from privyx.core import Context, Detection, FallbackDetection, Session, Span, TransformResult
from privyx.detectors import Detector, RegexDetector, _llm
from privyx.operators import RedactOperator
from privyx.policies import Policy, StrictPolicy

_FOUND = '[[0, 6, "PROJECT", "apollo"]]'


class _OfflineClient:
    def __init__(self, *replies: str | Exception) -> None:
        self.replies = replies
        self.calls = 0

    async def complete(self, prompt: str) -> str:
        reply = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        if isinstance(reply, Exception):
            raise reply
        return reply


def _config(tmp_path: Path, *, allowed: str = "PROJECT", fallback: bool = False) -> Path:
    config = tmp_path / "config.yaml"
    config.write_text(
        "detectors:\n  regex: false\n  offline:\n    type: llm\n"
        f"    llm_fallback_on_error: {str(fallback).lower()}\n"
        "    cache: false\n"
        f"policy:\n  type: strict\n  allowed: [{allowed}]\n"
        "operator:\n  type: redact\n",
        encoding="utf-8",
    )
    return config


def _client(monkeypatch: pytest.MonkeyPatch, *replies: str | Exception) -> _OfflineClient:
    client = _OfflineClient(*replies)
    monkeypatch.setattr(_llm, "_load_client", lambda *args: client)
    return client


@pytest.mark.parametrize("transform", [False, True], ids=["spans", "transform"])
@pytest.mark.parametrize("explain", [False, True], ids=["plain", "explain"])
@pytest.mark.parametrize("no_policy", [False, True], ids=["policy", "no-policy"])
@pytest.mark.parametrize("allowed", ["PROJECT", "EMAIL"], ids=["keeps", "drops"])
def test_detect_scans_and_selects_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transform: bool,
    explain: bool,
    no_policy: bool,
    allowed: str,
) -> None:
    client = _client(monkeypatch, _FOUND)
    config = _config(tmp_path, allowed=allowed)
    select_calls = []
    decide = StrictPolicy.decide_sync

    def counted(self: StrictPolicy, detection: Detection, context: Context) -> Detection:
        select_calls.append(context)
        return decide(self, detection, context)

    monkeypatch.setattr(StrictPolicy, "decide_sync", counted)
    flags = (
        (["--transform"] if transform else [])
        + (["--explain"] if explain else [])
        + (["--no-policy"] if no_policy else [])
    )
    result = CliRunner().invoke(cli, ["-c", str(config), "detect", *flags, "apollo"])

    assert result.exit_code == 0, result.output
    assert client.calls == 1
    assert len(select_calls) == (0 if no_policy else 1)
    selected = no_policy or allowed == "PROJECT"
    assert ("\n\n[REDACTED]\n" in result.stdout) == (selected and transform)
    if explain:
        assert "found by  offline (llm): PROJECT" in result.stdout
        assert ("        masked\n" in result.stdout) == selected
    elif not selected:
        assert result.stdout == "No sensitive entities detected.\n"


@pytest.mark.parametrize(
    ("replies", "first_found"),
    [
        ((_FOUND, _FOUND, "[]"), True),
        ((_FOUND, "[]"), True),
        (("[]", _FOUND), False),
    ],
    ids=["changed-preview", "missing-preview", "preview-without-findings"],
)
def test_explanation_and_preview_share_the_primary_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replies: tuple[str, ...],
    first_found: bool,
) -> None:
    client = _client(monkeypatch, *replies)
    config = _config(tmp_path)
    result = CliRunner().invoke(
        cli, ["-c", str(config), "detect", "--explain", "--transform", "apollo"]
    )

    assert result.exit_code == 0, result.output
    if first_found:
        assert "        masked\n\n[REDACTED]\n" in result.stdout
    else:
        assert result.stdout == "No sensitive entities detected.\n"
    assert client.calls == 1


def test_plain_preview_uses_first_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(monkeypatch, _FOUND, "[]")
    result = CliRunner().invoke(
        cli, ["-c", str(_config(tmp_path)), "detect", "--transform", "apollo"]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.endswith("\n\n[REDACTED]\n")
    assert client.calls == 1


def test_json_output_scans_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, _FOUND)
    config = _config(tmp_path)
    result = CliRunner().invoke(cli, ["-c", str(config), "detect", "--json", "apollo"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "findings": [{"start": 0, "end": 6, "category": "PROJECT"}]
    }
    assert result.stderr == ""
    assert client.calls == 1


async def test_standalone_inspection_scans_independently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(monkeypatch, _FOUND, "[]", _FOUND)
    inspection = Privyx(config=_config(tmp_path)).inspection

    assert len(await inspection.spans("apollo")) == 1
    assert await inspection.preview("apollo") == "apollo"
    explained = await inspection.explain("apollo")
    assert len(explained) == 1
    assert explained[0].outcome == "masked"
    assert client.calls == 3


def test_llm_fallback_preview_is_not_rescanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(monkeypatch, RuntimeError("offline error"), "[]")
    config = _config(tmp_path, allowed="EMAIL", fallback=True)
    result = CliRunner().invoke(
        cli,
        ["-c", str(config), "detect", "--explain", "--transform", "ana@example.com"],
    )
    assert result.exit_code == 0, result.output
    assert "        masked\n\n[REDACTED]\n" in result.stdout
    assert client.calls == 1


@pytest.mark.parametrize("no_policy", [False, True], ids=["policy", "no-policy"])
def test_composite_reuses_selected_detection_and_context(
    monkeypatch: pytest.MonkeyPatch, no_policy: bool
) -> None:
    primary: list[Context] = []
    considered: list[Detection] = []
    selected: list[Detection] = []
    preview: list[tuple[Detection, Context]] = []

    class Preferred(Detector):
        name = "preferred"

        async def detect(self, text: str, context: Context) -> Detection:
            primary.append(context)
            outer = Span(0, 6, "OUTER", text)
            inner = Span(1, 4, "INNER", text[1:4])
            return FallbackDetection([outer], [(inner, outer)], cacheable=False)

    class Duplicate(Detector):
        name = "duplicate"

        async def detect(self, text: str, context: Context) -> Detection:
            primary.append(context)
            return Detection([Span(0, 6, "OUTER", text)])

    class KeepInner(Policy):
        name = "keep-inner"

        def decide_sync(self, detection: Detection, context: Context) -> Detection:
            considered.append(detection)
            assert context is primary[0]
            assert sum(s.entity_type == "OUTER" for s in detection.spans) == 1
            result = Detection(
                [s for s in detection.spans if s.entity_type == "INNER"],
                cacheable=detection.cacheable,
            )
            selected.append(result)
            return result

    class RecordPreview(RedactOperator):
        name = "record-preview"

        async def pseudonymize(
            self, text: str, detection: Detection, session: Session, context: Context
        ) -> TransformResult:
            preview.append((detection, context))
            return await super().pseudonymize(text, detection, session, context)

    app = Privyx(
        detectors={
            "regex": False,
            "preferred": {"cache": False},
            "duplicate": {"cache": False},
        },
        policy={"type": "keep-inner"},
        operator={"type": "record-preview"},
    )
    for component in (Preferred, Duplicate, KeepInner, RecordPreview):
        app.add(component)
    monkeypatch.setattr("privyx.app.Privyx", lambda: app)
    flags = ["--no-policy"] if no_policy else []
    result = CliRunner().invoke(cli, ["detect", "--explain", "--transform", *flags, "apollo"])

    assert result.exit_code == 0, result.output
    assert len(primary) == 2 and primary[0] is primary[1]
    shown, context = preview[0]
    assert context is primary[0]
    assert not shown.cacheable
    assert "found by  preferred: OUTER" in result.stdout
    assert "found by  duplicate: OUTER" in result.stdout
    if no_policy:
        assert not considered
        assert isinstance(shown, FallbackDetection)
        assert len(shown.spans) == 1
        assert result.stdout.endswith("\n\n[REDACTED]\n")
    else:
        assert len(considered) == 2  # Reconsideration of alternatives, not another scan.
        assert shown is selected[-1]
        assert "partly masked" in result.stdout
        assert result.stdout.endswith("\n\na[REDACTED]lo\n")


def test_explain_does_not_treat_plugin_options_as_regex_variants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scans: list[Context] = []

    class CustomDetector(Detector):
        name = "custom"

        class Options(Detector.Options):
            decode: bool = True
            normalize: bool = True

        async def detect(self, text: str, context: Context) -> Detection:
            scans.append(context)
            return Detection([Span(0, 6, "PROJECT", text)])

    app = Privyx(
        detectors={"regex": False, "custom": {"decode": True, "normalize": True}},
        operator={"type": "redact"},
    )
    app.add(CustomDetector)
    monkeypatch.setattr("privyx.app.Privyx", lambda: app)
    result = CliRunner().invoke(cli, ["detect", "--explain", "--transform", "apollo"])

    assert result.exit_code == 0, result.output
    assert result.stdout.endswith("\n\n[REDACTED]\n")
    assert len(scans) == 1


def test_regex_provenance_has_separate_variants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contexts: list[Context] = []
    detect = RegexDetector.detect

    async def counted(self: RegexDetector, text: str, context: Context) -> Detection:
        contexts.append(context)
        return await detect(self, text, context)

    monkeypatch.setattr(RegexDetector, "detect", counted)
    config = tmp_path / "config.yaml"
    config.write_text(
        "detectors:\n  regex:\n    builtins: false\n"
        "    decode: true\n    normalize: true\n"
        "    terms: {PROJECT: [apollo]}\n    patterns: {PROJECT: 'apollo[0-9]+'}\n"
        "operator:\n  type: redact\n",
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        cli, ["-c", str(config), "detect", "--explain", "--transform", "apollo"]
    )
    assert result.exit_code == 0, result.output
    assert "found by  regex: terms PROJECT" in result.stdout
    assert result.stdout.endswith("\n\n[REDACTED]\n")
    assert len(contexts) == 4  # Primary plus decode, normalize, and terms-only variants.
    assert len({id(context) for context in contexts}) == len(contexts)


@pytest.mark.parametrize("flags", [[], ["--explain", "--transform"]])
def test_no_enabled_detector_is_a_config_error(tmp_path: Path, flags: list[str]) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("detectors:\n  regex: false\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["-c", str(config), "detect", *flags, "apollo"])
    assert result.exit_code == 1
    assert "no detector is on" in result.stderr
