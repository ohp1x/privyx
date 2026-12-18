"""The local detector and proxy use deterministic scores without model assets."""

from __future__ import annotations

import builtins
import json
import os
import sys
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from privyx import Privyx
from privyx.core import ConfigError, Context, Detection, Exchange
from privyx.detectors import _local
from privyx.engine import PrivacyEngine
from privyx.operators import PseudonymOperator
from privyx.policies import Policy
from privyx.proxy import Pipeline
from privyx.vaults import MemoryVault

CHAT_PATH = "/v1/chat/completions"


def _app(tmp_path, detectors=None):
    config = tmp_path / "test.yaml"
    settings: dict[str, Any] = {"vault": {"type": "memory"}}
    if detectors is not None:
        settings["detectors"] = detectors
    config.write_text(json.dumps(settings), encoding="utf-8")
    return Privyx(config=config)


def _enabled(tmp_path):
    return {"regex": True, "local_ner": {"model_path": str(tmp_path)}}


class _Tokenizer:
    def encode(self, words, *, is_pretokenized):
        assert is_pretokenized
        return SimpleNamespace(
            ids=list(range(len(words) + 2)),
            word_ids=[None, *range(len(words)), None],
            attention_mask=[1] * (len(words) + 2),
        )


def _model(score):
    return _local._Model(_Tokenizer(), SimpleNamespace(run=score))


async def _exchange(engine, text):
    sent = []

    def upstream(request):
        body = json.loads(request.content)
        sent.append(body["messages"][0]["content"])
        return httpx.Response(200, json={"choices": [{"message": {"content": sent[-1]}}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        pipeline = Pipeline(
            engine,
            origin="https://upstream.example.com",
            client=client,
            routes={CHAT_PATH: "openai"},
            passthrough_unknown=False,
        )
        reply = await pipeline.handle(
            Exchange(
                method="POST",
                path=CHAT_PATH,
                headers={"content-type": "application/json"},
                body=json.dumps({"messages": [{"role": "user", "content": text}]}).encode(),
            )
        )
    return sent, reply


async def test_local_detector_round_trip_and_regex_policy(tmp_path, monkeypatch):
    np = pytest.importorskip("numpy")

    def score(outputs, inputs):
        assert outputs == ["logits"]
        [[count]] = inputs["text_lengths"]
        logits = np.full((1, count, 12, 2), -1.0, dtype=np.float32)
        logits[0, 1, 1, 0] = 1.0
        logits[0, 1, 10, 1] = 2.0
        return [logits]

    model = _model(score)
    monkeypatch.setattr(_local, "_load_model", lambda _: model)
    text = "😀 Zoë Ash at 17 Fern Rd ana@example.com"
    span = model.inspect(text).spans[0]
    assert (span.start, span.end, span.text) == (2, 9, "Zoë Ash")
    app = _app(tmp_path, _enabled(tmp_path))
    async with app.engine() as engine:
        sent, reply = await _exchange(engine, text)
    assert reply.status_code == 200
    assert len(sent) == 1
    assert "Zoë Ash" not in sent[0]
    assert "17 Fern Rd" not in sent[0]
    assert "ana@example.com" not in sent[0]
    assert json.loads(reply.body)["choices"][0]["message"]["content"] == text

    async with Privyx(
        config=tmp_path / "test.yaml", policy={"type": "strict", "allowed": ["EMAIL", "PERSON"]}
    ).engine() as engine:
        sent, reply = await _exchange(engine, text)
    assert reply.status_code == 200
    assert len(sent) == 1
    assert "Zoë Ash" not in sent[0]
    assert "17 Fern Rd" in sent[0]
    assert "ana@example.com" not in sent[0]


async def test_boundary_policy_sees_overlapping_candidates_of_the_same_type():
    np = pytest.importorskip("numpy")

    def score(outputs, inputs):
        [[count]] = inputs["text_lengths"]
        logits = np.full((1, count, 12, 2), -1.0, dtype=np.float32)
        logits[0, 1, 3, 0] = 2.0  # Includes the title.
        logits[0, 3, 1, 0] = 1.0
        logits[0, 6, 1, 0] = 1.0
        return [logits]

    class ExactNamePolicy(Policy):
        def decide_sync(self, detection: Detection, context: Context) -> Detection:
            return Detection(
                [span for span in detection.spans if (span.start, span.end) == (6, 13)]
            )

    detector = _local.LocalDetector()
    detector._model = _model(score)
    engine = PrivacyEngine(
        detector, ExactNamePolicy(), PseudonymOperator(), MemoryVault(), dlp_check=True
    )
    text = "😀 Dr. Zoë Ash met Zoë Ash"
    sent, reply = await _exchange(engine, text)

    assert len(sent) == 1
    assert sent[0].startswith("😀 Dr. ")
    assert "Zoë Ash" not in sent[0]
    assert reply.status_code == 200
    assert json.loads(reply.body)["choices"][0]["message"]["content"] == text


@pytest.mark.parametrize(
    "failure", ["runtime", "shape", "nan", "tokenizer", "subword_limit", "limit"]
)
async def test_local_inspection_failure_stops_before_upstream(tmp_path, monkeypatch, failure):
    np = pytest.importorskip("numpy")

    def score(outputs, inputs):
        if failure == "runtime":
            raise RuntimeError("model runtime failure")
        assert failure in {"shape", "nan"}
        [[count]] = inputs["text_lengths"]
        shape = (1, count, 12, 2) if failure == "nan" else (1, count, 12, 1)
        return [np.full(shape, np.nan, dtype=np.float32)]

    model = _model(score)
    if failure == "tokenizer":
        monkeypatch.setattr(
            model.tokenizer, "encode", lambda *a, **kw: SimpleNamespace(ids=[0], word_ids=[None])
        )
    if failure == "subword_limit":
        monkeypatch.setattr(
            model.tokenizer, "encode", lambda *a, **kw: SimpleNamespace(ids=[0] * 385)
        )
    monkeypatch.setattr(_local, "_load_model", lambda _: model)
    async with _app(tmp_path, _enabled(tmp_path)).engine() as engine:
        sent, reply = await _exchange(engine, "word " * 385 if failure == "limit" else "Zoë Ash")
    assert reply.status_code == 503
    assert sent == []


@pytest.mark.parametrize("installed", [False, True])
async def test_invalid_model_prevents_engine_open(tmp_path, monkeypatch, installed):
    if installed:
        for filename in ("model.onnx", "tokenizer.json"):
            (tmp_path / filename).write_text("invalid asset", encoding="utf-8")

        def reject(path):
            raise ValueError("invalid tokenizer")

        monkeypatch.setitem(
            sys.modules,
            "onnxruntime",
            SimpleNamespace(
                InferenceSession=object,
                SessionOptions=object,
                disable_telemetry_events=lambda: None,
            ),
        )
        monkeypatch.setenv("ORT_DISABLE_TELEMETRY", "1")
        monkeypatch.setitem(
            sys.modules,
            "tokenizers",
            SimpleNamespace(
                Tokenizer=SimpleNamespace(from_file=reject),
            ),
        )
    with pytest.raises(ConfigError, match="model"):
        async with _app(tmp_path, _enabled(tmp_path)).engine():
            pytest.fail("invalid engine opened")


async def test_missing_runtime_prevents_engine_open(tmp_path, monkeypatch):
    for filename in ("model.onnx", "tokenizer.json"):
        (tmp_path / filename).touch()
    monkeypatch.delitem(sys.modules, "onnxruntime", raising=False)
    monkeypatch.setenv("ORT_DISABLE_TELEMETRY", "0")
    original_import = builtins.__import__

    def missing_runtime(name, *args, **kwargs):
        if name == "onnxruntime":
            assert os.environ["ORT_DISABLE_TELEMETRY"] == "1"
            raise ImportError
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing_runtime)
    with pytest.raises(ConfigError, match=r"privyx\[local-ner\]"):
        async with _app(tmp_path, _enabled(tmp_path)).engine():
            pytest.fail("invalid engine opened")


async def test_runtime_preimport_requires_telemetry_opt_out(tmp_path, monkeypatch):
    for filename in ("model.onnx", "tokenizer.json"):
        (tmp_path / filename).touch()
    monkeypatch.setitem(sys.modules, "onnxruntime", SimpleNamespace())
    monkeypatch.delenv("ORT_DISABLE_TELEMETRY", raising=False)
    with pytest.raises(ConfigError, match="ORT_DISABLE_TELEMETRY=1"):
        async with _app(tmp_path, _enabled(tmp_path)).engine():
            pytest.fail("invalid engine opened")


async def test_enabled_detector_requires_a_model_path(tmp_path):
    with pytest.raises(ConfigError, match="requires a model_path"):
        async with _app(tmp_path, {"regex": True, "local_ner": True}).engine():
            pytest.fail("invalid engine opened")


@pytest.mark.parametrize("disabled", [False, True])
async def test_default_and_disabled_detector_leave_regex_output_unchanged(
    tmp_path, monkeypatch, disabled
):
    def unexpected(path):
        pytest.fail("an unselected detector tried to load its model")

    monkeypatch.setattr(_local, "_load_model", unexpected)
    monkeypatch.setenv("ORT_DISABLE_TELEMETRY", "0")
    detectors = {"regex": True, "local_ner": False} if disabled else None
    async with _app(tmp_path, detectors).engine() as engine:
        sent, reply = await _exchange(engine, "Zoë Ash at 17 Fern Rd, ana@example.com")
    assert reply.status_code == 200
    assert len(sent) == 1
    assert os.environ["ORT_DISABLE_TELEMETRY"] == "0"
    assert "Zoë Ash at 17 Fern Rd" in sent[0]
    assert "ana@example.com" not in sent[0]


@pytest.mark.parametrize(
    "text",
    [
        "def find_postal_address(name): return PostalAddress.INVALID",
        "🧪 INFO status=kosong rt=001 rw=002 kode_pos=00000",
    ],
)
def test_clean_code_and_logs_are_inspected(text):
    np = pytest.importorskip("numpy")

    def score(outputs, inputs):
        [[count]] = inputs["text_lengths"]
        assert count > 0
        return [np.full((1, count, 12, 2), -1.0, dtype=np.float32)]

    assert _model(score).inspect(text).spans == []
