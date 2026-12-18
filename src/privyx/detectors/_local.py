"""Offline PERSON and POSTAL_ADDRESS detection with a local GLiNER span model."""

from __future__ import annotations

import asyncio
import os
import re
import sys
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any

from privyx.core import ConfigError, Context, Detection, DetectorError, Services
from privyx.detectors._base import Detector

if TYPE_CHECKING:
    from tokenizers import Tokenizer

_WORDS = re.compile(r"\w+(?:[-_]\w+)*|\S")
_MAX_TOKENS = 384
_MAX_WIDTH = 12
_ENTITIES = ("PERSON", "POSTAL_ADDRESS")
_PROMPT = ("<<ENT>>", "person", "<<ENT>>", "address", "<<SEP>>")


class _Model:
    def __init__(self, tokenizer: Tokenizer, session: Any) -> None:
        self.tokenizer = tokenizer
        self.session = session

    def inspect(self, text: str) -> Detection:
        import numpy as np

        words = list(islice(_WORDS.finditer(text), _MAX_TOKENS + 1))
        count = len(words)
        detection = Detection()
        if not count:
            return detection
        if count > _MAX_TOKENS:
            raise DetectorError("text exceeds the local detector token limit")

        encoding = self.tokenizer.encode([*_PROMPT, *(m[0] for m in words)], is_pretokenized=True)
        if len(encoding.ids) > _MAX_TOKENS:
            raise DetectorError("text exceeds the local detector token limit")
        word_mask = []
        previous = None
        for word in encoding.word_ids:
            if word is not None and word != previous and word >= len(_PROMPT):
                word_mask.append(word - len(_PROMPT) + 1)
            else:
                word_mask.append(0)
            previous = word
        if [word for word in word_mask if word] != list(
            range(1, count + 1)
        ) or encoding.attention_mask != [1] * len(encoding.ids):
            raise DetectorError("local detector tokenizer did not cover the whole text")

        starts = np.repeat(np.arange(count, dtype=np.int64), _MAX_WIDTH)
        ends = starts + np.tile(np.arange(_MAX_WIDTH, dtype=np.int64), count)
        valid = ends < count
        (logits,) = self.session.run(
            ["logits"],
            {
                "input_ids": np.array([encoding.ids], dtype=np.int64),
                "attention_mask": np.array([encoding.attention_mask], dtype=np.int64),
                "words_mask": np.array([word_mask], dtype=np.int64),
                "text_lengths": np.array([[count]], dtype=np.int64),
                "span_idx": np.stack((starts, np.where(valid, ends, 0)), axis=-1)[None],
                "span_mask": valid[None],
            },
        )
        if (
            not isinstance(logits, np.ndarray)
            or logits.shape != (1, count, _MAX_WIDTH, len(_ENTITIES))
            or logits.dtype.kind != "f"
            or not np.isfinite(logits).all()
        ):
            raise DetectorError("local detector returned invalid span scores")

        valid_spans = valid.reshape(count, _MAX_WIDTH)
        for index, entity in enumerate(_ENTITIES):
            # Keep every valid span above 0.5 confidence for boundary-aware policies.
            for i, width in np.argwhere((logits[0, :, :, index] > 0) & valid_spans):
                start, end = words[i].start(), words[i + width].end()
                detection.add(start, end, entity, text[start:end])
        return detection


def _load_model(path: str) -> _Model:
    if not path.strip():
        raise ConfigError("local detector requires a model_path")
    directory = Path(path)
    weights = directory / "model.onnx"
    tokenizer_file = directory / "tokenizer.json"
    if not weights.is_file() or not tokenizer_file.is_file():
        raise ConfigError("local detector model_path must contain model.onnx and tokenizer.json")
    # ONNX Runtime can initialize its telemetry uploader during import.
    if "onnxruntime" in sys.modules and os.environ.get("ORT_DISABLE_TELEMETRY") != "1":
        raise ConfigError("set ORT_DISABLE_TELEMETRY=1 before importing onnxruntime")
    os.environ["ORT_DISABLE_TELEMETRY"] = "1"
    try:
        from onnxruntime import InferenceSession, SessionOptions, disable_telemetry_events
        from tokenizers import Tokenizer
    except ImportError:
        raise ConfigError("local detector requires the privyx[local-ner] extra") from None

    try:
        disable_telemetry_events()
        tokenizer = Tokenizer.from_file(str(tokenizer_file))
        tokenizer.no_truncation()
        tokenizer.no_padding()
        if tokenizer.token_to_id("<<ENT>>") != 250103 or tokenizer.token_to_id("<<SEP>>") != 250104:
            raise ValueError("unexpected GLiNER marker IDs")
        options = SessionOptions()
        options.intra_op_num_threads = 1
        options.log_severity_level = 3
        session = InferenceSession(
            str(weights), sess_options=options, providers=["CPUExecutionProvider"]
        )
        model = _Model(tokenizer, session)
        model.inspect("Example text.")
    except Exception:
        raise ConfigError("local detector could not load the GLiNER model or tokenizer") from None
    return model


class LocalDetector(Detector):
    """Run a locally installed GLiNER model on the CPU."""

    name = "local_ner"

    class Options(Detector.Options):
        model_path: str = ""

    options: Options

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self._model: _Model | None = None

    async def open(self, services: Services) -> None:
        if self._model is None:
            self._model = await asyncio.to_thread(_load_model, self.options.model_path)

    async def close(self) -> None:
        self._model = None

    def detect_sync(self, text: str, context: Context) -> Detection:
        model = self._model
        if model is None:
            model = self._model = _load_model(self.options.model_path)
        try:
            return model.inspect(text)
        except DetectorError:
            raise
        except Exception:
            raise DetectorError("local detector could not inspect the text") from None

    async def detect(self, text: str, context: Context) -> Detection:
        return await asyncio.to_thread(self.detect_sync, text, context)
