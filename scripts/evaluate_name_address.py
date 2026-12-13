"""Compare local detectors on synthetic person names and postal addresses."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
from collections import Counter
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from privyx.core import Context
from privyx.detectors import Detector, RegexDetector

CORPUS = Path(__file__).resolve().parents[1] / "tests/unit/detectors/name_address_corpus.jsonl"
ENTITIES = ("PERSON", "POSTAL_ADDRESS")
LABEL = re.compile(r"⟦(PERSON|POSTAL_ADDRESS):([^⟦⟧]+)⟧")
PRESIDIO_MODEL = "en_core_web_sm"
# Presidio's generic LOCATION findings are candidate addresses.
ENTITY_MAP = {"LOCATION": "POSTAL_ADDRESS"}


@dataclass(frozen=True)
class Case:
    language: str
    text: str
    labels: set[tuple[int, int, str]]


def parse_case(case_id: str, language: str, marked_text: str) -> Case:
    """Remove inline labels and keep half-open character offsets."""
    text = ""
    labels = set()
    last = 0
    for match in LABEL.finditer(marked_text):
        text += marked_text[last : match.start()]
        value = match[2]
        labels.add((len(text), len(text) + len(value), match[1]))
        text += value
        last = match.end()
    text += marked_text[last:]
    if "⟦" in text or "⟧" in text:
        raise ValueError(f"Invalid label in {case_id}")
    return Case(language, text, labels)


def load_cases(raw: bytes) -> list[Case]:
    cases = []
    for line in raw.splitlines():
        row = json.loads(line)
        cases.append(parse_case(row["id"], row["language"], row["text"]))
    return cases


def score(labels: set[tuple[int, int]], predictions: set[tuple[int, int]]) -> dict[str, int]:
    false_positives = predictions - labels
    return {
        "tp": len(labels & predictions),
        "fp": len(false_positives),
        "fn": len(labels - predictions),
        "boundary_errors": sum(
            any(start < label_end and label_start < end for label_start, label_end in labels)
            for start, end in false_positives
        ),
    }


def evaluate(detector: Detector, cases: list[Case]) -> list[dict[str, str | int | float | None]]:
    totals: dict[tuple[str, str], Counter[str]] = {}
    for case in cases:
        detection = detector.detect_sync(case.text, Context())
        found = {
            (span.start, span.end, ENTITY_MAP.get(span.entity_type, span.entity_type))
            for span in detection.spans
        }
        for entity in ENTITIES:
            labels = {(start, end) for start, end, kind in case.labels if kind == entity}
            predictions = {(start, end) for start, end, kind in found if kind == entity}
            totals.setdefault((case.language, entity), Counter()).update(score(labels, predictions))

    rows: list[dict[str, str | int | float | None]] = []
    for (language, entity), counts in sorted(totals.items()):
        tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
        rows.append(
            {
                "language": language,
                "entity": entity,
                **counts,
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": tp / (tp + fn) if tp + fn else None,
            }
        )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--presidio",
        action="store_true",
        help=f"also score Presidio with installed {PRESIDIO_MODEL}",
    )
    args = parser.parse_args()

    detectors: list[Detector] = [RegexDetector(cache=False)]
    packages = {name: version(name) for name in ("privyx", "pydantic")}
    if args.presidio:
        # Presidio attempts to download missing models. Require a local model package first.
        try:
            packages.update(
                {name: version(name) for name in ("presidio-analyzer", "spacy", PRESIDIO_MODEL)}
            )
        except PackageNotFoundError as exc:
            parser.error(f"--presidio requires {exc.name} installed before running the evaluation")
        from privyx.detectors import PresidioDetector

        detectors.append(
            PresidioDetector(
                language="en",
                model=PRESIDIO_MODEL,
                entities=["PERSON", "LOCATION"],
                score_threshold=0.35,
                cache=False,
            )
        )

    raw = CORPUS.read_bytes()
    cases = load_cases(raw)
    report = {
        "corpus_sha256": hashlib.sha256(raw).hexdigest(),
        "cases": dict(Counter(case.language for case in cases)),
        "python": platform.python_version(),
        "packages": packages,
        "runs": [
            {
                "detector": detector.name,
                "options": detector.options.model_dump(mode="json"),
                "metrics": evaluate(detector, cases),
            }
            for detector in detectors
        ],
    }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
