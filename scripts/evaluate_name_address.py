"""Evaluate detection and masking of synthetic person names and postal addresses."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import platform
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import httpx

from privyx.config.schema import ProxyConfig
from privyx.core import Context, Detection, Exchange, Session, TransformResult
from privyx.detectors import Detector, RegexDetector
from privyx.engine import PrivacyEngine
from privyx.operators import PseudonymOperator
from privyx.policies import DefaultPolicy, Policy, StrictPolicy
from privyx.proxy import Pipeline
from privyx.token import FormatCodec
from privyx.vaults import MemoryVault

CORPUS = Path(__file__).resolve().parents[1] / "tests/unit/detectors/name_address_corpus.jsonl"
ORG_CORPUS = CORPUS.with_name("organization_corpus.jsonl")
ORG_HOLDOUT = CORPUS.with_name("organization_holdout.jsonl")
ORG_TERMS = ["PT Kabut Émbun", "Koperasi Rona Pagi", "Café Finch Ltd", "Lumen Vale Studio"]
ENTITIES = ("PERSON", "POSTAL_ADDRESS")
LABEL = re.compile(r"⟦(PERSON|POSTAL_ADDRESS|ORG):([^⟦⟧]+)⟧")
PRESIDIO_MODEL = "en_core_web_sm"
# Presidio's generic LOCATION findings are candidate addresses.
ENTITY_MAP = {"LOCATION": "POSTAL_ADDRESS"}
CHAT_PATH = "/v1/chat/completions"

Spans = set[tuple[int, int, str]]


@dataclass(frozen=True)
class Case:
    language: str
    text: str
    labels: Spans
    case_id: str
    group: str = ""


def parse_case(case_id: str, language: str, marked_text: str, group: str = "") -> Case:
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
    return Case(language, text, labels, case_id, group)


def load_cases(raw: bytes) -> list[Case]:
    cases = []
    for line in raw.splitlines():
        row = json.loads(line)
        cases.append(parse_case(row["id"], row["language"], row["text"], row.get("group", "")))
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
        found = candidate_spans(detector.detect_sync(case.text, Context()))
        for entity in ENTITIES:
            labels = of_type(case.labels, entity)
            predictions = of_type(found, entity)
            totals.setdefault((case.language, entity), Counter()).update(score(labels, predictions))

    return [
        {"language": language, "entity": entity, **metrics(counts)}
        for (language, entity), counts in sorted(totals.items())
    ]


def candidate_spans(detection: Detection) -> Spans:
    return {
        (span.start, span.end, ENTITY_MAP.get(span.entity_type, span.entity_type))
        for span in detection.spans
    }


def of_type(spans: Spans, entity: str) -> set[tuple[int, int]]:
    return {(start, end) for start, end, kind in spans if kind == entity}


def metrics(counts: Counter[str]) -> dict[str, int | float | None]:
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    return {
        **counts,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }


class ObservedDetector(Detector):
    name = "observed"

    def __init__(self, detector: Detector) -> None:
        super().__init__()
        self.detector = detector
        self.spans: Spans = set()

    async def detect(self, text: str, context: Context) -> Detection:
        detection = await self.detector.detect(text, context)
        self.spans = candidate_spans(detection)
        return detection


class ObservedOperator(PseudonymOperator):
    spans: Spans

    async def pseudonymize(
        self, text: str, detection: Detection, session: Session, context: Context
    ) -> TransformResult:
        self.spans = candidate_spans(detection)
        return await super().pseudonymize(text, detection, session, context)


def visible_characters(case: Case, sent: str, session: Session, codec: FormatCodec) -> list[bool]:
    """Align captured literals to the source using the lengths of the minted tokens' originals."""
    visible = []
    expanded: list[str] = []
    last = 0
    for token in codec.finditer(sent):
        if (original := session.get(token.text)) is None:
            continue
        literal = sent[last : token.start]
        expanded.extend((literal, original))
        visible.extend([True] * len(literal))
        visible.extend([False] * len(original))
        last = token.end
    expanded.append(sent[last:])
    visible.extend([True] * (len(sent) - last))
    if "".join(expanded) != case.text:
        raise RuntimeError(f"Cannot align upstream message for {case.case_id}")
    return visible


@dataclass
class MaskingGroup:
    before: Counter[str] = field(default_factory=Counter)
    after: Counter[str] = field(default_factory=Counter)
    events: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))

    def record(
        self, case: Case, entity: str, before: Spans, after: Spans, visible: list[bool]
    ) -> None:
        labels = of_type(case.labels, entity)
        detected = of_type(before, entity)
        selected = of_type(after, entity)
        self.before.update(score(labels, detected))
        self.after.update(score(labels, selected))
        for start, end in labels:
            if not any(start < right and left < end for left, right in detected):
                self.events["detector_misses"].append(case.case_id)
            elif not any(start < right and left < end for left, right in selected):
                self.events["policy_exclusions"].append(case.case_id)
            if all(visible[start:end]):
                self.events["fully_visible"].append(case.case_id)
            elif any(visible[start:end]):
                self.events["partly_visible"].append(case.case_id)

    def report(self) -> dict[str, Any]:
        return {
            "before_policy": metrics(self.before),
            "after_policy": metrics(self.after),
            **{
                event: {
                    "count": len(self.events[event]),
                    "case_ids": sorted(set(self.events[event])),
                }
                for event in (
                    "detector_misses",
                    "policy_exclusions",
                    "fully_visible",
                    "partly_visible",
                    "restoration_failures",
                )
            },
        }


async def evaluate_masking(
    detector: Detector, policy: Policy, cases: list[Case], entities: tuple[str, ...] = ENTITIES
) -> list[dict[str, Any]]:
    """Observe both stages of the same exchange and score the captured upstream message."""
    observed = ObservedDetector(detector)
    operator = ObservedOperator()
    engine = PrivacyEngine(
        observed, policy, operator, MemoryVault(), dlp_check=ProxyConfig().dlp_check
    )
    groups: dict[tuple[str, str], MaskingGroup] = defaultdict(MaskingGroup)
    seen: list[str] = []

    def echo(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["messages"][0]["content"]
        seen.append(text)
        message = {"role": "assistant", "content": text}
        return httpx.Response(200, json={"choices": [{"message": message}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(echo), trust_env=False) as client:
        pipeline = Pipeline(
            engine,
            origin="https://upstream.example.com",
            client=client,
            routes={CHAT_PATH: "openai"},
            passthrough_unknown=False,
        )
        for case in cases:
            seen.clear()
            observed.spans = operator.spans = set()
            exchange = Exchange(
                method="POST",
                path=CHAT_PATH,
                headers={"content-type": "application/json"},
                body=json.dumps({"messages": [{"role": "user", "content": case.text}]}).encode(),
            )
            reply = await pipeline.handle(exchange)
            if len(seen) != 1 or exchange.session is None:
                raise RuntimeError(f"Expected one upstream request for {case.case_id}")
            visible = visible_characters(case, seen[0], exchange.session, engine.codec)
            restored = (
                reply.status_code == 200
                and reply.body is not None
                and json.loads(reply.body)["choices"][0]["message"]["content"] == case.text
            )
            for entity in entities:
                group = groups[case.language, entity]
                group.record(case, entity, observed.spans, operator.spans, visible)
                if not restored:
                    group.events["restoration_failures"].append(case.case_id)

    return [
        {"language": language, "entity": entity, **group.report()}
        for (language, entity), group in sorted(groups.items())
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--presidio",
        action="store_true",
        help=f"also score Presidio with installed {PRESIDIO_MODEL}",
    )
    parser.add_argument(
        "--masking",
        nargs="*",
        metavar="ENTITY",
        help="also measure the proxy round trip, optionally masking only the listed types",
    )
    org_group = parser.add_mutually_exclusive_group()
    org_group.add_argument(
        "--organizations", action="store_true", help="measure organization masking"
    )
    org_group.add_argument(
        "--unseen-organizations", action="store_true", help="score unseen organizations"
    )
    args = parser.parse_args()
    args.organizations = args.organizations or args.unseen_organizations
    if args.organizations and args.masking is not None:
        parser.error("--organizations already measures masking with the default policy")

    detectors: list[Detector] = [RegexDetector(cache=False)]
    if args.organizations:
        detectors.append(RegexDetector(cache=False, terms={"ORG": ORG_TERMS}))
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
                entities=["ORGANIZATION"] if args.organizations else ["PERSON", "LOCATION"],
                score_threshold=0.35,
                cache=False,
            )
        )

    corpus = ORG_CORPUS if args.organizations else CORPUS
    if args.unseen_organizations:
        corpus = ORG_HOLDOUT
    raw = corpus.read_bytes()
    cases = load_cases(raw)
    runs = []
    for detector in detectors:
        if args.organizations:
            rows = []
            for group in sorted({case.group for case in cases}):
                subset = [case for case in cases if case.group == group]
                for row in asyncio.run(
                    evaluate_masking(detector, DefaultPolicy(), subset, ("ORG",))
                ):
                    counts = row["before_policy"]
                    rows.append({**row, "group": group, "labels": counts["tp"] + counts["fn"]})
            name = (
                "explicit_terms"
                if isinstance(detector, RegexDetector) and detector.options.terms
                else detector.name
            )
            runs.append({"detector": name, "masking": rows})
            continue
        run = {
            "detector": detector.name,
            "options": detector.options.model_dump(mode="json"),
            "metrics": evaluate(detector, cases),
        }
        if args.masking is not None:
            policy = StrictPolicy(allowed=args.masking) if args.masking else DefaultPolicy()
            run["masking"] = asyncio.run(evaluate_masking(detector, policy, cases))
        runs.append(run)
    report = {
        "corpus_sha256": hashlib.sha256(raw).hexdigest(),
        "cases": dict(Counter(case.language for case in cases)),
        "python": platform.python_version(),
        "packages": packages,
        "runs": runs,
    }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
