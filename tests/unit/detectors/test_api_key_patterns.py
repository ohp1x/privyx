"""Regression cases for the built-in API key patterns."""

from __future__ import annotations

import pytest

from privyx.core import Context, Span
from privyx.detectors import RegexDetector

VENDOR_KEYS = [
    "sk-" + "a" * 16,
    *(prefix + kind + "_" + "a" * 16 for prefix in ("sk_", "rk_") for kind in ("live", "test")),
    "whsec_" + "a" * 24,
    *("gh" + kind + "_" + "a" * 36 for kind in "pousr"),
    "github_pat_" + "a" * 22,
    *(
        "gl" + kind + "-" + "a" * 20
        for kind in ("pat", "dt", "ptt", "rt", "oas", "soat", "cbt", "ffct")
    ),
    "AKIA" + "A" * 16,
    "ASIA" + "A" * 16,
    "AIza" + "a" * 35,
    "GOCSPX-" + "a" * 24,
    "ya29." + "a" * 20,
    *("xox" + kind + "-" + "a" * 10 for kind in "abposre"),
    "xapp-" + "1-" + "a" * 10,
    "hf_" + "a" * 30,
    "gsk_" + "a" * 40,
    "xai-" + "a" * 40,
    "r8_" + "a" * 30,
    "pplx-" + "a" * 40,
    "nvapi-" + "a" * 40,
    "npm_" + "a" * 36,
    "pypi-" + "AgEIcHlwaS5vcmc" + "a" * 50,
    "SG." + "a" * 20 + "." + "b" * 20,
    *("do" + kind + "_v1_" + "a" * 64 for kind in "opr"),
    *("shp" + kind + "_" + "a" * 32 for kind in ("at", "ca", "pa", "ss")),
    "ATATT3" + "a" * 100,
    "lin_api_" + "a" * 40,
    "sbp_" + "a" * 40,
    *("sntry" + kind + "_" + "a" * 40 for kind in "su"),
    "AGE-SECRET-KEY-1" + "A" * 58,
    "PMAK-" + "a" * 24 + "-" + "b" * 34,
]

# These alternatives only check for a preceding digit or have no left boundary.
KEYS_WITHOUT_WORD_BOUNDARY = [
    "12345678:" + "AA" + "a" * 33,
    "١٢٣٤٥٦٧٨٩٠:" + "AA" + "a" * 33,
    *("hooks.slack.com/" + kind + "/a/b/c" for kind in ("services", "workflows", "triggers")),
    "discord.com/api/webhooks/" + "123/abc",
    "discordapp.com/api/webhooks/" + "123/abc",
]


@pytest.mark.parametrize("underscore", [False, True])
@pytest.mark.parametrize("key", [*VENDOR_KEYS, *KEYS_WITHOUT_WORD_BOUNDARY])
def test_builtin_api_key_spans(key: str, underscore: bool) -> None:
    detector = RegexDetector(underscore_separates_words=underscore)
    after_underscore = underscore or key in KEYS_WITHOUT_WORD_BOUNDARY
    for prefix, found in (("(", True), ("x_", after_underscore)):
        text = f"{prefix}{key})"
        expected = [Span(len(prefix), len(text) - 1, "API_KEY", key)] if found else []
        detection = detector.detect_sync(text, Context())
        assert [span for span in detection.spans if span.entity_type == "API_KEY"] == expected
        assert [span for span in detection.merged(text).spans if span.entity_type == "API_KEY"] == (
            expected
        )
