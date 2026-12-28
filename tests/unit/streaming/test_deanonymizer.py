"""Tests for the streaming deanonymizer — chunk-boundary correctness."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from privyx.streaming.deanonymizer import StreamingDeanonymizer


def _feed_all(segments: list[str], mapping: dict[str, str]) -> str:
    d = StreamingDeanonymizer(mapping)
    parts: list[str] = []
    for seg in segments:
        parts.append(d.feed(seg))
    parts.append(d.flush())
    return "".join(parts)


@given(
    original=st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=50),
    pseudo=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ<>_1234567890", min_size=2, max_size=30),
    cut=st.integers(min_value=1, max_value=40),
)
def test_deanonymize_across_chunk_boundaries(original: str, pseudo: str, cut: int) -> None:
    """Pseudonyms split at a single boundary must restore correctly."""
    mapping = {pseudo: original}
    boundary = min(cut, len(pseudo) - 1)
    segments = [pseudo[:boundary], pseudo[boundary:]]
    restored = _feed_all(segments, mapping)
    assert restored == original


@given(
    text=st.text(alphabet="abcdefghijklmnopqrstuvwxyz <>_1234567890", max_size=100),
    splits=st.lists(st.integers(min_value=1, max_value=20), max_size=10),
)
def test_plain_text_passthrough(text: str, splits: list[int]) -> None:
    """Text with no pseudonyms passes through unchanged."""
    segments: list[str] = []
    pos = 0
    for split in splits:
        if pos >= len(text):
            break
        end = min(pos + split, len(text))
        segments.append(text[pos:end])
        pos = end
    if pos < len(text):
        segments.append(text[pos:])
    segments = segments or [text]
    restored = _feed_all(segments, {})
    assert restored == text


def test_multiple_pseudonyms_in_one_chunk() -> None:
    mapping = {"<PRIVYX_EMAIL_1>": "alice@example.com", "<PRIVYX_PHONE_2>": "+1-555-1234"}
    text = "Contact <PRIVYX_EMAIL_1> on <PRIVYX_PHONE_2> today."
    restored = _feed_all([text], mapping)
    assert restored == "Contact alice@example.com on +1-555-1234 today."


def test_pseudonym_split_with_trailing_text() -> None:
    mapping = {"<PRIVYX_EMAIL_1>": "alice@example.com"}
    # Split mid-pseudonym, with trailing text in the second chunk.
    out = _feed_all(["hello <PRIVYX_EMAI", "L_1>!"], mapping)
    assert out == "hello alice@example.com!"


def test_flush_viable_prefix_matching_shorter_pseudonym() -> None:
    mapping = {"cat": "Alice", "caterpillar": "Bob"}
    out = _feed_all(["I want to cater"], mapping)
    assert out == "I want to Aliceer"


def test_delimiter_skip_scan_speed_and_accuracy() -> None:
    from privyx.streaming.deanonymizer import TokenStreamProcessor
    from privyx.token.codec import FormatCodec

    codec = FormatCodec.default()
    mapping = {"<PRIVYX_EMAIL_1>": "alice@corp.com"}
    processor = TokenStreamProcessor(codec, mapping.get)
    long_plain = "The quick brown fox jumps over the lazy dog. " * 50
    out = processor.feed(long_plain)
    assert out == long_plain

    out_with_token = processor.feed("Contact <PRIVYX_EMAIL_1> now.")
    assert out_with_token == "Contact alice@corp.com now."


def test_format_without_leading_literal_does_not_skip_tokens() -> None:
    from privyx.streaming.deanonymizer import TokenStreamProcessor
    from privyx.token.codec import FormatCodec

    # Format without leading literal delimiter
    codec = FormatCodec("{type}_{id}>")
    assert codec.start_chars() is None

    mapping = {"EMAIL_42>": "alice@corp.com"}
    ids = codec.ids(mapping)
    assert codec.start_chars(ids) is None  # Must fall back to no-skip

    processor = TokenStreamProcessor(codec, mapping.get, ids)
    out = processor.feed("Please contact EMAIL_42> for help.") + processor.flush()
    assert out == "Please contact alice@corp.com for help."


def test_literal_restore_callback_counts_committed_matches_only() -> None:
    restored = []
    d = StreamingDeanonymizer(
        {"cat": "Alice", "caterpillar": "Bob"}, on_restore=lambda: restored.append(1)
    )
    assert d.feed("cat") == "" and restored == []
    assert d.feed("erpillar") == "" and restored == []
    assert d.feed(" and cat!") == "Bob and Alice!" and restored == [1, 1]
    assert d.feed(" ca") == " " and restored == [1, 1]
    assert d.flush() == "ca" and restored == [1, 1]
    assert d.feed("cat") == "" and restored == [1, 1]
    assert d.flush() == "Alice" and restored == [1, 1, 1]


def test_codec_restore_counts_can_be_deferred_until_emission() -> None:
    from privyx.streaming.deanonymizer import TokenStreamProcessor
    from privyx.token.codec import FormatCodec

    codec = FormatCodec.default()
    known = "<PRIVYX_EMAIL_1>"
    unknown = "<PRIVYX_EMAIL_999>"
    mapping = {known: "alice@example.com"}
    restored = []
    processor = TokenStreamProcessor(
        codec, mapping.get, codec.ids(mapping), on_restore=lambda: restored.append(1)
    )
    body = f"{known} {unknown}"
    expected = f"alice@example.com {unknown}"
    with processor.defer_restores():
        assert processor.feed(body) + processor.flush() == expected
        assert restored == []
    assert restored == []
    with processor.defer_restores() as commit:
        assert processor.feed(body) + processor.flush() == expected
        assert restored == []
        commit()
    assert restored == [1]


async def test_known_identity_mapping_counts_like_batch_but_unknown_does_not() -> None:
    from privyx.core import Context, Detection, Session, Span
    from privyx.operators import PseudonymOperator
    from privyx.streaming.deanonymizer import TokenStreamProcessor
    from privyx.token.codec import FormatCodec

    known = "<PRIVYX_EMAIL_1>"
    unknown = "<PRIVYX_EMAIL_999>"
    operator = PseudonymOperator()
    session = Session()
    context = Context()
    masked = await operator.pseudonymize(
        known, Detection([Span(0, len(known), "EMAIL", known)]), session, context
    )
    assert masked.text == known and session.mapping == {known: known}
    body = f"{known} {unknown}"
    batch = await operator.deanonymize(body, session, context)
    assert batch.text == body and len(batch.transformations) == 1

    restored = []
    codec = FormatCodec.default()
    stream = TokenStreamProcessor(
        codec,
        session.mapping.get,
        codec.ids(session.mapping),
        on_restore=lambda: restored.append(1),
    )
    output = stream.feed(body[:8]) + stream.feed(body[8:]) + stream.flush()
    assert output == batch.text
    assert len(restored) == len(batch.transformations)
