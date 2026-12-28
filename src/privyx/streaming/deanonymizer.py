"""Incremental streaming deanonymizer.

Guarantee: the concatenation of all output deltas equals the deanonymization of
the concatenation of all input deltas, regardless of how tokens are split across
chunk boundaries — ``stream_process([c1, ..., cN]) == batch_process(c1 + ... +
cN)``.

Algorithm (shared by every recognizer)
--------------------------------------
Prepend any held-back tail (pending) to each incoming chunk, then scan left to
right:

- If the remaining text is a viable token prefix that reaches the end of the
  buffer, hold it back — it may continue in the next chunk.
- Else if a complete token starts here, emit its replacement and skip past it.
- Else emit the single character.

On :meth:`flush`, scan any held-back tail like the rest of the text, without
holding anything back.

Because each chunk is scanned from the start (pending + chunk), a held-back tail
that turns out NOT to continue is re-resolved correctly on the next scan.

Only the "is there a token here?" decision differs between callers, so it is
delegated to a :class:`~privyx.streaming.recognizer.Recognizer`: a trie of known
pseudonyms for :class:`StreamingDeanonymizer`, or the token codec for
:class:`TokenStreamProcessor`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

from privyx.streaming.recognizer import CodecRecognizer, Recognizer, TrieRecognizer
from privyx.token.codec import FormatCodec, TokenIds


class StreamDeanonymizer:
    """A stateful text deanonymizer fed one chunk at a time: the hold-back scan loop.

    :class:`StreamingDeanonymizer` (literal-value matching) and
    :class:`TokenStreamProcessor` (codec-syntax matching) give it its recognizer.
    """

    def __init__(
        self,
        recognizer: Recognizer,
        *,
        on_match: Callable[[], None] | None = None,
        count_matches: bool = True,
    ) -> None:
        self._recognizer = recognizer
        self._on_match = on_match
        self._count_matches = count_matches and on_match is not None
        self._pending = ""
        # The character before the pending text: a recognizer may need to see
        # what a token follows (a bare token starts at a word boundary).
        self._before = ""

    def feed(self, chunk: str) -> str:
        """Feed a chunk and return the transformed output delta."""
        return self._scan(chunk, final=False)

    def flush(self) -> str:
        """Flush any pending buffered text at end of stream."""
        out = self._scan("", final=True)
        self._before = ""  # the next text starts afresh
        return out

    @contextmanager
    def defer_restores(self) -> Iterator[Callable[[], None]]:
        """Hold counts while building output that may be discarded; commit when kept."""
        callback = self._on_match
        pending = 0

        def hold() -> None:
            nonlocal pending
            pending += 1

        def commit() -> None:
            nonlocal pending
            if callback is not None:
                for _ in range(pending):
                    callback()
            pending = 0

        self._on_match = hold if callback is not None else None
        try:
            yield commit
        finally:
            self._on_match = callback

    def _record_match(self) -> None:
        if self._on_match is not None:
            self._on_match()

    def _scan(self, chunk: str, final: bool) -> str:
        text = self._before + self._pending + chunk
        self._pending = ""
        recognizer = self._recognizer
        find_candidate = recognizer.find_candidate
        out: list[str] = []
        i = len(self._before)
        n = len(text)
        while i < n:
            cand = find_candidate(text, i)
            if cand == -1:
                out.append(text[i:])
                i = n
                break
            if cand > i:
                out.append(text[i:cand])
                i = cand
            if not final:
                prefix_len = recognizer.longest_prefix_len(text, i)
                if prefix_len > 0 and i + prefix_len == n:
                    # The tail is a viable token prefix that may continue next chunk.
                    self._pending = text[i:]
                    break
            match = recognizer.match_at(text, i)
            if match is not None:
                matched, replacement = match
                out.append(replacement)
                if self._count_matches:
                    self._record_match()
                i += len(matched)
                continue
            out.append(text[i])
            i += 1
        self._before = text[i - 1 : i] if i else ""
        return "".join(out)


class StreamingDeanonymizer(StreamDeanonymizer):
    """Stateful deanonymizer that matches the pseudonyms a session has issued.

    Args:
        mapping: Optional initial pseudonym → original mapping.
        on_restore: Called once for each replacement appended to the output,
            not for a possible match held back across chunks.
    """

    def __init__(
        self, mapping: dict[str, str] | None = None, *, on_restore: Callable[[], None] | None = None
    ) -> None:
        super().__init__(TrieRecognizer(mapping), on_match=on_restore)


class TokenStreamProcessor(StreamDeanonymizer):
    """Stateful deanonymizer that recognizes tokens by the configured syntax.

    Args:
        codec: The token codec (syntax authority).
        resolve: Maps a token's text to its original value, or ``None`` if unknown.
        ids: The session's tokens by id, to restore an id written on its own.
        on_restore: Called for a committed replacement, not an unknown token.
    """

    def __init__(
        self,
        codec: FormatCodec,
        resolve: Callable[[str], str | None],
        ids: TokenIds | None = None,
        *,
        on_restore: Callable[[], None] | None = None,
    ) -> None:
        # The codec consumes unknown tokens unchanged. A known token can also
        # map to its own text, so count successful resolutions, not text changes.
        def counted(token: str) -> str | None:
            original = resolve(token)
            if original is not None:
                self._record_match()
            return original

        lookup = resolve if on_restore is None else counted
        super().__init__(
            CodecRecognizer(codec, lookup, ids), on_match=on_restore, count_matches=False
        )
