"""
Tie LLM findings back to the source they quote.

The model's "content" is its own retelling of the code: whitespace, extent and
small details drift between runs, and its "lines" are guesses (models can't
count lines reliably). Both made LLM findings unstable: the checklist
fingerprints them on their snippet, so every rescan created new items for
the same issue.

anchor_finding() searches the scanned source for the quoted code and, when it
finds it, replaces "lines" with the real line numbers and "content" with the
real source text. The fingerprint then comes from the page itself, which is
the same on every scan as long as the page is.
"""

from __future__ import annotations

import bisect
import difflib
import textwrap

# Real source replaces the model's snippet only if it's this small, so a
# match inside a minified one-line bundle doesn't turn the snippet into the
# whole file. Bigger matches still get their real line numbers.
_MAX_REPLACEMENT_LINES = 40
_MAX_REPLACEMENT_CHARS = 2000

# Snippet lines shorter than this ("}", "</div>") match too much to anchor on.
_MIN_ANCHOR_LINE_CHARS = 6
# difflib ratio needed for a fuzzy single-line match; below this the model has
# paraphrased too much to say which line it meant.
_FUZZY_CUTOFF = 0.85
# Fuzzy matching is quadratic-ish; skip it on huge files (minified bundles).
_MAX_FUZZY_LINES = 5000


def _collapse(text: str) -> str:
    return " ".join(text.split())


class SourceIndex:
    """The scanned source, pre-processed once for all of its findings."""

    def __init__(self, source: str):
        self.lines = source.split("\n")
        self.stripped = [line.strip() for line in self.lines]
        # All lines whitespace-collapsed and joined with single spaces, with
        # the offset where each line starts, so a multi-line snippet can be
        # found regardless of how the model re-indented or re-wrapped it.
        parts, self._starts, offset = [], [], 0
        for line in self.lines:
            collapsed = _collapse(line)
            self._starts.append(offset)
            parts.append(collapsed)
            offset += len(collapsed) + 1
        self._flat = " ".join(parts)

    def _line_at(self, offset: int) -> int:
        """0-based line containing *offset* in the flattened text."""
        return bisect.bisect_right(self._starts, offset) - 1

    def find(self, snippet: str) -> tuple[int, int] | None:
        """Return the 1-based (first, last) lines *snippet* covers, or None."""
        collapsed = _collapse(snippet)
        if not collapsed:
            return None

        # 1. The whole snippet, ignoring whitespace differences.
        offset = self._flat.find(collapsed)
        if offset != -1:
            first = self._line_at(offset)
            last = self._line_at(offset + len(collapsed) - 1)
            return first + 1, last + 1

        candidates = [
            line.strip()
            for line in snippet.split("\n")
            if len(line.strip()) >= _MIN_ANCHOR_LINE_CHARS
        ]

        # 2. Its first substantial line that appears verbatim in the source.
        for candidate in candidates:
            for index, line in enumerate(self.stripped):
                if candidate in line:
                    return index + 1, index + 1

        # 3. The source line closest to its first substantial line.
        if candidates and len(self.lines) <= _MAX_FUZZY_LINES:
            match = difflib.get_close_matches(
                candidates[0], self.stripped, cutoff=_FUZZY_CUTOFF, n=1
            )
            if match:
                index = self.stripped.index(match[0])
                return index + 1, index + 1

        return None

    def text(self, first: int, last: int) -> str:
        return textwrap.dedent("\n".join(self.lines[first - 1 : last])).strip()


def anchor_finding(finding: dict, index: SourceIndex) -> dict:
    """Return *finding* with real lines/content if its snippet can be located.

    A finding that can't be located is returned unchanged: its snippet may be
    paraphrased beyond recognition, or describe something that isn't there.
    """
    span = index.find(finding["content"])
    if span is None:
        return finding
    first, last = span
    # Every line in the span, so the client's code view highlights all of it.
    lines = first if first == last else list(range(first, last + 1))
    anchored = {**finding, "lines": lines}
    real = index.text(first, last)
    if (
        real
        and last - first < _MAX_REPLACEMENT_LINES
        and len(real) <= _MAX_REPLACEMENT_CHARS
    ):
        anchored["content"] = real
    return anchored
