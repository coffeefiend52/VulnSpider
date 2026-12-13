"""
Trim what the model reads down to the parts worth reading.

On a CPU, every token sent to the model costs time, and a lot of a page is
data rather than code: stylesheets, SVG path geometry, base64-encoded images
and fonts. condense() blanks those out before a page is sent to the model.

Only their contents are blanked, never the tags or attributes around them
(an <svg onload=...> or <style> tag itself still reaches the model), and only
content that can't carry script: CSS, SVG path data limited to path
characters, and base64 limited to the base64 alphabet. data: URIs that can
hold markup or script (text/html, image/svg+xml) are left alone.

Every newline in a blanked span is kept, so line N of the condensed text is
line N of the original, and the model's line numbers and the code view still
agree. The prefilter rules (prefilter_rules.py) still run on the original.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

# Contents of <style> elements. HTML ends one at the first "</style".
_STYLE = re.compile(r"<style\b[^>]*>(?P<blank>.*?)</style", re.IGNORECASE | re.DOTALL)

# The d attribute of SVG paths, only when it's made of path-data characters.
_SVG_PATH_DATA = re.compile(
    r"<path\b[^>]*?\sd\s*=\s*(?P<quote>[\"'])"
    r"(?P<blank>[0-9\s.,+\-eEMmLlHhVvCcSsQqTtAaZz]+)(?P=quote)",
    re.IGNORECASE,
)

# Base64 payloads of raster images and fonts, in HTML and in JS bundles.
_BINARY_DATA_URI = re.compile(
    r"data:(?:image/(?:png|jpe?g|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon)"
    r"|font/[\w.+-]+|application/(?:x-)?font-[\w.+-]+);base64,"
    r"(?P<blank>[A-Za-z0-9+/=]+)",
    re.IGNORECASE,
)

_PATTERNS = {
    "html": (_STYLE, _SVG_PATH_DATA, _BINARY_DATA_URI),
    "js": (_BINARY_DATA_URI,),
}


@dataclass
class Condensed:
    """*text* is what the model reads; map offsets in it back with
    original_offset()."""

    text: str
    # One (start in text, end in text, end in the original) per blanked span.
    _spans: list[tuple[int, int, int]] = field(default_factory=list)

    def original_offset(self, offset: int) -> int:
        """The offset in the original content that *offset* in text maps to.

        An offset inside a blanked span maps to that span's end in the
        original. The blanked content isn't code, so counting it as read
        doesn't hide anything from the user.
        """
        i = bisect.bisect_right(self._spans, (offset, float("inf"))) - 1
        if i < 0:
            return offset
        start, end, original_end = self._spans[i]
        if offset < end:
            return original_end
        return original_end + (offset - end)


def condense(source: str, content_type: str) -> Condensed:
    """Blank out non-code content of *source* (see the module docstring)."""
    blanks = sorted(
        match.span("blank")
        for pattern in _PATTERNS.get(content_type, ())
        for match in pattern.finditer(source)
    )
    parts: list[str] = []
    spans: list[tuple[int, int, int]] = []
    position = 0  # in source
    length = 0  # of the condensed text so far
    for start, end in blanks:
        if start < position:  # overlaps a span already blanked
            continue
        kept = source[position:start]
        newlines = "\n" * source.count("\n", start, end)
        parts.extend((kept, newlines))
        length += len(kept)
        spans.append((length, length + len(newlines), end))
        length += len(newlines)
        position = end
    if not spans:
        return Condensed(source)
    parts.append(source[position:])
    return Condensed("".join(parts), spans)
