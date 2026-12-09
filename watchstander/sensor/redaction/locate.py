"""Where did a final-check hit occur? Diagnostics for RedactionFailed (SEN-07).

Maps a character span in a serialised output back to a location: the element tag path and
the part of the markup (attribute value, text, tail, tag name, attribute name), or for the
JSON manifest the key path. Never returns the matched value or any part of it: a path stops
above any tag name or JSON key that overlaps the match.
"""

from __future__ import annotations

import re
import string
from bisect import bisect_right
from dataclasses import dataclass

# Output of ElementTree.tostring(encoding="unicode"): start/empty tags with double-quoted
# attributes, end tags, and text. No comments, PIs, CDATA or declarations.
_TAG_RE = re.compile(r"<(/?)([^\s/>]+)((?:\s+[^\s=]+=\"[^\"]*\")*)\s*(/?)>")
_ATTR_RE = re.compile(r"\s+([^\s=]+)=\"([^\"]*)\"")
_JSON_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+')


@dataclass(frozen=True)
class Hit:
    """One final-check hit. Holds no part of the matched value."""

    detector: str
    document: str
    path: str
    part: str
    length: int | None  # None for known-value hits: that length is a secret's length
    classes: str

    def describe(self) -> str:
        length = "" if self.length is None else f" length={self.length}"
        return (
            f"detector={self.detector} document={self.document} path={self.path or '/'} "
            f"part={self.part}{length} classes={self.classes}"
        )


@dataclass(frozen=True)
class _Segment:
    start: int
    end: int
    path: tuple[str, ...]  # never includes a name that lies inside this segment
    part: str

    def name(self, text: str) -> str:
        """The tag name or JSON key this segment covers (JSON quotes removed)."""
        raw = text[self.start : self.end]
        return raw[1:-1] if self.part == "key" else raw


def char_classes(value: str) -> str:
    """Comma-separated classes present: lower, upper, digits, space, non-ascii, and each
    ASCII punctuation character present, quoted (e.g. '/')."""
    classes = []
    if any(c.islower() and c.isascii() for c in value):
        classes.append("lower")
    if any(c.isupper() and c.isascii() for c in value):
        classes.append("upper")
    if any(c.isdigit() and c.isascii() for c in value):
        classes.append("digits")
    if any(c.isspace() for c in value):
        classes.append("space")
    if any(not c.isascii() for c in value):
        classes.append("non-ascii")
    classes.extend(f"'{c}'" for c in sorted({c for c in value if c in string.punctuation}))
    return ",".join(classes) or "none"


def _xml_segments(text: str) -> list[_Segment]:
    segs: list[_Segment] = []
    stack: list[str] = []
    last_closed: tuple[str, ...] | None = None  # element whose tail comes next
    pos = 0
    while pos < len(text):
        m = _TAG_RE.match(text, pos)
        if m is None:
            nxt = text.find("<", pos + 1) if text[pos] == "<" else text.find("<", pos)
            end = len(text) if nxt == -1 else nxt
            if last_closed is not None:
                segs.append(_Segment(pos, end, last_closed, "tail"))
            else:
                segs.append(_Segment(pos, end, tuple(stack), "text"))
            pos = end
            continue
        closing, tag, empty = m.group(1), m.group(2), m.group(4)
        name_start = m.start(2)
        # The element's parent: for an end tag, the element itself is still on the stack.
        parent = tuple(stack[:-1]) if closing else tuple(stack)
        segs.append(_Segment(m.start(), name_start, parent, "markup"))
        segs.append(_Segment(name_start, m.end(2), parent, "tag-name"))
        if closing:
            if stack:
                stack.pop()
            last_closed = (*stack, tag)
        else:
            here = (*parent, tag)
            for a in _ATTR_RE.finditer(text, m.start(3), m.end(3)):
                segs.append(_Segment(a.start(), a.start(1), here, "markup"))
                segs.append(_Segment(a.start(1), a.end(1), here, "attr-name"))
                segs.append(_Segment(a.end(1), a.start(2), here, "markup"))
                segs.append(_Segment(a.start(2), a.end(2), here, f"attr:{a.group(1)}"))
                segs.append(_Segment(a.end(2), a.end(), here, "markup"))
            if empty:
                last_closed = here
            else:
                stack.append(tag)
                last_closed = None
        segs.append(_Segment(m.end(3), m.end(), parent if closing else (*parent, tag), "markup"))
        pos = m.end()
    return segs


def _json_segments(text: str) -> list[_Segment]:
    segs: list[_Segment] = []
    # Each frame: [is_object, current key or None, expecting_key]
    stack: list[list] = []
    for m in _JSON_TOKEN_RE.finditer(text):
        tok = m.group(0)
        keys = tuple(f[1] for f in stack if f[0] and f[1] is not None)
        if tok in "{[":
            stack.append([tok == "{", None, tok == "{"])
        elif tok in "}]":
            if stack:
                stack.pop()
        elif tok == ":":
            if stack:
                stack[-1][2] = False
        elif tok == ",":
            if stack and stack[-1][0]:
                stack[-1][1], stack[-1][2] = None, True
        elif stack and stack[-1][0] and stack[-1][2]:
            # A key: the path stops at the enclosing object, so the key is never shown.
            segs.append(_Segment(m.start(), m.end(), keys, "key"))
            stack[-1][1] = tok[1:-1]
        else:
            segs.append(_Segment(m.start(), m.end(), keys, "value"))
    return segs


def json_keys(text: str) -> list[tuple[int, int, tuple[str, ...]]]:
    """(start, end, enclosing key path) of every object key in a JSON text. start/end span
    the key without its quotes; key path entries are raw (still JSON-escaped). May raise on
    input that is not JSON: callers that rely on it must fall back to the stricter check."""
    return [
        (seg.start + 1, seg.end - 1, seg.path) for seg in _json_segments(text) if seg.part == "key"
    ]


HIDDEN = "<hit>"  # stands in for a tag name or JSON key that is itself (part of) a hit


def locate_all(text: str, spans: list[tuple[int, int]], fmt: str) -> list[tuple[str, str]]:
    """Return (path, part) for each (start, end) span of text. Never raises.

    A tag name or JSON key that overlaps any span is shown as <hit> in every path, so no
    path ever carries matched text."""
    try:
        segs = _json_segments(text) if fmt == "json" else _xml_segments(text)
        starts = [seg.start for seg in segs]
        overlaps = [_overlapping(segs, starts, start, end) for start, end in spans]
        hidden = {
            seg.name(text) for over in overlaps for seg in over if seg.part in ("tag-name", "key")
        }
        return [
            _where(over, start, end, hidden)
            for over, (start, end) in zip(overlaps, spans, strict=True)
        ]
    except Exception:  # diagnostics must never turn into a different failure
        return [("?", "unknown")] * len(spans)


def _overlapping(segs: list[_Segment], starts: list[int], start: int, end: int) -> list[_Segment]:
    i = max(bisect_right(starts, start) - 1, 0)
    over = []
    while i < len(segs) and segs[i].start < end:
        if segs[i].end > start:
            over.append(segs[i])
        i += 1
    return over


def _where(over: list[_Segment], start: int, end: int, hidden: set[str]) -> tuple[str, str]:
    if not over:
        return "?", "unknown"
    if len(over) == 1 and over[0].start <= start and end <= over[0].end:
        path, part = list(over[0].path), over[0].part
    else:
        # Spans several parts: the deepest common ancestor. If only one non-markup part is
        # touched (e.g. '/' + an end-tag name, or an attribute name + '='), report it.
        named = {seg.part for seg in over if seg.part != "markup"}
        path = list(over[0].path)
        for seg in over[1:]:
            n = 0
            while n < min(len(path), len(seg.path)) and path[n] == seg.path[n]:
                n += 1
            del path[n:]
        part = named.pop() if len(named) == 1 else "markup"
    return "/".join(HIDDEN if p in hidden else p for p in path), part
