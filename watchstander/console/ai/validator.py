"""AI-02/AI-03: the answer schema and the evidence validator. Pure functions, no network.

The validator rejects a whole answer, with a list of exact reasons, when any statement is not
supported by the evidence it cites (rules in check_answer). It proves that every cited fact
exists in the evidence; it cannot prove that the wording is a fair reading of it.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

# --- schema --------------------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Statement(_Strict):
    text: str
    citations: list[str]


class Risk(_Strict):
    title: Statement
    finding_ids: list[str]
    plain_english: Statement
    why_ranked_here: Statement


ACTION_KINDS = ("verify", "mitigate", "patch", "replace", "accept")


class Action(_Strict):
    kind: Literal["verify", "mitigate", "patch", "replace", "accept"]
    step: Statement
    finding_ids: list[str]


class DeviceExplanation(_Strict):
    headline: Statement
    situation: list[Statement]
    risks: list[Risk]
    actions: list[Action]
    unknowns: list[Statement]


LIMITS = {"situation": (2, 4), "risks": (1, 6), "actions": (1, 6), "unknowns": (0, 5)}

# The JSON schema sent to the API (output_config.format). Written by hand: structured outputs
# do not support array-length or string-length constraints, so check_answer enforces those.
_STATEMENT = {
    "type": "object",
    "properties": {
        "text": {"type": "string"},
        "citations": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["text", "citations"],
    "additionalProperties": False,
}
_IDS = {"type": "array", "items": {"type": "string"}}
SCHEMA: dict = {
    "type": "object",
    "properties": {
        "headline": {"$ref": "#/$defs/statement"},
        "situation": {"type": "array", "items": {"$ref": "#/$defs/statement"}},
        "risks": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"$ref": "#/$defs/statement"},
                    "finding_ids": _IDS,
                    "plain_english": {"$ref": "#/$defs/statement"},
                    "why_ranked_here": {"$ref": "#/$defs/statement"},
                },
                "required": ["title", "finding_ids", "plain_english", "why_ranked_here"],
                "additionalProperties": False,
            },
        },
        "actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": list(ACTION_KINDS)},
                    "step": {"$ref": "#/$defs/statement"},
                    "finding_ids": _IDS,
                },
                "required": ["kind", "step", "finding_ids"],
                "additionalProperties": False,
            },
        },
        "unknowns": {"type": "array", "items": {"$ref": "#/$defs/statement"}},
    },
    "required": ["headline", "situation", "risks", "actions", "unknowns"],
    "additionalProperties": False,
    "$defs": {"statement": _STATEMENT},
}
SCHEMA_VERSION = "device_explanation/1"


def parse(text: str) -> tuple[DeviceExplanation | None, list[str]]:
    """The answer, or None and the reasons (field path and error type only)."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None, ["schema: reply is not valid JSON"]
    try:
        return DeviceExplanation.model_validate(data), []
    except ValidationError as exc:
        reasons = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(x) for x in err["loc"]) or "(root)"
            reasons.append(f"schema: {loc}: {err['type']}")
        return None, reasons


# --- normalization ------------------------------------------------------------------------------

_DASH_CHARS = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d"
_DASHES = dict.fromkeys(map(ord, _DASH_CHARS), "-")
_DASHES.update({ord("\u2018"): "'", ord("\u2019"): "'", ord("\u201c"): '"', ord("\u201d"): '"'})


def normalize(text: str) -> str:
    """NFKC; dashes to '-' and curly quotes to straight; invisible and control characters
    removed; whitespace collapsed."""
    text = unicodedata.normalize("NFKC", text).translate(_DASHES)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\t\n\r" or cat == "Zs":
            out.append(" ")
        elif cat in ("Cc", "Cf", "Co", "Cn", "Cs"):
            continue  # control, format (zero-width, bidi), private, unassigned, surrogate
        else:
            out.append(ch)
    return re.sub(r"\s+", " ", "".join(out)).strip()


# --- evidence ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Evidence:
    """One device's evidence: ID -> text, plus what the validator needs about the findings."""

    device: str
    items: Mapping[str, str]  # F1.., D1.., A1.., C1
    kev_findings: frozenset[str]  # F IDs of findings on CISA KEV
    own_names: frozenset[str]  # this device's names (allowed in text)
    other_names: frozenset[str]  # names of the other devices (forbidden in text)


ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|PAN-SA-\d{4}-\d{4,})\b", re.IGNORECASE)
URL_RE = re.compile(r"(?:https?|ftp)://|\bwww\.|\b[a-z0-9-]+\.(?:com|org|net|io|gov|edu)\b", re.I)
FORBIDDEN = ("not affected", "not vulnerable", "no risk", "fully secure", "compliant", "certified")
_FORBIDDEN_RE = [
    (p, re.compile(r"\b" + r"\s+".join(map(re.escape, p.split())) + r"\b", re.I)) for p in FORBIDDEN
]
_EDGE = "\"'`()[]{}<>.,;:!?*"
_NUMBER_RE = re.compile(r"[+-]?(\d+(?:\.\d+)?)(%?)")
_DATE_RE = re.compile(r"(\d{4})-\d{2}-\d{2}")


def _tokens(text: str) -> list[str]:
    out = []
    for raw in text.split():
        tok = raw.strip(_EDGE)
        if tok.lower().endswith("'s"):
            tok = tok[:-2]
        tok = tok.strip(_EDGE)
        if tok:
            out.append(tok)
    return out


def _numbers(tokens: Iterable[str]) -> list[float]:
    out = []
    for tok in tokens:
        m = _NUMBER_RE.fullmatch(tok)
        if m:
            out.append(float(m[1]))
    return out


def _rounded_match(tok: str, numbers: Sequence[float]) -> bool:
    """A rounded form of a cited number: 0.94451 -> 0.94, 0.9, 94%, 94.5%."""
    m = _NUMBER_RE.fullmatch(tok)
    if not m:
        return False
    value, pct = m[1], m[2]
    decimals = len(value.split(".")[1]) if "." in value else 0
    v = float(value)
    for e in numbers:
        candidates = [e * 100.0] if pct else [e]
        for c in candidates:
            if math.isclose(round(c, decimals), v, abs_tol=1e-9):
                return True
    return False


@dataclass(frozen=True)
class _Cited:
    text: str
    tokens: frozenset[str]
    numbers: tuple[float, ...]
    ids: frozenset[str]  # CVE and PAN-SA IDs, upper case


def _cited(ev: Evidence, ids: Sequence[str]) -> _Cited:
    texts = [normalize(ev.items[i]) for i in ids if i in ev.items]
    joined = " ".join(texts)
    unescaped = joined.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    toks = set(_tokens(joined)) | set(_tokens(unescaped))
    for tok in list(toks):  # parts of compound tokens such as "version=3.1" or "(2024-06-30)"
        for part in re.split(r"[=,;/()]", tok):
            part = part.strip(_EDGE)
            if part:
                toks.add(part)
        for m in _DATE_RE.finditer(tok):
            toks.add(m[1])  # the year of a cited date
    lowered = {t.lower() for t in toks}
    ids = frozenset(m[0].upper() for m in ID_RE.finditer(unescaped))
    return _Cited(unescaped, frozenset(toks | lowered), tuple(_numbers(toks)), ids)


def _statements(ans: DeviceExplanation) -> list[tuple[str, Statement]]:
    out = [("headline", ans.headline)]
    out += [(f"situation[{i}]", s) for i, s in enumerate(ans.situation)]
    for i, r in enumerate(ans.risks):
        out += [
            (f"risks[{i}].title", r.title),
            (f"risks[{i}].plain_english", r.plain_english),
            (f"risks[{i}].why_ranked_here", r.why_ranked_here),
        ]
    out += [(f"actions[{i}].step", a.step) for i, a in enumerate(ans.actions)]
    out += [(f"unknowns[{i}]", s) for i, s in enumerate(ans.unknowns)]
    return out


def _word_re(name: str) -> re.Pattern[str]:
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", re.I)


def check_statement(where: str, st: Statement, ev: Evidence) -> list[str]:
    reasons: list[str] = []
    text = normalize(st.text)
    if not text:
        return [f"{where}: empty text"]
    if not st.citations:
        reasons.append(f"{where}: no citation")
    missing = [c for c in st.citations if c not in ev.items]
    if missing:
        reasons.append(f"{where}: cites unknown ID {', '.join(sorted(set(missing)))}")
    cited = _cited(ev, [c for c in st.citations if c in ev.items])
    for m in ID_RE.finditer(text):
        if m[0].upper() not in cited.ids:
            reasons.append(f'{where}: "{m[0]}" is not in the cited evidence')
    own = {n.lower() for n in ev.own_names}
    for tok in _tokens(ID_RE.sub(" ", text)):
        if not any(ch.isdigit() for ch in tok) or tok.lower() in own or tok in ev.items:
            continue  # no digit, this device's name, or an evidence ID such as F1
        if re.fullmatch(r"(?:[1-9]|1[0-2])", tok):
            continue  # a count from 1 to 12
        if tok in cited.tokens or tok.lower() in cited.tokens:
            continue
        if _rounded_match(tok, cited.numbers):
            continue
        reasons.append(f'{where}: "{tok}" is not in the cited evidence')
    odd = sorted({ch for ch in text if not (" " <= ch <= "~")})
    if odd:
        shown = " ".join(f"U+{ord(ch):04X}" for ch in odd[:5])
        reasons.append(f"{where}: character outside plain text ({shown})")
    for name in sorted(ev.other_names):
        if _word_re(name).search(text):
            reasons.append(f'{where}: names another device "{name}"')
    if URL_RE.search(text):
        reasons.append(f"{where}: contains a URL")
    if "`" in text:
        reasons.append(f"{where}: contains a backtick or code block")
    for phrase, rx in _FORBIDDEN_RE:
        if rx.search(text):
            reasons.append(f'{where}: forbidden phrase "{phrase}"')
    return reasons


def check_answer(ans: DeviceExplanation, ev: Evidence) -> list[str]:
    """Every reason to reject the answer; empty when it passes."""
    reasons: list[str] = []
    for name, (lo, hi) in LIMITS.items():
        n = len(getattr(ans, name))
        if not lo <= n <= hi:
            reasons.append(f"{name}: {n} items, allowed {lo} to {hi}")
    for where, st in _statements(ans):
        reasons += check_statement(where, st, ev)
    findings = {i for i in ev.items if i.startswith("F")}
    for i, r in enumerate(ans.risks):
        if not r.finding_ids:
            reasons.append(f"risks[{i}].finding_ids: empty")
        bad = [f for f in r.finding_ids if f not in findings]
        if bad:
            reasons.append(f"risks[{i}].finding_ids: unknown ID {', '.join(sorted(set(bad)))}")
    for i, a in enumerate(ans.actions):
        bad = [f for f in a.finding_ids if f not in findings]
        if bad:
            reasons.append(f"actions[{i}].finding_ids: unknown ID {', '.join(sorted(set(bad)))}")
    in_risks = {f for r in ans.risks for f in r.finding_ids}
    for f in sorted(ev.kev_findings - in_risks, key=lambda x: int(x[1:])):
        reasons.append(f"KEV finding {f} is not in any risk")
    return reasons


def validate(text: str, ev: Evidence) -> tuple[DeviceExplanation | None, list[str]]:
    """Parse and check a reply. The answer is returned only when there is no reason to reject."""
    ans, reasons = parse(text)
    if ans is None:
        return None, reasons
    reasons = check_answer(ans, ev)
    return (None, reasons) if reasons else (ans, [])
