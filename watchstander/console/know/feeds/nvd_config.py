"""KNOW-04: judge one NVD CVE record's `configurations` against one of our versions.

Pure code: input is the raw `cve` object of an NVD CVE API 2.0 reply, plus a Target built from
the KNOW-01 product table. No I/O.

NVD applicability statements (schema verified 2026-12-16): a CVE has a list of configurations;
each has nodes (operator AND/OR, optional negate) holding cpeMatch criteria
{vulnerable, criteria, versionStartIncluding/Excluding, versionEndIncluding/Excluding}.
Configurations are alternatives (OR).

Logic is three-valued (True, False, None = unknown, Kleene). A criterion for another product
(a hardware platform, a component such as pve_http_server) is something we can't see, so each
configuration is judged twice, with every other-product criterion assumed present and then
assumed absent:
    both True                  -> affected
    True only when present     -> conditional (depends on other products; not "affected")
    both False                 -> not-affected
    anything else              -> unknown
A bound or version that does not parse under KNOW-01 is unknown, never "not affected".

Matching uses the KNOW-01 ordering, which can disagree with NVD's own (NVD does not treat
Proxmox 7.2-3 as 7.2.3; verified 2026-12-16). `agreement()` flags such rows.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..normalize import PRODUCTS, Version, VersionError, parse_version

AFFECTED = "affected"
NOT_AFFECTED = "not-affected"
CONDITIONAL = "conditional"
UNKNOWN = "unknown"

_RANGE_KEYS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)
_HOTFIX_RE = re.compile(r"h([0-9]{1,4})")
_STATUS_RE = re.compile(r"[A-Za-z ]{1,40}")
MAX_CRITERIA = 200_000  # a sanity bound for one CVE record


class ConfigError(ValueError):
    """The configurations object does not have the documented shape."""


@dataclass(frozen=True)
class Target:
    key: str  # a normalize.PRODUCTS key
    version: Version
    names: frozenset[tuple[str, str, str]]  # (part, vendor, product) from PRODUCTS


def target(key: str, version: Version) -> Target:
    return Target(key, version, frozenset(PRODUCTS[key][1]))


@dataclass(frozen=True)
class Finding:
    result: str  # AFFECTED | NOT_AFFECTED | CONDITIONAL | UNKNOWN
    notes: tuple[str, ...] = ()
    mentioned: bool = True  # False: no criterion names our product


# --- CPE text --------------------------------------------------------------------------------


def split_cpe(text: str) -> list[str]:
    """Split a CPE 2.3 formatted string on unescaped colons; escapes are kept."""
    parts, cur, escaped = [], [], False
    for ch in text:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            cur.append(ch)
            escaped = True
        elif ch == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


# --- one criterion ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Crit:
    ours: bool
    vulnerable: bool
    value: bool | None  # for our product only
    notes: tuple[str, ...]


def _bound(target_: Target, text: object) -> Version:
    if not isinstance(text, str):
        raise VersionError("bound")
    scheme = PRODUCTS[target_.key][0]
    return parse_version(scheme, unescape(text))


_TWO_PART_RE = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})")
_STARTS = ("versionStartIncluding", "versionStartExcluding")


def _two_part_check(target_: Target, key: str, text: object) -> bool | None:
    """A PAN-OS bound such as "7.1", compared at major.minor only; never read as "7.1.0".

    Our major.minor strictly outside the bound decides; an equal major.minor stays unknown.
    """
    m = _TWO_PART_RE.fullmatch(text) if isinstance(text, str) else None
    if m is None:
        raise VersionError("bound")
    ours, bound = target_.version.release[:2], (int(m[1]), int(m[2]))
    if ours == bound:
        return None
    if key in _STARTS:
        return ours > bound
    return ours < bound


def _bound_check(target_: Target, key: str, text: object) -> tuple[bool | None, str]:
    v = target_.version
    try:
        bound = _bound(target_, text)
    except VersionError:
        if PRODUCTS[target_.key][0] != "panos":
            return None, "unparsed-bound"
        try:
            value = _two_part_check(target_, key, text)
        except VersionError:
            return None, "unparsed-bound"
        return value, "" if value is not None else "two-part-bound"
    try:
        if key == "versionStartIncluding":
            return bound <= v, ""
        if key == "versionStartExcluding":
            return bound < v, ""
        if key == "versionEndIncluding":
            return v <= bound, ""
        return v < bound, ""
    except TypeError:  # another IOS train or throttle: not comparable
        return None, "other-train"


def _range_match(target_: Target, m: dict) -> tuple[bool | None, tuple[str, ...]]:
    """Each bound gives True, False or unknown; one definite False decides (Kleene AND)."""
    notes = [] if any(k in m for k in _STARTS) else ["open-start"]
    values = []
    for key in _RANGE_KEYS:
        if key in m:
            value, note = _bound_check(target_, key, m[key])
            values.append(value)
            if note:
                notes.append(note)
    result = _and(values)
    if result is None:
        notes = [n for n in notes if n != "open-start"]
    return result, tuple(notes)


def _exact_match(target_: Target, raw_version: str, update: str) -> tuple[bool | None, tuple]:
    ours = target_.version
    scheme = PRODUCTS[target_.key][0]
    try:
        theirs = parse_version(scheme, unescape(raw_version))
    except VersionError:
        return None, ("unparsed-version",)
    if scheme == "panos":
        if theirs.hotfix is not None:  # "9.1.15-h1" in the version field itself
            if update not in ("*", "-"):
                return None, ("update-unparsed",)
            return theirs == ours, ()
        if theirs.release != ours.release:
            return False, ()
        if update == "*":
            return True, ("any-hotfix",)
        if update == "-":
            return ours.hotfix is None, ()
        hm = _HOTFIX_RE.fullmatch(update)
        if hm is None:
            return None, ("update-unparsed",)
        return ours.hotfix == int(hm[1]), ()
    if theirs != ours:  # an IOS version of another train is simply not equal
        return False, ()
    if update not in ("*", "-"):
        return None, ("update-unparsed",)
    return True, ()


def _criterion(target_: Target, m: object) -> _Crit:
    if not isinstance(m, dict) or not isinstance(m.get("criteria"), str):
        raise ConfigError("criterion")
    vulnerable = m.get("vulnerable")
    if not isinstance(vulnerable, bool):
        raise ConfigError("vulnerable")
    parts = split_cpe(m["criteria"])
    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        raise ConfigError("cpe")
    part, vendor, product, version, update = parts[2:7]
    if (part, vendor, product) not in target_.names:
        return _Crit(False, vulnerable, None, ())
    has_range = any(k in m for k in _RANGE_KEYS)
    if version == "-":  # version not applicable: as a platform, "our product is present"
        if not vulnerable:
            return _Crit(True, vulnerable, True, ())
        return _Crit(True, vulnerable, None, ("version-na",))
    if version == "*":
        if not has_range:
            return _Crit(True, vulnerable, True, ("all-versions",))
        if PRODUCTS[target_.key][0] == "panos" and update not in ("*", "-"):
            return _Crit(True, vulnerable, None, ("update-range",))
        value, notes = _range_match(target_, m)
        return _Crit(True, vulnerable, value, notes)
    if has_range:
        return _Crit(True, vulnerable, None, ("range-on-exact",))
    value, notes = _exact_match(target_, version, update)
    return _Crit(True, vulnerable, value, notes)


# --- Kleene logic ----------------------------------------------------------------------------


def _or(values: Iterable[bool | None]) -> bool | None:
    out: bool | None = False
    for v in values:
        if v is True:
            return True
        if v is None:
            out = None
    return out


def _and(values: Iterable[bool | None]) -> bool | None:
    out: bool | None = True
    for v in values:
        if v is False:
            return False
        if v is None:
            out = None
    return out


def _not(v: bool | None) -> bool | None:
    return None if v is None else not v


def _combine(operator: object, values: list[bool | None]) -> bool | None:
    if operator == "AND":
        return _and(values)
    if operator == "OR" or operator is None:
        return _or(values)
    raise ConfigError("operator")


def _negate(flag: object, v: bool | None) -> bool | None:
    if flag is None or flag is False:
        return v
    if flag is True:
        return _not(v)
    raise ConfigError("negate")


# --- a whole CVE -----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Judged:
    if_present: bool | None  # other products assumed present
    if_absent: bool | None  # other products assumed absent
    vulnerable_ours: bool  # a vulnerable criterion names our product
    notes: tuple[str, ...]


def _judge_config(target_: Target, config: object) -> tuple[_Judged, bool]:
    """The configuration judged both ways, and whether any criterion names our product.

    Criteria for other products: when our product is listed as vulnerable, another vulnerable
    product is an alternative that says nothing about our device (False). A non-vulnerable one
    (a platform), and every other-product criterion when our product is only the platform, is
    something we can't see: assumed present, then absent.
    """
    if not isinstance(config, dict) or not isinstance(config.get("nodes"), list):
        raise ConfigError("config")
    nodes = []
    for node in config["nodes"]:
        if not isinstance(node, dict) or not isinstance(node.get("cpeMatch"), list):
            raise ConfigError("node")
        nodes.append((node, [_criterion(target_, m) for m in node["cpeMatch"]]))
    crits = [c for _node, cs in nodes for c in cs]
    mentioned = any(c.ours for c in crits)
    vulnerable_ours = any(c.ours and c.vulnerable for c in crits)

    def value(c: _Crit, present: bool) -> bool | None:
        if c.ours:
            return c.value
        if c.vulnerable and vulnerable_ours:
            return False
        return present

    present, absent, notes = [], [], []
    for node, cs in nodes:
        for c in cs:
            if c.ours and c.value is not False:
                notes.extend(c.notes)
        op, neg = node.get("operator"), node.get("negate")
        present.append(_negate(neg, _combine(op, [value(c, True) for c in cs])))
        absent.append(_negate(neg, _combine(op, [value(c, False) for c in cs])))
    op, neg = config.get("operator"), config.get("negate")
    judged = _Judged(
        _negate(neg, _combine(op, present)),
        _negate(neg, _combine(op, absent)),
        vulnerable_ours,
        tuple(notes),
    )
    return judged, mentioned


def _status(cve: dict) -> str:
    status = cve.get("vulnStatus")
    if isinstance(status, str) and _STATUS_RE.fullmatch(status):
        return status.replace(" ", "-").lower()
    return "unknown-status"


def evaluate(cve: object, target_: Target) -> Finding:
    """Judge one raw `cve` object (the value under "cve" in a reply item). Never raises."""
    if not isinstance(cve, dict):
        return Finding(UNKNOWN, ("malformed",), mentioned=False)
    configs = cve.get("configurations")
    if configs is None or configs == []:
        return Finding(UNKNOWN, (f"not-analyzed:{_status(cve)}",), mentioned=False)
    if not isinstance(configs, list):
        return Finding(UNKNOWN, ("malformed",), mentioned=False)
    try:
        count = sum(
            len(n.get("cpeMatch", ())) for c in configs if isinstance(c, dict)
            for n in c.get("nodes", ()) if isinstance(n, dict)
        )  # fmt: skip
        if count > MAX_CRITERIA:
            raise ConfigError("too-many")
        judged = []
        for config in configs:
            j, mentioned = _judge_config(target_, config)
            if mentioned:
                judged.append(j)
    except (ConfigError, TypeError):
        return Finding(UNKNOWN, ("malformed",), mentioned=False)
    if not judged:
        return Finding(UNKNOWN, ("no-product-cpe",), mentioned=False)
    if_present = _or(j.if_present for j in judged)
    if_absent = _or(j.if_absent for j in judged)
    notes = tuple(sorted({n for j in judged for n in j.notes}))
    if if_present is True and if_absent is True:
        result = AFFECTED
    elif if_present is True and if_absent is False:
        result = CONDITIONAL
        if not any(j.vulnerable_ours for j in judged):
            notes = tuple(sorted({*notes, "platform-only"}))
    elif if_present is False and if_absent is False:
        result = NOT_AFFECTED
        notes = ()
    else:
        result = UNKNOWN
    return Finding(result, notes)


def agreement(result: str, nvd_match: bool | None) -> str:
    """Note "ordering-differs" when our result and NVD's own cpeName match disagree."""
    if nvd_match is None:
        return ""
    if (result == AFFECTED and not nvd_match) or (result == NOT_AFFECTED and nvd_match):
        return "ordering-differs"
    return ""
