"""KNOW-02a: parse Palo Alto advisory items and match PAN-OS versions against their ranges.

Input is one item of the security.paloaltonetworks.com/json feed (a dict). No I/O here.
Each item has parallel lists `version` ("PAN-OS 9.1"), `affected` and `fixed`; one entry
per branch. The range cells are free text; only the forms in the grammar below are
understood. Anything else is status "unparsed", which matches as "unknown" and is never
reported as not affected.

Grammar for one branch row (affected cell / fixed cell):
    ""                         / "All" | "X.Y.*"       -> none (branch not affected)
    ""                         / ""                    -> nodata (unknown)
    "None"                     / any                   -> none
    "All"                      / "None" | ""           -> all
    "X.Y.*"                    / ""                    -> all
    "All without CTD inspection enabled" / "None with CTD inspection enabled"
                                                       -> all, note "conditional"
    "< V1, < V2, ..."          / ">= V1, >= V2, ..."   -> ranges (same bounds, same order;
                                                          a fixed bound may end "(ETA: m/d)")
    ">= L"                     / ">= F"                -> ranges, L <= v < F
    either cell may end " on <platform>, <platform>, ..."; when both do, they must agree.
Every version must parse as PAN-OS and belong to the row's branch.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from ..normalize import Version, VersionError, parse_version

AFFECTED = "affected"
NOT_AFFECTED = "not-affected"
OTHER_PLATFORM = "other-platform"
UNKNOWN = "unknown"

_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}|PAN-SA-\d{4}-\d{4,}")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_ON_RE = re.compile(r"(.*?) on (.+)")
_UPPER_RE = re.compile(r"< (\S+)")
_LOWER_RE = re.compile(r">= (\S+)")
_FIXED_RE = re.compile(r">= (\S+)(?: \(ETA: \d{1,2}/\d{1,2}\))?")
_CONDITIONAL = {"All without CTD inspection enabled": "None with CTD inspection enabled"}
_CVSS_KEYS = ("AV", "AC", "PR", "UI", "C", "I", "A")


class AdvisoryError(ValueError):
    """The feed item does not have the expected shape."""


@dataclass(frozen=True)
class Advisory:
    id: str
    cve_ids: tuple[str, ...]
    title: str
    base_severity: str
    base_score: float | None
    threat_severity: str
    threat_score: float | None
    vendor_severity: str  # the feed's `severity`; can differ from base_severity
    cvss: tuple[tuple[str, str], ...]  # CVSS version not stated by the feed (Must check)
    published: str
    updated: str
    rows: tuple[tuple[str, str, str], ...]  # (version label, affected, fixed), raw


@dataclass(frozen=True)
class BranchRange:
    branch: str  # "9.1"
    affected_raw: str
    fixed_raw: str
    status: str  # "ranges" | "all" | "none" | "nodata" | "unparsed"
    uppers: tuple[Version, ...] = ()
    lower: Version | None = None
    platforms: tuple[str, ...] = ()  # empty: every platform
    note: str = ""  # "conditional", "eta"


@dataclass(frozen=True)
class Finding:
    advisory: Advisory
    range: BranchRange
    result: str  # AFFECTED | OTHER_PLATFORM | UNKNOWN


# --- advisory items ------------------------------------------------------------------------


def _text(item: dict, key: str) -> str:
    value = item.get(key)
    return value.strip() if isinstance(value, str) else ""


def _score(item: dict, key: str) -> float | None:
    value = item.get(key)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        score = float(value)
    except OverflowError:  # a huge JSON integer
        return None
    return score if math.isfinite(score) else None


def parse_advisory(item: object) -> Advisory:
    if not isinstance(item, dict):
        raise AdvisoryError("not-object")
    adv_id = _text(item, "ID")
    if not _ID_RE.fullmatch(adv_id):
        raise AdvisoryError("id")
    lists = [item.get(k) for k in ("version", "affected", "fixed")]
    if all(x is None for x in lists):
        rows: tuple[tuple[str, str, str], ...] = ()
    elif all(isinstance(x, list) and all(isinstance(s, str) for s in x) for x in lists):
        if not len(lists[0]) == len(lists[1]) == len(lists[2]):
            raise AdvisoryError("rows")
        rows = tuple((v.strip(), a.strip(), f.strip()) for v, a, f in zip(*lists, strict=True))
    else:
        raise AdvisoryError("rows")
    return Advisory(
        id=adv_id,
        cve_ids=(adv_id,) if _CVE_RE.fullmatch(adv_id) else (),
        title=_text(item, "title"),
        base_severity=_text(item, "baseSeverity"),
        base_score=_score(item, "baseScore"),
        threat_severity=_text(item, "threatSeverity"),
        threat_score=_score(item, "threatScore"),
        vendor_severity=_text(item, "severity"),
        cvss=tuple((k, _text(item, k)) for k in _CVSS_KEYS),
        published=_text(item, "date"),
        updated=_text(item, "updated"),
        rows=rows,
    )


# --- range cells ---------------------------------------------------------------------------


def _split_on(cell: str) -> tuple[str, tuple[str, ...]]:
    m = _ON_RE.fullmatch(cell)
    if not m:
        return cell, ()
    return m[1], tuple(p.strip() for p in m[2].split(","))


def _branch_version(text: str, branch: str) -> Version:
    ver = parse_version("panos", text)
    if f"{ver.release[0]}.{ver.release[1]}" != branch:
        raise VersionError("branch")
    return ver


def parse_branch(branch: str, affected: str, fixed: str) -> BranchRange:
    """Parse one branch row. Never raises: outside the grammar is status "unparsed"."""
    affected, fixed = affected.strip(), fixed.strip()

    def out(status: str, **kw) -> BranchRange:
        return BranchRange(branch, affected, fixed, status, **kw)

    a_cell, a_plat = _split_on(affected)
    f_cell, f_plat = _split_on(fixed)
    if f_plat and f_plat != a_plat:
        return out("unparsed")
    wildcard = f"{branch}.*"

    if a_cell == "":
        if a_plat:
            return out("unparsed")
        if f_cell in ("All", wildcard):
            return out("none")
        return out("nodata") if f_cell == "" else out("unparsed")
    if a_cell == "None":
        return out("none", platforms=a_plat)
    if a_cell == "All" and f_cell in ("None", ""):
        return out("all", platforms=a_plat)
    if a_cell == wildcard and f_cell == "":
        return out("all", platforms=a_plat)
    if a_cell in _CONDITIONAL and f_cell == _CONDITIONAL[a_cell]:
        return out("all", platforms=a_plat, note="conditional")

    try:
        a_parts = [p.strip() for p in a_cell.split(",")]
        f_parts = [p.strip() for p in f_cell.split(",")]
        fixed_m = [_FIXED_RE.fullmatch(p) for p in f_parts]
        if not all(fixed_m):
            return out("unparsed")
        fixed_vers = [_branch_version(m[1], branch) for m in fixed_m]
        note = "eta" if "(ETA:" in f_cell else ""

        uppers_m = [_UPPER_RE.fullmatch(p) for p in a_parts]
        if all(uppers_m):
            uppers = [_branch_version(m[1], branch) for m in uppers_m]
            if [u.raw for u in uppers] != [f.raw for f in fixed_vers]:
                return out("unparsed")
            return out("ranges", uppers=tuple(uppers), platforms=a_plat, note=note)

        lower_m = _LOWER_RE.fullmatch(a_cell)
        if lower_m and len(fixed_vers) == 1:
            lower = _branch_version(lower_m[1], branch)
            if not lower < fixed_vers[0]:
                return out("unparsed")
            return out("ranges", uppers=tuple(fixed_vers), lower=lower, platforms=a_plat, note=note)
    except VersionError:
        return out("unparsed")
    return out("unparsed")


def branch_of(version: Version) -> str:
    return f"{version.release[0]}.{version.release[1]}"


def branch_range(advisory: Advisory, branch: str) -> BranchRange | None:
    """The advisory's row for "PAN-OS <branch>", or None if the advisory does not list it."""
    for label, affected, fixed in advisory.rows:
        if label == f"PAN-OS {branch}":
            return parse_branch(branch, affected, fixed)
    return None


# --- matching ------------------------------------------------------------------------------


def _version_affected(rng: BranchRange, v: Version) -> bool | None:
    if rng.status == "all":
        return True
    if rng.status == "none":
        return False
    if rng.status != "ranges":
        return None
    if rng.lower is not None and v < rng.lower:
        return False
    same_line = [u for u in rng.uppers if u.release == v.release]
    if same_line:
        return v < same_line[0]
    return v < max(rng.uppers)


def match(rng: BranchRange, version: Version, platform: str | None = None) -> str:
    """AFFECTED, NOT_AFFECTED, OTHER_PLATFORM or UNKNOWN for one branch row.

    A conditional row ("All without CTD inspection enabled") counts as AFFECTED: the
    security default. An unknown platform (None) counts as matching every platform.
    """
    if version.scheme != "panos" or branch_of(version) != rng.branch:
        raise ValueError("version not in this branch")
    hit = _version_affected(rng, version)
    if hit is None:
        return UNKNOWN
    if not hit:
        return NOT_AFFECTED
    if rng.platforms and platform is not None:
        wanted = platform.casefold()  # "pa-220" must not read as another platform
        if wanted not in (p.casefold() for p in rng.platforms):
            return OTHER_PLATFORM
    return AFFECTED


def assess(
    advisories: list[Advisory], version: Version, platform: str | None = None
) -> list[Finding]:
    """Advisories that affect `version`, or might (UNKNOWN), or do on another platform.

    Sorted by base score (highest first), then ID. Not-affected and unlisted are left out.
    """
    branch = branch_of(version)
    found = []
    for adv in advisories:
        rng = branch_range(adv, branch)
        if rng is None:
            continue
        result = match(rng, version, platform)
        if result != NOT_AFFECTED:
            found.append(Finding(adv, rng, result))
    return sorted(found, key=lambda f: (-(f.advisory.base_score or 0.0), f.advisory.id))
