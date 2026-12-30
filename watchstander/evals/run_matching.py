"""EVAL-01: how accurately the two matchers decide whether a version is affected by an advisory.

Runs the Palo Alto range matcher (console/know/feeds/panos_ranges.py) and the NVD evaluator
(console/know/feeds/nvd_config.py), unchanged, on the frozen hand-labeled cases in
datasets/matching.jsonl, using only the advisory items copied into fixtures/. Standard library
plus our own code; no network, no randomness.

    uv run python -m evals.run_matching [--report-dir evals/reports] [--date YYYY-MM-DD]

Positive class = affected. Mapping of matcher answers:
    PAN-OS affected (a conditional row is already affected)   -> affected
    PAN-OS other-platform, not-affected                       -> not-affected
    NVD affected, conditional                                 -> affected
    NVD not-affected                                          -> not-affected
    unknown, a branch the advisory does not list, a version
    or advisory that does not parse                           -> unknown
An "unknown" for a truly affected case is a miss (counts against recall). An "unknown" for a
not-affected case is not a false alarm; it is counted and shown.

Exit codes: 0 both thresholds met, 1 a threshold not met (or not computable), 2 bad data.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from console.know.feeds import nvd_config, panos_ranges
from console.know.normalize import PRODUCTS, VersionError, parse_version

HERE = Path(__file__).resolve().parent
DATASET = HERE / "datasets" / "matching.jsonl"
LEFT_OUT = HERE / "datasets" / "matching_left_out.md"
HANDCHECK = HERE / "datasets" / "matching_handcheck.md"
FIXTURES = HERE / "fixtures"
PYPROJECT = HERE.parent / "pyproject.toml"

THRESHOLDS = {"precision": 0.95, "recall": 0.90}
AFFECTED, NOT_AFFECTED, UNKNOWN = "affected", "not-affected", "unknown"
SOURCES = ("panos", "nvd")
FIELDS: dict[str, type | tuple[type, ...]] = {
    "id": str,
    "source": str,
    "advisory_id": str,
    "product": str,
    "version": str,
    "platform": (str, type(None)),
    "expected": str,
    "source_url": str,
    "basis": str,
    "note": str,
}
# What a matcher note means, for the report. Matcher behaviour as read in nvd_config.py.
REASONS = {
    "unparsed-bound": "an NVD range bound does not parse under the product's version scheme. "
    "For IOS this includes bare release numbers such as `15.0` or `15.1`: the major.minor "
    "comparison (`_two_part_check`) is used for PAN-OS only, so the matcher answers unknown "
    "by design (never a guessed not-affected).",
    "other-train": "the bound is in another IOS train or throttle (for example `15.2(1)T` "
    "against `15.4(3)M`); KNOW-01 versions of different trains are not comparable, so the "
    "matcher answers unknown by design.",
    "two-part-bound": "a two-part PAN-OS bound with the same major.minor as our version; "
    "left unknown by design.",
}
SOURCE_PRODUCT = {"panos": {"paloaltonetworks:pan-os"}, "nvd": set(PRODUCTS)}


class DataError(ValueError):
    """The dataset or fixtures are not usable. The message names the line or item."""


@dataclass(frozen=True)
class Row:
    case: dict
    answer: str  # AFFECTED | NOT_AFFECTED | UNKNOWN
    reason: str  # the matcher's own answer and notes, for the report


# --- loading -----------------------------------------------------------------------------------


def load_cases(path: Path) -> list[dict]:
    """The cases, one JSON object per line. Raises DataError on any problem."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise DataError(f"cannot read {path.name}: {type(exc).__name__}") from None
    cases, seen = [], set()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except json.JSONDecodeError:
            raise DataError(f"line {n}: not valid JSON") from None
        if not isinstance(case, dict):
            raise DataError(f"line {n}: not a JSON object")
        for key, kind in FIELDS.items():
            if key not in case:
                raise DataError(f"line {n}: missing field {key!r}")
            if not isinstance(case[key], kind) or case[key] == "":
                raise DataError(f"line {n}: bad value for {key!r}")
        if case["source"] not in SOURCES:
            raise DataError(f"line {n}: source must be panos or nvd")
        if case["expected"] not in (AFFECTED, NOT_AFFECTED):
            raise DataError(f"line {n}: expected must be affected or not-affected")
        if case["product"] not in SOURCE_PRODUCT[case["source"]]:
            raise DataError(f"line {n}: product {case['product']!r} not valid for this source")
        if case["id"] in seen:
            raise DataError(f"line {n}: duplicate case id {case['id']!r}")
        seen.add(case["id"])
        cases.append(case)
    if not cases:
        raise DataError("no cases")
    return cases


def _items(path: Path) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DataError(f"cannot read {path.name}: {type(exc).__name__}") from None
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise DataError(f"{path.name}: no items list")
    return items


def load_fixtures(directory: Path) -> tuple[dict[str, dict], dict[str, dict]]:
    """(Palo Alto items by ID, NVD `cve` objects by ID)."""
    panos, nvd = {}, {}
    for item in _items(directory / "panos_advisories.json"):
        if not isinstance(item, dict) or not isinstance(item.get("ID"), str):
            raise DataError("panos_advisories.json: item without an ID")
        panos[item["ID"]] = item
    for item in _items(directory / "nvd_cves.json"):
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not isinstance(cve.get("id"), str):
            raise DataError("nvd_cves.json: item without a cve id")
        nvd[cve["id"]] = cve
    return panos, nvd


# --- running the matchers ----------------------------------------------------------------------


def _predict_panos(case: dict, item: dict) -> tuple[str, str]:
    try:
        version = parse_version("panos", case["version"])
    except VersionError:
        return UNKNOWN, "version does not parse"
    try:
        adv = panos_ranges.parse_advisory(item)
    except panos_ranges.AdvisoryError:
        return UNKNOWN, "advisory does not parse"
    branch = panos_ranges.branch_of(version)
    rng = panos_ranges.branch_range(adv, branch)
    if rng is None:
        return UNKNOWN, f"advisory does not list PAN-OS {branch}"
    result = panos_ranges.match(rng, version, case["platform"])
    detail = f"panos_ranges: {result} (row status {rng.status}"
    detail += f", note {rng.note})" if rng.note else ")"
    if result == panos_ranges.AFFECTED:
        return AFFECTED, detail
    if result in (panos_ranges.NOT_AFFECTED, panos_ranges.OTHER_PLATFORM):
        return NOT_AFFECTED, detail
    return UNKNOWN, detail


def _predict_nvd(case: dict, cve: dict) -> tuple[str, str]:
    scheme = PRODUCTS[case["product"]][0]
    try:
        version = parse_version(scheme, case["version"])
    except VersionError:
        return UNKNOWN, "version does not parse"
    found = nvd_config.evaluate(cve, nvd_config.target(case["product"], version))
    detail = f"nvd_config: {found.result}"
    if found.notes:
        detail += f" ({', '.join(found.notes)})"
    if found.result in (nvd_config.AFFECTED, nvd_config.CONDITIONAL):
        return AFFECTED, detail
    if found.result == nvd_config.NOT_AFFECTED:
        return NOT_AFFECTED, detail
    return UNKNOWN, detail


def run(cases: list[dict], panos: dict[str, dict], nvd: dict[str, dict]) -> list[Row]:
    rows = []
    for case in cases:
        table = panos if case["source"] == "panos" else nvd
        item = table.get(case["advisory_id"])
        if item is None:
            raise DataError(f"{case['id']}: advisory {case['advisory_id']} not in the fixtures")
        predict = _predict_panos if case["source"] == "panos" else _predict_nvd
        answer, reason = predict(case, item)
        rows.append(Row(case, answer, reason))
    return rows


# --- metrics -----------------------------------------------------------------------------------


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def score(rows: list[Row]) -> dict:
    """Confusion counts, precision and recall. A zero denominator gives None, not an error."""
    c = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unknown_affected": 0, "unknown_not_affected": 0}
    for row in rows:
        truly = row.case["expected"] == AFFECTED
        if row.answer == AFFECTED:
            c["tp" if truly else "fp"] += 1
        elif row.answer == NOT_AFFECTED:
            c["fn" if truly else "tn"] += 1
        elif truly:  # unknown for an affected case: a miss
            c["fn"] += 1
            c["unknown_affected"] += 1
        else:  # unknown for a not-affected case: not a false alarm, but counted
            c["unknown_not_affected"] += 1
    c["cases"] = len(rows)
    c["precision"] = _ratio(c["tp"], c["tp"] + c["fp"])
    c["recall"] = _ratio(c["tp"], c["tp"] + c["fn"])
    return c


def passes(metrics: dict) -> bool:
    """Both thresholds met. A metric that cannot be computed does not pass."""
    return all(metrics[k] is not None and metrics[k] >= v for k, v in THRESHOLDS.items())


def is_wrong(row: Row) -> bool:
    return row.answer != row.case["expected"]


# --- output ------------------------------------------------------------------------------------


def _fmt(value: float | None) -> str:
    return "n/a (zero denominator)" if value is None else f"{value:.3f}"


def _metric_lines(label: str, m: dict) -> list[str]:
    return [
        f"{label}: {m['cases']} cases  precision {_fmt(m['precision'])}  "
        f"recall {_fmt(m['recall'])}",
        f"  TP {m['tp']}  FP {m['fp']}  FN {m['fn']} (of which unknown {m['unknown_affected']})"
        f"  TN {m['tn']}  unknown on not-affected {m['unknown_not_affected']}",
    ]


def by_source(rows: list[Row]) -> dict[str, dict]:
    return {s: score([r for r in rows if r.case["source"] == s]) for s in SOURCES}


def render_text(rows: list[Row]) -> str:
    overall = score(rows)
    out = _metric_lines("overall", overall)
    for source, m in by_source(rows).items():
        out += _metric_lines(source, m)
    bad = [r for r in rows if is_wrong(r)]
    out.append(f"wrong or unknown: {len(bad)}")
    for r in bad:
        c = r.case
        out.append(
            f"  {c['id']} {c['advisory_id']} {c['version']} {c['platform'] or '-'}: "
            f"expected {c['expected']}, got {r.answer} -- {r.reason}"
        )
    t = ", ".join(f"{k} >= {v}" for k, v in THRESHOLDS.items())
    out.append(f"thresholds ({t}): {'PASS' if passes(overall) else 'FAIL'}")
    return "\n".join(out)


def _package_version() -> str:
    try:
        return tomllib.loads(PYPROJECT.read_text())["project"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        return "unknown"


def _body(path: Path) -> str:
    """A markdown file without its first heading line."""
    if not path.is_file():
        return "_(file missing)_"
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and lines[0].startswith("#"):
        lines = lines[1:]
    return "\n".join(lines).strip()


def _table_row(*cells: object) -> str:
    return "| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |"


def render_report(rows: list[Row], day: str) -> str:
    overall, sources = score(rows), by_source(rows)
    verdict = "PASS" if passes(overall) else "FAIL"
    out = [
        f"# EVAL-01: advisory matching accuracy ({day})",
        "",
        f"Gate G-M2, risk R2. Package version {_package_version()}. Generated by "
        "`uv run python -m evals.run_matching --report-dir evals/reports`; the numbers below "
        "are deterministic for the frozen dataset and fixtures.",
        "",
        "## Result",
        "",
        f"**{verdict}.** Thresholds (overall): precision >= {THRESHOLDS['precision']}, "
        f"recall >= {THRESHOLDS['recall']}. Positive class = affected.",
        "",
        _table_row("scope", "cases", "precision", "recall", "TP", "FP", "FN", "of FN unknown",
                   "TN", "unknown on not-affected"),
        _table_row(*["---"] * 10),
    ]  # fmt: skip
    for label, m in [("overall", overall), *sources.items()]:
        out.append(
            _table_row(label, m["cases"], _fmt(m["precision"]), _fmt(m["recall"]), m["tp"],
                       m["fp"], m["fn"], m["unknown_affected"], m["tn"],
                       m["unknown_not_affected"])
        )  # fmt: skip
    out += [
        "",
        "Precision = correct affected answers / all affected answers. Recall = correct affected "
        "answers / all truly affected cases; an unknown on an affected case counts as a miss. "
        "An unknown on a not-affected case is not a false alarm. PAN-OS other-platform counts "
        "as not-affected for that platform; a conditional answer counts as affected.",
        "",
        "## Wrong or unknown cases",
        "",
    ]
    bad = [r for r in rows if is_wrong(r)]
    if not bad:
        out.append("None: every case got its expected answer.")
    else:
        out += [
            _table_row("case", "advisory", "version", "platform", "expected", "got", "reason"),
            _table_row(*["---"] * 7),
        ]
        for r in bad:
            c = r.case
            out.append(
                _table_row(c["id"], c["advisory_id"], c["version"], c["platform"] or "-",
                           c["expected"], r.answer, r.reason)
            )  # fmt: skip
    notes = {n for r in bad for n in REASONS if n in r.reason}
    if notes:
        out += ["", "Likely causes (from the matcher's own notes):", ""]
        out += [f"- `{n}`: {REASONS[n]}" for n in sorted(notes)]
    out += ["", "## Case mix", ""]
    out += [_table_row("source", "product", "affected", "not-affected", "total"),
            _table_row(*["---"] * 5)]  # fmt: skip
    groups: dict[tuple[str, str], list[int]] = {}
    for r in rows:
        g = groups.setdefault((r.case["source"], r.case["product"]), [0, 0])
        g[0 if r.case["expected"] == AFFECTED else 1] += 1
    for (source, product), (a, n) in groups.items():
        out.append(_table_row(source, product, a, n, a + n))
    total_a = sum(g[0] for g in groups.values())
    out.append(_table_row("all", "", total_a, len(rows) - total_a, len(rows)))
    platforms: dict[str, int] = {}
    for r in rows:
        if r.case["source"] == "panos":
            p = r.case["platform"] or "none given"
            platforms[p] = platforms.get(p, 0) + 1
    out += [
        "",
        "PAN-OS platforms: " + ", ".join(f"{p} {n}" for p, n in sorted(platforms.items())) + ".",
        "",
        "Versions we run are included: PAN-OS 9.1.15-h1 on PA-220, IOS 15.0(2)SE10a, iDRAC8 "
        "2.86.86.86, Proxmox VE 9.3.1, plus edge versions (exact fixed version, one build "
        "below, hotfix builds, another PAN-OS branch, another IOS train, platform-limited "
        "advisories).",
        "",
        "## Cases left out",
        "",
        _body(LEFT_OUT),
        "",
        "## Hand check and label changes",
        "",
        _body(HANDCHECK),
        "",
        "## Limits",
        "",
        "- 60 cases is a small set: one wrong answer moves precision or recall by about 3 to 4 "
        "points, and many matcher paths are covered by a single case or none.",
        "- The labels were drafted by AI (Claude) from the published ranges; a person checked "
        "12 of the 60 (20%, chosen with a fixed seed) against the linked pages.",
        "- NVD labels test our reading of NVD's configurations, not whether NVD is right about "
        "the product. Palo Alto labels likewise follow the vendor's published ranges.",
        "- The fixtures are a snapshot of the public feeds (Palo Alto fetched 2026-12-21, NVD "
        "2026-12-21). Later changes to the advisories are not reflected.",
        "- iDRAC8 and Proxmox VE have few NVD records; the cases for our own iDRAC8 and Proxmox "
        "versions can only be not-affected (see Cases left out).",
        "",
    ]
    return "\n".join(out)


# --- command line ------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evals.run_matching", description=__doc__.split("\n")[0])
    ap.add_argument("--dataset", type=Path, default=DATASET)
    ap.add_argument("--fixtures", type=Path, default=FIXTURES)
    ap.add_argument("--report-dir", type=Path, help="also write matching-<date>.md here")
    ap.add_argument("--date", default=None, help="report date YYYY-MM-DD (default: today)")
    args = ap.parse_args(argv)
    try:
        cases = load_cases(args.dataset)
        panos, nvd = load_fixtures(args.fixtures)
        rows = run(cases, panos, nvd)
    except DataError as exc:
        print(f"bad data: {exc}", file=sys.stderr)
        return 2
    print(render_text(rows))
    if args.report_dir is not None:
        day = args.date or date.today().isoformat()
        try:
            date.fromisoformat(day)
        except ValueError:
            print("bad data: --date must be YYYY-MM-DD", file=sys.stderr)
            return 2
        path = args.report_dir / f"matching-{day}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_report(rows, day), encoding="utf-8")
        print(f"report: {path}")
    return 0 if passes(score(rows)) else 1


if __name__ == "__main__":
    sys.exit(main())
