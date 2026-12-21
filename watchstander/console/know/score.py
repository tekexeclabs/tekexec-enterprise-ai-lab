"""KNOW-07: a deterministic exposure score that ranks every finding on the four lab devices.

"Patch this first": each applicable finding gets a 0-100 score made of visible components
(weights in scoring.toml, device facts in assets.toml):

    cvss            CVSS / 10 x 40 (NVD's score via nvd.pick_cvss, else the vendor's)
    kev             +30 if on CISA KEV
    epss            EPSS percentile x 20
    likely_exploit  +15 if EPSS probability >= 0.50 and not on KEV
    exposure        +10 reachable, +10 unknown (assumed), -15 management-only,
                    -30 feature-off (the feature the CVE needs is proven off; per-CVE only)
    eol             +10 if the device's software no longer gets fixes
    controls        -10 per recorded compensating control, at most -20

Unknown is never low: a missing CVSS counts as 7.0 and a missing EPSS percentile as 0.50,
and each one is named in `assumed`. A row with unknown applicability or any assumption is
never banded below Medium (the number itself is not changed).

Rows come from the existing code only: crosscheck (NVD per device, PAN-OS vendor cross-check)
and sync.run (KEV and EPSS for every ranked CVE). No new feed code.

Exit codes (as crosscheck): 0 ok; 1 stale or degraded data, or any unknown or assumed input;
2 no data at all, bad arguments or bad configuration.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from pathlib import Path

import httpx

from . import cache, crosscheck, sync
from .crosscheck import Device, PanosData, Row
from .feeds import epss, kev, nvd, panos_adv
from .feeds._http import USER_AGENT, Sleep
from .feeds.nvd_config import AFFECTED, CONDITIONAL, NOT_AFFECTED
from .feeds.nvd_config import UNKNOWN as NVD_UNKNOWN
from .feeds.panos_ranges import OTHER_PLATFORM
from .feeds.panos_ranges import UNKNOWN as VENDOR_UNKNOWN
from .normalize import normalize_cve

log = logging.getLogger(__name__)

CONFIG_PATH = Path(__file__).with_name("scoring.toml")
ASSETS_PATH = Path(__file__).with_name("assets.toml")
REPO_ROOT = Path(__file__).resolve().parents[3]
JSON_SCHEMA = 1

BANDS = ("Low", "Medium", "High", "Critical")  # ascending
CONFIRMED, LISTED, UNKNOWN = "confirmed", "listed", "unknown"
REACHABLE, MANAGEMENT_ONLY = "reachable", "management-only"
FEATURE_OFF = "feature-off"  # the feature this CVE needs is proven off: per-CVE override only
EXPOSURES = (REACHABLE, MANAGEMENT_ONLY, FEATURE_OFF, UNKNOWN)
DEFAULT_EXPOSURES = (REACHABLE, MANAGEMENT_ONLY, UNKNOWN)
SUPPORTED, ENDED = "supported", "ended"
FIXES = (SUPPORTED, ENDED, UNKNOWN)
NA = "n/a"
DEVICES = ("FW1", "SW1", "iDRAC8", "Proxmox")  # also the device order in ties
COMPONENTS = ("cvss", "kev", "epss", "likely_exploit", "exposure", "eol", "controls")
WEIGHTS = (
    "cvss_max", "kev", "epss_max", "likely_exploit", "likely_exploit_epss",
    "exposure_reachable", "exposure_unknown", "exposure_management_only", "exposure_feature_off",
    "eol", "control_each", "control_cap",
)  # fmt: skip
FLOOR_MARK = "*"


class ConfigError(ValueError):
    """scoring.toml or assets.toml is missing or invalid; the message names the key."""


# --- configuration -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    version: str
    weights: Mapping[str, float]
    critical: float
    high: float
    medium: float
    assume_cvss: float
    assume_percentile: float
    floor_band: str


def _read_toml(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path.name}: not found") from exc
    except OSError as exc:
        raise ConfigError(f"{path.name}: not readable") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path.name}: not valid TOML") from exc


def _table(data: Mapping, key: str, where: str) -> dict:
    value = data.get(key)
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: missing table [{key}]")
    return value


def _number(data: Mapping, key: str, where: str) -> float:
    value = data.get(key)
    if type(value) not in (int, float) or value != value or abs(value) == float("inf"):
        raise ConfigError(f"{where}: {key} must be a number")
    return float(value)


def _text(data: Mapping, key: str, where: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: {key} must be a non-empty string")
    return value


def load_config(path: Path = CONFIG_PATH) -> Config:
    data = _read_toml(path)
    name = path.name
    version = _text(data, "version", name)
    w = _table(data, "weights", name)
    weights = {k: _number(w, k, f"{name} [weights]") for k in WEIGHTS}
    if not 0.0 <= weights["likely_exploit_epss"] <= 1.0:
        raise ConfigError(f"{name} [weights]: likely_exploit_epss must be within 0-1")
    if weights["control_each"] > 0 or weights["control_cap"] > 0:
        raise ConfigError(f"{name} [weights]: control_each and control_cap must be <= 0")
    b = _table(data, "bands", name)
    critical, high, medium = (
        _number(b, k, f"{name} [bands]") for k in ("critical", "high", "medium")
    )
    if not 100.0 >= critical > high > medium > 0.0:
        raise ConfigError(f"{name} [bands]: need 100 >= critical > high > medium > 0")
    a = _table(data, "assumptions", name)
    assume_cvss = _number(a, "cvss", f"{name} [assumptions]")
    assume_pct = _number(a, "epss_percentile", f"{name} [assumptions]")
    floor = _text(a, "floor_band", f"{name} [assumptions]")
    if not 0.0 <= assume_cvss <= 10.0:
        raise ConfigError(f"{name} [assumptions]: cvss must be within 0-10")
    if not 0.0 <= assume_pct <= 1.0:
        raise ConfigError(f"{name} [assumptions]: epss_percentile must be within 0-1")
    if floor not in BANDS:
        raise ConfigError(f"{name} [assumptions]: floor_band must be one of {', '.join(BANDS)}")
    return Config(version, weights, critical, high, medium, assume_cvss, assume_pct, floor)


@dataclass(frozen=True)
class Control:
    name: str
    source: str
    review_date: str


@dataclass(frozen=True)
class Override:
    exposure: str
    reason: str
    source: str
    review_date: str


@dataclass(frozen=True)
class Asset:
    device: str
    software: str
    fixes: str
    fixes_source: str
    end_of_life: str
    exposure: str
    exposure_source: str
    review_date: str
    controls: tuple[Control, ...] = ()
    overrides: Mapping[str, Override] = field(default_factory=dict)


def _date(data: Mapping, key: str, where: str) -> str:
    value = data.get(key)
    if type(value) is not date:
        raise ConfigError(f"{where}: {key} must be a TOML date such as 2026-12-21")
    return value.isoformat()


def _choice(data: Mapping, key: str, where: str, allowed: Sequence[str]) -> str:
    value = data.get(key)
    if value not in allowed:
        raise ConfigError(f"{where}: {key} must be one of {', '.join(allowed)}")
    return value


def _default_exposure(d: Mapping, where: str) -> str:
    if d.get("exposure") == FEATURE_OFF:
        raise ConfigError(
            f"{where}: exposure {FEATURE_OFF} is per-CVE only (exposure_override), "
            "never a device default"
        )
    return _choice(d, "exposure", where, DEFAULT_EXPOSURES)


def load_assets(path: Path = ASSETS_PATH) -> dict[str, Asset]:
    data = _read_toml(path)
    devices = _table(data, "devices", path.name)
    out: dict[str, Asset] = {}
    for device in DEVICES:
        where = f"{path.name} [devices.{device}]"
        d = devices.get(device)
        if not isinstance(d, dict):
            raise ConfigError(f"{path.name}: missing table [devices.{device}]")
        controls_raw = d.get("controls")
        if not isinstance(controls_raw, list):
            raise ConfigError(f"{where}: controls must be a list (empty if none)")
        controls = []
        for n, c in enumerate(controls_raw, 1):
            cw = f"{where} control {n}"
            if not isinstance(c, dict):
                raise ConfigError(f"{cw}: must be a table")
            controls.append(
                Control(_text(c, "name", cw), _text(c, "source", cw), _date(c, "review_date", cw))
            )
        overrides: dict[str, Override] = {}
        raw_over = d.get("exposure_override", [])
        if not isinstance(raw_over, list):
            raise ConfigError(f"{where}: exposure_override must be an array of tables")
        for n, o in enumerate(raw_over, 1):
            ow = f"{where} exposure_override {n}"
            if not isinstance(o, dict):
                raise ConfigError(f"{ow}: must be a table")
            ident = _text(o, "id", ow)
            if ident in overrides:
                raise ConfigError(f"{ow}: duplicate id")
            overrides[ident] = Override(
                _choice(o, "exposure", ow, EXPOSURES),
                _text(o, "reason", ow),
                _text(o, "source", ow),
                _date(o, "review_date", ow),
            )
        out[device] = Asset(
            device,
            _text(d, "software", where),
            _choice(d, "fixes", where, FIXES),
            _text(d, "fixes_source", where),
            _text(d, "end_of_life", where),
            _default_exposure(d, where),
            _text(d, "exposure_source", where),
            _date(d, "review_date", where),
            tuple(controls),
            overrides,
        )
    return out


# --- scoring (pure) ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Inputs:
    """Everything one score depends on. Written to --json as is (KNOW-08/09 read it)."""

    device: str
    id: str
    applicability: str  # confirmed | listed | unknown
    notes: tuple[str, ...] = ()
    cvss: float | None = None  # None: missing
    cvss_version: str = ""
    cvss_source: str = ""  # nvd | vendor | ""
    kev: str = UNKNOWN  # yes | no | unknown | n/a (not a CVE ID)
    kev_added: str = ""
    ransomware: str = ""
    epss: float | None = None  # probability; None: missing or n/a
    percentile: float | None = None
    epss_date: str = ""
    epss_reason: str = ""  # "" when scored; else not-in-epss | not-looked-up | malformed | n/a
    exposure: str = UNKNOWN
    exposure_source: str = ""
    fixes: str = UNKNOWN
    fixes_source: str = ""
    controls: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scored:
    inputs: Inputs
    components: tuple[tuple[str, float], ...]  # COMPONENTS order; they sum to `raw`
    raw: float
    score: float  # raw clamped to 0-100, rounded to 1 decimal
    band_unfloored: str
    band: str
    assumed: tuple[str, ...]
    cvss_used: float

    @property
    def floored(self) -> bool:
        return self.band != self.band_unfloored


def band_of(score: float, c: Config) -> str:
    if score >= c.critical:
        return "Critical"
    if score >= c.high:
        return "High"
    if score >= c.medium:
        return "Medium"
    return "Low"


def score_row(i: Inputs, c: Config) -> Scored:
    w = c.weights
    assumed: list[str] = []
    cvss = i.cvss
    if cvss is None:
        cvss = c.assume_cvss
        assumed.append("cvss")
    kev_pts = w["kev"] if i.kev == kev.YES else 0.0
    if i.kev not in (kev.YES, kev.NO):
        assumed.append("kev")
    pct = i.percentile
    if pct is None:
        pct = c.assume_percentile
        assumed.append("epss")
    likely = (
        w["likely_exploit"]
        if i.epss is not None and i.epss >= w["likely_exploit_epss"] and i.kev != kev.YES
        else 0.0
    )
    if i.exposure == REACHABLE:
        exposure = w["exposure_reachable"]
    elif i.exposure == MANAGEMENT_ONLY:
        exposure = w["exposure_management_only"]
    elif i.exposure == FEATURE_OFF:
        exposure = w["exposure_feature_off"]
    else:
        exposure = w["exposure_unknown"]
        assumed.append("exposure")
    eol = 0.0
    if i.fixes != SUPPORTED:
        eol = w["eol"]
        if i.fixes != ENDED:
            assumed.append("eol")
    controls = max(w["control_cap"], w["control_each"] * len(i.controls))
    parts = (
        ("cvss", cvss * w["cvss_max"] / 10.0),
        ("kev", kev_pts),
        ("epss", pct * w["epss_max"]),
        ("likely_exploit", likely),
        ("exposure", exposure),
        ("eol", eol),
        ("controls", controls + 0.0),
    )
    raw = sum(v for _, v in parts)
    score = round(min(100.0, max(0.0, raw)), 1)
    unfloored = band_of(score, c)
    band = unfloored
    if (i.applicability == UNKNOWN or assumed) and BANDS.index(band) < BANDS.index(c.floor_band):
        band = c.floor_band
    return Scored(i, parts, raw, score, unfloored, band, tuple(assumed), cvss)


def _device_index(device: str) -> int:
    return DEVICES.index(device) if device in DEVICES else len(DEVICES)


def sort_key(s: Scored) -> tuple:
    i = s.inputs
    return (
        -BANDS.index(s.band),
        -s.score,
        -(i.epss if i.epss is not None else -1.0),
        -s.cvss_used,
        _device_index(i.device),
        i.device,
        i.id,
    )


def rank(rows: Iterable[Scored]) -> list[Scored]:
    """Band, score, EPSS probability, CVSS (descending), then device, then ID."""
    return sorted(rows, key=sort_key)


# --- gathering (existing fetch/evaluate/cross code only) ---------------------------------------


@dataclass(frozen=True)
class Candidate:
    device: str
    id: str
    applicability: str
    notes: tuple[str, ...]
    cvss: nvd.Cvss | None
    vendor_score: float | None = None


def _notes(*parts: str) -> tuple[str, ...]:
    return tuple(p for p in (panos_adv._clean(x) for x in parts) if p)


def fw1_candidates(p: PanosData) -> tuple[list[Candidate], list[str]]:
    """FW1 rows to rank, and the IDs left out because the vendor marks them other-platform."""
    by_id = {normalize_cve(vr.id) or panos_adv._clean(vr.id): vr for vr in p.vrows}
    excluded = sorted(i for i, vr in by_id.items() if vr.result == OTHER_PLATFORM)
    out = []
    for c in p.cross:
        if c.vendor == OTHER_PLATFORM:
            continue
        if c.vendor == AFFECTED:
            app = CONFIRMED
        elif c.nvd in (AFFECTED, CONDITIONAL):
            app = LISTED
        else:
            app = UNKNOWN
        vr = by_id.get(c.id)
        notes = _notes(
            c.group, f"nvd={c.nvd}", f"vendor={c.vendor}", c.reason, vr.note if vr else ""
        )
        out.append(Candidate("FW1", c.id, app, notes, c.cvss, vr.score if vr else None))
    for ident, vr in by_id.items():  # PAN-SA advisories: no CVE ID, vendor data only
        if normalize_cve(ident) or vr.result not in (AFFECTED, VENDOR_UNKNOWN):
            continue
        app = CONFIRMED if vr.result == AFFECTED else UNKNOWN
        notes = _notes("vendor-only", f"vendor={vr.result}", "no-cve-id", vr.note)
        out.append(Candidate("FW1", ident, app, notes, None, vr.score))
    return out, excluded


def nvd_candidates(device: str, rows: Sequence[Row]) -> list[Candidate]:
    """SW1 (NVD's cpeName match), iDRAC8, Proxmox: affected, conditional and unknown rows."""
    out = []
    for r in rows:
        if r.result == NOT_AFFECTED:
            continue
        app = UNKNOWN if r.result == NVD_UNKNOWN else LISTED
        out.append(Candidate(device, r.id, app, _notes(f"nvd={r.result}", *r.notes), r.cvss))
    return out


def merge(cands: Iterable[Candidate]) -> list[Candidate]:
    """One row per device + ID (first wins)."""
    seen: dict[tuple[str, str], Candidate] = {}
    for c in cands:
        seen.setdefault((c.device, c.id), c)
    return list(seen.values())


def inputs_for(
    c: Candidate, asset: Asset, catalog: kev.Catalog | None, scores: epss.Scores | None
) -> Inputs:
    if c.cvss is not None:
        cvss, version, source = c.cvss.score, c.cvss.version, "nvd"
    elif c.vendor_score is not None:
        # The Palo Alto feed does not state the CVSS version (Must check, KNOW-02).
        cvss, version, source = c.vendor_score, "unstated", "vendor"
    else:
        cvss, version, source = None, "", ""
    cve = normalize_cve(c.id)
    if cve is None:
        k, kev_added, ransom = NA, "", ""
        prob = pct = None
        e_date, e_reason = "", NA
    else:
        entry = kev.lookup(catalog, cve)
        k, kev_added, ransom = entry.status, entry.date_added, entry.ransomware
        found = epss.lookup(scores, cve)
        if found.score is None:
            prob = pct = None
            e_date, e_reason = "", found.reason
        else:
            prob, pct = found.score.epss, found.score.percentile
            e_date, e_reason = found.score.date, ""
    over = asset.overrides.get(c.id)
    if over is not None:
        exposure, exposure_source = over.exposure, f"{over.reason} ({over.source})"
    else:
        exposure, exposure_source = asset.exposure, asset.exposure_source
    return Inputs(
        c.device, c.id, c.applicability, c.notes, cvss, version, source,
        k, kev_added, ransom, prob, pct, e_date, e_reason,
        exposure, exposure_source, asset.fixes, asset.fixes_source,
        tuple(ctl.name for ctl in asset.controls),
    )  # fmt: skip


# --- JSON --------------------------------------------------------------------------------------


def row_json(rank_no: int, s: Scored) -> dict:
    i = s.inputs
    return {
        "rank": rank_no,
        "device": i.device,
        "id": i.id,
        "band": s.band,
        "band_unfloored": s.band_unfloored,
        "score": s.score,
        "raw_score": s.raw,
        "components": dict(s.components),
        "applicability": i.applicability,
        "assumed": list(s.assumed),
        "cvss_used": s.cvss_used,
        "inputs": asdict(i),
    }


def inputs_from_json(row: Mapping) -> Inputs:
    d = dict(row["inputs"])
    d["notes"] = tuple(d["notes"])
    d["controls"] = tuple(d["controls"])
    return Inputs(**d)


def json_path_problem(path: Path) -> str:
    """'' if `path` may be written: outside the repository, or git-ignored inside it."""
    target = path.expanduser().resolve()
    if not target.is_relative_to(REPO_ROOT):
        return ""
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "check-ignore", "-q", "--", str(target)],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "inside the repository and git-ignore could not be checked"
    return "" if res.returncode == 0 else "inside the repository and not git-ignored"


# --- rendering ---------------------------------------------------------------------------------

HEADER = (
    "RANK", "DEVICE", "ID", "BAND", "SCORE", "CVSS", "KEV", "EPSS", "LIKELY", "EXPO", "EOL",
    "CTRL", "APPLICABILITY", "ASSUMED", "NOTE",
)  # fmt: skip


def _pts(v: float) -> str:
    return "0" if v == 0 else f"{v:+.1f}"


def table_lines(rows: Sequence[Scored], top: int) -> list[str]:
    cells = []
    for n, s in enumerate(rows[:top], 1):
        i = s.inputs
        comp = dict(s.components)
        cells.append(
            (str(n), i.device, i.id, s.band + (FLOOR_MARK if s.floored else ""),
             f"{s.score:.1f}", *(_pts(comp[k]) for k in COMPONENTS),
             i.applicability, ",".join(s.assumed), " ".join(i.notes))
        )  # fmt: skip
    return crosscheck._table(HEADER, cells) if cells else ["(no findings to rank)"]


def footer_lines(
    rows: Sequence[Scored],
    shown: int,
    devices: Sequence[str],
    excluded: Mapping[str, Sequence[str]],
) -> list[str]:
    lines = [
        "order: band, score, EPSS probability, CVSS (each descending), then device, then ID",
        f"shown: top {min(shown, len(rows))} of {len(rows)} rows (all rows: --json PATH)",
        f"{FLOOR_MARK} band raised to the Medium floor (unknown applicability or an assumed input)",
    ]
    for d in devices:
        mine = [s for s in rows if s.inputs.device == d]
        bands = " ".join(f"{b.lower()}={sum(s.band == b for s in mine)}" for b in reversed(BANDS))
        kev_yes = sum(s.inputs.kev == kev.YES for s in mine)
        lines.append(f"totals {d}: rows={len(mine)} {bands} kev={kev_yes}")
    counts = {
        k: sum(k in s.assumed for s in rows) for k in ("cvss", "epss", "kev", "exposure", "eol")
    }
    lines.append(
        f"assumed: rows={sum(bool(s.assumed) for s in rows)} "
        + " ".join(f"{k}={v}" for k, v in counts.items())
    )
    lines.append(
        f"applicability: confirmed={sum(s.inputs.applicability == CONFIRMED for s in rows)} "
        f"listed={sum(s.inputs.applicability == LISTED for s in rows)} "
        f"unknown={sum(s.inputs.applicability == UNKNOWN for s in rows)}"
    )
    n_ex = sum(len(v) for v in excluded.values())
    detail = "; ".join(
        f"{d} vendor other-platform: {' '.join(v)}" for d, v in excluded.items() if v
    )
    lines.append(f"excluded: {n_ex}" + (f" ({detail})" if detail else ""))
    cves = [s for s in rows if s.inputs.kev != NA]
    kev_ans = sum(s.inputs.kev in (kev.YES, kev.NO) for s in cves)
    looked = sum(s.inputs.epss_reason != epss.NOT_LOOKED_UP for s in cves)
    scored = sum(s.inputs.epss is not None for s in cves)
    lines.append(
        f"lookups: ranked-cves={len(cves)} kev-answered={kev_ans} epss-looked-up={looked} "
        f"epss-scored={scored} non-cve={len(rows) - len(cves)} (KEV/EPSS n/a)"
    )
    return lines


# --- command line ------------------------------------------------------------------------------


def _top_arg(text: str) -> int:
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("expected a whole number >= 1")
    return int(text)


def main(
    argv: Sequence[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: Callable[[], datetime] = sync.utc_now,
    clock: Callable[[], float] = time.monotonic,
    environ: Mapping[str, str] = os.environ,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.score",
        description="Rank every finding on the lab devices (deterministic exposure score).",
    )
    parser.add_argument("--panos", type=panos_adv._version_arg, help="e.g. 9.1.15-h1")
    parser.add_argument("--platform", type=panos_adv._platform_arg, help="e.g. PA-220")
    parser.add_argument("--ios", type=crosscheck._parser_for("ios", "15.0(2)SE10a"))
    parser.add_argument("--idrac8", type=crosscheck._parser_for("dotted", "2.86.86.86"))
    parser.add_argument("--pve", type=crosscheck._parser_for("pve", "9.3.1"))
    parser.add_argument("--top", type=_top_arg, default=15, help="rows to print (default 15)")
    parser.add_argument("--json", type=Path, metavar="PATH", help="write every row as JSON")
    parser.add_argument("--offline", action="store_true", help="use the caches only, no network")
    parser.add_argument("--cache-dir", type=Path, default=cache.DEFAULT_DIR)
    parser.add_argument("--config", type=Path, default=CONFIG_PATH, help=argparse.SUPPRESS)
    parser.add_argument("--assets", type=Path, default=ASSETS_PATH, help=argparse.SUPPRESS)
    parser.add_argument("--user-agent", type=panos_adv._header_arg, default=USER_AGENT)
    args = parser.parse_args(argv)
    chosen = [
        (name, Device(label, key, version))
        for name, label, key, version in (
            ("FW1", "FW1 PAN-OS", "paloaltonetworks:pan-os", args.panos),
            ("SW1", "SW1 Cisco IOS", "cisco:ios", args.ios),
            ("iDRAC8", "iDRAC8", "dell:idrac8", args.idrac8),
            ("Proxmox", "Proxmox VE", "proxmox:virtual_environment", args.pve),
        )
        if version is not None
    ]
    if not chosen:
        parser.error("give at least one of --panos, --ios, --idrac8, --pve")
    sync.setup_logging()
    try:
        config = load_config(args.config)
        assets = load_assets(args.assets)
    except ConfigError as exc:
        log.error("config: %s", exc)
        print(f"error: config: {exc}", file=sys.stderr)
        return 2
    if args.json is not None and (problem := json_path_problem(args.json)):
        print(f"error: --json {problem}; write it outside the repository", file=sys.stderr)
        return 2

    cache_dir = args.cache_dir.expanduser()
    when = now()
    key = None if args.offline else nvd.api_key(environ)
    if not args.offline:
        nvd.log_key_state(key)
    bad, any_data = False, False
    cands: list[Candidate] = []
    excluded: dict[str, list[str]] = {}
    freshness: list[str] = []
    with nvd.session(
        key, user_agent=args.user_agent, transport=transport, sleep=sleep, clock=clock
    ) as live:
        s = None if args.offline else live
        for name, device in chosen:
            f = crosscheck.fetch_device(s, device, cache_dir, when)
            rows, _rejected = crosscheck.device_rows(f)
            any_data |= f.has_data
            bad |= bool(f.errors) or any(r.stale or not r.stored for r in f.results)
            freshness.append(f"{name} {crosscheck._source_line(f)}")
            if name != "FW1":
                cands += nvd_candidates(name, rows)
                continue
            p = crosscheck.gather_panos(
                s, f, rows, args.platform, cache_dir, when, args.user_agent, transport, sleep
            )
            any_data |= p.adv is not None
            bad |= p.bad
            if p.adv is None:
                freshness.append(f"FW1 vendor: no data ({p.adv_error})")
                cands += nvd_candidates(name, rows)  # NVD only; no vendor side to compare
            else:
                stale = "yes" if p.adv.stale else "no"
                freshness.append(
                    f"FW1 vendor: fetched_at={cache.format_time(p.adv.data.fetched_at)} "
                    f"stale={stale}" + ("" if p.adv.stored else " cache-not-written")
                )
                fw1, excluded["FW1"] = fw1_candidates(p)
                cands += fw1
    cands = merge(cands)
    cves = sorted({c.id for c in cands if normalize_cve(c.id)})
    report = sync.run(
        cache_dir,
        cves,
        offline=args.offline,
        user_agent=args.user_agent,
        transport=transport,
        sleep=sleep,
        now=when,
    )
    freshness += [sync.kev_line(report), sync.epss_line(report)]
    bad |= sync.degraded(report)
    scored = rank(
        score_row(inputs_for(c, assets[c.device], report.catalog, report.scores), config)
        for c in cands
    )
    bad |= any(s.inputs.applicability == UNKNOWN or s.assumed for s in scored)
    code = 2 if not any_data else (1 if bad else 0)

    names = [n for n, _ in chosen]
    key_line = f"api-key={'not used (offline)' if args.offline else nvd.key_state(key)}"
    config_line = f"config: scoring.toml version={config.version}; assets.toml " + " ".join(
        f"{n}={assets[n].review_date}" for n in names
    )
    print("\n".join(table_lines(scored, args.top)))
    print()
    print("\n".join(footer_lines(scored, args.top, names, excluded)))
    print("freshness:")
    print("\n".join("  " + line for line in freshness))
    print(config_line)
    print(key_line)
    print(nvd.NOTICE)

    if args.json is not None:
        doc = {
            "schema": JSON_SCHEMA,
            "kind": "know-score",
            "generated_at": cache.format_time(when),
            "config_version": config.version,
            "config": {
                "weights": dict(config.weights),
                "bands": {
                    "critical": config.critical,
                    "high": config.high,
                    "medium": config.medium,
                },
                "assumptions": {
                    "cvss": config.assume_cvss,
                    "epss_percentile": config.assume_percentile,
                    "floor_band": config.floor_band,
                },
            },
            "assets": {
                n: {
                    "software": assets[n].software,
                    "fixes": assets[n].fixes,
                    "fixes_source": assets[n].fixes_source,
                    "end_of_life": assets[n].end_of_life,
                    "exposure": assets[n].exposure,
                    "exposure_source": assets[n].exposure_source,
                    "review_date": assets[n].review_date,
                    "controls": [asdict(c) for c in assets[n].controls],
                }
                for n in names
            },
            "arguments": {
                "panos": args.panos.raw if args.panos else None,
                "platform": args.platform,
                "ios": args.ios.raw if args.ios else None,
                "idrac8": args.idrac8.raw if args.idrac8 else None,
                "pve": args.pve.raw if args.pve else None,
                "offline": args.offline,
            },
            "exit_code": code,
            "freshness": freshness,
            "excluded": [
                {"device": d, "id": i, "reason": "vendor-other-platform"}
                for d, ids in excluded.items()
                for i in ids
            ],
            "rows": [row_json(n, s) for n, s in enumerate(scored, 1)],
            "notice": nvd.NOTICE,
        }
        out = args.json.expanduser()
        try:
            out.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        except OSError:
            log.error("json: not written (json-write)")
            return 2
        log.info("json: %d rows written", len(scored))
    return code


if __name__ == "__main__":
    sys.exit(main())
