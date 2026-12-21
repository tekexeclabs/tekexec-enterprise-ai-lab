"""KNOW-04: NVD results for our devices, and a PAN-OS cross-check against Palo Alto (KNOW-02).

PAN-OS, iDRAC8 (both NVD product names) and Proxmox VE: every CVE that NVD lists for the
product is judged locally (feeds/nvd_config, KNOW-01 ordering); NVD's own cpeName match is
shown next to it, and a disagreement is noted as "ordering-differs".
Cisco IOS: only NVD's own cpeName match is used (result = NVD's match); Cisco openVuln
(KNOW-03) will become the IOS authority.

PAN-OS rows are grouped: in both / NVD only / vendor only (with a reason class when known),
plus CVEs that are unknown on one side. Device sections are unranked (CVE ID order).

Exit codes: 0 ok; 1 stale data, a failed query, a cache not written, or any unknown or
conditional row; 2 no data at all (or bad arguments).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import httpx

from . import cache, sync
from .feeds import nvd, panos_adv
from .feeds._http import USER_AGENT, FeedError, Sleep
from .feeds.nvd_config import (
    AFFECTED,
    CONDITIONAL,
    NOT_AFFECTED,
    UNKNOWN,
    agreement,
    evaluate,
    target,
)
from .feeds.panos_ranges import OTHER_PLATFORM, branch_of
from .feeds.panos_ranges import UNKNOWN as VENDOR_UNKNOWN
from .normalize import Version, VersionError, cpe_candidates, normalize_cve, parse_version

log = logging.getLogger(__name__)

IOS_NOTE = "IOS rows are NVD's own cpeName match; Cisco openVuln (KNOW-03) will be the authority"
GROUPS = ("both", "nvd-only", "vendor-only", "unknown")


@dataclass(frozen=True)
class Device:
    label: str
    key: str
    version: Version


@dataclass
class Fetched:
    device: Device
    results: list[nvd.Result] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # "<kind> <query kind>"
    records: dict[str, dict] = field(default_factory=dict)  # every record seen, by CVE ID
    matched: set[str] | None = field(default_factory=set)  # cpeName union; None: unknown

    @property
    def has_data(self) -> bool:
        return bool(self.results)


def fetch_device(s: nvd.Session | None, device: Device, cache_dir: Path, now: datetime) -> Fetched:
    out = Fetched(device)
    queries = nvd.queries_for(device.key, cpe_candidates(device.key, device.version))
    for query in queries:
        try:
            result = nvd.get_results(s, query, cache_dir, now=now)
        except FeedError as exc:
            log.error("nvd: %s %s: no data (%s)", device.label, query.kind, exc.kind)
            out.errors.append(f"{exc.kind} ({query.kind})")
            if query.kind == nvd.CPE:
                out.matched = None
            continue
        out.results.append(result)
        found = nvd.records(result.data)
        for cve_id, record in found.items():
            out.records.setdefault(cve_id, record)
        if query.kind == nvd.CPE and out.matched is not None:
            out.matched |= set(found)
    return out


@dataclass(frozen=True)
class Row:
    id: str
    result: str
    cvss: nvd.Cvss | None
    status: str
    nvd_match: bool | None
    notes: tuple[str, ...]


def device_rows(f: Fetched) -> tuple[list[Row], int]:
    """Every non-rejected record judged for the device (all results), and the rejected count."""
    rows, rejected = [], 0
    tgt = target(f.device.key, f.device.version)
    ios = f.device.key == "cisco:ios"
    for cve_id in sorted(f.records):
        rec = f.records[cve_id]
        status = nvd.status_of(rec)
        if status == "Rejected":
            rejected += 1
            continue
        match = None if f.matched is None else cve_id in f.matched
        if ios:  # NVD's own match is the result
            rows.append(Row(cve_id, AFFECTED, nvd.pick_cvss(rec), status, True, ("nvd-match",)))
            continue
        finding = evaluate(rec, tgt)
        notes = list(finding.notes)
        if note := agreement(finding.result, match):
            notes.append(note)
        if nvd.pick_cvss(rec) is None:
            notes.append("no-cvss")
        rows.append(Row(cve_id, finding.result, nvd.pick_cvss(rec), status, match, tuple(notes)))
    return rows, rejected


# --- PAN-OS cross-check ------------------------------------------------------------------------


@dataclass(frozen=True)
class Cross:
    id: str
    group: str
    nvd: str  # our NVD result, or "-" if NVD has no record in the product list
    vendor: str  # KNOW-02 result, "no-row" or "not-affected"
    cvss: nvd.Cvss | None
    nvd_match: bool | None
    reason: str


def _nvd_reason(row: Row | None, lookup: dict[str, dict] | None, cve: str, tgt) -> str:
    if row is None:
        if lookup is None:
            return "nvd-lookup-failed"
        rec = lookup.get(cve)
        if rec is None:
            return "not-in-nvd"
        finding = evaluate(rec, tgt)
        result, notes = finding.result, finding.notes
    else:
        result, notes = row.result, row.notes
    if "no-product-cpe" in notes:
        return "nvd-no-product-cpe"
    for n in notes:
        if n.startswith("not-analyzed:"):
            return n
    if result == NOT_AFFECTED:
        return "nvd-not-affected"
    if result == UNKNOWN:
        return "nvd-unknown " + " ".join(notes)
    return f"nvd-{result}"


def cross_rows(
    rows: Sequence[Row],
    vendor: Mapping[str, str],
    vendor_ids: set[str],
    lookup: dict[str, dict] | None,
    device: Device,
    matched: set[str] | None = None,
) -> list[Cross]:
    """`vendor`: CVE -> KNOW-02 result of each shown row; `vendor_ids`: every CVE in the feed.

    `matched`: the CVEs of NVD's own cpeName match, or None if that query has no data.
    """
    tgt = target(device.key, device.version)
    by_id = {r.id: r for r in rows}
    nvd_applies = {r.id for r in rows if r.result in (AFFECTED, CONDITIONAL)}
    vendor_applies = {c for c, res in vendor.items() if res == "affected"}

    def vendor_cell(cve: str) -> str:
        if cve in vendor:
            return vendor[cve]
        return "not-affected" if cve in vendor_ids else "no-row"

    out: list[Cross] = []
    for cve in sorted(nvd_applies | vendor_applies | set(vendor) | set(by_id)):
        row = by_id.get(cve)
        nvd_cell = row.result if row else "-"
        if row:
            cvss = row.cvss
        else:
            rec = (lookup or {}).get(cve)
            cvss = nvd.pick_cvss(rec) if rec else None
        match = None if matched is None else cve in matched
        if cve in nvd_applies and cve in vendor_applies:
            group, reason = "both", ""
        elif cve in nvd_applies:
            group = "nvd-only"
            if cve not in vendor_ids:
                reason = "vendor-feed-no-row"
                if row and "open-start" in row.notes:
                    reason += " nvd-open-start-range"
            elif vendor.get(cve) == OTHER_PLATFORM:
                reason = "vendor-other-platform"
            elif vendor.get(cve) == VENDOR_UNKNOWN:
                reason = "vendor-unknown"
            else:
                reason = "vendor-not-affected"
        elif cve in vendor_applies:
            group, reason = "vendor-only", _nvd_reason(row, lookup, cve, tgt)
        elif (row and row.result == UNKNOWN) or vendor.get(cve) == VENDOR_UNKNOWN:
            group = "unknown"
            parts = []
            if row and row.result == UNKNOWN:
                parts.append("nvd-unknown " + " ".join(row.notes))
            if vendor.get(cve) == VENDOR_UNKNOWN:
                parts.append("vendor-unknown")
            reason = "; ".join(parts)
        else:
            continue  # not affected on both sides, or other-platform on the vendor side only
        out.append(Cross(cve, group, nvd_cell, vendor_cell(cve), cvss, match, reason))
    out.sort(key=lambda c: (GROUPS.index(c.group), c.id))
    return out


# --- rendering --------------------------------------------------------------------------------


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    table = [tuple(header)] + [tuple(panos_adv._clean(c) or "-" for c in r) for r in rows]
    widths = [max(len(line[i]) for line in table) for i in range(len(header))]
    return [
        "  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)).rstrip() for line in table
    ]


def _yes_no(value: bool | None) -> str:
    return "?" if value is None else ("yes" if value else "no")


def _cvss_cells(c: nvd.Cvss | None) -> tuple[str, str]:
    return ("", "") if c is None else (f"{c.score:.1f}", c.version)


def _source_line(f: Fetched) -> str:
    if not f.results:
        return "nvd: no data (" + ", ".join(f.errors) + ")"
    oldest = min(r.data.fetched_at for r in f.results)
    stale = any(r.stale for r in f.results)
    statuses = sorted({r.status for r in f.results})
    extra = ""
    if f.errors:
        extra += " failed: " + ", ".join(f.errors)
    if not all(r.stored for r in f.results):
        extra += " cache-not-written"
    return (
        f"nvd: queries={len(f.results) + len(f.errors)} status={','.join(statuses)} "
        f"fetched_at={cache.format_time(oldest)} stale={'yes' if stale else 'no'}{extra}"
    )


def _counts(rows: Sequence[Row], rejected: int) -> str:
    def n(result: str) -> int:
        return sum(r.result == result for r in rows)

    return (
        f"cves={len(rows)} affected={n(AFFECTED)} conditional={n(CONDITIONAL)} "
        f"unknown={n(UNKNOWN)} not-affected={n(NOT_AFFECTED)} rejected-skipped={rejected}"
    )


def render_device(f: Fetched, rows: Sequence[Row], rejected: int) -> str:
    d = f.device
    shown = [r for r in rows if r.result != NOT_AFFECTED or "ordering-differs" in r.notes]
    cells = [
        (r.id, r.result, *_cvss_cells(r.cvss), r.cvss.severity if r.cvss else "",
         _yes_no(r.nvd_match), r.status, " ".join(r.notes))
        for r in shown
    ]  # fmt: skip
    head = ("ID", "RESULT", "CVSS", "VER", "SEVERITY", "NVD_MATCH", "STATUS", "NOTE")
    lines = [f"== {d.label} {d.version.raw} =="]
    lines += _table(head, cells) if cells else ["(no CVE rows to show)"]
    lines += ["", _source_line(f), _counts(rows, rejected)]
    if d.key == "cisco:ios":
        lines.append("note: " + IOS_NOTE)
    elif not rows and f.has_data:
        lines.append("note: NVD lists no CVE for this product; that is not evidence of safety")
    lines.append("order: CVE ID (unranked; not a priority order)")
    return "\n".join(lines)


def render_cross(
    f: Fetched,
    cross: Sequence[Cross],
    adv: panos_adv.Result | None,
    adv_error: str,
    no_cve: Sequence[str],
    platform: str | None,
) -> str:
    d = f.device
    head = ("ID", "GROUP", "NVD", "VENDOR", "CVSS", "VER", "NVD_MATCH", "REASON")
    cells = [
        (c.id, c.group, c.nvd, c.vendor, *_cvss_cells(c.cvss), _yes_no(c.nvd_match), c.reason)
        for c in cross
    ]
    title = f"== FW1 PAN-OS {d.version.raw} (platform {platform or 'any'}): NVD vs Palo Alto =="
    lines = [title]
    lines += _table(head, cells) if cells else ["(no CVE rows to show)"]
    counts = " ".join(f"{g}={sum(c.group == g for c in cross)}" for g in GROUPS)
    lines += ["", _source_line(f)]
    if adv is None:
        lines.append(f"vendor: no data ({adv_error})")
    else:
        lines.append(
            f"vendor: fetched_at={cache.format_time(adv.data.fetched_at)} "
            f"stale={'yes' if adv.stale else 'no'}" + ("" if adv.stored else " cache-not-written")
        )
    lines += [
        counts,
        "vendor rows without a CVE ID (not compared): " + (" ".join(no_cve) or "none"),
        "order: group, then CVE ID (unranked; not a priority order)",
    ]
    return "\n".join(lines)


# --- command line ------------------------------------------------------------------------------


def _parser_for(scheme: str, example: str) -> Callable[[str], Version]:
    def parse(text: str) -> Version:
        try:
            return parse_version(scheme, text)
        except VersionError as exc:
            raise argparse.ArgumentTypeError(f"expected a version such as {example}") from exc

    return parse


def main(
    argv: Sequence[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: Callable[[], datetime] = sync.utc_now,
    clock: Callable[[], float] = time.monotonic,
    environ: Mapping[str, str] = os.environ,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.crosscheck",
        description="NVD CVEs for our devices; PAN-OS compared with Palo Alto's advisories.",
    )
    parser.add_argument("--panos", type=panos_adv._version_arg, help="e.g. 9.1.15-h1")
    parser.add_argument("--platform", type=panos_adv._platform_arg, help="e.g. PA-220")
    parser.add_argument("--ios", type=_parser_for("ios", "15.0(2)SE10a"))
    parser.add_argument("--idrac8", type=_parser_for("dotted", "2.86.86.86"))
    parser.add_argument("--pve", type=_parser_for("pve", "9.3.1"))
    parser.add_argument("--offline", action="store_true", help="use the caches only, no network")
    parser.add_argument("--cache-dir", type=Path, default=cache.DEFAULT_DIR)
    parser.add_argument("--user-agent", type=panos_adv._header_arg, default=USER_AGENT)
    args = parser.parse_args(argv)
    devices = [
        Device(label, key, version)
        for label, key, version in (
            ("FW1 PAN-OS", "paloaltonetworks:pan-os", args.panos),
            ("SW1 Cisco IOS", "cisco:ios", args.ios),
            ("iDRAC8", "dell:idrac8", args.idrac8),
            ("Proxmox VE", "proxmox:virtual_environment", args.pve),
        )
        if version is not None
    ]
    if not devices:
        parser.error("give at least one of --panos, --ios, --idrac8, --pve")
    sync.setup_logging()

    cache_dir = args.cache_dir.expanduser()
    when = now()
    key = None if args.offline else nvd.api_key(environ)
    if not args.offline:
        nvd.log_key_state(key)
    bad = False
    sections: list[str] = []
    any_data = False
    with nvd.session(
        key, user_agent=args.user_agent, transport=transport, sleep=sleep, clock=clock
    ) as live:
        s = None if args.offline else live
        for device in devices:
            f = fetch_device(s, device, cache_dir, when)
            rows, rejected = device_rows(f)
            any_data |= f.has_data
            bad |= bool(f.errors) or any(r.stale or not r.stored for r in f.results)
            bad |= any(r.result in (UNKNOWN, CONDITIONAL) for r in rows)
            if device.key != "paloaltonetworks:pan-os":
                sections.append(render_device(f, rows, rejected))
                continue
            text, vendor_bad, vendor_data = _panos_section(
                s, f, rows, args, cache_dir, when, transport, sleep
            )
            any_data |= vendor_data
            bad |= vendor_bad
            sections.insert(0, text)
    print("\n\n".join(sections))
    print()
    print(f"api-key={'not used (offline)' if args.offline else nvd.key_state(key)}")
    print(nvd.NOTICE)
    if not any_data:
        return 2
    return 1 if bad else 0


@dataclass
class PanosData:
    """The vendor side of the PAN-OS cross-check (KNOW-02 rows) and the NVD lookup it needs."""

    adv: panos_adv.Result | None
    adv_error: str
    vrows: list[panos_adv.Row]
    vendor: dict[str, str]  # CVE -> KNOW-02 result of each shown row
    vendor_ids: set[str]  # every CVE in the feed
    no_cve: list[str]  # shown rows without a CVE ID (PAN-SA), cleaned
    lookup: dict[str, dict] | None  # NVD records of vendor-affected CVEs NVD's lists lack
    cross: list[Cross]
    bad: bool


def gather_panos(
    s, f: Fetched, rows, platform, cache_dir, when, user_agent, transport, sleep
) -> PanosData:
    """Fetch the vendor advisories and build the cross rows (shared by crosscheck and score)."""
    adv, adv_error = None, ""
    try:
        adv = panos_adv.get_advisories(
            branch_of(f.device.version),
            cache_dir,
            offline=s is None,
            user_agent=user_agent,
            transport=transport,
            sleep=sleep,
            now=when,
        )
    except FeedError as exc:
        adv_error = exc.kind
        log.error("panos advisories: no data (%s)", exc.kind)
    vendor: dict[str, str] = {}
    vendor_ids: set[str] = set()
    no_cve: list[str] = []
    vrows: list[panos_adv.Row] = []
    bad = adv is None or adv.stale or not adv.stored
    if adv is not None:
        vrows, _total = panos_adv.build_rows(adv.data.pages, f.device.version, platform)
        for vr in vrows:
            cve = normalize_cve(vr.id)
            if cve is None:
                no_cve.append(panos_adv._clean(vr.id))
            else:
                vendor[cve] = vr.result
        for page in adv.data.pages:
            for item in page.items:
                cve = normalize_cve(item["ID"])
                if cve:
                    vendor_ids.add(cve)
        bad |= any(vr.result == VENDOR_UNKNOWN for vr in vrows)
    missing = sorted(c for c, res in vendor.items() if res == "affected" and c not in f.records)
    lookup: dict[str, dict] | None = {}
    for query in nvd.ids_queries(missing):
        try:
            res = nvd.get_results(s, query, cache_dir, now=when)
        except FeedError as exc:
            log.error("nvd: CVE lookup: no data (%s)", exc.kind)
            lookup, bad = None, True
            break
        bad |= res.stale or not res.stored
        lookup.update(nvd.records(res.data))
    cross = cross_rows(rows, vendor, vendor_ids, lookup, f.device, f.matched)
    bad |= any(c.group == "unknown" for c in cross)
    return PanosData(adv, adv_error, vrows, vendor, vendor_ids, no_cve, lookup, cross, bad)


def _panos_section(s, f, rows, args, cache_dir, when, transport, sleep) -> tuple[str, bool, bool]:
    """The PAN-OS cross-check text, whether it is degraded, and whether vendor data exists."""
    p = gather_panos(s, f, rows, args.platform, cache_dir, when, args.user_agent, transport, sleep)
    text = render_cross(f, p.cross, p.adv, p.adv_error, p.no_cve, args.platform)
    return text, p.bad, p.adv is not None


if __name__ == "__main__":
    sys.exit(main())
