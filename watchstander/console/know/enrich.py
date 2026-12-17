"""KNOW-05: the KNOW-02 advisory list for a PAN-OS version, joined with CISA KEV and EPSS.

Online, it refreshes the Palo Alto advisories (KNOW-02) and then runs the same refresh as
`console.know.sync`; with --offline it reads the three caches only. Rows keep the KNOW-02
order (CVSS score, then ID); that is not a priority order, and the footer says so.

A PAN-SA advisory has no CVE ID, so KEV and EPSS can't say anything about it: its cells read
n/a and the footer lists it. A CVE that KEV or EPSS can't answer for is unknown, never "no"
or 0.

Exit codes (as KNOW-02): 0 ok; 1 stale data, any unknown (advisory result, KEV or EPSS), a
cache not written, or a degraded sync; 2 no advisory data (or bad arguments).
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx

from . import cache, sync
from .feeds import epss, kev, panos_adv
from .feeds._http import USER_AGENT, FeedError, Sleep
from .feeds.panos_ranges import AFFECTED, OTHER_PLATFORM, UNKNOWN, branch_of
from .normalize import normalize_cve

log = logging.getLogger(__name__)

HEADER = (
    "ID", "RESULT", "SEVERITY", "SCORE", "KEV", "KEV_ADDED", "KEV_DUE", "RANSOMWARE",
    "EPSS", "PCTL", "EPSS_DATE", "NOTE",
)  # fmt: skip
NA = "n/a"


@dataclass(frozen=True)
class Enriched:
    row: panos_adv.Row
    kev: kev.Entry | None  # None: not a CVE ID
    epss: epss.Lookup | None

    @property
    def unknown(self) -> bool:
        return self.row.result == UNKNOWN or (
            self.kev is not None
            and (self.kev.status == kev.UNKNOWN or self.epss is None or self.epss.score is None)
        )


def enrich(rows: Sequence[panos_adv.Row], report: sync.Report) -> list[Enriched]:
    out = []
    for row in rows:
        cve = normalize_cve(row.id)
        if cve is None:
            out.append(Enriched(row, None, None))
        else:
            out.append(
                Enriched(row, kev.lookup(report.catalog, cve), epss.lookup(report.scores, cve))
            )
    return out


def _cells(e: Enriched) -> tuple[str, ...]:
    r = e.row
    score = "" if r.score is None else f"{r.score:.1f}"
    notes = [r.note]
    if e.kev is None:
        kev_cells = (NA, "", "", NA)
        epss_cells = (NA, NA, "")
    else:
        k = e.kev
        kev_cells = (k.status, k.date_added, k.due_date, k.ransomware)
        notes.append(k.note)
        s = e.epss.score if e.epss else None
        if s is None:
            epss_cells = (kev.UNKNOWN, "", "")
            notes.append(f"epss-{e.epss.reason}" if e.epss else "")
        else:
            epss_cells = (f"{s.epss:.5f}", f"{s.percentile:.5f}", s.date)
    note = " ".join(n for n in notes if n)
    return (r.id, r.result, r.severity, score, *kev_cells, *epss_cells, note)


def render(
    items: Sequence[Enriched],
    total: int,
    adv: panos_adv.Result,
    report: sync.Report,
) -> str:
    table = [HEADER] + [tuple(panos_adv._clean(c) or "-" for c in _cells(e)) for e in items]
    widths = [max(len(line[i]) for line in table) for i in range(len(HEADER))]
    lines = [
        "  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)).rstrip() for line in table
    ]
    cve_items = [e for e in items if e.kev is not None]
    no_cve = [panos_adv._clean(e.row.id) for e in items if e.kev is None]

    def count(result: str) -> int:
        return sum(e.row.result == result for e in items)

    adv_stale = "yes" if adv.stale else "no"
    lines += [
        "",
        "order: KNOW-02 order (CVSS score, then ID); this is not a priority order",
        f"advisories: fetched_at={cache.format_time(adv.data.fetched_at)} stale={adv_stale}"
        + ("" if adv.stored else " cache-not-written"),
        sync.kev_line(report),
        sync.epss_line(report),
        "no-enrichment (not a CVE ID): " + (" ".join(no_cve) or "none"),
        f"advisories={total} applies={count(AFFECTED)} other-platform={count(OTHER_PLATFORM)} "
        f"unknown={count(UNKNOWN)} "
        f"kev-yes={sum(e.kev.status == kev.YES for e in cve_items)} "
        f"kev-unknown={sum(e.kev.status == kev.UNKNOWN for e in cve_items)} "
        f"epss-scored={sum(bool(e.epss and e.epss.score) for e in cve_items)} "
        f"epss-unknown={sum(not (e.epss and e.epss.score) for e in cve_items)}",
    ]
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: Callable[[], datetime] = sync.utc_now,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.enrich",
        description="Palo Alto advisories for a PAN-OS version, with CISA KEV and EPSS.",
    )
    parser.add_argument(
        "--version", required=True, type=panos_adv._version_arg, help="e.g. 9.1.15-h1"
    )
    parser.add_argument(
        "--platform",
        type=panos_adv._platform_arg,
        help="e.g. PA-220; default: assume every platform",
    )
    parser.add_argument("--offline", action="store_true", help="use the caches only, no network")
    parser.add_argument("--cache-dir", type=Path, default=cache.DEFAULT_DIR)
    parser.add_argument("--user-agent", type=panos_adv._header_arg, default=USER_AGENT)
    args = parser.parse_args(argv)
    sync.setup_logging()

    cache_dir = args.cache_dir.expanduser()
    kw = {
        "offline": args.offline,
        "user_agent": args.user_agent,
        "transport": transport,
        "sleep": sleep,
    }
    when = now()
    try:
        adv = panos_adv.get_advisories(branch_of(args.version), cache_dir, now=when, **kw)
    except FeedError as exc:
        log.error("panos advisories: no data (%s)", exc.kind)
        return 2
    rows, total = panos_adv.build_rows(adv.data.pages, args.version, args.platform)
    # The advisories' CVEs are passed too, in case the advisory cache was not written.
    own = {c for c in (normalize_cve(r.id) for r in rows) if c}
    report = sync.run(cache_dir, own, now=when, **kw)
    items = enrich(rows, report)
    print(render(items, total, adv, report))
    bad = adv.stale or not adv.stored or sync.degraded(report) or any(e.unknown for e in items)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
