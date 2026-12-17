"""KNOW-05: daily KEV and EPSS sync.

Refreshes the CISA KEV catalog, collects the CVE IDs from every cached Palo Alto advisory file
(<cache_dir>/panos_adv/*.json, written by KNOW-02) plus any --cve, and fetches their EPSS
scores. Both feeds are public; nothing from the lab is sent.

Ownership: the daily hook will be a scheduled console-worker job that calls sync.main()
(architecture doc 03), not a timer on mon1. Until the console exists, run this by hand on the
laptop: `uv run python -m console.know.sync`.

Exit codes: 0 ok; 1 degraded (stale data, a cache not written, malformed KEV rows, a failed or
partial EPSS refresh, CVEs without an EPSS lookup); 2 no usable data, or bad arguments.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from . import cache
from .feeds import epss, kev, panos_adv
from .feeds._http import USER_AGENT, FeedError, Sleep
from .normalize import normalize_cve

log = logging.getLogger(__name__)

_PANOS_FILE_RE = re.compile(r"PAN-OS_([0-9]{1,2}\.[0-9]{1,2})\.json")


def collect_cves(cache_dir: Path) -> set[str]:
    """CVE IDs of the advisories in every usable cached Palo Alto file (PAN-SA IDs skipped)."""
    cves: set[str] = set()
    for path in sorted((cache_dir / "panos_adv").glob("PAN-OS_*.json")):
        match = _PANOS_FILE_RE.fullmatch(path.name)
        if not match:
            continue
        data = panos_adv._load_cache(path, {"version": f"PAN-OS {match[1]}"})
        for page in data.pages if data else ():
            for item in page.items:
                cve = normalize_cve(item["ID"])
                if cve:
                    cves.add(cve)
    return cves


@dataclass(frozen=True)
class Report:
    kev: kev.Result | None
    kev_error: str
    catalog: kev.Catalog | None
    epss: epss.Result
    scores: epss.Scores | None
    cves: tuple[str, ...]

    def epss_counts(self) -> dict[str, int]:
        counts = {"scored": 0, epss.NOT_IN_EPSS: 0, epss.NOT_LOOKED_UP: 0, epss.MALFORMED: 0}
        for cve in self.cves:
            found = epss.lookup(self.scores, cve)
            counts[found.reason or "scored"] += 1
        return counts


def run(
    cache_dir: Path,
    extra_cves: Iterable[str] = (),
    *,
    offline: bool = False,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: datetime,
) -> Report:
    kw = {"offline": offline, "user_agent": user_agent, "transport": transport, "sleep": sleep}
    kev_result, kev_error, catalog = None, "", None
    try:
        kev_result = kev.get_catalog(cache_dir, now=now, **kw)
        catalog = kev.read(kev_result.data)
    except FeedError as exc:
        kev_error = exc.kind
        log.error("kev: no data (%s)", exc.kind)
    cves = tuple(sorted(collect_cves(cache_dir) | set(extra_cves)))
    epss_result = epss.get_scores(cache_dir, cves, now=now, **kw)
    if epss_result.data is None and cves:
        log.error("epss: no data (%s)", epss_result.error)
    scores = epss.read(epss_result.data) if epss_result.data else None
    return Report(kev_result, kev_error, catalog, epss_result, scores, cves)


def degraded(report: Report) -> bool:
    k, e = report.kev, report.epss
    if k is None or k.stale or not k.stored or (report.catalog and report.catalog.malformed):
        return True
    if e.error or e.stale or not e.stored:
        return True
    counts = report.epss_counts()
    return counts[epss.NOT_LOOKED_UP] > 0 or counts[epss.MALFORMED] > 0


def exit_code(report: Report) -> int:
    if report.kev is None and (report.epss.data is None or not report.cves):
        return 2
    return 1 if degraded(report) else 0


def _yes_no(flag: bool) -> str:
    return "yes" if flag else "no"


def kev_line(report: Report) -> str:
    k, c = report.kev, report.catalog
    if k is None or c is None:
        return f"kev: no data ({report.kev_error})"
    status = f"{k.status} ({k.error})" if k.error else k.status
    stored = "" if k.stored else " cache-not-written"
    return (
        f"kev: status={status} catalogVersion={c.version} dateReleased={c.released} "
        f"rows={c.rows} malformed={c.malformed} "
        f"fetched_at={cache.format_time(k.data.fetched_at)} stale={_yes_no(k.stale)}{stored}"
    )


def epss_line(report: Report) -> str:
    e = report.epss
    if e.data is None:
        reason = (e.error or "no-cache") if report.cves else "no CVEs to look up"
        return f"epss: no data ({reason}) cves={len(report.cves)}"
    status = f"{e.status} ({e.error})" if e.error else e.status
    stored = "" if e.stored else " cache-not-written"
    counts = " ".join(f"{k}={v}" for k, v in report.epss_counts().items())
    return (
        f"epss: status={status} cves={len(report.cves)} {counts} "
        f"fetched_at={cache.format_time(e.data.fetched_at)} stale={_yes_no(e.stale)}{stored}"
    )


# --- command line ----------------------------------------------------------------------------


def _cve_arg(text: str) -> str:
    cve = normalize_cve(text)
    if cve is None:
        raise argparse.ArgumentTypeError("expected a CVE ID such as CVE-2024-3400")
    return cve


def setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def utc_now() -> datetime:
    return datetime.now(UTC)


def main(
    argv: Sequence[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: Callable[[], datetime] = utc_now,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.sync",
        description="Refresh the CISA KEV catalog and the EPSS scores of the cached advisories.",
    )
    parser.add_argument(
        "--cve", action="append", default=[], type=_cve_arg, help="extra CVE (repeatable)"
    )
    parser.add_argument("--offline", action="store_true", help="report the caches, no network")
    parser.add_argument("--cache-dir", type=Path, default=cache.DEFAULT_DIR)
    parser.add_argument("--user-agent", type=panos_adv._header_arg, default=USER_AGENT)
    args = parser.parse_args(argv)
    setup_logging()

    report = run(
        args.cache_dir.expanduser(),
        args.cve,
        offline=args.offline,
        user_agent=args.user_agent,
        transport=transport,
        sleep=sleep,
        now=now(),
    )
    print(kev_line(report))
    print(epss_line(report))
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
