"""KNOW-05: the CISA Known Exploited Vulnerabilities (KEV) catalog.

One GET of the public JSON catalog, conditional on the cached copy: If-Modified-Since works
there (a 304 was verified on 2026-12-16), If-None-Match alone does not (the ETag never
matched), so both are sent. The reply is validated as a whole (catalogVersion, dateReleased,
count, vulnerabilities; a count that differs from the rows is a truncated reply), then the
raw rows are cached and parsed again on every read.

A row whose cveID is not a CVE ID after stripping whitespace and upper-casing, or whose dates
are not dates, is skipped and counted as malformed. A CVE named anywhere in such a row's raw
cveID text (or, without a usable cveID, anywhere in the row) is reported as unknown, never
as "not in KEV": the unknown-is-not-safe rule from KNOW-02.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import httpx

from .. import cache
from ..normalize import normalize_cve
from . import _http
from ._http import ETAG_RE, LAST_MODIFIED_RE, USER_AGENT, FeedError, Sleep, _finite

log = logging.getLogger(__name__)

SOURCE = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 10 * 1024 * 1024
QUERY: dict[str, str] = {}

YES, NO, UNKNOWN = "yes", "no", "unknown"
_RANSOMWARE = ("Known", "Unknown")  # anything else is shown as "?"
_VERSION_RE = re.compile(r"[0-9A-Za-z.\-]{1,40}")
_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_CVE_IN_TEXT = re.compile(r"CVE-[0-9]{4}-[0-9]+")
_META = ("catalogVersion", "dateReleased", "count")


def cache_path(cache_dir: Path) -> Path:
    return cache_dir / "kev" / "known_exploited_vulnerabilities.json"


# --- validation ------------------------------------------------------------------------------


def _date_ok(value: object) -> bool:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _released_ok(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 40 or not value.isascii():
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _meta_ok(meta: dict[str, str], rows: int) -> bool:
    return (
        set(meta) == set(_META)
        and bool(_VERSION_RE.fullmatch(meta["catalogVersion"]))
        and _released_ok(meta["dateReleased"])
        and meta["count"] == str(rows)
        and rows > 0
    )


def parse_reply(body: bytes) -> tuple[list[dict], dict[str, str]]:
    """The raw rows and the catalog facts. Raises FeedError ("parse", "truncated", "empty")."""
    try:
        data = json.loads(body, parse_float=_finite, parse_constant=_finite)
    except (ValueError, RecursionError) as exc:
        raise FeedError("parse") from exc
    if not isinstance(data, dict):
        raise FeedError("parse")
    version, released = data.get("catalogVersion"), data.get("dateReleased")
    count, rows = data.get("count"), data.get("vulnerabilities")
    if not (isinstance(version, str) and _VERSION_RE.fullmatch(version)):
        raise FeedError("parse")
    if not _released_ok(released) or type(count) is not int or not isinstance(rows, list):
        raise FeedError("parse")
    if not all(isinstance(r, dict) for r in rows):  # not a list of rows at all
        raise FeedError("parse")
    if count != len(rows):
        raise FeedError("truncated")
    if not rows:
        raise FeedError("empty")  # an empty KEV is not evidence that nothing is exploited
    return rows, {"catalogVersion": version, "dateReleased": released, "count": str(count)}


# --- fetch -----------------------------------------------------------------------------------


def _conditional(known: cache.Page | None) -> dict[str, str]:
    headers = {}
    if known and known.etag and ETAG_RE.fullmatch(known.etag):
        headers["If-None-Match"] = known.etag
    if known and known.last_modified and LAST_MODIFIED_RE.fullmatch(known.last_modified):
        headers["If-Modified-Since"] = known.last_modified
    return headers


def _request(
    client: httpx.Client, known: cache.Page | None
) -> tuple[cache.Page, dict[str, str]] | None:
    reply = _http.get(client, SOURCE, max_bytes=MAX_BYTES, headers=_conditional(known))
    if reply.status == 304:
        return None
    rows, meta = parse_reply(reply.body)
    etag = reply.headers.get("etag", "")
    modified = reply.headers.get("last-modified", "")
    page = cache.Page(
        etag if ETAG_RE.fullmatch(etag) else None,
        rows,
        modified if LAST_MODIFIED_RE.fullmatch(modified) else None,
    )
    return page, meta


def fetch(
    known: cache.Page | None = None,
    *,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
) -> tuple[cache.Page, dict[str, str]] | None:
    """The catalog as one page plus its facts, or None if `known` is still current (304)."""
    with _http.client(user_agent, transport) as client:
        return _http.with_retries(lambda: _request(client, known), sleep)


# --- cache -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    data: cache.Cached
    stale: bool
    stored: bool = True
    status: str = "updated"  # updated | not-modified | cached | offline
    error: str = ""  # the failed refresh, if status is "cached"


def _load_cache(path: Path) -> cache.Cached | None:
    try:
        data = cache.load(path, SOURCE, QUERY)
        if data is not None and (
            len(data.pages) != 1 or not _meta_ok(data.meta, len(data.pages[0].items))
        ):
            raise cache.CacheError("catalog")
        return data
    except cache.CacheError as exc:
        log.warning("kev: cache ignored (cache-invalid: %s)", exc)
        return None


def get_catalog(
    cache_dir: Path,
    *,
    offline: bool = False,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: datetime,
) -> Result:
    """Refresh the cache and return it; on a failed refresh, return the old data as stale.

    Raises FeedError if there is nothing to return.
    """
    path = cache_path(cache_dir)
    old = _load_cache(path)
    if offline:
        if old is None:
            raise FeedError("no-cache")
        return Result(old, old.is_stale(now), status="offline")
    try:
        fresh = fetch(
            old.pages[0] if old else None, user_agent=user_agent, transport=transport, sleep=sleep
        )
    except FeedError as exc:
        if old is None:
            raise
        log.warning("kev: refresh failed (%s); using the cache", exc.kind)
        return Result(old, stale=True, status="cached", error=exc.kind)
    stamp = now.replace(microsecond=0)
    if fresh is None:  # 304 is only accepted for a conditional request, so old is set
        assert old is not None
        data, status = cache.Cached(SOURCE, QUERY, stamp, old.pages, old.meta), "not-modified"
    else:
        data, status = cache.Cached(SOURCE, QUERY, stamp, (fresh[0],), fresh[1]), "updated"
    try:
        cache.save(path, data)
    except OSError:
        log.error("kev: cache not written (cache-write)")
        return Result(data, stale=False, stored=False, status=status)
    return Result(data, stale=False, status=status)


# --- lookup ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    status: str  # yes | no | unknown
    date_added: str = ""
    due_date: str = ""
    ransomware: str = ""  # Known | Unknown | ?
    note: str = ""


@dataclass(frozen=True)
class Catalog:
    version: str
    released: str
    rows: int
    entries: dict[str, Entry]
    malformed: int
    malformed_cves: frozenset[str]  # CVEs named in malformed rows


def _named_cves(row: dict) -> set[str]:
    raw = row.get("cveID")
    text = raw if isinstance(raw, str) and raw.strip() else json.dumps(row, default=str)
    return set(_CVE_IN_TEXT.findall(text.upper()))


def read(data: cache.Cached) -> Catalog:
    """Parse the cached rows (a cache that loaded through _load_cache has one page)."""
    entries: dict[str, Entry] = {}
    malformed = 0
    named: set[str] = set()
    for row in data.pages[0].items:
        cve = normalize_cve(row.get("cveID"))
        added, due = row.get("dateAdded"), row.get("dueDate")
        if cve is None or not _date_ok(added) or not _date_ok(due):
            malformed += 1
            named |= _named_cves(row)
            continue
        use = row.get("knownRansomwareCampaignUse")
        entries.setdefault(cve, Entry(YES, added, due, use if use in _RANSOMWARE else "?"))
    meta = data.meta
    return Catalog(
        meta["catalogVersion"],
        meta["dateReleased"],
        len(data.pages[0].items),
        entries,
        malformed,
        frozenset(named),
    )


def lookup(catalog: Catalog | None, cve: str) -> Entry:
    if catalog is None:
        return Entry(UNKNOWN, note="kev-no-data")
    if cve in catalog.entries:
        return catalog.entries[cve]
    if cve in catalog.malformed_cves:
        return Entry(UNKNOWN, note="kev-malformed-row")
    return Entry(NO)
