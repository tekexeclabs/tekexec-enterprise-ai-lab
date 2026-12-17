"""KNOW-04: NVD CVE API 2.0 client: queries, paging, pacing, API key and JSON cache.

Endpoint https://services.nvd.nist.gov/rest/json/cves/2.0 (public data). Three query kinds:
    product  virtualMatchString=cpe:2.3:<part>:<vendor>:<product>   every CVE NVD lists for the
             product; judged locally by nvd_config (no version in the match string: with one,
             NVD's answers were wrong both ways, verified 2026-12-16)
    cpe      cpeName=<a KNOW-01 CPE candidate>                      NVD's own match
    ids      cveIds=A,B,...  (at most 100)                          records for the cross-check

The API key comes from the environment variable NVD_API_KEY and is sent as given, only in the
`apiKey` request header (NVD docs). It is never put in a URL, a log line, a cache file, an
error or a repr. No key: 5 requests per rolling 30 s instead of 50 (NVD docs), so requests are
6.5 s apart instead of 1.0 s. NVD answers a bad key with 404 and the header
`message: Invalid apiKey.` (verified 2026-12-16): class "api-key-invalid", no retry and no
silent retry without the key.

NVD sends no ETag or Last-Modified (verified 2026-12-16), so every refresh is a full fetch;
a cache younger than 2 h is reused (NVD best practice: automated updates at most every two
hours). Raw reply items are cached and parsed again on every read.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import httpx

from .. import cache
from ..normalize import CVE_RE, PRODUCTS
from . import _http
from ._http import USER_AGENT, FeedError, Sleep, _finite

log = logging.getLogger(__name__)

SOURCE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEY_ENV = "NVD_API_KEY"
NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
# Largest reply recorded on 2026-12-16: 7,745,170 bytes (cpeName for SW1's IOS version,
# 101 CVEs). About 4x margin.
MAX_BYTES = 32 * 1024 * 1024
MAX_PAGES = 10
MAX_IDS = 100  # NVD docs: cveIds takes at most 100 IDs
MIN_REFRESH = timedelta(hours=2)
GAP_NO_KEY = 6.5  # 5 requests per rolling 30 s
GAP_KEY = 1.0  # 50 requests per rolling 30 s
WAITS = (35.0, 35.0)  # after a 403, 429 or 5xx: wait out the 30 s window
INVALID_KEY_MESSAGE = "Invalid apiKey."

PRODUCT, CPE, IDS = "product", "cpe", "ids"
_PARAM = {PRODUCT: "virtualMatchString", CPE: "cpeName", IDS: "cveIds"}
_SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


# --- queries ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Query:
    kind: str  # PRODUCT | CPE | IDS
    value: str

    @property
    def param(self) -> str:
        return _PARAM[self.kind]

    def url(self, start: int) -> str:
        return f"{SOURCE}?{self.param}={quote(self.value, safe=':*,')}&startIndex={start}"

    def cache_query(self) -> dict[str, str]:
        return {self.param: self.value}

    def cache_name(self) -> str:
        if self.kind == IDS:
            digest = hashlib.sha256(self.value.encode()).hexdigest()[:16]
            return f"ids__{digest}.json"
        return f"{self.kind}__{re.sub(r'[^A-Za-z0-9._-]+', '_', self.value)}.json"


def product_query(part: str, vendor: str, product: str) -> Query:
    return Query(PRODUCT, f"cpe:2.3:{part}:{vendor}:{product}")


def queries_for(key: str, cpes: Sequence[str]) -> tuple[Query, ...]:
    """The queries for one product: whole product (except cisco:ios) plus NVD's own match.

    Cisco IOS uses only the cpeName query: Cisco openVuln (KNOW-03) will be the IOS authority.
    """
    names = PRODUCTS[key][1]
    out: list[Query] = []
    if key != "cisco:ios":
        out += [product_query(*n) for n in names]
    out += [Query(CPE, c) for c in cpes]
    return tuple(out)


def ids_queries(cves: Sequence[str]) -> tuple[Query, ...]:
    ids = sorted(set(cves))
    return tuple(Query(IDS, ",".join(ids[i : i + MAX_IDS])) for i in range(0, len(ids), MAX_IDS))


def _query_from_cache(raw: object) -> Query | None:
    if not isinstance(raw, dict) or len(raw) != 1:
        return None
    ((param, value),) = raw.items()
    kind = {v: k for k, v in _PARAM.items()}.get(param)
    if kind is None or not isinstance(value, str) or not value.startswith(("cpe:2.3:", "CVE-")):
        return None
    return Query(kind, value)


def cached_queries(cache_dir: Path) -> list[Query]:
    """The queries of every NVD cache file (to refresh them all in the daily sync)."""
    out = []
    for path in sorted((cache_dir / "nvd").glob("*.json")):
        try:
            query = _query_from_cache(json.loads(path.read_bytes()).get("query"))
        except (OSError, ValueError, RecursionError, AttributeError):
            query = None
        if query is not None and path.name == query.cache_name():
            out.append(query)
    return out


# --- API key ---------------------------------------------------------------------------------


def api_key(environ: Mapping[str, str] = os.environ) -> str | None:
    """NVD_API_KEY as given, or None if unset or empty. Never log the value."""
    value = environ.get(KEY_ENV)
    return value or None


def key_state(key: str | None) -> str:
    return "present" if key else "absent"


def log_key_state(key: str | None) -> None:
    if key:
        log.info("nvd: API key present (50 requests/30 s, %.1f s between requests)", GAP_KEY)
    else:
        log.info(
            "nvd: %s not set; running without a key (5 requests/30 s, %.1f s between requests)",
            KEY_ENV,
            GAP_NO_KEY,
        )


# --- pacing ----------------------------------------------------------------------------------


class Pacer:
    """Keeps requests at least `gap` seconds apart. Pauses taken through sleep() count."""

    def __init__(self, gap: float, sleep: Sleep, clock: Callable[[], float]) -> None:
        self.gap = gap
        self._sleep = sleep
        self._clock = clock
        self._last: float | None = None
        self._slept = 0.0

    def sleep(self, seconds: float) -> None:
        self._sleep(seconds)
        self._slept += seconds

    def wait(self) -> None:
        if self._last is not None:
            elapsed = self._clock() - self._last + self._slept
            if elapsed < self.gap:
                self._sleep(self.gap - elapsed)
        self._last = self._clock()
        self._slept = 0.0


@dataclass
class Session:
    client: httpx.Client
    pacer: Pacer
    key: str | None = field(default=None, repr=False)

    @property
    def keyed(self) -> bool:
        return self.key is not None


@contextmanager
def session(
    key: str | None,
    *,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[Session]:
    pacer = Pacer(GAP_KEY if key else GAP_NO_KEY, sleep, clock)
    with _http.client(user_agent, transport) as client:
        yield Session(client, pacer, key)


# --- fetch -----------------------------------------------------------------------------------


def _classify(status: int, headers: httpx.Headers) -> FeedError | None:
    if status == 404 and headers.get("message", "").strip() == INVALID_KEY_MESSAGE:
        return FeedError("api-key-invalid")
    if status in (403, 429):  # NVD's over-the-limit status is not documented: both retried
        return FeedError("rate-limited", retry=True)
    return None


def _item_ok(item: object) -> bool:
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        return False
    cve_id = item["cve"].get("id")
    return isinstance(cve_id, str) and bool(CVE_RE.fullmatch(cve_id))


def parse_page(body: bytes, start: int) -> tuple[list[dict], dict[str, str]]:
    """The raw items of one reply and its facts. Raises FeedError ("parse", "truncated")."""
    try:
        data = json.loads(body, parse_float=_finite, parse_constant=_finite)
    except (ValueError, RecursionError) as exc:
        raise FeedError("parse") from exc
    if not isinstance(data, dict):
        raise FeedError("parse")
    per, first, total = data.get("resultsPerPage"), data.get("startIndex"), data.get("totalResults")
    items = data.get("vulnerabilities")
    if not all(type(n) is int and n >= 0 for n in (per, first, total)):
        raise FeedError("parse")
    if not isinstance(items, list) or data.get("format") != "NVD_CVE":
        raise FeedError("parse")
    if not isinstance(data.get("version"), str) or not isinstance(data.get("timestamp"), str):
        raise FeedError("parse")
    if first != start or first + per > total:
        raise FeedError("parse")
    if len(items) != per or (per == 0 and first < total):
        raise FeedError("truncated")
    if not all(_item_ok(i) for i in items):
        raise FeedError("parse")
    meta = {
        "totalResults": str(total),
        "version": data["version"][:20],
        "timestamp": data["timestamp"][:40],
    }
    return items, meta


def _request(s: Session, query: Query, start: int) -> tuple[list[dict], dict[str, str]]:
    s.pacer.wait()
    headers = {"apiKey": s.key} if s.key else {}
    try:
        reply = _http.get(
            s.client, query.url(start), max_bytes=MAX_BYTES, headers=headers, classify=_classify
        )
    except UnicodeEncodeError as exc:  # a key httpx can't put in a header; never shown
        raise FeedError("api-key-unsendable") from exc
    return parse_page(reply.body, start)


class _Restart(Exception):
    pass


def _one_run(s: Session, query: Query) -> tuple[tuple[cache.Page, ...], dict[str, str]]:
    pages: list[cache.Page] = []
    start, total, meta = 0, None, {}
    for _ in range(MAX_PAGES):
        items, meta = _http.with_retries(
            lambda start=start: _request(s, query, start), s.pacer.sleep, WAITS
        )
        if total is None:
            total = meta["totalResults"]
        elif meta["totalResults"] != total:
            raise _Restart
        pages.append(cache.Page(None, items))
        start += len(items)
        if start >= int(total):
            return tuple(pages), meta
    raise FeedError("page-limit")


def fetch(s: Session, query: Query) -> tuple[tuple[cache.Page, ...], dict[str, str]]:
    """Every page of `query`. If totalResults changes between pages, start again once."""
    for _ in range(2):
        try:
            return _one_run(s, query)
        except _Restart:
            log.warning("nvd: totalResults changed while paging; starting again")
    raise FeedError("inconsistent")


# --- cache -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    query: Query
    data: cache.Cached
    stale: bool
    stored: bool = True
    status: str = "updated"  # updated | fresh-cache | cached | offline
    error: str = ""  # the failed refresh, if status is "cached"


def _load_cache(path: Path, query: Query) -> cache.Cached | None:
    try:
        data = cache.load(path, SOURCE, query.cache_query())
        if data is not None:
            total = data.meta.get("totalResults", "")
            items = [i for p in data.pages for i in p.items]
            if not data.pages or not total.isdigit() or int(total) != len(items):
                raise cache.CacheError("pages")
            if not all(_item_ok(i) for i in items):
                raise cache.CacheError("items")
        return data
    except cache.CacheError as exc:
        log.warning("nvd: cache ignored (cache-invalid: %s)", exc)
        return None


def get_results(s: Session | None, query: Query, cache_dir: Path, *, now: datetime) -> Result:
    """Refresh one query's cache (offline when `s` is None) and return it.

    On a failed refresh the old data comes back as stale. Raises FeedError if there is no data.
    """
    path = cache_dir / "nvd" / query.cache_name()
    old = _load_cache(path, query)
    if s is None:
        if old is None:
            raise FeedError("no-cache")
        return Result(query, old, old.is_stale(now), status="offline")
    if old is not None and timedelta(0) <= now - old.fetched_at < MIN_REFRESH:
        return Result(query, old, stale=False, status="fresh-cache")
    try:
        pages, meta = fetch(s, query)
    except FeedError as exc:
        if old is None:
            raise
        log.warning("nvd: refresh failed (%s); using the cache", exc.kind)
        return Result(query, old, stale=True, status="cached", error=exc.kind)
    data = cache.Cached(SOURCE, query.cache_query(), now.replace(microsecond=0), pages, meta)
    try:
        cache.save(path, data)
    except OSError:
        log.error("nvd: cache not written (cache-write)")
        return Result(query, data, stale=False, stored=False)
    return Result(query, data, stale=False)


def records(data: cache.Cached) -> dict[str, dict]:
    """The raw `cve` objects by ID (first one wins if pages overlap)."""
    out: dict[str, dict] = {}
    for page in data.pages:
        for item in page.items:
            out.setdefault(item["cve"]["id"], item["cve"])
    return out


# --- CVSS ------------------------------------------------------------------------------------

_METRICS = (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
            ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))  # fmt: skip


@dataclass(frozen=True)
class Cvss:
    version: str
    score: float
    severity: str  # "" if absent or not a known rating
    source_type: str  # Primary | Secondary


def _metric(raw: object, version: str) -> tuple[int, Cvss] | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("cvssData"), dict):
        return None
    data, kind = raw["cvssData"], raw.get("type")
    score = data.get("baseScore")
    if type(score) not in (int, float) or not 0.0 <= score <= 10.0:
        return None
    if kind not in ("Primary", "Secondary"):
        return None
    severity = data.get("baseSeverity") if version != "2.0" else raw.get("baseSeverity")
    severity = severity if severity in _SEVERITIES else ""
    rank = {"Primary": 1, "Secondary": 2}[kind]
    if rank == 1 and raw.get("source") == "nvd@nist.gov":
        rank = 0
    return rank, Cvss(version, float(score), severity, kind)


def pick_cvss(cve: dict) -> Cvss | None:
    """v3.1, then v4.0, v3.0, v2; within one: NVD's Primary, any Primary, Secondary."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None
    for name, version in _METRICS:
        entries = metrics.get(name)
        if not isinstance(entries, list):
            continue
        found = [m for m in (_metric(e, version) for e in entries) if m]
        if found:
            return min(found, key=lambda m: m[0])[1]
    return None


def status_of(cve: dict) -> str:
    status = cve.get("vulnStatus")
    return status if isinstance(status, str) and re.fullmatch(r"[A-Za-z ]{1,40}", status) else "?"
