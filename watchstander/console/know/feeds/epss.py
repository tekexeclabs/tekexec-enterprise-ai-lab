"""KNOW-05: FIRST EPSS scores for a set of CVEs.

GET https://api.first.org/data/v1/epss?cve=A,B,...&limit=N in batches of at most 100 CVEs and
1900 URL characters. The API's default limit is 100, so `limit` is always set and the reply's
`total` must equal the rows returned (else the reply is truncated). Scores and percentiles
are strings in the reply; each must parse as a finite number from 0 to 1. A row for a CVE
that was not asked for, or a second row for the same CVE, fails the batch.

All batches succeed or the cache is left as it was: a partial run never overwrites it. A CVE
without a score is unknown, with a reason (not-in-epss, not-looked-up, malformed), never 0.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import httpx

from .. import cache
from ..normalize import CVE_RE
from . import _http
from ._http import USER_AGENT, FeedError, Sleep, _finite

log = logging.getLogger(__name__)

SOURCE = "https://api.first.org/data/v1/epss"
MAX_BATCH = 100
MAX_URL = 1900
MAX_CVES = 5000
MAX_BYTES = 1024 * 1024
QUERY: dict[str, str] = {}

NOT_IN_EPSS, NOT_LOOKED_UP, MALFORMED = "not-in-epss", "not-looked-up", "malformed"
_NUMBER_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,20})?")
_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_CVE_IN_TEXT = re.compile(r"CVE-[0-9]{4}-[0-9]+")


def cache_path(cache_dir: Path) -> Path:
    return cache_dir / "epss" / "scores.json"


# --- parsing ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Score:
    cve: str
    epss: float
    percentile: float
    date: str


def _probability(value: object) -> float:
    if not isinstance(value, str) or not _NUMBER_RE.fullmatch(value):
        raise ValueError("number")
    number = _finite(value)
    if not 0.0 <= number <= 1.0:
        raise ValueError("range")
    return number


def parse_score(raw: object) -> Score:
    """One reply row. Raises ValueError if any field is off."""
    if not isinstance(raw, dict):
        raise ValueError("row")
    cve, day = raw.get("cve"), raw.get("date")
    if not isinstance(cve, str) or not CVE_RE.fullmatch(cve):
        raise ValueError("cve")
    if not isinstance(day, str) or not _DATE_RE.fullmatch(day):
        raise ValueError("date")
    date.fromisoformat(day)  # ValueError for 2026-13-45
    return Score(cve, _probability(raw.get("epss")), _probability(raw.get("percentile")), day)


def _parse_batch(body: bytes, batch: Sequence[str]) -> list[dict]:
    try:
        data = json.loads(body, parse_float=_finite, parse_constant=_finite)
    except (ValueError, RecursionError) as exc:
        raise FeedError("parse") from exc
    if not isinstance(data, dict) or data.get("status") != "OK":
        raise FeedError("parse")
    total, rows = data.get("total"), data.get("data")
    if type(total) is not int or not isinstance(rows, list):
        raise FeedError("parse")
    if total > len(rows):
        raise FeedError("truncated")
    if total != len(rows):
        raise FeedError("parse")
    asked, seen = set(batch), set()
    for row in rows:
        try:
            score = parse_score(row)
        except ValueError as exc:
            raise FeedError("parse") from exc
        if score.cve not in asked or score.cve in seen:  # unrequested or duplicate
            raise FeedError("parse")
        seen.add(score.cve)
    return rows


# --- fetch -----------------------------------------------------------------------------------


def _url(batch: Sequence[str]) -> str:
    return f"{SOURCE}?cve={','.join(batch)}&limit={len(batch)}"


def batches(cves: Sequence[str]) -> list[list[str]]:
    """Split into requests of at most MAX_BATCH CVEs and MAX_URL characters, in order."""
    out: list[list[str]] = []
    current: list[str] = []
    for cve in cves:
        candidate = [*current, cve]
        if current and (len(candidate) > MAX_BATCH or len(_url(candidate)) > MAX_URL):
            out.append(current)
            candidate = [cve]
        current = candidate
    if current:
        out.append(current)
    return out


def fetch(
    cves: Sequence[str],
    *,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
) -> tuple[cache.Page, ...]:
    """One page of raw rows per batch. Raises FeedError if any batch fails."""
    if len(cves) > MAX_CVES:
        raise FeedError("too-many")
    parts = batches(cves)
    pages: list[cache.Page] = []
    with _http.client(user_agent, transport) as client:
        for number, batch in enumerate(parts, 1):

            def one(batch: list[str] = batch) -> list[dict]:
                reply = _http.get(client, _url(batch), max_bytes=MAX_BYTES)
                return _parse_batch(reply.body, batch)

            try:
                pages.append(cache.Page(None, _http.with_retries(one, sleep)))
            except FeedError as exc:
                log.warning("epss: batch %d of %d failed (%s)", number, len(parts), exc.kind)
                raise
    return tuple(pages)


# --- cache -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    data: cache.Cached | None  # None: no scores at all
    stale: bool
    stored: bool = True
    status: str = "updated"  # updated | cached | offline | skipped | no-data
    error: str = ""  # the failed refresh, if any


def _requested(data: cache.Cached) -> list[str]:
    text = data.meta.get("requested", "")
    cves = text.split(",") if text else []
    if not cves or not all(CVE_RE.fullmatch(c) for c in cves) or not data.pages:
        raise cache.CacheError("requested")
    return cves


def _load_cache(path: Path) -> cache.Cached | None:
    try:
        data = cache.load(path, SOURCE, QUERY)
        if data is not None:
            _requested(data)
        return data
    except cache.CacheError as exc:
        log.warning("epss: cache ignored (cache-invalid: %s)", exc)
        return None


def get_scores(
    cache_dir: Path,
    cves: Sequence[str],
    *,
    offline: bool = False,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: datetime,
) -> Result:
    """Fetch scores for `cves` (sorted, unique) and cache them; on any failure keep the cache.

    Never raises for a failed fetch: Result.data is the old cache (stale), or None.
    """
    path = cache_path(cache_dir)
    old = _load_cache(path)

    def keep(status: str, error: str = "", stale: bool | None = None) -> Result:
        if old is None:
            return Result(None, stale=False, status="no-data", error=error)
        return Result(
            old, old.is_stale(now) if stale is None else stale, status=status, error=error
        )

    if offline:
        return keep("offline")
    if not cves:
        return keep("skipped")
    try:
        pages = fetch(cves, user_agent=user_agent, transport=transport, sleep=sleep)
    except FeedError as exc:
        if old is not None:
            log.warning("epss: refresh failed (%s); using the cache", exc.kind)
        return keep("cached", exc.kind, stale=True)
    meta = {"requested": ",".join(cves)}
    data = cache.Cached(SOURCE, QUERY, now.replace(microsecond=0), pages, meta)
    try:
        cache.save(path, data)
    except OSError:
        log.error("epss: cache not written (cache-write)")
        return Result(data, stale=False, stored=False)
    return Result(data, stale=False)


# --- lookup ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Scores:
    scores: dict[str, Score]
    requested: frozenset[str]
    malformed: frozenset[str]


@dataclass(frozen=True)
class Lookup:
    score: Score | None
    reason: str = ""  # set when score is None


def read(data: cache.Cached) -> Scores:
    """Parse the cached rows. A row that does not parse makes the CVEs it names malformed."""
    scores: dict[str, Score] = {}
    malformed: set[str] = set()
    for page in data.pages:
        for raw in page.items:
            try:
                score = parse_score(raw)
            except ValueError:
                malformed |= set(_CVE_IN_TEXT.findall(json.dumps(raw, default=str).upper()))
                continue
            if score.cve in scores:
                malformed.add(score.cve)
            scores[score.cve] = score
    return Scores(scores, frozenset(_requested(data)), frozenset(malformed))


def lookup(scores: Scores | None, cve: str) -> Lookup:
    if scores is None or cve not in scores.requested:
        return Lookup(None, NOT_LOOKED_UP)
    if cve in scores.malformed:
        return Lookup(None, MALFORMED)
    if cve in scores.scores:
        return Lookup(scores.scores[cve])
    return Lookup(None, NOT_IN_EPSS)
