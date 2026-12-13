"""KNOW-02b: Palo Alto Networks advisories that apply to one PAN-OS version.

Fetches https://security.paloaltonetworks.com/json for the version's branch, keeps the raw
items in a JSON cache, and prints the advisories that affect the version. The feed is public
but undocumented, so every reply is validated, and whatever can't be read is shown as
unknown, never as not affected.

Exit codes: 0 ok; 1 stale data, any unknown advisory, or the cache could not be written;
2 no data (or bad arguments).
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .. import cache
from ..normalize import Version, VersionError, parse_version
from .panos_ranges import (
    AFFECTED,
    OTHER_PLATFORM,
    UNKNOWN,
    Advisory,
    AdvisoryError,
    assess,
    branch_of,
    branch_range,
    parse_advisory,
)

log = logging.getLogger(__name__)

SOURCE = "https://security.paloaltonetworks.com/json"
USER_AGENT = "know-feed-client/1.0"
TIMEOUT = 20.0
MAX_PAGES = 20
MAX_BYTES = 5 * 1024 * 1024
ATTEMPTS = 3
WAITS = (1.0, 2.0, 4.0)  # wait after the n-th failure; 3 attempts use the first two
MAX_RETRY_AFTER = 30
MAX_CELL = 60

_ETAG_RE = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{0,200}"')

Sleep = Callable[[float], None]


class FeedError(Exception):
    """A failed fetch, as a short class ("timeout", "http-503", "parse"); never reply text."""

    def __init__(self, kind: str, retry: bool = False, retry_after: int = 0) -> None:
        super().__init__(kind)
        self.kind = kind
        self.retry = retry
        self.retry_after = retry_after


# --- fetch -----------------------------------------------------------------------------------


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # NaN, Infinity, 1e999
        raise ValueError("not finite")
    return value


def _parse_items(body: bytes) -> list[dict]:
    try:
        items = json.loads(body, parse_float=_finite, parse_constant=_finite)
    except (ValueError, RecursionError) as exc:
        raise FeedError("parse") from exc
    if not _items_ok(items):
        raise FeedError("parse")
    return items


def _items_ok(items: object) -> bool:
    """A list of objects that each have an ID. An odd item is judged later, as unknown."""
    return isinstance(items, list) and all(
        isinstance(i, dict) and isinstance(i.get("ID"), str) and i["ID"].strip() for i in items
    )


def _retry_after(response: httpx.Response) -> int:
    value = response.headers.get("retry-after", "")
    return int(value) if re.fullmatch(r"[0-9]{1,9}", value) else 0  # date form: fixed waits


def _request(client: httpx.Client, url: str, known: cache.Page | None) -> cache.Page:
    """One GET. Returns the page, or `known` on a 304."""
    headers = {}
    if known and known.etag and _ETAG_RE.fullmatch(known.etag):
        headers["If-None-Match"] = known.etag
    try:
        with client.stream("GET", url, headers=headers) as response:
            status = response.status_code
            if status == 304 and headers:
                return known
            if status != 200:
                retry = status == 429 or status >= 500
                raise FeedError(f"http-{status}", retry, _retry_after(response))
            mime = response.headers.get("content-type", "").split(";")[0].strip().lower()
            if mime != "application/json":
                raise FeedError("content-type")
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise FeedError("too-large")
            etag = response.headers.get("etag", "")
    except httpx.TimeoutException as exc:
        raise FeedError("timeout", retry=True) from exc
    except httpx.TransportError as exc:
        raise FeedError("connect", retry=True) from exc
    except httpx.HTTPError as exc:  # for example a body that does not decompress
        raise FeedError("parse") from exc
    return cache.Page(etag if _ETAG_RE.fullmatch(etag) else None, _parse_items(bytes(body)))


def _get_page(client: httpx.Client, url: str, known: cache.Page | None, sleep: Sleep) -> cache.Page:
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return _request(client, url, known)
        except FeedError as exc:
            # A server that asks for a longer pause than we allow gets no early retry.
            if not exc.retry or attempt == ATTEMPTS or exc.retry_after > MAX_RETRY_AFTER:
                raise
            sleep(max(WAITS[attempt - 1], exc.retry_after))
    raise AssertionError("unreachable")


def fetch(
    branch: str,
    known: Sequence[cache.Page] = (),
    *,
    user_agent: str = USER_AGENT,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
) -> tuple[cache.Page, ...]:
    """Every page for "PAN-OS <branch>", ending with the feed's empty page.

    Raises FeedError if any page fails, if page 1 is empty ("empty": no advisories at all is
    not evidence of safety), or if the end is not reached in MAX_PAGES pages ("page-limit").
    """
    pages: list[cache.Page] = []
    headers = {"User-Agent": user_agent, "Accept": "application/json"}
    with httpx.Client(timeout=TIMEOUT, headers=headers, transport=transport) as client:
        for number in range(1, MAX_PAGES + 1):
            url = f"{SOURCE}?version=PAN-OS%20{branch}"
            if number > 1:
                url += f"&page={number}"
            old = known[number - 1] if number <= len(known) else None
            page = _get_page(client, url, old, sleep)
            pages.append(page)
            if not page.items:
                if number == 1:
                    raise FeedError("empty")
                return tuple(pages)
    raise FeedError("page-limit")


# --- cache -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    data: cache.Cached
    stale: bool
    stored: bool = True


def _load_cache(path: Path, query: dict[str, str]) -> cache.Cached | None:
    """The cached data if it is a complete run (only the last page empty), else None."""
    try:
        data = cache.load(path, SOURCE, query)
        if data is not None:
            filled = [bool(p.items) for p in data.pages]
            if filled != [True] * (len(filled) - 1) + [False] or len(filled) < 2:
                raise cache.CacheError("pages")
            if not all(_items_ok(p.items) for p in data.pages):
                raise cache.CacheError("items")
        return data
    except cache.CacheError as exc:
        log.warning("panos advisories: cache ignored (cache-invalid: %s)", exc)
        return None


def get_advisories(
    branch: str,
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
    query = {"version": f"PAN-OS {branch}"}
    path = cache_dir / "panos_adv" / f"PAN-OS_{branch}.json"
    old = _load_cache(path, query)
    if offline:
        if old is None:
            raise FeedError("no-cache")
        return Result(old, old.is_stale(now))
    try:
        pages = fetch(
            branch,
            old.pages if old else (),
            user_agent=user_agent,
            transport=transport,
            sleep=sleep,
        )
    except FeedError as exc:
        if old is None:
            raise
        log.warning("panos advisories: refresh failed (%s); using the cache", exc.kind)
        return Result(old, stale=True)
    data = cache.Cached(SOURCE, query, now.replace(microsecond=0), pages)
    try:
        cache.save(path, data)
    except OSError:
        log.error("panos advisories: cache not written (cache-write)")
        return Result(data, stale=False, stored=False)
    return Result(data, stale=False)


# --- report ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Row:
    id: str
    severity: str
    score: float | None
    result: str
    affected: str = ""
    fixed: str = ""
    note: str = ""


def build_rows(
    pages: Sequence[cache.Page], version: Version, platform: str | None
) -> tuple[list[Row], int]:
    """Rows to show (score, highest first, then ID) and the number of distinct advisories.

    An item that does not parse, or has no row for the branch we asked the feed for, is
    listed as unknown.
    """
    items: dict[str, dict] = {}
    for page in pages:
        for item in page.items:
            items.setdefault(item["ID"].strip(), item)  # pages overlap

    branch = branch_of(version)
    rows: list[Row] = []
    advisories: list[Advisory] = []
    for adv_id, item in items.items():
        try:
            adv = parse_advisory(item)
        except AdvisoryError:
            rows.append(Row(adv_id, "", None, UNKNOWN, note="malformed"))
            continue
        if branch_range(adv, branch) is None:
            rows.append(Row(adv.id, adv.base_severity, adv.base_score, UNKNOWN, note="no-row"))
        else:
            advisories.append(adv)
    for f in assess(advisories, version, platform):
        adv, rng = f.advisory, f.range
        note = rng.status if f.result == UNKNOWN else rng.note
        rows.append(
            Row(
                adv.id,
                adv.base_severity,
                adv.base_score,
                f.result,
                rng.affected_raw,
                rng.fixed_raw,
                note,
            )
        )
    rows.sort(key=lambda r: (-(r.score or 0.0), r.id))
    return rows, len(items)


def _clean(value: str) -> str:
    """Feed text: printable characters only (no terminal escapes), bounded length."""
    text = "".join(c for c in value if c.isprintable())
    return text if len(text) <= MAX_CELL else text[: MAX_CELL - 3] + "..."


def render(rows: Sequence[Row], total: int, data: cache.Cached, stale: bool) -> str:
    table = [("ID", "SEVERITY", "SCORE", "RESULT", "AFFECTED", "FIXED", "NOTE")]
    for r in rows:
        score = "" if r.score is None else f"{r.score:.1f}"
        cells = (r.id, r.severity, score, r.result, r.affected, r.fixed, r.note)
        table.append(tuple(_clean(c) or "-" for c in cells))
    widths = [max(len(line[i]) for line in table) for i in range(len(table[0]))]
    lines = [
        "  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)).rstrip() for line in table
    ]

    def count(result: str) -> int:
        return sum(r.result == result for r in rows)

    lines += [
        "",
        f"fetched_at={cache.format_time(data.fetched_at)} stale={'yes' if stale else 'no'}",
        f"advisories={total} applies={count(AFFECTED)} "
        f"other-platform={count(OTHER_PLATFORM)} unknown={count(UNKNOWN)}",
    ]
    return "\n".join(lines)


# --- command line ----------------------------------------------------------------------------


def _version_arg(text: str) -> Version:
    try:
        return parse_version("panos", text)
    except VersionError as exc:
        raise argparse.ArgumentTypeError("expected a PAN-OS version such as 9.1.15-h1") from exc


def _header_arg(text: str) -> str:
    if not re.fullmatch(r"[\x21-\x7e](?:[\x20-\x7e]{0,198}[\x21-\x7e])?", text):
        raise argparse.ArgumentTypeError("expected 1-200 printable ASCII characters")
    return text


def _platform_arg(text: str) -> str:
    if not text.strip():
        raise argparse.ArgumentTypeError("expected a platform such as PA-220")
    return text.strip()


def utc_now() -> datetime:
    return datetime.now(UTC)


def main(
    argv: Sequence[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Sleep = time.sleep,
    now: Callable[[], datetime] = utc_now,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.feeds.panos_adv",
        description="List the Palo Alto Networks advisories that affect a PAN-OS version.",
    )
    parser.add_argument("--version", required=True, type=_version_arg, help="e.g. 9.1.15-h1")
    parser.add_argument(
        "--platform", type=_platform_arg, help="e.g. PA-220; default: assume every platform"
    )
    parser.add_argument("--offline", action="store_true", help="use the cache only, no network")
    parser.add_argument("--cache-dir", type=Path, default=cache.DEFAULT_DIR)
    parser.add_argument("--user-agent", type=_header_arg, default=USER_AGENT)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    try:
        result = get_advisories(
            branch_of(args.version),
            args.cache_dir.expanduser(),
            offline=args.offline,
            user_agent=args.user_agent,
            transport=transport,
            sleep=sleep,
            now=now(),
        )
    except FeedError as exc:
        log.error("panos advisories: no data (%s)", exc.kind)
        return 2
    rows, total = build_rows(result.data.pages, args.version, args.platform)
    print(render(rows, total, result.data, result.stale))
    unknown = any(r.result == UNKNOWN for r in rows)
    return 1 if result.stale or unknown or not result.stored else 0


if __name__ == "__main__":
    sys.exit(main())
