"""KNOW-02b: JSON file cache for feed data, until the console has a database (APP-04).

One file per query: <cache_dir>/<feed>/<name>.json, holding the raw feed items per page with
each page's ETag. Parsing happens on every read, so a parser fix never needs a new fetch.
Callers write only after a whole run validates; the write is atomic, so a failed run leaves
the previous file as it was. Public advisory data only.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA = 1
DEFAULT_DIR = Path("~/.cache/watchstander/know")
STALE_AFTER = timedelta(hours=24)
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class CacheError(ValueError):
    """The cache file exists but can't be used."""


@dataclass(frozen=True)
class Page:
    etag: str | None
    items: list[dict]


@dataclass(frozen=True)
class Cached:
    source: str
    query: dict[str, str]
    fetched_at: datetime  # UTC, whole seconds
    pages: tuple[Page, ...]  # in page order, from page 1

    def is_stale(self, now: datetime) -> bool:
        """Older than 24 h, or dated in the future (a clock we can't trust)."""
        return not timedelta(0) <= now - self.fetched_at <= STALE_AFTER


def _page(raw: object, number: int) -> Page:
    if not isinstance(raw, dict) or raw.get("page") != number:
        raise CacheError("page")
    etag, items = raw.get("etag"), raw.get("items")
    if not (etag is None or isinstance(etag, str)):
        raise CacheError("etag")
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise CacheError("items")
    return Page(etag, items)


def load(path: Path, source: str, query: dict[str, str]) -> Cached | None:
    """The cached data, or None if there is no file. Raises CacheError if it is unusable."""
    try:
        data = json.loads(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        raise CacheError("unreadable") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise CacheError("schema")
    if data.get("source") != source or data.get("query") != query:
        raise CacheError("query")
    if not isinstance(data.get("pages"), list):
        raise CacheError("pages")
    try:
        fetched_at = datetime.strptime(data["fetched_at"], _TIME).replace(tzinfo=UTC)
    except (KeyError, TypeError, ValueError) as exc:
        raise CacheError("fetched_at") from exc
    pages = tuple(_page(raw, n) for n, raw in enumerate(data["pages"], 1))
    return Cached(source, query, fetched_at, pages)


def format_time(when: datetime) -> str:
    return when.astimezone(UTC).strftime(_TIME)


def save(path: Path, cached: Cached) -> None:
    """Replace `path` atomically (temporary file in the same directory, fsync, rename)."""
    data = {
        "schema": SCHEMA,
        "source": cached.source,
        "query": cached.query,
        "fetched_at": format_time(cached.fetched_at),
        "pages": [
            {"page": n, "etag": p.etag, "items": p.items} for n, p in enumerate(cached.pages, 1)
        ],
    }
    body = json.dumps(data, indent=1, allow_nan=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
