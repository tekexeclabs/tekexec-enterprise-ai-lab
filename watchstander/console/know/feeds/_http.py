"""Shared HTTP code for the Know feeds (KNOW-02b Palo Alto, KNOW-05 KEV and EPSS).

One GET with a size cap and a content-type check, bounded retries, and FeedError, which
carries a short failure class only ("timeout", "http-503", "parse"), never reply text.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass

import httpx

USER_AGENT = "know-feed-client/1.0"
TIMEOUT = 20.0
ATTEMPTS = 3
WAITS = (1.0, 2.0, 4.0)  # wait after the n-th failure; 3 attempts use the first two
MAX_RETRY_AFTER = 30

# Validators safe to echo back in a request header (no CR/LF, bounded length).
ETAG_RE = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{0,200}"')
LAST_MODIFIED_RE = re.compile(
    r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT"
)
_CONDITIONAL = ("if-none-match", "if-modified-since")

Sleep = Callable[[float], None]


class FeedError(Exception):
    """A failed fetch, as a short class ("timeout", "http-503", "parse"); never reply text."""

    def __init__(self, kind: str, retry: bool = False, retry_after: int = 0) -> None:
        super().__init__(kind)
        self.kind = kind
        self.retry = retry
        self.retry_after = retry_after


@dataclass(frozen=True)
class Reply:
    status: int  # 200, or 304 when the request was conditional
    body: bytes
    headers: httpx.Headers


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # NaN, Infinity, 1e999
        raise ValueError("not finite")
    return value


def _retry_after(response: httpx.Response) -> int:
    value = response.headers.get("retry-after", "")
    return int(value) if re.fullmatch(r"[0-9]{1,9}", value) else 0  # date form: fixed waits


def client(user_agent: str, transport: httpx.BaseTransport | None) -> httpx.Client:
    headers = {"User-Agent": user_agent, "Accept": "application/json"}
    return httpx.Client(timeout=TIMEOUT, headers=headers, transport=transport)


def get(
    session: httpx.Client, url: str, *, max_bytes: int, headers: dict[str, str] | None = None
) -> Reply:
    """One GET. A 304 is accepted only if `headers` holds a conditional header."""
    headers = headers or {}
    conditional = any(name.lower() in _CONDITIONAL for name in headers)
    try:
        with session.stream("GET", url, headers=headers) as response:
            status = response.status_code
            if status == 304 and conditional:
                return Reply(304, b"", response.headers)
            if status != 200:
                retry = status == 429 or status >= 500
                raise FeedError(f"http-{status}", retry, _retry_after(response))
            mime = response.headers.get("content-type", "").split(";")[0].strip().lower()
            if mime != "application/json":
                raise FeedError("content-type")
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > max_bytes:
                    raise FeedError("too-large")
            return Reply(200, bytes(body), response.headers)
    except httpx.TimeoutException as exc:
        raise FeedError("timeout", retry=True) from exc
    except httpx.TransportError as exc:
        raise FeedError("connect", retry=True) from exc
    except httpx.HTTPError as exc:  # for example a body that does not decompress
        raise FeedError("parse") from exc


def with_retries[T](call: Callable[[], T], sleep: Sleep) -> T:
    """Run `call`, retrying FeedErrors marked retry (up to ATTEMPTS in all)."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return call()
        except FeedError as exc:
            # A server that asks for a longer pause than we allow gets no early retry.
            if not exc.retry or attempt == ATTEMPTS or exc.retry_after > MAX_RETRY_AFTER:
                raise
            sleep(max(WAITS[attempt - 1], exc.retry_after))
    raise AssertionError("unreachable")
