"""Shared helpers: error classes, secret-file reading, HTTP client."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import ParseError as XMLParseError

import httpx
import paramiko
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
    ReadTimeout,
)


class CollectorError(Exception):
    """An expected failure with a short, secret-free class name (e.g. 'parse')."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def _has_ssl_cause(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, ssl.SSLError):
            return True
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return False


def classify(exc: BaseException) -> str:
    """Map an exception to a short class. Never returns exception text (it may hold replies)."""
    if isinstance(exc, CollectorError):
        return exc.kind
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return "auth" if code in (401, 403) else f"http-{code}"
    if isinstance(
        exc, httpx.TimeoutException | NetmikoTimeoutException | ReadTimeout | TimeoutError
    ):
        return "timeout"
    if isinstance(exc, NetmikoAuthenticationException | paramiko.AuthenticationException):
        return "auth"
    if isinstance(exc, httpx.TransportError | OSError):
        return "tls" if _has_ssl_cause(exc) else "connect"
    if isinstance(exc, paramiko.SSHException):
        return "ssh"
    if isinstance(exc, KeyError):  # a required key missing from sensor.toml
        return "config"
    if isinstance(exc, ValueError | XMLParseError):  # JSON/XML decode, defusedxml refusals
        return "parse"
    return f"error-{type(exc).__name__}"


def read_secret(path: str | Path) -> str:
    """Read a root-only secret file. Never logs or returns anything but the value itself."""
    p = Path(path)
    check_secret_perms(p)
    try:
        value = p.read_text(encoding="utf-8").rstrip("\r\n")
    except PermissionError as exc:
        raise CollectorError("secret-unreadable") from exc
    if not value:
        raise CollectorError("secret-empty")
    return value


def check_secret_perms(p: Path) -> None:
    try:
        mode = p.stat().st_mode
    except FileNotFoundError as exc:
        raise CollectorError("secret-missing") from exc
    except PermissionError as exc:
        raise CollectorError("secret-unreadable") from exc
    if mode & 0o077:
        raise CollectorError("secret-perms")


def http_client(timeout: float, transport: httpx.BaseTransport | None = None, **kwargs: Any):
    # Known limitation: lab devices use self-signed certificates, so TLS verification is off.
    # Certificate pinning is planned. Do not reuse this client for anything outside the lab.
    return httpx.Client(
        verify=False,
        timeout=timeout,
        transport=transport,
        follow_redirects=False,
        **kwargs,
    )


def get_path(data: Any, *keys: str | int) -> Any:
    """Walk a parsed JSON reply; a missing key is a 'parse' error, not a crash."""
    for key in keys:
        try:
            data = data[key]
        except (KeyError, IndexError, TypeError) as exc:
            raise CollectorError("parse") from exc
    if data in (None, ""):
        raise CollectorError("parse")
    return data
