"""INT-01: a ServiceNow incident connector that never creates a duplicate.

It knows nothing about findings: callers give a correlation key and the incident fields.
`Connector.reconcile` searches by correlation_id, creates only when nothing matches, sends at
most one POST per key, and confirms every create by searching again.

Settings come from the environment only (see ENV_*). HTTP Basic auth over TLS, certificate
verification on, redirects never followed. The password, the Authorization header and reply
bodies never appear in output, logs, errors or repr: errors carry a short class only
("timeout", "http-500", "not-json", "filter-ignored").
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

import httpx

from console.know.feeds import _http

ENV_INSTANCE = "WATCHSTANDER_SNOW_INSTANCE"
ENV_USER = "WATCHSTANDER_SNOW_USER"
ENV_PASSWORD = "WATCHSTANDER_SNOW_PASSWORD"

TABLE_PATH = "/api/now/table/incident"
FIELDS = "sys_id,number,state,active,correlation_id"
USER_AGENT = "watchstander-int/1.0"
TIMEOUT = 20.0
MAX_BYTES = 1_000_000
SEARCH_LIMIT = 5
CONFIRM_WAITS = (2.0, 5.0, 10.0)  # searches after a POST whose outcome is unknown

INSTANCE_RE = re.compile(r"https://([a-z0-9-]+)\.service-now\.com/?")
NUMBER_RE = re.compile(r"[A-Z0-9]{1,40}")

AUTH_HINT = (
    f"check {ENV_USER}, {ENV_PASSWORD} and that the user has the roles itil and "
    "snc_basic_auth_api_access"
)
ASLEEP_HINT = "the developer instance may be asleep; open it from developer.servicenow.com"

# Outcome statuses.
EXISTS = "exists"
EXISTS_CLOSED = "exists, closed, but the finding is still present"
DUPLICATES = "duplicates"
CREATED = "created"
CREATED_CONFIRMED = "created, confirmed by search"
UNKNOWN = "unknown"
NOT_CREATED = "not created"
REJECTED = "rejected"
OK_STATUSES = frozenset({EXISTS, EXISTS_CLOSED, CREATED, CREATED_CONFIRMED})

log = logging.getLogger(__name__)
Sleep = Callable[[float], None]


class SettingsError(ValueError):
    """A missing or invalid setting. The message names the variable, never its value."""


class SnowError(Exception):
    """A failed call, as a short class plus an optional fixed hint; never reply text."""

    def __init__(self, kind: str, hint: str = "", number: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.hint = hint
        self.number = number


class StopRun(SnowError):
    """The whole run must stop now: auth, filter-ignored, read-back-failed or a failed search."""


@dataclass(frozen=True)
class Settings:
    instance: str  # "https://<name>.service-now.com", no trailing slash
    user: str
    password: str = field(repr=False)

    def __repr__(self) -> str:
        return f"Settings(instance={self.instance!r}, user=<set>, password=<hidden>)"

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> Settings:
        raw = environ.get(ENV_INSTANCE, "")
        if not raw:
            raise SettingsError(f"{ENV_INSTANCE} is not set")
        m = INSTANCE_RE.fullmatch(raw)
        if m is None:
            raise SettingsError(
                f"{ENV_INSTANCE} must be https://<name>.service-now.com with no user, port, "
                "path or query"
            )
        user = environ.get(ENV_USER, "")
        password = environ.get(ENV_PASSWORD, "")
        if not user:
            raise SettingsError(f"{ENV_USER} is not set")
        if not password:
            raise SettingsError(f"{ENV_PASSWORD} is not set")
        return cls(f"https://{m.group(1)}.service-now.com", user, password)


@dataclass(frozen=True)
class Row:
    sys_id: str
    number: str
    active: bool


@dataclass(frozen=True)
class Outcome:
    key: str
    status: str
    number: str = ""
    kind: str = ""  # error class, for example "http-400" or "timeout"
    hint: str = ""

    @property
    def ok(self) -> bool:
        return self.status in OK_STATUSES


@dataclass(frozen=True)
class _Post:
    status: str  # CREATED, UNKNOWN, NOT_CREATED or REJECTED
    kind: str = ""
    number: str = ""


def _json(body: bytes) -> object:
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SnowError("not-json", ASLEEP_HINT) from exc


def _number(value: object) -> str:
    """A ticket number such as INC0010001, or "" for anything else (never echo reply text)."""
    return value if isinstance(value, str) and NUMBER_RE.fullmatch(value) else ""


def _active(value: object) -> bool:
    return value is True or str(value).lower() == "true"


class Connector:
    """One ServiceNow instance. Use as a context manager, or call close()."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.BaseTransport | None = None,
        sleep: Sleep = time.sleep,
    ) -> None:
        self._base = settings.instance + TABLE_PATH
        self._sleep = sleep
        self._client = httpx.Client(
            auth=httpx.BasicAuth(settings.user, settings.password),
            timeout=TIMEOUT,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            follow_redirects=False,
            verify=True,
            transport=transport,
        )

    def __repr__(self) -> str:
        return "Connector(<servicenow>)"

    def __enter__(self) -> Connector:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # --- search ----------------------------------------------------------------------------------

    def search(self, key: str) -> list[Row]:
        """Incidents whose correlation_id is exactly `key`.

        Raises StopRun("auth") on 401/403, StopRun("filter-ignored") if any row carries another
        correlation_id (ServiceNow drops an invalid query part and returns other rows), and
        SnowError for any other failure.
        """
        url = str(
            httpx.URL(
                self._base,
                params={
                    "sysparm_query": f"correlation_id={key}",
                    "sysparm_limit": str(SEARCH_LIMIT),
                    "sysparm_fields": FIELDS,
                    "sysparm_exclude_reference_link": "true",
                },
            )
        )
        try:
            reply = _http.with_retries(
                lambda: _http.get(self._client, url, max_bytes=MAX_BYTES), self._sleep
            )
        except _http.FeedError as exc:
            if exc.kind in ("http-401", "http-403"):
                raise StopRun("auth", AUTH_HINT) from None
            if exc.kind == "content-type":
                raise SnowError("not-json", ASLEEP_HINT) from None
            raise SnowError(exc.kind) from None
        doc = _json(reply.body)
        result = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(result, list) or not all(isinstance(r, dict) for r in result):
            raise SnowError("parse")
        if any(r.get("correlation_id") != key for r in result):
            raise StopRun("filter-ignored")
        return [
            Row(str(r.get("sys_id", "")), _number(r.get("number")), _active(r.get("active")))
            for r in result
        ]

    # --- create ----------------------------------------------------------------------------------

    def _post(self, key: str, fields: Mapping[str, str]) -> _Post:
        """Exactly one POST. Never retried: the caller confirms by searching."""
        url = str(
            httpx.URL(
                self._base,
                params={"sysparm_fields": FIELDS, "sysparm_exclude_reference_link": "true"},
            )
        )
        try:
            response = self._client.post(url, json=dict(fields))
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
            # The connection was never opened, so nothing was sent.
            kind = "connect" if isinstance(exc, httpx.ConnectError) else "connect-timeout"
            return _Post(NOT_CREATED, kind)
        except httpx.TimeoutException:
            return _Post(UNKNOWN, "timeout")
        except httpx.HTTPError:
            return _Post(UNKNOWN, "connection")
        status = response.status_code
        if status in (401, 403):
            raise StopRun("auth", AUTH_HINT)
        if status == 429:
            return _Post(NOT_CREATED, "http-429")
        if 300 <= status < 400 or status >= 500:
            return _Post(UNKNOWN, f"http-{status}")
        if status >= 400:
            return _Post(REJECTED, f"http-{status}")
        if len(response.content) > MAX_BYTES:
            return _Post(UNKNOWN, "too-large")
        try:
            doc = _json(response.content)
        except SnowError:
            return _Post(UNKNOWN, "not-json")
        result = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(result, dict):
            return _Post(UNKNOWN, "parse")
        number = _number(result.get("number"))
        if result.get("correlation_id") != key:
            # Something was saved, but not as ours: a later search could never find it.
            raise StopRun("read-back-failed", "the reply did not carry our correlation_id", number)
        return _Post(CREATED, number=number)

    # --- the whole flow --------------------------------------------------------------------------

    def reconcile(self, key: str, fields: Mapping[str, str]) -> Outcome:
        """Search; if nothing matches, POST once and confirm. See the module docstring."""
        try:
            rows = self.search(key)
        except StopRun:
            raise
        except SnowError as exc:
            # Without a search we cannot know whether a ticket exists: stop everything.
            raise StopRun(exc.kind, exc.hint) from None
        if len(rows) == 1:
            status = EXISTS if rows[0].active else EXISTS_CLOSED
            log.info("servicenow %s %s %s", key, "exists", rows[0].number)
            return Outcome(key, status, rows[0].number)
        if len(rows) > 1:
            log.warning("servicenow %s duplicates %d", key, len(rows))
            return Outcome(key, DUPLICATES, ", ".join(r.number for r in rows))

        post = self._post(key, fields)
        log.info("servicenow %s post %s %s", key, post.status, post.kind)
        if post.status == CREATED:
            try:
                rows = self.search(key)
            except StopRun:
                raise
            except SnowError:
                rows = []
            if not rows:
                raise StopRun(
                    "read-back-failed", "the new ticket is not found by search", post.number
                )
            if len(rows) > 1:
                return Outcome(key, DUPLICATES, ", ".join(r.number for r in rows))
            return Outcome(key, CREATED, rows[0].number)
        if post.status == UNKNOWN:
            for wait in CONFIRM_WAITS:
                self._sleep(wait)
                try:
                    rows = self.search(key)
                except StopRun:
                    raise
                except SnowError:
                    continue
                if len(rows) == 1:
                    return Outcome(key, CREATED_CONFIRMED, rows[0].number, post.kind)
                if len(rows) > 1:
                    return Outcome(key, DUPLICATES, ", ".join(r.number for r in rows))
            hint = ASLEEP_HINT if post.kind == "not-json" else ""
            return Outcome(key, UNKNOWN, kind=post.kind, hint=hint)
        return Outcome(key, post.status, kind=post.kind)


def run(
    connector: Connector, items: Sequence[tuple[str, Mapping[str, str]]]
) -> tuple[list[Outcome], StopRun | None]:
    """Reconcile each (key, fields) in order. Stops at the first StopRun and returns it."""
    out: list[Outcome] = []
    for key, fields in items:
        try:
            out.append(connector.reconcile(key, fields))
        except StopRun as stop:
            log.warning("servicenow run stopped at %s: %s", key, stop.kind)
            return out, stop
    return out, None
