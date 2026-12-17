"""KNOW-05 test helper: one MockTransport that plays the three public feeds from recordings.

- security.paloaltonetworks.com: the KNOW-02 9.1 pages (no ETags).
- www.cisa.gov: the trimmed KEV catalog, with the live Last-Modified; 304 on a match.
- api.first.org: the rows of the recorded EPSS reply that the request asks for, honouring
  `limit`, with `total` set to the number of matching rows (as the live API does).

`script` maps a host to one-off replies (or exceptions) that are sent first.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx

from tests.conftest import FIXTURES

ADV = FIXTURES / "panos_adv"
P1 = (ADV / "v91_page1.json").read_bytes()
P2 = (ADV / "v91_page2.json").read_bytes()
END = (ADV / "v91_page_end_empty.json").read_bytes()
LATEST = (ADV / "latest_page1.json").read_bytes()
KEV = (FIXTURES / "kev" / "catalog_trimmed.json").read_bytes()
EPSS = (FIXTURES / "epss" / "reply_15_requested.json").read_bytes()
EPSS_ROWS = json.loads(EPSS)["data"]
LAST_MODIFIED = "Wed, 16 Dec 2026 20:17:57 GMT"
KEV_ETAG = '"1e3890-662c5f8802920"'
NOW = datetime(2026, 12, 16, 22, 0, 0, tzinfo=UTC)

KEV_HOST, EPSS_HOST, PAN_HOST = "www.cisa.gov", "api.first.org", "security.paloaltonetworks.com"
# The 12 CVE IDs in the 9.1 advisory pages.
V91_CVES = sorted({i["ID"] for page in (P1, P2) for i in json.loads(page)})


def json_reply(body: bytes, status: int = 200, **headers: str) -> httpx.Response:
    extra = {k.replace("_", "-"): v for k, v in headers.items()}
    return httpx.Response(
        status, content=body, headers={"content-type": "application/json", **extra}
    )


def kev_body(change=None) -> bytes:
    """The KEV fixture, optionally edited by `change(data)`."""
    data = json.loads(KEV)
    if change:
        change(data)
    return json.dumps(data).encode()


def epss_body(rows: list, total: int | None = None, **top) -> bytes:
    data = {
        "status": "OK",
        "status-code": 200,
        "version": "1.0",
        "access": "public",
        "total": len(rows) if total is None else total,
        "offset": 0,
        "limit": 100,
        "data": rows,
        **top,
    }
    return json.dumps(data).encode()


class Net:
    def __init__(
        self,
        *,
        kev: bytes = KEV,
        epss_rows: list | None = None,
        panos: tuple[bytes, ...] = (P1, P2, END),
        script: dict[str, list] | None = None,
    ) -> None:
        self.kev = kev
        self.epss_rows = EPSS_ROWS if epss_rows is None else epss_rows
        self.panos = panos
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def to(self, host: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.host == host]

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        steps = self.script.get(host)
        if steps:
            step = steps.pop(0)
            if isinstance(step, Exception):
                raise step
            return step
        if host == KEV_HOST:
            if request.headers.get("if-modified-since") == LAST_MODIFIED:
                return httpx.Response(304, headers={"etag": KEV_ETAG})
            return json_reply(self.kev, etag=KEV_ETAG, last_modified=LAST_MODIFIED)
        if host == EPSS_HOST:
            asked = request.url.params["cve"].split(",")
            limit = int(request.url.params.get("limit", "100"))
            rows = [r for r in self.epss_rows if r.get("cve") in asked]
            return json_reply(epss_body(rows[:limit], total=len(rows)))
        if host == PAN_HOST:
            page = int(request.url.params.get("page", "1"))
            return json_reply(self.panos[page - 1])
        return httpx.Response(404)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
