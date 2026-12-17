"""KNOW-05/KNOW-04 test helper: one MockTransport that plays the public feeds from recordings.

- security.paloaltonetworks.com: the KNOW-02 9.1 pages (no ETags).
- www.cisa.gov: the trimmed KEV catalog, with the live Last-Modified; 304 on a match.
- api.first.org: the rows of the recorded EPSS reply that the request asks for, honouring
  `limit`, with `total` set to the number of matching rows (as the live API does).
- services.nvd.nist.gov (KNOW-04): the recorded NVD replies in fixtures/nvd, chosen by query;
  `nvd_page` splits a reply into pages by startIndex; cveIds returns the asked-for records of
  the recorded cveIds reply; an unknown query gets the recorded "no results" reply.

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
NVD_HOST = "services.nvd.nist.gov"
NVD = FIXTURES / "nvd"
NVD_ROUTES = {
    ("virtualMatchString", "cpe:2.3:o:paloaltonetworks:pan-os"): "panos_product.json",
    ("cpeName", "cpe:2.3:o:paloaltonetworks:pan-os:9.1.15:h1:*:*:*:*:*:*"): "panos_cpename.json",
    ("cpeName", "cpe:2.3:o:cisco:ios:15.0\\(2\\)se10a:*:*:*:*:*:*:*"): "ios_cpename.json",
    ("virtualMatchString", "cpe:2.3:o:dell:idrac8_firmware"): "idrac8_firmware_product.json",
    (
        "virtualMatchString",
        "cpe:2.3:o:dell:integrated_dell_remote_access_controller_8_firmware",
    ): "idrac8_controller_product.json",
    ("virtualMatchString", "cpe:2.3:a:proxmox:virtual_environment"): "pve_product.json",
}
NVD_EMPTY = "empty_cpename.json"
NVD_IDS = "cveids_vendor_only.json"


def nvd_reply(name: str) -> dict:
    return json.loads((NVD / name).read_bytes())


def nvd_page(data: dict, start: int, size: int | None) -> bytes:
    """`data` (a whole recorded reply) as the page that starts at `start`."""
    items = data["vulnerabilities"]
    size = len(items) if size is None else size
    page = items[start : start + size]
    out = {**data, "resultsPerPage": len(page), "startIndex": start, "vulnerabilities": page}
    out["totalResults"] = len(items)
    return json.dumps(out).encode()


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
        nvd_page: int | None = None,
    ) -> None:
        self.kev = kev
        self.epss_rows = EPSS_ROWS if epss_rows is None else epss_rows
        self.panos = panos
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.nvd_page = nvd_page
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
        if host == NVD_HOST:
            return self.nvd(request)
        if host == PAN_HOST:
            page = int(request.url.params.get("page", "1"))
            return json_reply(self.panos[page - 1])
        return httpx.Response(404)

    def nvd(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        start = int(params.get("startIndex", "0"))
        if "cveIds" in params:
            asked = set(params["cveIds"].split(","))
            data = nvd_reply(NVD_IDS)
            data["vulnerabilities"] = [
                v for v in data["vulnerabilities"] if v["cve"]["id"] in asked
            ]
        else:
            name = next((n for (p, v), n in NVD_ROUTES.items() if params.get(p) == v), NVD_EMPTY)
            data = nvd_reply(name)
        return json_reply(nvd_page(data, start, self.nvd_page))

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
