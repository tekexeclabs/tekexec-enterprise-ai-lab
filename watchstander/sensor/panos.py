"""FW1: Palo Alto PAN-OS XML API (read-only).

Fact (verified on mon1): the key must be sent as form field `key` in the POST body, with
`type` in the URL query string. The X-PAN-KEY header returned HTTP 400 on PAN-OS 9.1.
The version reply also contains the serial number: only model and sw-version are read.

Fact (mon1 log, Dec 2026): `type=op` returned HTTP 400 "Illegal parameter [request]" while
`cmd` was the malformed XML `<show><system><info></system></show>` (`<info>` never closed).
PAN-OS 9.1 documents 400 as "an illegal parameter value is used". `cmd` must be well-formed XML
mirroring the CLI command tree; tests/test_collectors.py checks this.

SEN-02 snapshot calls (PAN-OS 9.1 XML API docs; all read-only):
- system info: `type=op` + CMD_SYSTEM_INFO.
- running config: `type=config&action=show` with no xpath ("Use action=show with no additional
  parameters to retrieve the entire active configuration").
- config log: asynchronous. `type=log&log-type=config&nlogs=N` returns a job ID; then
  `type=log&action=get&job-id=ID` until the job status is FIN. `action=finish` is never called.
Raw replies stay in memory as parsed XML: they are never written to disk or logged. Callers
must pass them through sensor.redaction before storing or printing anything.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any
from xml.etree.ElementTree import Element

import httpx
from defusedxml import ElementTree as SafeET

from .common import CollectorError, classify, http_client, read_secret

log = logging.getLogger(__name__)

CMD_SYSTEM_INFO = "<show><system><info></info></system></show>"


def _url(cfg: dict[str, Any]) -> str:
    return f"https://{cfg['host']}/api/"


def _parse_xml(content: bytes) -> Element:
    if not content.strip():
        raise CollectorError("empty-reply")
    return SafeET.fromstring(content)


def collect(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> tuple[str, str]:
    key = read_secret(cfg["key_file"])
    with http_client(timeout, transport) as client:
        resp = client.post(_url(cfg), params={"type": "version"}, data={"key": key})
    resp.raise_for_status()
    root = _parse_xml(resp.content)
    if root.get("status") != "success":
        raise CollectorError("api-error")
    model = (root.findtext("result/model") or "").strip()
    version = (root.findtext("result/sw-version") or "").strip()
    if not model or not version:
        raise CollectorError("parse")
    return model, f"PAN-OS {version}"


def _short_msg(root: Element) -> str:
    node = root.find("msg")
    if node is None:
        node = root.find("result/msg")
    if node is None:
        return "-"
    text = " ".join(t.strip() for t in node.itertext() if t.strip())
    return "".join(c for c in text if c.isprintable())[:120] or "-"


def log_system_info_diagnostic(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> None:
    """Debug aid for `type=op show system info` (returned empty from the terminal).

    Logs only HTTP status, PAN-OS status/code/msg and body size. Never the key, never the
    result body (it contains the serial). Never raises, never affects the table.
    """
    prefix = "fw1 diag type=op show-system-info:"
    try:
        key = read_secret(cfg["key_file"])
        with http_client(timeout, transport) as client:
            resp = client.post(
                _url(cfg), params={"type": "op"}, data={"key": key, "cmd": CMD_SYSTEM_INFO}
            )
    except Exception as exc:
        log.info("%s request failed (%s)", prefix, classify(exc))
        return
    status, code, msg = "empty", "-", "-"
    if resp.content.strip():
        try:
            root = SafeET.fromstring(resp.content)
            status = root.get("status", "-")
            code = root.get("code", "-")
            msg = _short_msg(root)
        except Exception:
            status = "unparsable"
    log.info(
        "%s http=%d panos_status=%s panos_code=%s msg=%s body_bytes=%d",
        prefix,
        resp.status_code,
        status,
        code,
        msg,
        len(resp.content),
    )


# --- SEN-02 snapshot collectors -------------------------------------------------------------

MAX_NLOGS = 5000  # PAN-OS 9.1 documented maximum for nlogs
LOG_POLL_INTERVAL = 1.0
LOG_MAX_POLLS = 10


def _api(
    client: httpx.Client,
    cfg: dict[str, Any],
    key: str,
    params: dict[str, str],
    body: dict[str, str] | None = None,
) -> Element:
    """POST one read-only request: params in the query string, key (and body fields) in the
    POST body. Returns the parsed <response>; raises on HTTP or PAN-OS errors."""
    resp = client.post(_url(cfg), params=params, data={"key": key, **(body or {})})
    resp.raise_for_status()
    root = _parse_xml(resp.content)
    if root.get("status") != "success":
        raise CollectorError("api-error")
    return root


def _child(root: Element, path: str) -> Element:
    node = root.find(path)
    if node is None:
        raise CollectorError("parse")
    return node


def fetch_system_info(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> Element:
    """`show system info`: returns the raw <system> element (contains serial and MACs)."""
    key = read_secret(cfg["key_file"])
    with http_client(timeout, transport) as client:
        root = _api(client, cfg, key, {"type": "op"}, {"cmd": CMD_SYSTEM_INFO})
    return _child(root, "result/system")


def fetch_running_config(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> Element:
    """Active (running) configuration: returns the raw <config> element."""
    key = read_secret(cfg["key_file"])
    with http_client(timeout, transport) as client:
        root = _api(client, cfg, key, {"type": "config", "action": "show"})
    return _child(root, "result/config")


def fetch_config_log(
    cfg: dict[str, Any],
    timeout: float,
    nlogs: int,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    max_polls: int = LOG_MAX_POLLS,
    interval: float = LOG_POLL_INTERVAL,
) -> Element:
    """Config log via the asynchronous job flow: returns the raw <logs> element.

    Assumption (not on the 9.1 doc pages): the job ID is in result/job and the job status in
    result/job/status, as in tests/fixtures/panos/. Must check on mon1.
    """
    if not 1 <= nlogs <= MAX_NLOGS:
        raise CollectorError("config")
    key = read_secret(cfg["key_file"])
    with http_client(timeout, transport) as client:
        started = _api(client, cfg, key, {"type": "log", "log-type": "config", "nlogs": str(nlogs)})
        job_id = (started.findtext("result/job") or "").strip()
        if not job_id.isdigit():
            raise CollectorError("parse")
        for attempt in range(max_polls):
            if attempt:
                sleep(interval)
            root = _api(client, cfg, key, {"type": "log", "action": "get", "job-id": job_id})
            if (root.findtext("result/job/status") or "").strip() == "FIN":
                return _child(root, "result/log/logs")
    raise CollectorError("log-job-timeout")
