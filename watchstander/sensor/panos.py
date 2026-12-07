"""FW1: Palo Alto PAN-OS XML API (read-only).

Fact (verified on mon1): the key must be sent as form field `key` in the POST body, with
`type` in the URL query string. The X-PAN-KEY header returned HTTP 400 on PAN-OS 9.1.
The version reply also contains the serial number: only model and sw-version are read.

Fact (mon1 log, Dec 2026): `type=op` returned HTTP 400 "Illegal parameter [request]" while
`cmd` was the malformed XML `<show><system><info></system></show>` (`<info>` never closed).
PAN-OS 9.1 documents 400 as "an illegal parameter value is used". `cmd` must be well-formed XML
mirroring the CLI command tree; tests/test_collectors.py checks this.
"""

from __future__ import annotations

import logging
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
