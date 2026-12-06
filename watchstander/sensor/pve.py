"""SRV1 Proxmox VE API (read-only API token)."""

from __future__ import annotations

from typing import Any

import httpx

from .common import CollectorError, get_path, http_client, read_secret


def _auth_header(header_file: str) -> dict[str, str]:
    """The file holds one line 'Authorization: PVEAPIToken=...'; split on the first ': '."""
    line = read_secret(header_file)
    name, sep, value = line.partition(": ")
    if not sep or name.strip().lower() != "authorization" or not value.startswith("PVEAPIToken="):
        raise CollectorError("secret-format")
    return {"Authorization": value}


def collect(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> tuple[str, str]:
    headers = _auth_header(cfg["header_file"])
    base = f"https://{cfg['host']}:{cfg.get('port', 8006)}/api2/json"
    with http_client(timeout, transport, headers=headers) as client:
        ver = client.get(base + "/version")
        ver.raise_for_status()
        nodes = client.get(base + "/nodes")
        nodes.raise_for_status()
    version = get_path(ver.json(), "data", "version")
    node_list = get_path(nodes.json(), "data")
    if not isinstance(node_list, list) or not all(isinstance(n, dict) for n in node_list):
        raise CollectorError("parse")
    node_desc = "; ".join(
        f"node {get_path(n, 'node')}, {n.get('status', 'unknown')}"
        for n in sorted(node_list, key=lambda n: str(n.get("node", "")))
    )
    return f"Proxmox VE ({node_desc})", str(version)
