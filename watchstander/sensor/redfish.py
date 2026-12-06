"""SRV1 iDRAC8: Redfish (read-only).

Reads only FirmwareVersion (manager), Model and BiosVersion (system).
ServiceTag, SKU, SerialNumber, UUID and MACs are present in the replies and never read out.
"""

from __future__ import annotations

import netrc
from pathlib import Path
from typing import Any

import httpx

from .common import CollectorError, check_secret_perms, get_path, http_client

MANAGER_PATH = "/redfish/v1/Managers/iDRAC.Embedded.1"
SYSTEM_PATH = "/redfish/v1/Systems/System.Embedded.1"


def _credentials(netrc_file: str, host: str) -> tuple[str, str]:
    path = Path(netrc_file)
    check_secret_perms(path)
    try:
        entry = netrc.netrc(str(path)).authenticators(host)
    except netrc.NetrcParseError:
        # Its message can quote file content (a password): drop the chain entirely.
        raise CollectorError("secret-format") from None
    if entry is None or not entry[0] or not entry[2]:
        raise CollectorError("secret-no-entry")
    return entry[0], entry[2]


def collect(
    cfg: dict[str, Any], timeout: float, transport: httpx.BaseTransport | None = None
) -> tuple[str, str]:
    host = cfg["host"]
    login, password = _credentials(cfg["netrc_file"], host)
    base = f"https://{host}"
    with http_client(
        timeout, transport, auth=(login, password), headers={"Accept": "application/json"}
    ) as client:
        manager = client.get(base + MANAGER_PATH)
        manager.raise_for_status()
        system = client.get(base + SYSTEM_PATH)
        system.raise_for_status()
    mgr, sys_ = manager.json(), system.json()
    firmware = get_path(mgr, "FirmwareVersion")
    model = get_path(sys_, "Model")
    bios = get_path(sys_, "BiosVersion")
    return str(model), f"iDRAC {firmware} / BIOS {bios}"
