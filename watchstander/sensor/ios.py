"""SW1: Cisco IOS over SSH with Netmiko (read-only, privilege-5 user).

SW1 runs IOS 15.0(2)SE10a and needs legacy SSH. OpenSSH on mon1 needed
+diffie-hellman-group14-sha1, +ssh-rsa and +aes256-cbc to connect; paramiko 4 negotiated
ssh-rsa and aes128-cbc. paramiko 5.x removed group14-sha1 and ssh-rsa, hence the
`paramiko>=4,<5` pin (SW1 only; see docs/decisions/0001-pin-paramiko-4.md).
SW1 is the only SSH device, so the legacy algorithms are only ever negotiated with SW1.

Only the model and version are extracted from `show version`; serial lines are never output.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from .common import CollectorError, read_secret

log = logging.getLogger(__name__)

MODEL_RE = re.compile(r"^Model number\s*:\s*(\S+)", re.MULTILINE)
MODEL_FALLBACK_RE = re.compile(r"^cisco\s+(\S+)\s+\(", re.MULTILINE | re.IGNORECASE)
VERSION_RE = re.compile(r"^Cisco IOS Software,.*?Version\s+([^,\s]+)", re.MULTILINE)


def parse_show_version(text: str) -> tuple[str, str]:
    model = MODEL_RE.search(text) or MODEL_FALLBACK_RE.search(text)
    version = VERSION_RE.search(text)
    if not model or not version:
        raise CollectorError("parse")
    return model.group(1), f"IOS {version.group(1)}"


def _log_negotiated(conn: Any) -> None:
    """Log the negotiated host key and cipher (verifies the legacy set works on SW1).

    No kex: paramiko 4.x keeps no record of it after the handshake (`_parse_newkeys` sets
    `Transport.kex_engine` to None), so it would always print "-".
    """
    try:
        t = conn.remote_conn_pre.get_transport()
        log.info("sw1 ssh negotiated: hostkey=%s cipher=%s", t.host_key_type, t.local_cipher)
    except Exception:
        log.info("sw1 ssh negotiated: unavailable")


def collect(
    cfg: dict[str, Any], timeout: float, connect: Callable[..., Any] | None = None
) -> tuple[str, str]:
    if connect is None:
        from netmiko import ConnectHandler

        connect = ConnectHandler
    password = read_secret(cfg["password_file"])
    params = {
        "device_type": "cisco_ios",
        "host": cfg["host"],
        "username": cfg["username"],
        "password": password,
        "use_keys": False,
        "allow_agent": False,
        "ssh_config_file": None,
        "conn_timeout": timeout,
        "auth_timeout": timeout,
        "banner_timeout": timeout,
        "timeout": timeout,
    }
    with connect(**params) as conn:
        _log_negotiated(conn)
        output = conn.send_command("show version", read_timeout=timeout)
    return parse_show_version(output)
