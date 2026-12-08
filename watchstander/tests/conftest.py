"""Test harness: fake secret files, a mocked HTTP transport and a fake Netmiko connection.

Nothing here talks to a network. All secrets and identifiers are fake canary values.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
from defusedxml import ElementTree as SafeET

FIXTURES = Path(__file__).parent / "fixtures"

FW1_KEY = "FAKEPANKEY0001=="
SW1_USER = "fake-ro-user"
SW1_PASSWORD = "FAKE-SW1-PASSWORD-0001"
IDRAC_USER = "fake-idrac-ro"
IDRAC_PASSWORD = "FAKE-IDRAC-PASSWORD-0001"
PVE_TOKEN = "PVEAPIToken=fake@pve!ro=FAKE-PVE-SECRET-0001"

SECRETS = [FW1_KEY, SW1_PASSWORD, IDRAC_PASSWORD, "FAKE-PVE-SECRET-0001"]
IDENTIFIERS = [
    "FAKESERIALFW10001",
    "FAKEBOARDSW10001",
    "FAKEMBSERIALSW10001",
    "FAKEPSSERIALSW10001",
    "FAKESERIALSW10001",
    "FAKETAG01",
    "FAKESERIALSRV10001",
    "FAKEUUID",
    "00:00:5e:00:53",
    "00:00:5E:00:53",
    "fakerepoid0001",
    "FA:KE:FI:NG:ER",
]

# SEN-02/07 snapshot fixtures (tests/fixtures/panos/). No literal key in the repo: derived.
PSEUDONYM_KEY_HEX = hashlib.sha256(b"WSFAKE-pseudonym-key").hexdigest()
HOME_NETWORK = "192.168.50.0/24"  # RFC 1918 "home" range behind FW1 untrust
# Every planted value that must never appear in redacted output, stdout or stderr
# (compared case-insensitively). "wsfake" covers every planted secret and username.
SNAPSHOT_CANARIES = [
    "wsfake",
    "short",  # plain value of <new-api-key> (secret-name rule)
    "192.168.50.",  # untrust address and home-network addresses
    "198.51.100.",  # public (documentation range)
    "203.0.113.",  # public (documentation range)
    "015351000099",  # serial
    "00:00:5e:00:53",  # MACs
    "0b7e2a59-1c3d",  # rule UUIDs
    "5f0c8d21-7a4b",
    "7012345678901234567",  # log ids
]

FIXED_NOW = datetime(2026, 12, 6, 17, 30, 12, tzinfo=timezone(timedelta(hours=-5), "EST"))


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _write_secret(path: Path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o600)
    return str(path)


@pytest.fixture
def lab(tmp_path: Path) -> Path:
    """Write fake secret files and a sensor.toml; return the config path."""
    key = _write_secret(tmp_path / "fw1.key", FW1_KEY)
    pw = _write_secret(tmp_path / "sw1.password", SW1_PASSWORD)
    netrc = _write_secret(
        tmp_path / "idrac.netrc",
        f"machine 10.20.10.20 login {IDRAC_USER} password {IDRAC_PASSWORD}\n",
    )
    header = _write_secret(tmp_path / "pve-api.header", f"Authorization: {PVE_TOKEN}\n")
    pseudo = _write_secret(tmp_path / "pseudonym.key", PSEUDONYM_KEY_HEX + "\n")
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    cfg = tmp_path / "sensor.toml"
    cfg.write_text(
        f"""timeout_seconds = 10
[fw1]
host = "10.20.10.3"
key_file = "{key}"
untrust_zones = ["untrust"]
config_log_count = 50
[sw1]
host = "10.20.10.2"
username = "{SW1_USER}"
password_file = "{pw}"
[idrac]
host = "10.20.10.20"
netrc_file = "{netrc}"
[pve]
host = "10.20.10.21"
port = 8006
header_file = "{header}"
[snapshot]
output_dir = "{out}"
pseudonym_key_file = "{pseudo}"
home_networks = ["{HOME_NETWORK}"]
"""
    )
    return cfg


@dataclass
class FakeLab:
    """Routes mocked HTTP requests and checks that credentials are sent the proven way."""

    overrides: dict[tuple[str, str], Callable[[httpx.Request], httpx.Response]] = field(
        default_factory=dict
    )
    requests: list[httpx.Request] = field(default_factory=list)
    system_info_fixture: str = "fw1_system_info.xml"
    log_polls_before_fin: int = 1
    log_polls: int = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host, path = request.url.host, request.url.path
        kind = request.url.params.get("type", "")
        route = (host, f"{path}?{kind}" if kind else path)
        if route in self.overrides:
            return self.overrides[route](request)

        if host == "10.20.10.3" and path == "/api/":
            # Key must be in the POST body, never in the URL or a header.
            assert request.method == "POST"
            assert "key" not in request.url.params
            assert "x-pan-key" not in request.headers
            form = parse_qs(request.content.decode())
            if form.get("key") != [FW1_KEY]:
                return httpx.Response(403, content=fixture_bytes("fw1_bad_key.xml"))
            assert request.url.params.get("action") != "finish"  # never stop a log job
            if kind == "config":
                assert request.url.params.get("action") == "show"
                assert "xpath" not in request.url.params  # entire active config
                return httpx.Response(200, content=fixture_bytes("panos/running_config.xml"))
            if kind == "log" and request.url.params.get("action") == "get":
                assert request.url.params.get("job-id") == "17"
                self.log_polls += 1
                name = "fin" if self.log_polls > self.log_polls_before_fin else "act"
                return httpx.Response(200, content=fixture_bytes(f"panos/config_log_{name}.xml"))
            if kind == "log":
                assert request.url.params.get("log-type") == "config"
                return httpx.Response(200, content=fixture_bytes("panos/config_log_job.xml"))
            if kind == "version":
                return httpx.Response(200, content=fixture_bytes("fw1_version.xml"))
            if kind == "op":
                # Like PAN-OS 9.1: a malformed cmd is rejected with HTTP 400 (mon1, Dec 2026).
                cmd = form.get("cmd", [""])[0]
                try:
                    SafeET.fromstring(cmd)
                except Exception:
                    return httpx.Response(400, content=fixture_bytes("fw1_op_bad_cmd.xml"))
                assert cmd == "<show><system><info></info></system></show>"
                return httpx.Response(200, content=fixture_bytes(self.system_info_fixture))

        if host == "10.20.10.20":
            expected = base64.b64encode(f"{IDRAC_USER}:{IDRAC_PASSWORD}".encode()).decode()
            if request.headers.get("authorization") != f"Basic {expected}":
                return httpx.Response(401)
            if path == "/redfish/v1/Managers/iDRAC.Embedded.1":
                return httpx.Response(200, content=fixture_bytes("idrac_manager.json"))
            if path == "/redfish/v1/Systems/System.Embedded.1":
                return httpx.Response(200, content=fixture_bytes("idrac_system.json"))

        if host == "10.20.10.21" and request.url.port == 8006:
            if request.headers.get("authorization") != PVE_TOKEN:
                return httpx.Response(401)
            if path == "/api2/json/version":
                return httpx.Response(200, content=fixture_bytes("pve_version.json"))
            if path == "/api2/json/nodes":
                return httpx.Response(200, content=fixture_bytes("pve_nodes.json"))

        return httpx.Response(404)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


class FakeConnection:
    """Stands in for a Netmiko connection to SW1."""

    def __init__(self, output: str, calls: list[dict]) -> None:
        self._output = output
        self.calls = calls
        self.remote_conn_pre = None  # no real paramiko transport

    def __enter__(self) -> FakeConnection:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def send_command(self, command: str, **kwargs: object) -> str:
        self.calls.append({"command": command, **kwargs})
        assert command == "show version"
        return self._output

    def enable(self, *args: object, **kwargs: object) -> None:  # pragma: no cover
        raise AssertionError("the sensor must never enter enable mode")


@pytest.fixture
def fake_lab() -> FakeLab:
    return FakeLab()


@pytest.fixture
def ssh_calls() -> list[dict]:
    return []


@pytest.fixture
def fake_connect(ssh_calls: list[dict]) -> Callable[..., FakeConnection]:
    output = fixture_bytes("sw1_show_version.txt").decode()

    def connect(**params: object) -> FakeConnection:
        ssh_calls.append({"connect": params})
        if params.get("password") != SW1_PASSWORD:
            from netmiko.exceptions import NetmikoAuthenticationException

            raise NetmikoAuthenticationException("fake auth failure")
        return FakeConnection(output, ssh_calls)

    return connect
