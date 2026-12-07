"""Per-device collector tests with mocked replies."""

from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest
from defusedxml import ElementTree as SafeET

from sensor import config, ios, panos, pve, redfish
from sensor.common import CollectorError, classify, read_secret
from tests.conftest import FW1_KEY, IDRAC_PASSWORD, SW1_USER, fixture_bytes


@pytest.fixture
def cfg(lab):
    return config.load(lab)


def test_fw1_version(cfg, fake_lab):
    assert panos.collect(cfg["fw1"], 10, fake_lab.transport) == ("PA-220", "PAN-OS 9.1.0")
    (req,) = fake_lab.requests
    assert str(req.url) == "https://10.20.10.3/api/?type=version"


def test_fw1_bad_key_is_auth_error(cfg, fake_lab, tmp_path):
    bad = tmp_path / "bad.key"
    bad.write_text("WRONG")
    bad.chmod(0o600)
    with pytest.raises(httpx.HTTPStatusError) as exc:
        panos.collect({**cfg["fw1"], "key_file": str(bad)}, 10, fake_lab.transport)
    assert classify(exc.value) == "auth"


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (b"", "empty-reply"),
        (b"<response status='error'><msg>nope</msg></response>", "api-error"),
        (b"<response status='success'><result/></response>", "parse"),
        (b"not xml", "parse"),
    ],
)
def test_fw1_bad_replies(cfg, fake_lab, body, kind):
    fake_lab.overrides[("10.20.10.3", "/api/?version")] = lambda r: httpx.Response(
        200, content=body
    )
    with pytest.raises(Exception) as exc:
        panos.collect(cfg["fw1"], 10, fake_lab.transport)
    assert classify(exc.value) == kind


def test_fw1_diagnostic_logs_status_only(cfg, fake_lab, caplog):
    caplog.set_level("INFO")
    panos.log_system_info_diagnostic(cfg["fw1"], 10, fake_lab.transport)
    assert "http=200 panos_status=success" in caplog.text
    assert "FAKESERIALFW10001" not in caplog.text


def test_fw1_op_cmd_is_well_formed_xml():
    root = SafeET.fromstring(panos.CMD_SYSTEM_INFO)
    assert [e.tag for e in root.iter()] == ["show", "system", "info"]


def test_fw1_op_request_shape(cfg, fake_lab):
    panos.log_system_info_diagnostic(cfg["fw1"], 10, fake_lab.transport)
    (req,) = fake_lab.requests
    assert req.method == "POST"
    assert str(req.url) == "https://10.20.10.3/api/?type=op"  # no key, no cmd in the URL
    assert sorted(parse_qs(req.content.decode())) == ["cmd", "key"]


def test_fw1_op_malformed_cmd_regression(cfg, fake_lab, caplog, monkeypatch):
    """SEN-01 follow-up: the old malformed cmd reproduces the mon1 HTTP 400 log line."""
    caplog.set_level("INFO")
    monkeypatch.setattr(panos, "CMD_SYSTEM_INFO", "<show><system><info></system></show>")
    panos.log_system_info_diagnostic(cfg["fw1"], 10, fake_lab.transport)
    assert (
        "fw1 diag type=op show-system-info: http=400 panos_status=error panos_code=400 "
        "msg=Illegal parameter [request]"
    ) in caplog.text
    for secret in (FW1_KEY, "FAKESERIALFW10001"):
        assert secret not in caplog.text


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(200, content=b""), "http=200 panos_status=empty"),
        (
            httpx.Response(403, content=fixture_bytes("fw1_bad_key.xml")),
            "http=403 panos_status=error panos_code=403 msg=Invalid Credential",
        ),
    ],
)
def test_fw1_diagnostic_reports_failures(cfg, fake_lab, caplog, response, expected):
    caplog.set_level("INFO")
    fake_lab.overrides[("10.20.10.3", "/api/?op")] = lambda r: response
    panos.log_system_info_diagnostic(cfg["fw1"], 10, fake_lab.transport)
    assert expected in caplog.text


def test_fw1_diagnostic_never_raises(cfg, fake_lab, caplog):
    def boom(request):
        raise httpx.ConnectTimeout("fake", request=request)

    caplog.set_level("INFO")
    fake_lab.overrides[("10.20.10.3", "/api/?op")] = boom
    panos.log_system_info_diagnostic(cfg["fw1"], 10, fake_lab.transport)
    assert "request failed (timeout)" in caplog.text


def test_sw1_negotiated_log_line(caplog):
    class FakeTransport:
        kex_engine = None  # what paramiko 4.x leaves after the handshake
        host_key_type = "ssh-rsa"
        local_cipher = "aes128-cbc"

    class FakeClient:
        def get_transport(self):
            return FakeTransport()

    class Conn:
        remote_conn_pre = FakeClient()

    caplog.set_level("INFO")
    ios._log_negotiated(Conn())
    assert "sw1 ssh negotiated: hostkey=ssh-rsa cipher=aes128-cbc" in caplog.text
    assert "kex=" not in caplog.text


def test_sw1_negotiated_log_unavailable(caplog):
    class Conn:
        remote_conn_pre = None

    caplog.set_level("INFO")
    ios._log_negotiated(Conn())
    assert "sw1 ssh negotiated: unavailable" in caplog.text


def test_sw1_show_version(cfg, fake_connect, ssh_calls):
    assert ios.collect(cfg["sw1"], 10, fake_connect) == ("WS-C2960G-24TC-L", "IOS 15.0(2)SE10a")
    connect = ssh_calls[0]["connect"]
    assert connect["device_type"] == "cisco_ios"
    assert connect["username"] == SW1_USER
    assert connect["use_keys"] is False and connect["allow_agent"] is False
    assert connect["ssh_config_file"] is None
    assert connect["conn_timeout"] == 10
    assert [c["command"] for c in ssh_calls[1:]] == ["show version"]


def test_sw1_model_fallback_without_model_number_line():
    text = fixture_bytes("sw1_show_version.txt").decode()
    text = "\n".join(line for line in text.splitlines() if not line.startswith("Model number"))
    assert ios.parse_show_version(text)[0] == "WS-C2960G-24TC-L"


def test_sw1_unparsable_output():
    with pytest.raises(CollectorError, match="parse"):
        ios.parse_show_version("% Invalid input detected")


def test_idrac(cfg, fake_lab):
    assert redfish.collect(cfg["idrac"], 10, fake_lab.transport) == (
        "PowerEdge R730",
        "iDRAC 2.86.86.86 / BIOS 2.19.0",
    )


def test_idrac_netrc_without_matching_machine(cfg, fake_lab, tmp_path):
    other = tmp_path / "other.netrc"
    other.write_text(f"machine 192.0.2.1 login x password {IDRAC_PASSWORD}\n")
    other.chmod(0o600)
    with pytest.raises(CollectorError, match="secret-no-entry"):
        redfish.collect({**cfg["idrac"], "netrc_file": str(other)}, 10, fake_lab.transport)


def test_idrac_malformed_netrc_does_not_leak(cfg, fake_lab, tmp_path):
    bad = tmp_path / "bad.netrc"
    # netrc's own error message would quote this token (the password); it must be dropped.
    bad.write_text(f"{IDRAC_PASSWORD} machine 10.20.10.20 login x\n")
    bad.chmod(0o600)
    with pytest.raises(CollectorError) as exc:
        redfish.collect({**cfg["idrac"], "netrc_file": str(bad)}, 10, fake_lab.transport)
    assert exc.value.kind == "secret-format"
    assert exc.value.__cause__ is None and IDRAC_PASSWORD not in str(exc.value)


def test_pve(cfg, fake_lab):
    assert pve.collect(cfg["pve"], 10, fake_lab.transport) == (
        "Proxmox VE (node srv1, online)",
        "9.3.1",
    )


@pytest.mark.parametrize(
    "line",
    ["PVEAPIToken=abc", "Authorization PVEAPIToken=abc", "Authorization: Bearer abc"],
)
def test_pve_header_format_rejected(cfg, fake_lab, tmp_path, line):
    f = tmp_path / "h"
    f.write_text(line)
    f.chmod(0o600)
    with pytest.raises(CollectorError, match="secret-format"):
        pve.collect({**cfg["pve"], "header_file": str(f)}, 10, fake_lab.transport)


def test_secret_file_must_be_root_only(tmp_path):
    f = tmp_path / "s"
    f.write_text("x")
    f.chmod(0o644)
    with pytest.raises(CollectorError, match="secret-perms"):
        read_secret(f)
    with pytest.raises(CollectorError, match="secret-missing"):
        read_secret(tmp_path / "absent")


def test_secret_strips_only_line_endings(tmp_path):
    f = tmp_path / "s"
    f.write_text(" pass word \r\n")
    f.chmod(0o600)
    assert read_secret(f) == " pass word "
