"""End-to-end tests of the hello inventory screen (all devices mocked)."""

from __future__ import annotations

import threading

import httpx
from netmiko.exceptions import NetmikoTimeoutException

from sensor import hello_inventory
from sensor.hello_inventory import Row, render_table, run_inventory
from tests.conftest import FIXED_NOW, IDENTIFIERS, SECRETS


def _run(lab, fake_lab, connect, capsys):
    code = hello_inventory.main(
        ["--config", str(lab)],
        http_transport=fake_lab.transport,
        ssh_connect=connect,
        now=lambda: FIXED_NOW,
    )
    out, err = capsys.readouterr()
    return code, out, err


def _rows(out: str) -> dict[str, str]:
    return {line.split("  ")[0]: line for line in out.splitlines()[2:]}


def test_all_devices_ok(lab, fake_lab, fake_connect, capsys):
    code, out, _ = _run(lab, fake_lab, fake_connect, capsys)
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split() == ["DEVICE", "MODEL", "VERSION", "STATUS", "LAST_SEEN"]
    rows = _rows(out)
    assert list(rows) == ["FW1", "SW1", "SRV1 iDRAC", "SRV1 Proxmox"]
    for needle in [
        ("FW1", "PA-220", "PAN-OS 9.1.0"),
        ("SW1", "WS-C2960G-24TC-L", "IOS 15.0(2)SE10a"),
        ("SRV1 iDRAC", "PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0"),
        ("SRV1 Proxmox", "Proxmox VE (node srv1, online)", "9.3.1"),
    ]:
        line = rows[needle[0]]
        assert needle[1] in line and needle[2] in line
        assert " ok " in line and line.endswith("2026-12-06 17:30:12 EST")


def test_no_serials_tags_uuids_macs_or_secrets_in_output(
    lab, fake_lab, fake_connect, capsys, caplog
):
    """Fixtures contain serials, ServiceTag, SKU, UUIDs, MACs; none may reach any output."""
    caplog.set_level("DEBUG")
    _code, out, err = _run(lab, fake_lab, fake_connect, capsys)
    # Wait for the FW1 diagnostic thread so its log line is included in what we check.
    for t in threading.enumerate():
        if t is not threading.main_thread():
            t.join(timeout=5)
    everything = out + err + caplog.text
    assert "fw1 diag" in caplog.text  # the diagnostic ran and was captured
    for value in IDENTIFIERS + SECRETS:
        assert value not in everything, value


def test_failed_devices_do_not_stop_the_others(lab, fake_lab, capsys):
    def sw1_unreachable(**params):
        raise NetmikoTimeoutException("TCP connection to device failed. secret detail")

    fake_lab.overrides[("10.20.10.20", "/redfish/v1/Managers/iDRAC.Embedded.1")] = lambda r: (
        httpx.Response(401, content=b"raw body FAKETAG01")
    )
    code, out, err = _run(lab, fake_lab, sw1_unreachable, capsys)
    rows = _rows(out)
    assert code == 1
    assert "error (timeout)" in rows["SW1"] and rows["SW1"].endswith("-")
    assert "error (auth)" in rows["SRV1 iDRAC"]
    assert " ok " in rows["FW1"] and " ok " in rows["SRV1 Proxmox"]
    assert "secret detail" not in out + err and "FAKETAG01" not in out + err


def test_unexpected_exception_is_contained(lab, fake_lab, capsys):
    def fw1_crash(request):
        raise RuntimeError("boom with reply text")

    fake_lab.overrides[("10.20.10.3", "/api/?version")] = fw1_crash
    fake_lab.overrides[("10.20.10.3", "/api/?op")] = fw1_crash

    def sw1_crash(**params):
        raise ZeroDivisionError

    _code, out, _ = _run(lab, fake_lab, sw1_crash, capsys)
    rows = _rows(out)
    assert "error (error-RuntimeError)" in rows["FW1"]
    assert "error (error-ZeroDivisionError)" in rows["SW1"]
    assert " ok " in rows["SRV1 iDRAC"] and " ok " in rows["SRV1 Proxmox"]
    assert "boom with reply text" not in out


def test_hung_device_is_marked_timeout_and_table_still_prints():
    release = threading.Event()

    def hang():
        release.wait(5)
        return "late", "late"

    jobs = [("A", lambda: ("m", "v")), ("HUNG", hang), ("B", lambda: ("m2", "v2"))]
    try:
        rows = run_inventory(jobs, deadline=0.3, now=lambda: FIXED_NOW)
    finally:
        release.set()
    assert [r.status for r in rows] == ["ok", "error (timeout)", "ok"]
    assert rows[1].last_seen == "-"


def test_missing_config_file(tmp_path, capsys):
    code = hello_inventory.main(["--config", str(tmp_path / "nope.toml")])
    assert code == 2
    assert "config file not found" in capsys.readouterr().err


def test_missing_device_section_only_affects_that_device(lab, fake_lab, fake_connect, capsys):
    text = lab.read_text()
    lab.write_text(text[: text.index("[pve]")])
    _code, out, _ = _run(lab, fake_lab, fake_connect, capsys)
    rows = _rows(out)
    assert "error (config)" in rows["SRV1 Proxmox"]
    assert " ok " in rows["FW1"]


def test_table_strips_control_characters():
    out = render_table([Row("X", model="evil\x1b[2Jmodel", version="v" * 100)])
    assert "\x1b" not in out
    assert "v" * 61 not in out
