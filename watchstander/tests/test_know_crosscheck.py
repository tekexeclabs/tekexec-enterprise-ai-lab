"""KNOW-04: the crosscheck command and the NVD step of sync. Recorded replies only, no network."""

from __future__ import annotations

import logging
from datetime import timedelta

import httpx
import pytest

from console.know import crosscheck, sync
from tests.know_net import NOW, NVD_HOST, PAN_HOST, Net, json_reply, nvd_page, nvd_reply

NVD_KEY = "WSFAKE-NVD-KEY-0001"  # fake canary (gitleaks marker WSFAKE), never a real key
ALL = [
    "--panos", "9.1.15-h1", "--platform", "PA-220", "--ios", "15.0(2)SE10a",
    "--idrac8", "2.86.86.86", "--pve", "9.3.1",
]  # fmt: skip


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


def main(net: Net, argv, tmp_path, *, environ=None, now=NOW, sleeps=None):
    sleeps = [] if sleeps is None else sleeps
    return crosscheck.main(
        [*argv, "--cache-dir", str(tmp_path)],
        transport=net.transport,
        sleep=sleeps.append,
        now=lambda: now,
        clock=lambda: 0.0,
        environ={} if environ is None else environ,
    )


def rows_of(out: str) -> dict[str, list[str]]:
    """CVE ID -> the cells of its first row in the PAN-OS section."""
    section = out.split("\n\n== ")[0]
    rows = {}
    for line in section.splitlines():
        if line.startswith("CVE-"):
            cells = line.split()
            rows.setdefault(cells[0], cells)
    return rows


def test_panos_groups_and_reasons(tmp_path, capsys):
    code = main(Net(), ["--panos", "9.1.15-h1", "--platform", "PA-220"], tmp_path)
    out = capsys.readouterr().out
    rows = rows_of(out)
    group = {cve: cells[1] for cve, cells in rows.items()}
    assert group == {
        "CVE-2020-2035": "both",
        "CVE-2023-6790": "nvd-only",
        "CVE-2024-0007": "nvd-only",
        "CVE-2024-9471": "nvd-only",
        "CVE-2026-0256": "nvd-only",
        "CVE-2020-1968": "vendor-only",
        "CVE-2023-38802": "vendor-only",
        "CVE-2023-48795": "vendor-only",
    }
    lines = {line.split()[0]: line for line in out.splitlines() if line.startswith("CVE-")}
    assert lines["CVE-2026-0256"].endswith("vendor-feed-no-row nvd-open-start-range")
    assert lines["CVE-2023-6790"].endswith("vendor-feed-no-row")
    assert lines["CVE-2024-0007"].endswith("vendor-other-platform")
    assert "conditional" in lines["CVE-2024-0007"]
    for cve in ("CVE-2020-1968", "CVE-2023-38802", "CVE-2023-48795"):
        assert lines[cve].endswith("nvd-no-product-cpe")
        assert rows[cve][-2] == "no"  # NVD_MATCH: the cpeName query succeeded
    assert "both=1 nvd-only=4 vendor-only=3 unknown=0" in out
    assert out.rstrip().endswith(
        "This product uses data from the NVD API but is not endorsed or certified by the NVD."
    )
    assert code == 1  # CVE-2024-0007 is conditional


def test_all_devices(tmp_path, capsys):
    sleeps: list[float] = []
    net = Net()
    code = main(net, ALL, tmp_path, sleeps=sleeps)
    out = capsys.readouterr().out
    assert "== SW1 Cisco IOS 15.0(2)SE10a ==" in out
    assert "Cisco openVuln (KNOW-03) will be the authority" in out
    ios = out.split("== SW1 Cisco IOS")[1].split("\n\n== ")[0]
    assert {line.split()[1] for line in ios.splitlines() if line.startswith("CVE-")} == {"affected"}
    idrac = out.split("== iDRAC8 2.86.86.86 ==")[1].split("\n\n== ")[0]
    assert "(no CVE rows to show)" in idrac and "not-affected=13" in idrac
    pve = out.split("== Proxmox VE 9.3.1 ==")[1]
    assert "CVE-2022-35507  unknown" in pve and "version-na" in pve
    assert "order: CVE ID (unranked; not a priority order)" in out
    assert "api-key=absent" in out
    queries = [r.url.params for r in net.to(NVD_HOST)]
    assert not any(
        "virtualMatchString" in q and "cisco" in q["virtualMatchString"] for q in queries
    )
    # 2 + 1 + 4 + 2 queries and one cveIds lookup, 6.5 s apart without a key
    assert len(queries) == 10 and sleeps == [6.5] * 9
    assert code == 1


def test_offline_rerun_matches_and_sends_nothing(tmp_path, capsys):
    main(Net(), ALL, tmp_path)
    first = capsys.readouterr().out
    net = Net()
    code = main(net, [*ALL, "--offline"], tmp_path, now=NOW + timedelta(hours=1))
    second = capsys.readouterr().out
    assert net.requests == []
    assert second.replace("api-key=not used (offline)", "api-key=absent").replace(
        "offline", "updated"
    ) == first.replace("fresh-cache", "updated")
    assert code == 1


def test_offline_without_cache_is_no_data(tmp_path, capsys):
    assert main(Net(), [*ALL, "--offline"], tmp_path) == 2


def test_needs_a_device(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(Net(), [], tmp_path)
    assert exc.value.code == 2


def test_invalid_key_exits_without_data(tmp_path, capsys):
    rejected = httpx.Response(404, headers={"message": "Invalid apiKey."})
    net = Net(script={NVD_HOST: [rejected] * 3})
    code = main(net, ["--pve", "9.3.1"], tmp_path, environ={"NVD_API_KEY": NVD_KEY})
    out = capsys.readouterr().out
    assert "api-key-invalid" in out
    assert all(r.headers.get("apiKey") == NVD_KEY for r in net.to(NVD_HOST))
    assert code == 2


def test_key_never_leaks(tmp_path, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    net = Net(script={NVD_HOST: [httpx.Response(429), httpx.Response(503)]})
    code = main(net, ALL, tmp_path, environ={"NVD_API_KEY": NVD_KEY})
    captured = capsys.readouterr()
    assert code == 1
    assert "api-key=present" in captured.out
    assert NVD_KEY not in captured.out + captured.err
    assert NVD_KEY not in caplog.text
    for record in caplog.records:
        assert NVD_KEY not in str(record.args) and NVD_KEY not in str(record.exc_info)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert NVD_KEY not in path.read_text()
    for request in net.to(NVD_HOST):
        assert NVD_KEY not in str(request.url)
        assert request.headers["apiKey"] == NVD_KEY
    assert all(r.url.host != PAN_HOST or "apiKey" not in r.headers for r in net.requests)


# --- sync --------------------------------------------------------------------------------------


def run_sync(net: Net, argv, tmp_path, *, now=NOW, environ=None):
    return sync.main(
        [*argv, "--cache-dir", str(tmp_path)],
        transport=net.transport,
        sleep=lambda s: None,
        now=lambda: now,
        clock=lambda: 0.0,
        environ={} if environ is None else environ,
    )


def test_sync_nvd_step(tmp_path, capsys):
    net = Net()
    code = run_sync(net, ["--nvd", "proxmox:virtual_environment=9.3.1"], tmp_path)
    out = capsys.readouterr().out.splitlines()
    assert out[2] == "nvd: queries=2 updated=2 stale=0 api-key=absent"
    assert out[3].startswith("This product uses data from the NVD API")
    assert len(net.to(NVD_HOST)) == 2
    assert code == 0
    # The next run refreshes the cached queries without --nvd; within 2 h nothing is fetched.
    net = Net()
    run_sync(net, [], tmp_path, now=NOW + timedelta(minutes=30))
    assert capsys.readouterr().out.splitlines()[2] == (
        "nvd: queries=2 fresh-cache=2 stale=0 api-key=absent"
    )
    assert net.to(NVD_HOST) == []


def test_sync_nvd_failure_is_degraded(tmp_path, capsys):
    net = Net(script={NVD_HOST: [httpx.Response(500)] * 3})
    code = run_sync(net, ["--nvd", "proxmox:virtual_environment=9.3.1"], tmp_path)
    line = capsys.readouterr().out.splitlines()[2]
    assert line == "nvd: queries=2 updated=1 stale=0 failed=1 (http-500) api-key=absent"
    assert code == 1


def test_sync_ios_is_cpe_only(tmp_path, capsys):
    net = Net()
    run_sync(net, ["--nvd", "cisco:ios=15.0(2)SE10a"], tmp_path)
    assert [list(r.url.params)[0] for r in net.to(NVD_HOST)] == ["cpeName"]


@pytest.mark.parametrize("bad", ["proxmox=9.3.1", "dell:poweredge_bios=2.19", "cisco:ios=15.0"])
def test_sync_bad_nvd_argument(tmp_path, bad):
    with pytest.raises(SystemExit) as exc:
        run_sync(Net(), ["--nvd", bad], tmp_path)
    assert exc.value.code == 2


def test_sync_without_nvd_is_unchanged(tmp_path, capsys):
    run_sync(Net(), [], tmp_path)
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 2 and not any(line.startswith("nvd:") for line in out)


def test_nvd_match_unknown_when_the_cpename_query_failed(tmp_path, capsys):
    product = json_reply(nvd_page(nvd_reply("panos_product.json"), 0, None))
    net = Net(script={NVD_HOST: [product] + [httpx.Response(500)] * 3})  # cpeName fails
    main(net, ["--panos", "9.1.15-h1", "--platform", "PA-220"], tmp_path)
    rows = rows_of(capsys.readouterr().out)
    assert rows["CVE-2023-38802"][-2] == "?"
    assert rows["CVE-2020-2035"][-2] == "?"
