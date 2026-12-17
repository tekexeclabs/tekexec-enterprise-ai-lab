"""KNOW-05: the sync and enrich commands. Recorded replies only, no network."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from console.know import enrich, sync
from console.know.feeds import epss, kev, panos_adv
from console.know.normalize import parse_version
from tests.know_net import (
    END,
    EPSS_HOST,
    EPSS_ROWS,
    KEV_HOST,
    LATEST,
    NOW,
    P1,
    P2,
    PAN_HOST,
    V91_CVES,
    Net,
    json_reply,
    kev_body,
)

ARGS = ["--version", "9.1.15-h1", "--platform", "PA-220"]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


def run_sync(tmp_path, net, *extra, now=NOW):
    return sync.main(
        ["--cache-dir", str(tmp_path), *extra],
        transport=net.transport,
        sleep=net.sleeps.append,
        now=lambda: now,
    )


def run_enrich(tmp_path, net, *extra, now=NOW):
    return enrich.main(
        [*ARGS, "--cache-dir", str(tmp_path), *extra],
        transport=net.transport,
        sleep=net.sleeps.append,
        now=lambda: now,
    )


def seed_advisories(tmp_path, net=None):
    net = net or Net()
    panos_adv.get_advisories("9.1", tmp_path, transport=net.transport, now=NOW)


def lines_of(capsys):
    return capsys.readouterr().out.splitlines()


# --- sync ------------------------------------------------------------------------------------


def test_sync_collects_cached_advisory_cves(tmp_path, capsys):
    seed_advisories(tmp_path)
    net = Net()
    assert run_sync(tmp_path, net, "--cve", " cve-2099-99999 ") == 0
    kev_line, epss_line = lines_of(capsys)
    assert kev_line == (
        "kev: status=updated catalogVersion=2026.12.16 dateReleased=2026-12-16T20:17:57.528Z "
        "rows=5 malformed=0 fetched_at=2026-12-16T22:00:00Z stale=no"
    )
    assert epss_line == (
        "epss: status=updated cves=13 scored=12 not-in-epss=1 not-looked-up=0 malformed=0 "
        "fetched_at=2026-12-16T22:00:00Z stale=no"
    )
    (req,) = net.to(EPSS_HOST)
    assert req.url.params["cve"].split(",") == sorted([*V91_CVES, "CVE-2099-99999"])
    assert req.url.params["limit"] == "13"
    assert net.to(PAN_HOST) == []  # sync never fetches advisories
    assert {r.headers["user-agent"] for r in net.requests} == {"know-feed-client/1.0"}


def test_sync_ignores_unusable_advisory_files(tmp_path, capsys):
    seed_advisories(tmp_path)
    (tmp_path / "panos_adv" / "PAN-OS_10.1.json").write_text("{broken")
    (tmp_path / "panos_adv" / "notes.json").write_text("{}")
    assert run_sync(tmp_path, Net()) == 0
    assert " cves=12 " in capsys.readouterr().out


def test_sync_without_cves_skips_epss(tmp_path, capsys):
    net = Net()
    assert run_sync(tmp_path, net) == 0
    assert lines_of(capsys)[1] == "epss: no data (no CVEs to look up) cves=0"
    assert net.to(EPSS_HOST) == []


def test_sync_kev_304_is_fresh(tmp_path, capsys):
    run_sync(tmp_path, Net())
    net = Net()
    assert run_sync(tmp_path, net, now=NOW + timedelta(hours=30)) == 0
    assert net.to(KEV_HOST)[0].headers["if-modified-since"] == "Wed, 16 Dec 2026 20:17:57 GMT"
    out = capsys.readouterr().out
    assert "kev: status=not-modified catalogVersion=2026.12.16" in out
    assert "fetched_at=2026-12-18T04:00:00Z stale=no" in out


def test_sync_malformed_kev_rows_are_degraded(tmp_path, capsys):
    body = kev_body(lambda d: d["vulnerabilities"][0].update(cveID="CVE-22-1"))
    assert run_sync(tmp_path, Net(kev=body)) == 1
    assert "rows=5 malformed=1 " in capsys.readouterr().out


@pytest.mark.parametrize(
    "bad",
    [
        json_reply(b"{"),
        json_reply(kev_body(lambda d: d.pop("dateReleased"))),
        json_reply(kev_body(lambda d: d.update(count=6))),
        json_reply(b"{}", status=404),
        json_reply(b"<html>", content_type="text/html"),
    ],
)
def test_sync_kev_failure_keeps_cache(tmp_path, capsys, bad):
    run_sync(tmp_path, Net())
    before = kev.cache_path(tmp_path).read_bytes()
    capsys.readouterr()
    assert run_sync(tmp_path, Net(script={KEV_HOST: [bad]}), now=NOW + timedelta(minutes=5)) == 1
    assert kev.cache_path(tmp_path).read_bytes() == before
    assert "stale=yes" in lines_of(capsys)[0]


def test_sync_partial_epss_failure(tmp_path, capsys):
    many = [f"CVE-2025-{n:05d}" for n in range(150)]
    args = [a for c in many for a in ("--cve", c)]
    seed_advisories(tmp_path)
    assert run_sync(tmp_path, Net(), *args) == 0
    before = epss.cache_path(tmp_path).read_bytes()
    capsys.readouterr()

    good = Net()
    calls = []

    def handler(request):
        if request.url.host == EPSS_HOST:
            calls.append(request)
            if len(calls) > 1:  # batch 2 fails, every attempt
                return json_reply(b"{}", status=503)
        return good.handler(request)

    code = sync.main(
        ["--cache-dir", str(tmp_path), *args],
        transport=httpx.MockTransport(handler),
        sleep=lambda s: None,
        now=lambda: NOW + timedelta(hours=1),
    )
    assert code == 1
    assert len(calls) == 4  # batch 1, then 3 attempts at batch 2
    assert epss.cache_path(tmp_path).read_bytes() == before
    epss_line = lines_of(capsys)[1]
    assert epss_line.startswith("epss: status=cached (http-503) cves=162 scored=12 ")
    assert "fetched_at=2026-12-16T22:00:00Z stale=yes" in epss_line


def test_sync_stale_offline(tmp_path, capsys):
    seed_advisories(tmp_path)
    run_sync(tmp_path, Net())
    capsys.readouterr()
    net = Net()
    assert run_sync(tmp_path, net, "--offline", now=NOW + timedelta(hours=24)) == 0
    assert run_sync(tmp_path, net, "--offline", now=NOW + timedelta(hours=25)) == 1
    out = capsys.readouterr().out.splitlines()
    assert all("status=offline" in line for line in out)
    assert out[2].endswith("stale=yes") and out[3].endswith("stale=yes")
    assert net.requests == []


def test_sync_offline_new_cve_is_not_looked_up(tmp_path, capsys):
    seed_advisories(tmp_path)
    run_sync(tmp_path, Net())
    capsys.readouterr()
    assert run_sync(tmp_path, Net(), "--offline", "--cve", "CVE-2024-3400") == 1
    assert " not-looked-up=1 " in capsys.readouterr().out


def test_sync_offline_without_cache(tmp_path, capsys, caplog):
    seed_advisories(tmp_path)
    net = Net()
    assert run_sync(tmp_path, net, "--offline") == 2
    assert lines_of(capsys) == ["kev: no data (no-cache)", "epss: no data (no-cache) cves=12"]
    assert net.requests == []
    assert "kev: no data (no-cache)" in caplog.text


def test_sync_kev_down_but_epss_ok_is_degraded(tmp_path, capsys):
    seed_advisories(tmp_path)
    net = Net(script={KEV_HOST: [httpx.ConnectError("secret text")] * 3})
    assert run_sync(tmp_path, net) == 1
    assert lines_of(capsys)[0] == "kev: no data (connect)"


def test_sync_nothing_usable(tmp_path, capsys, caplog):
    seed_advisories(tmp_path)
    down = [httpx.ConnectError("secret text")] * 3
    assert run_sync(tmp_path, Net(script={KEV_HOST: list(down), EPSS_HOST: list(down)})) == 2
    assert lines_of(capsys) == ["kev: no data (connect)", "epss: no data (connect) cves=12"]
    assert "secret text" not in caplog.text


def test_sync_cache_not_written_is_degraded(tmp_path, capsys, monkeypatch):
    from console.know import cache

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(cache.os, "replace", fail)
    assert run_sync(tmp_path, Net()) == 1
    assert "cache-not-written" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [["--cve", "CVE-24-1"], ["--cve", "PAN-SA-2026-0015"], ["--user-agent", "x\r\nY: 1"]],
)
def test_sync_bad_arguments(tmp_path, args):
    with pytest.raises(SystemExit) as exc:
        run_sync(tmp_path, Net(), *args)
    assert exc.value.code == 2


# --- enrich ----------------------------------------------------------------------------------


def test_enrich_output(tmp_path, capsys):
    # The real PAN-SA-2026-0016 item from the "latest" recording, appended to page 2.
    pan_sa = next(i for i in json.loads(LATEST) if i["ID"] == "PAN-SA-2026-0016")
    p2 = json.dumps([*json.loads(P2), pan_sa]).encode()
    net = Net(panos=(P1, p2, END))
    code = run_enrich(tmp_path, net)
    lines = lines_of(capsys)
    assert lines[0].split() == list(enrich.HEADER)
    rows = [line.split() for line in lines[1 : lines.index("")]]

    # Same rows, same order as KNOW-02 for the same data.
    result = panos_adv.get_advisories("9.1", tmp_path, offline=True, now=NOW)
    know02, _ = panos_adv.build_rows(
        result.data.pages, parse_version("panos", "9.1.15-h1"), "PA-220"
    )
    assert [r[0] for r in rows] == [r.id for r in know02]

    cve = next(r for r in rows if r[0] == "CVE-2023-38802")
    assert cve == [
        "CVE-2023-38802", "affected", "HIGH", "8.2", "no", "-", "-", "-",
        "0.02376", "0.84684", "2026-12-16", "-",
    ]  # fmt: skip
    pan = next(r for r in rows if r[0] == "PAN-SA-2026-0016")
    assert pan[4:8] == ["n/a", "-", "-", "n/a"] and pan[8:10] == ["n/a", "n/a"]

    footer = lines[lines.index("") + 1 :]
    assert footer[0] == "order: KNOW-02 order (CVSS score, then ID); this is not a priority order"
    assert footer[1] == "advisories: fetched_at=2026-12-16T22:00:00Z stale=no"
    assert footer[2].startswith("kev: status=updated catalogVersion=2026.12.16 ")
    assert "dateReleased=2026-12-16T20:17:57.528Z" in footer[2]
    assert footer[2].endswith("fetched_at=2026-12-16T22:00:00Z stale=no")
    assert footer[3].startswith("epss: status=updated cves=12 scored=12 ")
    assert footer[4] == "no-enrichment (not a CVE ID): PAN-SA-2026-0016"
    assert footer[5].startswith("advisories=13 ")
    assert footer[5].endswith("kev-yes=0 kev-unknown=0 epss-scored=5 epss-unknown=0")
    assert pan[1] == "unknown" and pan[-1] == "no-row"  # KNOW-02 result: no 9.1 row
    assert code == 1  # that unknown advisory, as in KNOW-02


def test_enrich_kev_yes_row(tmp_path, capsys):
    """A KEV row for CVE-2023-48795 (test edit: the CVE-2024-3400 row, renamed)."""
    body = kev_body(lambda d: d["vulnerabilities"][3].update(cveID="CVE-2023-48795"))
    assert run_enrich(tmp_path, Net(kev=body)) == 0
    line = next(x for x in lines_of(capsys) if x.startswith("CVE-2023-48795"))
    assert line.split()[4:11] == [
        "yes", "2024-04-12", "2024-04-19", "Known", "0.94451", "0.99854", "2026-12-16",
    ]  # fmt: skip


def test_enrich_missing_epss_is_unknown_not_zero(tmp_path, capsys):
    rows = [r for r in EPSS_ROWS if r["cve"] != "CVE-2023-38802"]
    assert run_enrich(tmp_path, Net(epss_rows=rows)) == 1
    out = lines_of(capsys)
    line = next(x for x in out if x.startswith("CVE-2023-38802"))
    assert line.split()[8:10] == ["unknown", "-"]
    assert line.endswith("epss-not-in-epss")
    assert "0.00000" not in line
    assert out[-1].endswith("epss-scored=4 epss-unknown=1")


def test_enrich_malformed_kev_row_is_unknown(tmp_path, capsys):
    body = kev_body(lambda d: d["vulnerabilities"][3].update(cveID="CVE-2023-48795, CVE-2024-3400"))
    assert run_enrich(tmp_path, Net(kev=body)) == 1
    line = next(x for x in lines_of(capsys) if x.startswith("CVE-2023-48795"))
    assert line.split()[4] == "unknown"
    assert line.endswith("kev-malformed-row")


def test_enrich_offline_with_caches(tmp_path, capsys):
    run_enrich(tmp_path, Net())
    first = capsys.readouterr().out
    net = Net()
    assert run_enrich(tmp_path, net, "--offline", now=NOW + timedelta(hours=1)) == 0
    second = capsys.readouterr().out
    assert net.requests == []
    assert first.splitlines()[:-6] == second.splitlines()[:-6]
    assert "kev: status=offline " in second


def test_enrich_offline_stale(tmp_path, capsys):
    run_enrich(tmp_path, Net())
    capsys.readouterr()
    assert run_enrich(tmp_path, Net(), "--offline", now=NOW + timedelta(hours=25)) == 1
    footer = capsys.readouterr().out.splitlines()[-6:]
    assert footer[1].endswith("stale=yes") and footer[2].endswith("stale=yes")
    assert footer[3].endswith("stale=yes")


def test_enrich_offline_advisories_only(tmp_path, capsys):
    seed_advisories(tmp_path)
    assert run_enrich(tmp_path, Net(), "--offline") == 1
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if x.startswith("CVE-2023-38802"))
    assert line.split()[4] == "unknown" and line.split()[8] == "unknown"
    assert line.endswith("kev-no-data epss-not-looked-up")
    assert "kev: no data (no-cache)" in out


def test_enrich_offline_without_cache(tmp_path, capsys, caplog):
    net = Net()
    assert run_enrich(tmp_path, net, "--offline") == 2
    assert capsys.readouterr().out == ""
    assert net.requests == []
    assert "panos advisories: no data (no-cache)" in caplog.text


@pytest.mark.parametrize("args", [["--version", "9.1"], []])
def test_enrich_bad_arguments(args):
    with pytest.raises(SystemExit) as exc:
        enrich.main(args, transport=Net().transport)
    assert exc.value.code == 2
