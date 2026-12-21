"""KNOW-07: the deterministic exposure score. Pure functions plus the CLI on recorded replies."""

from __future__ import annotations

import dataclasses
import itertools
import json
import logging
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from console.know import score
from console.know.crosscheck import PanosData
from console.know.feeds import nvd, panos_adv
from console.know.score import Inputs
from tests.know_net import EPSS_HOST, NOW, Net, kev_body

NVD_KEY = "WSFAKE-NVD-KEY-0002"  # fake canary (gitleaks marker WSFAKE), never a real key
ALL = [
    "--panos", "9.1.15-h1", "--platform", "PA-220", "--ios", "15.0(2)SE10a",
    "--idrac8", "2.86.86.86", "--pve", "9.3.1",
]  # fmt: skip
CONFIG = score.load_config()
SCORING_TEXT = score.CONFIG_PATH.read_text()
ASSETS_TEXT = score.ASSETS_PATH.read_text()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


def base(**kw) -> Inputs:
    """A row with every factor off: CVSS 0, not on KEV, EPSS 0, reachable... see below."""
    values = dict(
        device="FW1", id="CVE-2099-0001", applicability=score.CONFIRMED, cvss=0.0,
        cvss_version="3.1", cvss_source="nvd", kev="no", epss=0.0, percentile=0.0,
        epss_date="2026-12-16", exposure=score.REACHABLE, fixes=score.SUPPORTED,
    )  # fmt: skip
    values.update(kw)
    return Inputs(**values)


def comp(s: score.Scored) -> dict[str, float]:
    return dict(s.components)


def with_config(**weights) -> score.Config:
    return dataclasses.replace(CONFIG, weights={**CONFIG.weights, **weights})


# --- pure scoring ------------------------------------------------------------------------------


def test_config_values_match_the_task():
    w = CONFIG.weights
    assert (w["cvss_max"], w["kev"], w["epss_max"], w["likely_exploit"]) == (40, 30, 20, 15)
    assert w["likely_exploit_epss"] == 0.5
    assert (w["exposure_reachable"], w["exposure_unknown"]) == (10, 10)
    assert w["exposure_management_only"] == -15
    assert (w["eol"], w["control_each"], w["control_cap"]) == (10, -10, -20)
    assert (CONFIG.critical, CONFIG.high, CONFIG.medium) == (70, 50, 30)
    assert (CONFIG.assume_cvss, CONFIG.assume_percentile, CONFIG.floor_band) == (7.0, 0.5, "Medium")


def test_every_factor_off():
    s = score.score_row(base(exposure=score.MANAGEMENT_ONLY), CONFIG)
    c = comp(s)
    assert c == {
        "cvss": 0.0, "kev": 0.0, "epss": 0.0, "likely_exploit": 0.0,
        "exposure": -15.0, "eol": 0.0, "controls": 0.0,
    }  # fmt: skip
    assert s.raw == -15.0 and s.score == 0.0 and s.assumed == ()


@pytest.mark.parametrize(
    ("change", "name", "points"),
    [
        ({"cvss": 10.0}, "cvss", 40.0),
        ({"cvss": 5.0}, "cvss", 20.0),
        ({"kev": "yes"}, "kev", 30.0),
        ({"percentile": 1.0}, "epss", 20.0),
        ({"percentile": 0.25}, "epss", 5.0),
        ({"epss": 0.50}, "likely_exploit", 15.0),
        ({"epss": 0.4999}, "likely_exploit", 0.0),
        ({"exposure": score.REACHABLE}, "exposure", 10.0),
        ({"exposure": score.MANAGEMENT_ONLY}, "exposure", -15.0),
        ({"exposure": score.UNKNOWN}, "exposure", 10.0),
        ({"fixes": score.ENDED}, "eol", 10.0),
        ({"fixes": score.SUPPORTED}, "eol", 0.0),
        ({"controls": ("a",)}, "controls", -10.0),
    ],
)
def test_each_factor_on(change, name, points):
    s = score.score_row(base(**change), CONFIG)
    assert comp(s)[name] == points


@pytest.mark.parametrize(
    ("n", "points"), [(0, 0.0), (1, -10.0), (2, -20.0), (3, -20.0), (5, -20.0)]
)
def test_controls_cap(n, points):
    s = score.score_row(base(controls=tuple(f"c{i}" for i in range(n))), CONFIG)
    assert comp(s)["controls"] == points


@pytest.mark.parametrize(
    ("value", "band"),
    [(100.0, "Critical"), (70.0, "Critical"), (69.9, "High"), (50.0, "High"),
     (49.9, "Medium"), (30.0, "Medium"), (29.9, "Low"), (0.0, "Low")],
)  # fmt: skip
def test_band_edges(value, band):
    assert score.band_of(value, CONFIG) == band


def test_band_edge_through_score_row():
    # cvss 5.0 -> 20, reachable +10, eol +10, epss pct 0.5 -> 10 = 50.0 exactly
    s = score.score_row(base(cvss=5.0, fixes=score.ENDED, percentile=0.5), CONFIG)
    assert s.score == 50.0 and s.band == "High"
    s = score.score_row(base(cvss=4.975, fixes=score.ENDED, percentile=0.5), CONFIG)
    assert s.score == 49.9 and s.band == "Medium"


def test_clamp_high_and_low():
    top = score.score_row(
        base(cvss=10.0, kev="yes", percentile=1.0, epss=0.9, fixes=score.ENDED), CONFIG
    )
    assert top.raw == 110.0 and top.score == 100.0 and top.band == "Critical"
    low = score.score_row(base(exposure=score.MANAGEMENT_ONLY, controls=("a", "b")), CONFIG)
    assert low.raw == -35.0 and low.score == 0.0 and low.band == "Low"


def test_rounding_to_one_decimal():
    s = score.score_row(base(cvss=5.9, percentile=0.99953), CONFIG)  # 23.6 + 19.99 + 10
    assert s.raw == pytest.approx(53.5906) and s.score == 53.6


def test_kev_and_likely_exploit_are_not_both_added():
    on_kev = score.score_row(base(kev="yes", epss=0.97, percentile=0.99), CONFIG)
    assert comp(on_kev)["kev"] == 30.0 and comp(on_kev)["likely_exploit"] == 0.0
    off_kev = score.score_row(base(kev="no", epss=0.97, percentile=0.99), CONFIG)
    assert comp(off_kev)["kev"] == 0.0 and comp(off_kev)["likely_exploit"] == 15.0


def test_missing_cvss_uses_7_and_is_assumed():
    s = score.score_row(base(cvss=None), CONFIG)
    assert comp(s)["cvss"] == 28.0 and s.cvss_used == 7.0 and s.assumed == ("cvss",)


def test_missing_epss_uses_half_and_is_assumed():
    s = score.score_row(base(epss=None, percentile=None, epss_reason="not-in-epss"), CONFIG)
    assert comp(s)["epss"] == 10.0 and comp(s)["likely_exploit"] == 0.0
    assert s.assumed == ("epss",)


def test_epss_na_is_assumed():
    s = score.score_row(base(epss=None, percentile=None, epss_reason="n/a", kev="n/a"), CONFIG)
    assert comp(s)["epss"] == 10.0 and comp(s)["kev"] == 0.0
    assert s.assumed == ("kev", "epss")


def test_kev_unknown_adds_nothing_but_is_assumed():
    s = score.score_row(base(kev="unknown"), CONFIG)
    assert comp(s)["kev"] == 0.0 and s.assumed == ("kev",)


def test_unknown_exposure_and_unknown_fixes_are_assumed():
    s = score.score_row(base(exposure=score.UNKNOWN, fixes=score.UNKNOWN), CONFIG)
    assert comp(s)["exposure"] == 10.0 and comp(s)["eol"] == 10.0
    assert s.assumed == ("exposure", "eol")


def test_medium_floor_for_unknown_applicability():
    s = score.score_row(base(applicability=score.UNKNOWN, cvss=2.0), CONFIG)
    assert s.score == 18.0  # the number is not raised
    assert s.band_unfloored == "Low" and s.band == "Medium" and s.floored


def test_medium_floor_for_any_assumption():
    s = score.score_row(base(cvss=None, exposure=score.MANAGEMENT_ONLY), CONFIG)
    assert s.score == 13.0 and s.band == "Medium" and s.assumed == ("cvss",)


def test_no_floor_when_known():
    s = score.score_row(base(applicability=score.LISTED, cvss=2.0), CONFIG)
    assert s.band == "Low" and not s.floored


def test_floor_never_lowers_a_band():
    s = score.score_row(base(applicability=score.UNKNOWN, cvss=10.0, kev="yes"), CONFIG)
    assert s.band == "Critical"


TERRAPIN = dict(
    id="CVE-2023-48795", cvss=6.0, kev="no", epss=0.94, percentile=0.9995,
    exposure=score.MANAGEMENT_ONLY, fixes=score.ENDED,
)  # fmt: skip


def test_terrapin_is_high_with_likely_exploit():
    s = score.score_row(base(**TERRAPIN), CONFIG)
    assert s.score == 54.0 and s.band == "High"


def test_terrapin_is_medium_without_likely_exploit():
    s = score.score_row(base(**TERRAPIN), with_config(likely_exploit=0.0))
    assert s.score == 39.0 and s.band == "Medium"


def test_critical_cvss_unknown_applicability_no_epss_ranks_high():
    s = score.score_row(
        base(
            applicability=score.UNKNOWN, cvss=9.8, epss=None, percentile=None,
            epss_reason="not-in-epss", exposure=score.UNKNOWN, fixes=score.ENDED,
        ),
        CONFIG,
    )  # fmt: skip
    assert s.score == 69.2 and s.band == "High"
    assert set(s.assumed) == {"epss", "exposure"}


def test_components_always_sum_to_raw():
    values = itertools.product(
        (None, 0.0, 5.9, 10.0),
        ("yes", "no", "unknown", "n/a"),
        ((None, None), (0.1, 0.3), (0.5, 0.9), (0.97, 1.0)),
        score.EXPOSURES,
        score.FIXES,
        ((), ("a",), ("a", "b", "c")),
        (score.CONFIRMED, score.LISTED, score.UNKNOWN),
    )
    for cvss, k, (prob, pct), expo, fixes, controls, app in values:
        s = score.score_row(
            base(cvss=cvss, kev=k, epss=prob, percentile=pct, exposure=expo, fixes=fixes,
                 controls=controls, applicability=app),
            CONFIG,
        )  # fmt: skip
        assert [n for n, _ in s.components] == list(score.COMPONENTS)
        assert sum(v for _, v in s.components) == s.raw
        assert s.score == round(min(100.0, max(0.0, s.raw)), 1)
        if app == score.UNKNOWN or s.assumed:
            assert score.BANDS.index(s.band) >= score.BANDS.index("Medium")


def test_order_and_stable_ties():
    rows = [
        base(device="SW1", id="CVE-2000-0002", cvss=5.0),
        base(device="FW1", id="CVE-2000-0002", cvss=5.0),
        base(device="FW1", id="CVE-2000-0001", cvss=5.0),
        base(device="Proxmox", id="CVE-2000-0001", cvss=5.0),
        base(device="FW1", id="CVE-2000-0009", cvss=5.0, epss=0.2),  # same score, higher EPSS
        base(device="FW1", id="CVE-2000-0008", cvss=9.0),  # higher score
        base(device="SW1", id="CVE-2000-0007", applicability=score.UNKNOWN, cvss=1.0),  # floored
    ]
    expected = [
        ("FW1", "CVE-2000-0008"),
        ("FW1", "CVE-2000-0009"),
        ("FW1", "CVE-2000-0001"),
        ("FW1", "CVE-2000-0002"),
        ("SW1", "CVE-2000-0002"),
        ("Proxmox", "CVE-2000-0001"),
        ("SW1", "CVE-2000-0007"),
    ]
    for perm in itertools.permutations(rows):
        ranked = score.rank(score.score_row(i, CONFIG) for i in perm)
        assert [(s.inputs.device, s.inputs.id) for s in ranked] == expected


def test_band_outranks_score():
    floored = score.score_row(base(applicability=score.UNKNOWN, cvss=5.0), CONFIG)  # 30 Medium
    low = score.score_row(base(cvss=4.9), CONFIG)  # 29.6 Low
    assert score.rank([low, floored])[0] is floored


def test_cvss_breaks_ties_after_epss():
    c = score.score_row(base(id="CVE-2000-0003", cvss=7.5), CONFIG)
    d = score.score_row(base(id="CVE-2000-0004", cvss=7.0, percentile=0.1), CONFIG)
    assert c.score == d.score == 40.0
    assert [s.inputs.id for s in score.rank([d, c])] == ["CVE-2000-0003", "CVE-2000-0004"]


# --- candidates --------------------------------------------------------------------------------


def _panos(vrows, cross=()) -> PanosData:
    return PanosData(None, "", list(vrows), {}, set(), [], {}, list(cross), False)


def test_pan_sa_row_uses_vendor_score_and_kev_epss_na():
    vr = panos_adv.Row("PAN-SA-2024-0001", "HIGH", 8.1, "affected", note="")
    other = panos_adv.Row("PAN-SA-2024-0002", "HIGH", 9.0, "other-platform")
    cands, excluded = score.fw1_candidates(_panos([vr, other]))
    assert [c.id for c in cands] == ["PAN-SA-2024-0001"] and excluded == ["PAN-SA-2024-0002"]
    assets = score.load_assets()
    i = score.inputs_for(cands[0], assets["FW1"], None, None)
    assert (i.cvss, i.cvss_source, i.cvss_version) == (8.1, "vendor", "unstated")
    assert (i.kev, i.epss, i.percentile, i.epss_reason) == ("n/a", None, None, "n/a")
    s = score.score_row(i, CONFIG)
    assert set(s.assumed) == {"kev", "epss", "exposure"}
    assert s.score == 32.4 + 10 + 10 + 10 and s.band == "High"


def test_same_cve_on_two_devices_is_two_rows():
    cvss = nvd.Cvss("3.1", 7.5, "HIGH", "Primary")
    cands = score.merge(
        [
            score.Candidate("FW1", "CVE-2023-48795", score.CONFIRMED, (), cvss),
            score.Candidate("SW1", "CVE-2023-48795", score.LISTED, (), cvss),
            score.Candidate("FW1", "CVE-2023-48795", score.LISTED, ("dup",), cvss),
        ]
    )
    assert [(c.device, c.applicability) for c in cands] == [
        ("FW1", score.CONFIRMED),
        ("SW1", score.LISTED),
    ]
    assets = score.load_assets()
    fw1 = score.inputs_for(cands[0], assets["FW1"], None, None)
    sw1 = score.inputs_for(cands[1], assets["SW1"], None, None)
    assert fw1.exposure == score.MANAGEMENT_ONLY  # the per-CVE override is FW1's only
    assert sw1.exposure == score.UNKNOWN


# --- configuration -----------------------------------------------------------------------------


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text)
    return path


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("kev = 30.0 ", "", "kev must be a number"),
        ("kev = 30.0 ", 'kev = "30" ', "kev must be a number"),
        ("critical = 70.0", "critical = 40.0", "critical > high > medium"),
        ('version = "know-07.2"', "", "version must be a non-empty string"),
        ("cvss = 7.0 ", "cvss = 11.0 ", "cvss must be within 0-10"),
        ('floor_band = "Medium"', 'floor_band = "Severe"', "floor_band must be one of"),
        ("control_cap = -20.0", "control_cap = 20.0", "must be <= 0"),
        ("[bands]", "[bandz]", "missing table [bands]"),
        ("[weights]", "[weights", "not valid TOML"),
    ],
)
def test_bad_scoring_config(tmp_path, old, new, message):
    assert old in SCORING_TEXT
    path = _write(tmp_path, "scoring.toml", SCORING_TEXT.replace(old, new, 1))
    with pytest.raises(score.ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        score.load_config(path)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("[devices.Proxmox]", "[devices.PVE]", "missing table [devices.Proxmox]"),
        ('exposure = "unknown"', 'exposure = "public"', "exposure must be one of"),
        ('fixes = "ended"', 'fixes = "maybe"', "fixes must be one of"),
        ("review_date = 2026-12-21\ncontrols", 'review_date = "soon"\ncontrols', "TOML date"),
        ("controls = []", 'controls = [{name = "x"}]', "source must be a non-empty string"),
        ("controls = []", 'controls = "none"', "controls must be a list"),
    ],
)
def test_bad_assets(tmp_path, old, new, message):
    assert old in ASSETS_TEXT
    path = _write(tmp_path, "assets.toml", ASSETS_TEXT.replace(old, new, 1))
    with pytest.raises(score.ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        score.load_assets(path)


def test_assets_facts():
    a = score.load_assets()
    assert {d: (x.fixes, x.exposure) for d, x in a.items()} == {
        "FW1": ("ended", "unknown"),
        "SW1": ("ended", "unknown"),
        "iDRAC8": ("ended", "management-only"),
        "Proxmox": ("supported", "management-only"),
    }
    assert all(x.review_date == "2026-12-21" and not x.controls for x in a.values())
    assert a["FW1"].overrides["CVE-2023-48795"].exposure == "management-only"
    assert a["FW1"].end_of_life == "2024-06-30"


def test_missing_config_file_is_exit_2(tmp_path, capsys):
    code = run(Net(), ALL, tmp_path, extra=["--config", str(tmp_path / "nope.toml")])
    assert code == 2
    assert "config: nope.toml: not found" in capsys.readouterr().err


def test_bad_assets_file_is_exit_2_before_any_request(tmp_path, capsys):
    bad = _write(tmp_path, "assets.toml", ASSETS_TEXT.replace("[devices.Proxmox]", "[devices.X]"))
    net = Net()
    code = run(net, ALL, tmp_path, extra=["--assets", str(bad)])
    assert code == 2 and net.requests == []
    assert "missing table [devices.Proxmox]" in capsys.readouterr().err


# --- command line (recorded replies) -----------------------------------------------------------


def run(net: Net, argv, tmp_path, *, extra=(), environ=None, now=NOW):
    return score.main(
        [*argv, "--cache-dir", str(tmp_path / "cache"), *extra],
        transport=net.transport,
        sleep=lambda s: None,
        now=lambda: now,
        clock=lambda: 0.0,
        environ={} if environ is None else environ,
    )


def table_rows(out: str) -> dict[tuple[str, str], list[str]]:
    rows = {}
    for line in out.splitlines():
        cells = line.split()
        if cells and cells[0].isdigit() and len(cells) > 3:
            rows[(cells[1], cells[2])] = cells
    return rows


def test_cli_ranks_all_devices(tmp_path, capsys):
    net = Net()
    code = run(net, [*ALL, "--top", "50"], tmp_path)
    out = capsys.readouterr().out
    rows = table_rows(out)
    terrapin = rows[("FW1", "CVE-2023-48795")]
    assert terrapin[3] == "High" and terrapin[7] == "+20.0" and terrapin[8] == "+15.0"
    assert terrapin[9] == "-15.0"  # management-only override
    assert ("FW1", "CVE-2024-0007") not in rows  # vendor other-platform
    assert "excluded: 1 (FW1 vendor other-platform: CVE-2024-0007)" in out
    assert ("SW1", "CVE-2009-2051") in rows and ("FW1", "CVE-2023-6790") in rows  # NVD-only
    assert rows[("Proxmox", "CVE-2022-35507")][3] == "Medium*"
    assert "totals iDRAC8: rows=0" in out
    assert "lookups: ranked-cves=12 kev-answered=12 epss-looked-up=12" in out
    assert out.rstrip().endswith(nvd.NOTICE)
    assert code == 1  # unknown applicability and assumptions


def test_every_ranked_cve_is_sent_to_epss(tmp_path, capsys):
    net = Net()
    run(net, ALL, tmp_path, extra=["--json", str(tmp_path / "out.json")])
    asked = set()
    for r in net.to(EPSS_HOST):
        asked |= set(r.url.params["cve"].split(","))
    doc = json.loads((tmp_path / "out.json").read_text())
    ranked = {r["id"] for r in doc["rows"]}
    assert ranked <= asked
    assert "CVE-2009-2051" in asked  # SW1: never looked up before KNOW-07


def test_kev_hit_on_sw1(tmp_path, capsys):
    def add(data):
        data["vulnerabilities"].append(
            {**data["vulnerabilities"][0], "cveID": "CVE-2009-2051", "dateAdded": "2026-12-01"}
        )
        data["count"] += 1

    run(Net(kev=kev_body(add)), [*ALL, "--top", "50"], tmp_path)
    out = capsys.readouterr().out
    cells = table_rows(out)[("SW1", "CVE-2009-2051")]
    assert cells[6] == "+30.0" and cells[8] == "0"
    assert "totals SW1: rows=3 critical=1" in out and "kev=1" in out


def test_top_limits_the_table_not_the_footer(tmp_path, capsys):
    run(Net(), [*ALL, "--top", "3"], tmp_path)
    out = capsys.readouterr().out
    assert len(table_rows(out)) == 3
    assert "shown: top 3 of 12 rows" in out and "totals Proxmox: rows=2" in out


def test_json_round_trip(tmp_path, capsys):
    path = tmp_path / "out.json"
    run(Net(), ALL, tmp_path, extra=["--json", str(path)])
    doc = json.loads(path.read_text())
    assert doc["schema"] == 1 and doc["config_version"] == CONFIG.version
    assert doc["exit_code"] == 1 and doc["notice"] == nvd.NOTICE
    assert len(doc["rows"]) == 12
    assert [r["rank"] for r in doc["rows"]] == list(range(1, 13))
    rescored = []
    for row in doc["rows"]:
        s = score.score_row(score.inputs_from_json(row), CONFIG)
        assert json.loads(json.dumps(score.row_json(row["rank"], s))) == row
        rescored.append(s)
    assert [r["id"] for r in doc["rows"]] == [s.inputs.id for s in score.rank(rescored)]
    assert doc["excluded"] == [
        {"device": "FW1", "id": "CVE-2024-0007", "reason": "vendor-other-platform"}
    ]


def test_json_inside_repo_not_ignored_is_refused(tmp_path, capsys):
    target = score.REPO_ROOT / "watchstander" / "know-score-test-output.json"
    code = run(Net(), ALL, tmp_path, extra=["--json", str(target)])
    assert code == 2 and not target.exists()
    assert "not git-ignored" in capsys.readouterr().err


def test_offline_matches_online_and_sends_nothing(tmp_path, capsys):
    run(Net(), ALL, tmp_path)
    first = capsys.readouterr().out
    net = Net()
    code = run(net, [*ALL, "--offline"], tmp_path, now=NOW + timedelta(hours=1))
    second = capsys.readouterr().out
    assert net.requests == []
    table = lambda text: text.split("\nfreshness:")[0]  # noqa: E731
    assert table(first) == table(second)
    assert "api-key=not used (offline)" in second
    assert code == 1


def test_offline_without_cache_is_no_data(tmp_path, capsys):
    assert run(Net(), [*ALL, "--offline"], tmp_path) == 2


def test_no_device_is_a_usage_error(tmp_path):
    with pytest.raises(SystemExit) as exc:
        run(Net(), [], tmp_path)
    assert exc.value.code == 2


def test_nvd_key_never_in_table_json_or_logs(tmp_path, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    path = tmp_path / "out.json"
    net = Net()
    run(net, ALL, tmp_path, extra=["--json", str(path)], environ={"NVD_API_KEY": NVD_KEY})
    captured = capsys.readouterr()
    assert NVD_KEY not in captured.out and NVD_KEY not in captured.err
    assert NVD_KEY not in caplog.text
    assert NVD_KEY not in path.read_text()
    assert "api-key=present" in captured.out
    assert any(r.headers.get("apikey") == NVD_KEY for r in net.requests)  # sent, only as header
    assert not any(NVD_KEY in str(r.url) for r in net.requests)
    for p in (tmp_path / "cache").rglob("*"):
        if p.is_file():
            assert NVD_KEY not in p.read_text(errors="replace")


def test_same_input_same_output(tmp_path, capsys):
    run(Net(), ALL, tmp_path / "a")
    first = capsys.readouterr().out
    run(Net(), ALL, tmp_path / "b")
    second = capsys.readouterr().out
    assert first.replace(str(tmp_path / "a"), "") == second.replace(str(tmp_path / "b"), "")


# --- KNOW-07b: proven exposure facts ------------------------------------------------------------

PROVEN = {
    ("FW1", "CVE-2026-109618"): "management-only",
    ("FW1", "CVE-2026-109619"): "management-only",
    ("FW1", "CVE-2026-0322"): "management-only",
    ("SW1", "CVE-2017-3881"): "feature-off",
}


def test_feature_off_adds_minus_30_and_is_not_assumed():
    assert CONFIG.weights["exposure_feature_off"] == -30.0
    assert CONFIG.version == "know-07.2"
    s = score.score_row(base(exposure=score.FEATURE_OFF), CONFIG)
    assert comp(s)["exposure"] == -30.0
    assert "exposure" not in s.assumed and s.assumed == ()


def test_feature_off_as_device_default_is_rejected(tmp_path):
    text = ASSETS_TEXT.replace(
        'exposure = "management-only"\nexposure_source = "docs/network/fw1-policy.md (SRV1',
        'exposure = "feature-off"\nexposure_source = "docs/network/fw1-policy.md (SRV1',
    )
    assert text != ASSETS_TEXT
    path = _write(tmp_path, "assets.toml", text)
    with pytest.raises(score.ConfigError, match="feature-off is per-CVE only"):
        score.load_assets(path)


def test_the_four_overrides_load_with_reason_and_source():
    assets = score.load_assets()
    found = {
        (device, ident): o
        for device, a in assets.items()
        for ident, o in a.overrides.items()
        if (device, ident) in PROVEN
    }
    assert {k: o.exposure for k, o in found.items()} == PROVEN
    for (device, _ident), o in found.items():
        assert o.reason and o.review_date == "2026-12-21"
        assert ("sw1-hardening.md" if device == "SW1" else "fw1-outside.md") in o.source
        assert "vendor: https://" in o.source
    # Only these four plus the KNOW-07 Terrapin override exist.
    every = {(d, i) for d, a in assets.items() for i in a.overrides}
    assert every == set(PROVEN) | {("FW1", "CVE-2023-48795")}


def test_override_affects_only_its_own_device():
    assets = score.load_assets()
    cvss = nvd.Cvss("3.1", 8.8, "HIGH", "Primary")
    for (device, ident), exposure in PROVEN.items():
        for other in score.DEVICES:
            c = score.Candidate(other, ident, score.LISTED, (), cvss)
            i = score.inputs_for(c, assets[other], None, None)
            if other == device:
                assert i.exposure == exposure
            else:
                assert i.exposure == assets[other].exposure


def test_management_only_and_feature_off_bands():
    common = dict(cvss=9.8, kev="yes", percentile=1.0, epss=0.9, fixes=score.ENDED)
    mgmt = score.score_row(base(exposure=score.MANAGEMENT_ONLY, **common), CONFIG)
    assert mgmt.score == 84.2 and mgmt.band == "Critical"
    off = score.score_row(base(exposure=score.FEATURE_OFF, **common), CONFIG)
    assert off.score == 69.2 and off.band == "High"
    assert mgmt.assumed == off.assumed == ()


def test_json_round_trip_with_feature_off():
    s = score.score_row(base(device="SW1", id="CVE-2017-3881", exposure=score.FEATURE_OFF), CONFIG)
    row = json.loads(json.dumps(score.row_json(1, s)))
    assert row["inputs"]["exposure"] == "feature-off"
    assert row["components"]["exposure"] == -30.0
    again = score.score_row(score.inputs_from_json(row), CONFIG)
    assert json.loads(json.dumps(score.row_json(1, again))) == row
