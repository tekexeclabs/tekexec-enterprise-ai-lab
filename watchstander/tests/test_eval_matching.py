"""EVAL-01: the matching scorer on the frozen set, plus its metric math and data checks.

The frozen-set test enforces both thresholds, so a later matcher change that makes matching
worse fails CI. No network: the socket layer is blocked for the whole module.
"""

from __future__ import annotations

import json
import socket
import tomllib
from pathlib import Path

import pytest

from evals import run_matching as rm

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("network use in EVAL-01")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def _case(cid: str, expected: str, source: str = "panos", **extra) -> dict:
    product = "paloaltonetworks:pan-os" if source == "panos" else "cisco:ios"
    case = {
        "id": cid,
        "source": source,
        "advisory_id": "CVE-2024-8691",
        "product": product,
        "version": "9.1.15-h1",
        "platform": None,
        "expected": expected,
        "source_url": "https://example.invalid/adv",
        "basis": "9.1: < 9.1.17",
        "note": "test",
    }
    return {**case, **extra}


def _rows(*pairs: tuple[str, str]) -> list[rm.Row]:
    return [rm.Row(_case(f"c{n}", exp), got, "test") for n, (exp, got) in enumerate(pairs)]


def _write(tmp_path: Path, lines: list[str]) -> Path:
    path = tmp_path / "cases.jsonl"
    path.write_text("\n".join(lines) + "\n")
    return path


# --- the frozen set ----------------------------------------------------------------------------


def test_frozen_set_meets_both_thresholds():
    rows = rm.run(rm.load_cases(rm.DATASET), *rm.load_fixtures(rm.FIXTURES))
    m = rm.score(rows)
    assert m["cases"] == 60
    assert m["precision"] >= rm.THRESHOLDS["precision"] == 0.95
    assert m["recall"] >= rm.THRESHOLDS["recall"] == 0.90
    assert rm.passes(m)


def test_frozen_set_shape():
    cases = rm.load_cases(rm.DATASET)
    assert sum(c["source"] == "panos" for c in cases) == 40
    assert sum(c["source"] == "nvd" for c in cases) == 20
    assert sum(c["expected"] == "affected" for c in cases) == 30


def test_main_exit_0_and_report(tmp_path, capsys):
    assert rm.main(["--report-dir", str(tmp_path), "--date", "2026-12-29"]) == 0
    out = capsys.readouterr().out
    assert "thresholds" in out and "PASS" in out
    report = (tmp_path / "matching-2026-12-29.md").read_text()
    for part in ("## Result", "## Case mix", "## Cases left out", "## Hand check", "## Limits"):
        assert part in report


def test_fixtures_are_small_public_data_with_nvd_notice():
    size = sum(p.stat().st_size for p in rm.FIXTURES.iterdir() if p.is_file())
    assert size < 1_000_000
    assert "not endorsed or certified by the NVD" in (rm.FIXTURES / "NVD_NOTICE.txt").read_text()
    nvd = json.loads((rm.FIXTURES / "nvd_cves.json").read_text())
    assert "not endorsed or certified by the NVD" in nvd["notice"]


# --- metric math -------------------------------------------------------------------------------


def test_metric_math_on_a_hand_made_example():
    rows = _rows(
        ("affected", "affected"),  # TP
        ("affected", "affected"),  # TP
        ("affected", "not-affected"),  # FN
        ("affected", "unknown"),  # FN (unknown)
        ("not-affected", "affected"),  # FP
        ("not-affected", "not-affected"),  # TN
        ("not-affected", "unknown"),  # unknown on not-affected, not an FP
    )
    m = rm.score(rows)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 2, 1)
    assert m["unknown_affected"] == 1 and m["unknown_not_affected"] == 1
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 4)
    assert not rm.passes(m)


def test_zero_denominator_does_not_crash():
    rows = _rows(("not-affected", "not-affected"), ("not-affected", "unknown"))
    m = rm.score(rows)
    assert m["precision"] is None and m["recall"] is None
    assert not rm.passes(m)
    assert "n/a" in rm.render_text(rows)
    assert "n/a" in rm.render_report(rows, "2026-12-29")
    assert rm.score([])["precision"] is None


def test_below_threshold_exits_1(tmp_path, monkeypatch):
    monkeypatch.setitem(rm.THRESHOLDS, "precision", 1.01)
    assert rm.main([]) == 1


# --- bad data ----------------------------------------------------------------------------------


def test_malformed_line_is_bad_data(tmp_path, capsys):
    good = json.dumps(_case("a", "affected"))
    path = _write(tmp_path, [good, "{not json"])
    with pytest.raises(rm.DataError, match="line 2"):
        rm.load_cases(path)
    assert rm.main(["--dataset", str(path)]) == 2
    assert "bad data" in capsys.readouterr().err


@pytest.mark.parametrize(
    "case",
    [
        {k: v for k, v in _case("a", "affected").items() if k != "basis"},
        _case("a", "maybe"),
        _case("a", "affected", source="other"),
        _case("a", "affected", platform=7),
        _case("a", "affected", product="cisco:ios"),
        [1, 2],
    ],
)
def test_bad_fields_are_bad_data(tmp_path, case):
    with pytest.raises(rm.DataError):
        rm.load_cases(_write(tmp_path, [json.dumps(case)]))


def test_duplicate_case_ids_are_bad_data(tmp_path):
    line = json.dumps(_case("dup", "affected"))
    path = _write(tmp_path, [line, line])
    with pytest.raises(rm.DataError, match="duplicate"):
        rm.load_cases(path)
    assert rm.main(["--dataset", str(path)]) == 2


def test_missing_advisory_is_bad_data(tmp_path):
    path = _write(tmp_path, [json.dumps(_case("a", "affected", advisory_id="CVE-1999-0001"))])
    assert rm.main(["--dataset", str(path)]) == 2


def test_empty_dataset_is_bad_data(tmp_path):
    assert rm.main(["--dataset", str(_write(tmp_path, [""]))]) == 2


# --- packaging ---------------------------------------------------------------------------------


def test_evals_not_shipped_in_the_wheel():
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())
    wheel = py["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["packages"] == ["sensor", "console"]
    assert not (ROOT / "sensor" / "evals").exists()
    assert not (ROOT / "console" / "evals").exists()
