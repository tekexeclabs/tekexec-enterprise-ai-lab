"""KNOW-04: judging NVD configurations (pure). Hand-built criteria plus recorded NVD records."""

from __future__ import annotations

import json

import pytest

from console.know.feeds.nvd_config import (
    AFFECTED,
    CONDITIONAL,
    NOT_AFFECTED,
    UNKNOWN,
    agreement,
    evaluate,
    split_cpe,
    target,
)
from console.know.normalize import parse_version
from tests.conftest import FIXTURES

PAN = "cpe:2.3:o:paloaltonetworks:pan-os"
IOS = "cpe:2.3:o:cisco:ios"
PVE = "cpe:2.3:a:proxmox:virtual_environment"
IDRAC = "cpe:2.3:o:dell:idrac8_firmware"


def tgt(key: str, scheme: str, text: str):
    return target(key, parse_version(scheme, text))


PANOS = tgt("paloaltonetworks:pan-os", "panos", "9.1.15-h1")
SW1 = tgt("cisco:ios", "ios", "15.0(2)SE10a")
PROX = tgt("proxmox:virtual_environment", "pve", "9.3.1")


def crit(base: str, version: str = "*", update: str = "*", vulnerable=True, **ranges) -> dict:
    return {
        "vulnerable": vulnerable,
        "criteria": f"{base}:{version}:{update}:*:*:*:*:*:*",
        "matchCriteriaId": "00000000-0000-0000-0000-000000000000",
        **ranges,
    }


def cve(*nodes, operator=None, status="Analyzed") -> dict:
    config: dict = {
        "nodes": [{"operator": op, "negate": neg, "cpeMatch": ms} for op, neg, ms in nodes]
    }
    if operator:
        config["operator"] = operator
    return {"id": "CVE-2099-0001", "vulnStatus": status, "configurations": [config]}


def one(*matches) -> dict:
    return cve(("OR", False, list(matches)))


# --- ranges ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        ({"versionEndExcluding": "9.1.16"}, AFFECTED),
        ({"versionEndExcluding": "9.1.15-h1"}, NOT_AFFECTED),  # exactly on an excluded end
        ({"versionEndIncluding": "9.1.15-h1"}, AFFECTED),  # exactly on an included end
        ({"versionStartIncluding": "9.1.15-h1", "versionEndExcluding": "9.1.16"}, AFFECTED),
        ({"versionStartExcluding": "9.1.15-h1", "versionEndExcluding": "9.1.16"}, NOT_AFFECTED),
        ({"versionStartIncluding": "9.1.0", "versionEndExcluding": "9.1.15"}, NOT_AFFECTED),
        ({"versionEndExcluding": "9.1.15-h2"}, AFFECTED),  # hotfix order
        ({"versionEndExcluding": "9.1.15"}, NOT_AFFECTED),  # -h1 is after 9.1.15
    ],
)
def test_panos_ranges(ranges, expected):
    assert evaluate(one(crit(PAN, **ranges)), PANOS).result == expected


def test_open_start_note():
    found = evaluate(one(crit(PAN, versionEndExcluding="10.2.7")), PANOS)
    assert found == found.__class__(AFFECTED, ("open-start",))


def test_unparsed_bound_is_unknown_never_not_affected():
    found = evaluate(one(crit(PAN, versionEndExcluding="9.1.x")), PANOS)
    assert found.result == UNKNOWN
    assert found.notes == ("unparsed-bound",)


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        ({"versionEndExcluding": "7.1"}, NOT_AFFECTED),  # 9.1 is past the end
        ({"versionEndIncluding": "7.1"}, NOT_AFFECTED),
        ({"versionEndExcluding": "10.0"}, AFFECTED),  # 9.1 is below the end
        ({"versionStartIncluding": "10.0"}, NOT_AFFECTED),  # 9.1 is before the start
        ({"versionStartIncluding": "8.0", "versionEndIncluding": "9.0"}, NOT_AFFECTED),
        ({"versionStartIncluding": "8.0", "versionEndExcluding": "10.1"}, AFFECTED),
        ({"versionStartIncluding": "7.0", "versionEndExcluding": "9.1.16"}, AFFECTED),  # mixed
    ],
)
def test_two_part_panos_bounds_compare_major_minor(ranges, expected):
    found = evaluate(one(crit(PAN, **ranges)), PANOS)
    assert found.result == expected
    assert "two-part-bound" not in found.notes


@pytest.mark.parametrize(
    "ranges",
    [
        {"versionEndExcluding": "9.1"},  # never read as 9.1.0
        {"versionEndIncluding": "9.1"},
        {"versionStartIncluding": "9.1"},
        {"versionStartIncluding": "9.1", "versionEndExcluding": "10.0"},
    ],
)
def test_two_part_bound_with_equal_major_minor_is_unknown(ranges):
    found = evaluate(one(crit(PAN, **ranges)), PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("two-part-bound",))


def test_definite_bound_beats_an_unknown_one():
    # start "9.1" is unknown for 9.1.15-h1, but the end 9.1.10 already excludes it
    found = evaluate(
        one(crit(PAN, versionStartIncluding="9.1", versionEndExcluding="9.1.10")), PANOS
    )
    assert found.result == NOT_AFFECTED


def test_two_part_rule_is_panos_only():
    # dotted versions already read "2.60" normally (KNOW-01: 2.60 == 2.60.0)
    idrac = tgt("dell:idrac8", "dotted", "2.86.86.86")
    found = evaluate(one(crit(IDRAC, versionEndExcluding="2.90")), idrac)
    assert found.result == AFFECTED


def test_range_with_a_panos_update_is_unknown():
    found = evaluate(one(crit(PAN, update="h1", versionEndExcluding="9.1.16")), PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("update-range",))


def test_range_on_an_exact_version_is_unknown():
    found = evaluate(one(crit(PAN, version="9.1.15", versionEndExcluding="9.1.16")), PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("range-on-exact",))


# --- PAN-OS update field ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "update", "expected"),
    [
        ("9.1.15", "-", NOT_AFFECTED),  # base release only (CVE-2024-3384 pattern)
        ("9.1.15", "h1", AFFECTED),
        ("9.1.15", "h2", NOT_AFFECTED),
        ("9.1.15", "*", AFFECTED),  # any hotfix of 9.1.15
        ("9.1.16", "*", NOT_AFFECTED),
        ("9.1.15-h1", "*", AFFECTED),  # hotfix written in the version field
    ],
)
def test_panos_update_field(version, update, expected):
    assert evaluate(one(crit(PAN, version, update)), PANOS).result == expected


def test_panos_odd_update_is_unknown():
    found = evaluate(one(crit(PAN, "9.1.15", "beta")), PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("update-unparsed",))


def test_base_release_without_hotfix():
    base = tgt("paloaltonetworks:pan-os", "panos", "9.1.15")
    assert evaluate(one(crit(PAN, "9.1.15", "-")), base).result == AFFECTED
    assert evaluate(one(crit(PAN, "9.1.15", "h1")), base).result == NOT_AFFECTED


# --- IOS trains ------------------------------------------------------------------------------


def test_ios_exact_match_with_cpe_escapes():
    assert evaluate(one(crit(IOS, "15.0\\(2\\)se10a")), SW1).result == AFFECTED
    assert evaluate(one(crit(IOS, "15.0\\(2\\)se10")), SW1).result == NOT_AFFECTED


def test_ios_other_train_exact_is_not_equal():
    assert evaluate(one(crit(IOS, "15.0\\(2\\)ex10a")), SW1).result == NOT_AFFECTED


def test_ios_ranges_same_train_other_train_and_unparsed():
    same = crit(IOS, versionStartIncluding="15.0(2)SE1", versionEndExcluding="15.0(2)SE11")
    assert evaluate(one(same), SW1).result == AFFECTED
    other = crit(IOS, versionEndExcluding="15.0(2)EX5")
    assert evaluate(one(other), SW1).notes == ("other-train",)
    assert evaluate(one(other), SW1).result == UNKNOWN
    nvd_style = crit(IOS, versionStartIncluding="15.0", versionEndIncluding="15.1")
    assert evaluate(one(nvd_style), SW1).result == UNKNOWN  # "15.0" is not an IOS version


# --- Proxmox ordering ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ours", "expected"),
    [("7.2-2", AFFECTED), ("7.2.2", AFFECTED), ("7.2-3", NOT_AFFECTED), ("7.2.3", NOT_AFFECTED)],
)
def test_proxmox_dash_and_dot_are_one_order(ours, expected):
    # KNOW-01: 7.2-3 == 7.2.3. NVD itself puts 7.2.2 outside "< 7.2-3" (verified 2026-12-16).
    found = evaluate(one(crit(PVE, versionEndExcluding="7.2-3")), tgt(PROX.key, "pve", ours))
    assert found.result == expected


def test_agreement_flags_ordering_differences():
    assert agreement(AFFECTED, False) == "ordering-differs"
    assert agreement(NOT_AFFECTED, True) == "ordering-differs"
    assert agreement(AFFECTED, True) == ""
    assert agreement(UNKNOWN, False) == ""
    assert agreement(AFFECTED, None) == ""


# --- version n/a, platforms, AND, negate -----------------------------------------------------


def test_vulnerable_version_na_is_unknown():
    found = evaluate(one(crit(PVE, "-")), PROX)
    assert (found.result, found.notes) == (UNKNOWN, ("version-na",))


def test_wildcard_without_range_is_all_versions():
    assert evaluate(one(crit(PAN)), PANOS) == evaluate(one(crit(PAN)), PANOS).__class__(
        AFFECTED, ("all-versions",)
    )


def test_and_with_a_hardware_platform_is_conditional():
    data = cve(
        ("OR", False, [crit(PAN, versionEndExcluding="9.1.16")]),
        ("OR", False, [crit("cpe:2.3:h:paloaltonetworks:panorama_m-500", "-", vulnerable=False)]),
        operator="AND",
    )
    assert evaluate(data, PANOS).result == CONDITIONAL
    fixed = cve(
        ("OR", False, [crit(PAN, versionEndExcluding="9.1.15")]),
        ("OR", False, [crit("cpe:2.3:h:paloaltonetworks:panorama_m-500", "-", vulnerable=False)]),
        operator="AND",
    )
    assert evaluate(fixed, PANOS).result == NOT_AFFECTED


def test_other_vulnerable_products_in_or_are_alternatives():
    data = one(
        crit(IDRAC, versionEndExcluding="2.60.60.60"),
        crit("cpe:2.3:o:dell:idrac7_firmware", versionEndExcluding="2.60.60.60"),
    )
    assert evaluate(data, tgt("dell:idrac8", "dotted", "2.86.86.86")).result == NOT_AFFECTED


def test_component_on_our_platform_is_conditional():
    data = cve(
        ("OR", False, [crit("cpe:2.3:a:proxmox:pve_http_server", versionEndExcluding="4.1-3")]),
        ("OR", False, [crit(PVE, "-", vulnerable=False)]),
        operator="AND",
    )
    found = evaluate(data, PROX)
    assert found.result == CONDITIONAL
    assert "platform-only" in found.notes


def test_negate():
    data = cve(("OR", True, [crit(PAN, versionEndExcluding="9.1.16")]))
    assert evaluate(data, PANOS).result == NOT_AFFECTED
    data = cve(("OR", True, [crit(PAN, versionEndExcluding="9.1.15")]))
    assert evaluate(data, PANOS).result == AFFECTED


def test_unknown_or_true_is_true_and_unknown_or_false_is_unknown():
    bad = crit(PAN, versionEndExcluding="9.1.x")
    assert evaluate(one(bad, crit(PAN, "9.1.15", "h1")), PANOS).result == AFFECTED
    assert evaluate(one(bad, crit(PAN, "9.1.14", "-")), PANOS).result == UNKNOWN


# --- shape -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "configs",
    [
        "nope",
        [{"nodes": "x"}],
        [{"nodes": [{"operator": "XOR", "cpeMatch": [crit(PAN)]}]}],
        [{"nodes": [{"operator": "OR", "cpeMatch": [{"criteria": "cpe:2.3:o:x"}]}]}],
        [{"nodes": [{"operator": "OR", "cpeMatch": [{**crit(PAN), "vulnerable": "yes"}]}]}],
        [{"nodes": [{"operator": "OR", "negate": "no", "cpeMatch": [crit(PAN)]}]}],
    ],
)
def test_malformed_is_unknown(configs):
    found = evaluate({"id": "CVE-2099-0001", "configurations": configs}, PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("malformed",))


def test_no_configurations_is_not_analyzed():
    found = evaluate({"id": "CVE-2099-0001", "vulnStatus": "Awaiting Analysis"}, PANOS)
    assert (found.result, found.notes) == (UNKNOWN, ("not-analyzed:awaiting-analysis",))
    assert not found.mentioned


def test_no_criterion_for_our_product():
    found = evaluate(one(crit("cpe:2.3:a:openbsd:openssh")), PANOS)
    assert (found.result, found.notes, found.mentioned) == (UNKNOWN, ("no-product-cpe",), False)


def test_not_a_dict():
    assert evaluate(None, PANOS).result == UNKNOWN


def test_split_cpe_keeps_escaped_colons():
    assert split_cpe("cpe:2.3:a:x:y\\:z:1") == ["cpe", "2.3", "a", "x", "y\\:z", "1"]


# --- recorded NVD records (fixtures/nvd, recorded 2026-12-16) --------------------------------


def records(name: str) -> dict[str, dict]:
    data = json.loads((FIXTURES / "nvd" / name).read_bytes())
    return {v["cve"]["id"]: v["cve"] for v in data["vulnerabilities"]}


def results(name: str, t) -> dict[str, str]:
    return {k: evaluate(v, t).result for k, v in records(name).items()}


def test_recorded_panos():
    got = results("panos_product.json", PANOS)
    assert {k for k, v in got.items() if v != NOT_AFFECTED} == {
        "CVE-2020-2035",
        "CVE-2023-6790",
        "CVE-2024-0007",
        "CVE-2024-9471",
        "CVE-2026-0256",
    }
    assert got["CVE-2024-0007"] == CONDITIONAL  # AND with Panorama hardware
    assert got["CVE-2024-3384"] == NOT_AFFECTED  # fixed in 9.1.15-h1
    assert got["CVE-2024-3400"] == NOT_AFFECTED  # 10.2 and later only


def test_recorded_idrac8_both_names():
    current = tgt("dell:idrac8", "dotted", "2.86.86.86")
    assert set(results("idrac8_firmware_product.json", current).values()) == {NOT_AFFECTED}
    assert set(results("idrac8_controller_product.json", current).values()) == {NOT_AFFECTED}
    old = tgt("dell:idrac8", "dotted", "2.80.80.80")
    got = results("idrac8_controller_product.json", old)
    assert set(got.values()) == {CONDITIONAL}  # AND with the iDRAC8 hardware CPE


def test_recorded_proxmox():
    got = results("pve_product.json", PROX)
    assert got["CVE-2022-35507"] == UNKNOWN  # Proxmox VE listed as vulnerable, version n/a
    assert got["CVE-2023-43320"] == NOT_AFFECTED  # 5.4 to 8.0
    assert got["CVE-2022-31358"] == NOT_AFFECTED  # < 7.2-3
    old = results("pve_product.json", tgt(PROX.key, "pve", "7.2.2"))
    assert old["CVE-2022-31358"] == AFFECTED  # KNOW-01 order; NVD itself says no


def test_recorded_vendor_only_records_have_no_panos_cpe():
    for record in records("cveids_vendor_only.json").values():
        assert evaluate(record, PANOS).notes == ("no-product-cpe",)
