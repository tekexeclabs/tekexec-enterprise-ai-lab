"""KNOW-02a: Palo Alto advisory range parser and matcher, on recorded feed responses only."""

from __future__ import annotations

import json

import pytest

from console.know.feeds.panos_ranges import (
    AFFECTED,
    NOT_AFFECTED,
    OTHER_PLATFORM,
    UNKNOWN,
    AdvisoryError,
    assess,
    branch_range,
    match,
    parse_advisory,
    parse_branch,
)
from console.know.normalize import parse_version
from tests.conftest import FIXTURES

ADV = FIXTURES / "panos_adv"


def load(name: str) -> list[dict]:
    return json.loads((ADV / name).read_text())


def by_id(name: str) -> dict[str, dict]:
    return {a["ID"]: a for a in load(name)}


def pv(text: str):
    return parse_version("panos", text)


FW1 = pv("9.1.15-h1")

# --- range parser ----------------------------------------------------------------------------


def test_upper_bound_with_hotfix():
    rng = parse_branch("9.1", "< 9.1.16-h3", ">= 9.1.16-h3")
    assert (rng.status, [u.raw for u in rng.uppers], rng.lower) == ("ranges", ["9.1.16-h3"], None)


def test_lower_and_fixed_bound():
    rng = parse_branch("9.1", ">= 9.1.4", ">= 9.1.11")
    assert (rng.status, rng.lower.raw) == ("ranges", "9.1.4")
    assert [u.raw for u in rng.uppers] == ["9.1.11"]


@pytest.mark.parametrize(
    ("affected", "fixed", "status"),
    [
        ("All", "None", "all"),
        ("All", "", "all"),
        ("9.1.*", "", "all"),
        ("None", "All", "none"),
        ("", "All", "none"),
        ("", "9.1.*", "none"),
        ("", "", "nodata"),
    ],
)
def test_whole_branch_cells(affected, fixed, status):
    assert parse_branch("9.1", affected, fixed).status == status


def test_conditional_row_is_all_with_note():
    rng = parse_branch(
        "10.0", "All without CTD inspection enabled", "None with CTD inspection enabled"
    )
    assert (rng.status, rng.note) == ("all", "conditional")


def test_platform_suffix_on_both_cells():
    rng = parse_branch("9.1", "< 9.1.16 on Panorama", ">= 9.1.16 on Panorama")
    assert (rng.status, rng.platforms) == ("ranges", ("Panorama",))


def test_platform_list_only_on_affected():
    a = by_id("v91_page2.json")["CVE-2021-3031"]
    rng = branch_range(parse_advisory(a), "9.1")
    assert rng.status == "ranges"
    assert rng.platforms[:2] == ("PA-220", "PA-800")


def test_several_upper_bounds_with_eta():
    a = by_id("latest_page1.json")["CVE-2026-0343"]
    rng = branch_range(parse_advisory(a), "12.1")
    assert [u.raw for u in rng.uppers] == ["12.1.4-h16", "12.1.7-h16", "12.1.10-h7", "12.1.11-h1"]
    assert rng.note == "eta"


@pytest.mark.parametrize(
    ("affected", "fixed"),
    [
        ("< 9.1.x", ">= 9.1.x"),  # bad version
        ("<= 9.1.5", "> 9.1.5"),  # operator outside the grammar
        ("9.1.15-h1 - 9.1.16", ""),  # free-form range
        ("< 9.1.16", ">= 9.1.17"),  # fixed bound does not pair with the upper bound
        ("< 9.1.16, < 9.1.17", ">= 9.1.16"),  # bound counts differ
        ("< 10.2.14", ">= 10.2.14"),  # bound from another branch
        (">= 9.1.11", ">= 9.1.4"),  # lower bound above the fix
        ("< 9.1.16 on Panorama", ">= 9.1.16 on VM-Series"),  # platforms disagree
        ("< 9.1.16", ">= 9.1.16 ¹"),  # footnote marker (seen live on other branches)
        (">= 9.1.5, < 9.1.7-h15", "< 9.1.5, >= 9.1.7-h15"),  # mixed bounds (seen live)
    ],
)
def test_outside_grammar_is_unparsed(affected, fixed):
    assert parse_branch("9.1", affected, fixed).status == "unparsed"


# --- matching ----------------------------------------------------------------------------------


def test_exact_hotfix_bound_not_affected():
    """CVE-2024-3384: < 9.1.15-h1. FW1 runs exactly the fixed release."""
    rng = branch_range(parse_advisory(by_id("v91_page1.json")["CVE-2024-3384"]), "9.1")
    assert match(rng, FW1, "PA-220") == NOT_AFFECTED
    assert match(rng, pv("9.1.15"), "PA-220") == AFFECTED


def test_upper_bound_affected():
    rng = branch_range(parse_advisory(by_id("v91_page1.json")["CVE-2023-38802"]), "9.1")
    assert match(rng, FW1, "PA-220") == AFFECTED


def test_lower_bound_window():
    rng = branch_range(parse_advisory(by_id("v91_page2.json")["CVE-2021-3050"]), "9.1")
    assert match(rng, FW1) == NOT_AFFECTED  # above the fix
    assert match(rng, pv("9.1.3")) == NOT_AFFECTED  # below the window
    assert match(rng, pv("9.1.4")) == AFFECTED
    assert match(rng, pv("9.1.10-h5")) == AFFECTED


def test_platform_filter():
    rng = branch_range(parse_advisory(by_id("v91_page1.json")["CVE-2024-0007"]), "9.1")
    assert match(rng, FW1, "PA-220") == OTHER_PLATFORM
    assert match(rng, FW1, "Panorama") == AFFECTED
    assert match(rng, FW1, None) == AFFECTED  # unknown platform: assume it applies


def test_same_line_rule_for_several_bounds():
    rng = branch_range(parse_advisory(by_id("latest_page1.json")["CVE-2026-0343"]), "12.1")
    assert match(rng, pv("12.1.4-h15")) == AFFECTED
    assert match(rng, pv("12.1.4-h16")) == NOT_AFFECTED
    assert match(rng, pv("12.1.4-h20")) == NOT_AFFECTED  # fixed on its own 12.1.4 line
    assert match(rng, pv("12.1.5")) == AFFECTED  # no fix on 12.1.5: below 12.1.11-h1
    assert match(rng, pv("12.1.11-h1")) == NOT_AFFECTED
    assert match(rng, pv("12.1.12")) == NOT_AFFECTED


def test_unparsed_and_nodata_match_unknown():
    assert match(parse_branch("9.1", "<= 9.1.5", "> 9.1.5"), FW1) == UNKNOWN
    assert match(parse_branch("9.1", "", ""), FW1) == UNKNOWN


def test_conditional_counts_as_affected():
    rng = parse_branch(
        "10.0", "All without CTD inspection enabled", "None with CTD inspection enabled"
    )
    assert match(rng, pv("10.0.3")) == AFFECTED


def test_match_rejects_other_branch():
    with pytest.raises(ValueError):
        match(parse_branch("9.1", "All", "None"), pv("10.0.0"))


def test_assess_fixtures_for_fw1():
    items = {a["ID"]: a for a in load("v91_page1.json") + load("v91_page2.json")}  # dedupe
    advisories = [parse_advisory(a) for a in items.values()]
    found = assess(advisories, FW1, "PA-220")
    assert [(f.advisory.id, f.advisory.base_score, f.result) for f in found] == [
        ("CVE-2023-38802", 8.2, AFFECTED),  # < 9.1.16-h3
        ("CVE-2024-0007", 6.3, OTHER_PLATFORM),  # < 9.1.16 on Panorama
        ("CVE-2023-48795", 6.0, AFFECTED),  # All / None
        ("CVE-2020-1968", 3.7, AFFECTED),  # 9.1.*
        ("CVE-2020-2035", 3.0, AFFECTED),  # All / None
    ]


# --- advisory items ----------------------------------------------------------------------------


def test_cve_and_pan_sa_ids():
    cve = parse_advisory(by_id("v91_page1.json")["CVE-2024-3384"])
    sa = parse_advisory(by_id("latest_page1.json")["PAN-SA-2026-0016"])
    assert cve.cve_ids == ("CVE-2024-3384",)
    assert sa.cve_ids == ()


def test_scores_and_severities():
    sa = parse_advisory(by_id("latest_page1.json")["PAN-SA-2026-0016"])
    assert (sa.base_severity, sa.base_score, sa.vendor_severity) == ("CRITICAL", 9.4, "HIGH")
    cve = parse_advisory(by_id("v91_page1.json")["CVE-2023-48795"])
    assert isinstance(cve.base_score, float)  # the feed sends the int 6
    assert parse_advisory(by_id("v91_page1.json")["CVE-2024-3384"]).threat_score is None


def test_advisory_without_rows():
    sa = parse_advisory(by_id("latest_page1.json")["PAN-SA-2026-0015"])
    assert sa.rows == ()
    assert branch_range(sa, "9.1") is None


def test_branch_not_listed():
    sa = parse_advisory(by_id("latest_page1.json")["PAN-SA-2026-0016"])  # Prisma Browser
    assert branch_range(sa, "9.1") is None


@pytest.mark.parametrize(
    "item",
    [
        [],
        {"ID": "XSS-1"},
        {"ID": "CVE-2024-0001", "version": ["PAN-OS 9.1"], "affected": [], "fixed": []},
        {"ID": "CVE-2024-3384", "version": "PAN-OS 9.1", "affected": "x", "fixed": "y"},
        {"ID": "CVE-2024-3384", "version": ["PAN-OS 9.1"], "affected": [1], "fixed": ["x"]},
        {"ID": "CVE-2024-3384", "version": ["PAN-OS 9.1"], "affected": ["< 9.1.16"]},
        {"ID": "CVE-2024-3384", "baseScore": True, "version": [], "affected": [], "fixed": [1]},
    ],
)
def test_malformed_items_rejected(item):
    with pytest.raises(AdvisoryError):
        parse_advisory(item)


def test_bool_score_is_not_a_score():
    adv = parse_advisory({"ID": "CVE-2024-3384", "baseScore": True})
    assert adv.base_score is None
