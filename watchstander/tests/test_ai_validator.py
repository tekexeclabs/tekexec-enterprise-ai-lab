"""KNOW-08 / AI-03: the evidence validator. Every rule with a passing and a failing case."""

from __future__ import annotations

import copy
import json

import pytest

from console.ai import validator as v

ITEMS = {
    "F1": (
        "CVE-2026-0257; band Critical; score 100.0 of 100; points: cvss +36.4, kev +30.0; "
        "applicability listed; assumed: exposure; on CISA KEV: yes, added 2026-05-29; "
        "EPSS probability 0.96119, percentile 0.99877 (date 2026-12-21); "
        "CVSS 9.1 (version 3.1, source nvd); exposure unknown: nobody has checked yet"
    ),
    "D1": "description of CVE-2026-0257: An authentication bypass in PAN-OS 10.2 and later.",
    "F2": (
        "CVE-2023-38802; band High; score 67.0 of 100; applicability confirmed; on CISA KEV: no; "
        "EPSS probability 0.02376, percentile 0.84773 (date 2026-12-21); CVSS 7.5 (version 3.1, "
        "source nvd); exposure unknown: nobody has checked yet"
    ),
    "D2": "description of CVE-2023-38802: FRRouting through 9.0 mishandles a BGP attribute.",
    "A1": "device FW1; software: PAN-OS 9.1",
    "A2": "support status: ended (the vendor no longer ships fixes); end of life: 2024-06-30",
    "A3": "upgrade path: PAN-OS 10.2 is the last supported OS for the PA-220",
    "A4": "upgrade download status: Must check (needs vendor support access)",
    "C1": "findings for this device: 34 (critical 4); on CISA KEV: 4; shown here: 12; left out: 22",
}
EV = v.Evidence(
    "FW1",
    ITEMS,
    frozenset({"F1"}),
    frozenset({"FW1"}),
    frozenset({"SW1", "iDRAC8", "iDRAC", "Proxmox", "SRV1", "PI1", "mon1"}),
)


def st(text: str, *cites: str) -> dict:
    return {"text": text, "citations": list(cites)}


def good() -> dict:
    return {
        "headline": st("FW1 runs old firewall software that no longer gets fixes.", "A1", "A2"),
        "situation": [
            st("The vendor stopped fixes for PAN-OS 9.1 on 2024-06-30.", "A1", "A2"),
            st("Nobody has checked yet how these flaws can be reached.", "F1"),
        ],
        "risks": [
            {
                "title": st("A known exploited login flaw", "F1"),
                "finding_ids": ["F1"],
                "plain_english": st("CVE-2026-0257 lets an attacker skip the login.", "F1", "D1"),
                "why_ranked_here": st("It is on CISA KEV, with a 96% EPSS chance.", "F1"),
            }
        ],
        "actions": [
            {
                "kind": "verify",
                "step": st("Check who can reach the admin page.", "F1"),
                "finding_ids": ["F1"],
            },  # fmt: skip
            {
                "kind": "replace",
                "step": st(
                    "Plan the move to PAN-OS 10.2; download access is Must check.", "A3", "A4"
                ),
                "finding_ids": [],
            },  # fmt: skip
        ],
        "unknowns": [st("Whether the admin page is reachable has not been checked.", "F1")],
    }


def check(data: dict) -> list[str]:
    ans, reasons = v.validate(json.dumps(data), EV)
    assert (ans is None) == bool(reasons)
    return reasons


def with_text(path: str, text: str, *cites: str) -> dict:
    data = copy.deepcopy(good())
    node = data
    keys = path.split(".")
    for k in keys[:-1]:
        node = node[int(k)] if k.isdigit() else node[k]
    last = keys[-1]
    node[int(last) if last.isdigit() else last] = st(text, *cites)
    return data


def test_good_answer_passes():
    assert check(good()) == []


# --- citations -----------------------------------------------------------------------------------


def test_statement_without_citation_is_rejected():
    reasons = check(with_text("headline", "FW1 runs old firewall software."))
    assert reasons == ["headline: no citation"]


def test_citation_of_unknown_id_is_rejected():
    reasons = check(with_text("headline", "FW1 runs old firewall software.", "A1", "F9"))
    assert reasons == ["headline: cites unknown ID F9"]


@pytest.mark.parametrize(
    ("text", "cites", "ok"),
    [
        ("CVE-2023-38802 affects routing.", ("F2",), True),
        ("CVE-2023-38802 affects routing.", ("F1",), False),  # real, but not cited
        ("CVE-2099-0001 affects routing.", ("F1", "F2"), False),  # invented
        ("PAN-SA-2024-0001 affects routing.", ("F1",), False),  # invented PAN-SA ID
        ("cve-2026-0257 is serious.", ("F1",), True),  # case does not matter
    ],
)
def test_cve_ids_must_be_in_cited_evidence(text, cites, ok):
    reasons = check(with_text("situation.1", text, *cites))
    assert (reasons == []) is ok, reasons


def test_cve_prefix_of_a_cited_cve_is_rejected():
    reasons = check(with_text("situation.1", "CVE-2026-025 is serious.", "F1"))
    assert reasons  # not a valid ID form, and "CVE-2026-025" is not a cited token


# --- other tokens with a digit -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "cites", "ok"),
    [
        ("It runs PAN-OS 9.1.", ("A1",), True),
        ("It runs PAN-OS 9.2.", ("A1",), False),  # invented version
        ("It runs PAN-OS 9.1.", ("D1",), False),  # real version, not cited
        ("Fixes ended on 2024-06-30.", ("A2",), True),
        ("Fixes ended on 2024-07-01.", ("A2",), False),  # invented date
        ("Fixes ended in 2024.", ("A2",), True),  # the year of a cited date
        ("Fixes ended in 2023.", ("A2",), False),
        ("The EPSS chance is 96%.", ("F1",), True),  # 0.96119 rounded
        ("The EPSS chance is 96.1%.", ("F1",), True),
        ("The EPSS chance is 97%.", ("F1",), False),  # invented percentage
        ("Its percentile is 99.9%.", ("F1",), True),  # 0.99877 rounded
        ("Its EPSS is 0.96.", ("F1",), True),
        ("Its CVSS is 9.1.", ("F1",), True),
        ("Its CVSS is 9.8.", ("F1",), False),
        ("It scored 100 of 100.", ("F1",), True),
        ("Only port 443 matters.", ("F1",), False),  # invented port
        ("The PA-220 can run PAN-OS 10.2.", ("A3",), True),
        ("The PA-220 can run PAN-OS 10.2.", ("A1",), False),
        ("There are 3 urgent flaws.", ("F1",), True),  # a count from 1 to 12
        ("There are 12 flaws shown.", ("C1",), True),
        ("There are 13 urgent flaws.", ("F1",), False),  # not a small count, not cited
        ("There are 34 findings.", ("C1",), True),
        ("There are 34 findings.", ("A1",), False),
        ("FW1's software is old.", ("A1",), True),  # own name with a digit
        ("See F1 for details.", ("F1",), True),  # an evidence ID
        ("Version v9.1 is old.", ("A1",), False),  # not the cited token
    ],
)
def test_tokens_with_digits(text, cites, ok):
    reasons = check(with_text("situation.1", text, *cites))
    assert (reasons == []) is ok, reasons


# --- names, finding IDs, KEV ---------------------------------------------------------------------


@pytest.mark.parametrize("name", ["SW1", "sw1", "Proxmox", "iDRAC", "mon1"])
def test_other_device_names_are_rejected(name):
    reasons = check(with_text("situation.1", f"This also matters for {name}.", "A1"))
    assert any("names another device" in r for r in reasons)


def test_own_device_name_passes():
    assert check(with_text("situation.1", "This matters for FW1.", "A1")) == []


def test_unknown_finding_id_is_rejected():
    data = good()
    data["risks"][0]["finding_ids"] = ["F1", "F7"]
    data["actions"][0]["finding_ids"] = ["D1"]
    reasons = check(data)
    assert "risks[0].finding_ids: unknown ID F7" in reasons
    assert "actions[0].finding_ids: unknown ID D1" in reasons


def test_kev_finding_must_be_in_a_risk():
    data = good()
    data["risks"][0]["finding_ids"] = ["F2"]
    data["risks"][0]["plain_english"] = st("CVE-2023-38802 is a routing flaw.", "F2")
    assert "KEV finding F1 is not in any risk" in check(data)


def test_risk_needs_findings():
    data = good()
    data["risks"].append(copy.deepcopy(data["risks"][0]))
    data["risks"][1]["finding_ids"] = []
    assert "risks[1].finding_ids: empty" in check(data)


# --- forbidden content ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "See https://security.example for details.",
        "See www.example.org for details.",
        "See paloaltonetworks.com for details.",
        "Run `show system info` first.",
        "Run ```show system info``` first.",
        "This device is not affected.",
        "This device is NOT Affected.",
        "This device is not\u00a0vulnerable.",  # no-break space
        "There is no risk here.",
        "The firewall is fully secure.",
        "The firewall is compliant.",
        "The firewall is Certified.",
        "The firewall is non-compliant.",
    ],
)
def test_forbidden_content_is_rejected(text):
    assert check(with_text("situation.1", text, "A1"))


@pytest.mark.parametrize(
    "text",
    ["No compliance claim is made here.", "The risk is real.", "Nothing is certain yet."],
)
def test_close_but_allowed_words_pass(text):
    assert check(with_text("situation.1", text, "A1")) == []


# --- lengths and empty text ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "count", "ok"),
    [("situation", 1, False), ("situation", 4, True), ("situation", 5, False),
     ("risks", 0, False), ("risks", 6, True), ("risks", 7, False),
     ("actions", 0, False), ("actions", 6, True), ("actions", 7, False),
     ("unknowns", 0, True), ("unknowns", 5, True), ("unknowns", 6, False)],
)  # fmt: skip
def test_list_lengths(field, count, ok):
    data = good()
    item = data[field][0] if data[field] else None
    data[field] = [copy.deepcopy(item) for _ in range(count)]
    reasons = [r for r in check(data) if r.startswith(field + ":")]
    assert (reasons == []) is ok, reasons
    if field == "risks" and count == 0:
        assert "KEV finding F1 is not in any risk" in check(data)


@pytest.mark.parametrize("text", ["", "   ", "\u200b\u200b", "\u00a0"])
def test_empty_text_is_rejected(text):
    reasons = check(with_text("headline", text, "A1"))
    assert reasons == ["headline: empty text"]


# --- look-alikes ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expect"),
    [
        ("CVE\u20112099\u20110001 is bad.", '"CVE-2099-0001" is not in the cited evidence'),
        ("It runs PAN-OS \uff19.\uff12.", '"9.2" is not in the cited evidence'),  # fullwidth
        ("It is n\u200bot affected.", 'forbidden phrase "not affected"'),  # zero-width
        ("It is \u0441ompliant.", "character outside plain text (U+0441)"),  # Cyrillic es
        ("Also \u0405W1 matters.", "character outside plain text (U+0405)"),  # Cyrillic dze
        ("Also S\u200dW1 matters.", 'names another device "SW1"'),  # zero-width joiner
        ("It runs PAN-OS 9\u20221.", "character outside plain text (U+2022)"),
    ],
)
def test_look_alikes_are_caught(text, expect):
    reasons = check(with_text("situation.1", text, "A1", "F1"))
    assert any(expect in r for r in reasons), reasons


def test_curly_quotes_and_dashes_are_fine():
    text = "FW1\u2019s software is old \u2014 fixes ended in 2024."
    assert check(with_text("situation.1", text, "A1", "A2")) == []


# --- schema --------------------------------------------------------------------------------------


def test_extra_field_and_bad_kind_are_rejected():
    data = good()
    data["score"] = 99
    data["actions"][0]["kind"] = "reboot"
    reasons = check(data)
    assert "schema: score: extra_forbidden" in reasons
    assert any(r.startswith("schema: actions.0.kind:") for r in reasons)


def test_not_json_is_rejected():
    assert v.validate("{not json", EV) == (None, ["schema: reply is not valid JSON"])


def test_schema_has_no_unsupported_constraints():
    text = json.dumps(v.SCHEMA)
    for word in ("minItems", "maxItems", "minLength", "maxLength", "minimum", "maximum"):
        assert word not in text
    assert v.SCHEMA["additionalProperties"] is False
    props = set(v.SCHEMA["properties"]) | set(v.SCHEMA["$defs"]["statement"]["properties"])
    for sub in ("risks", "actions"):
        props |= set(v.SCHEMA["properties"][sub]["items"]["properties"])
    assert not props & {"band", "score", "rank", "applicability"}


def test_reasons_list_every_problem():
    data = good()
    data["headline"] = st("SW1 runs PAN-OS 9.2 and is fully secure, see `x`.", "A9")
    reasons = check(data)
    assert len(reasons) >= 5
