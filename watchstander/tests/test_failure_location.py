"""SEN-07 final-check diagnostics (fix/SEN-07-failure-location). Synthetic data only.

Part 1: RedactionFailed reports WHERE each hit is (document, tag path, part, length,
character classes) and never the value or any piece of it.

Part 2: candidate paths by which kept content reaches verify() without passing through the
value rules, and how the blob regex treats ordinary long strings. These tests pin the
current behaviour. One candidate is fixed in 0.2.2 (fix/SEN-07-manifest-path-blob): tag-path
keys in the manifest get the blob check per '/' segment (part 3).

Part 3 (0.2.2): manifest tag-path keys, synthetic only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from xml.etree import ElementTree as ET

import httpx
import pytest
from defusedxml import ElementTree as SafeET

from sensor import config, fw1_snapshot
from sensor.redaction import Pseudonymizer, RedactionFailed, Redactor, Ruleset
from sensor.redaction.engine import BLOB_RE
from sensor.redaction.locate import char_classes
from sensor.redaction.panos_rules import CONFIG_LOG, RUNNING_CONFIG
from tests.conftest import FIXED_NOW, SNAPSHOT_CANARIES, fixture_bytes

KEY = bytes(range(32))
# A planted base64-looking value, marked WSFAKE (46 characters).
BLOB = "WSFAKEQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk"
RULES = Ruleset(
    name="t",
    root="doc",
    keep_subtrees=("doc/kept",),
    keep_ancestor_attrs=frozenset({("doc", "version")}),
)
# 40 lowercase letters and slashes: the shortest unrecognised path the blob regex matches.
PROFILES_PATH = "config/devices/entry/vsys/entry/profiles"


def redact(xml: str, rules: Ruleset = RULES) -> tuple[Redactor, str]:
    r = Redactor(Pseudonymizer(KEY))
    return r, ET.tostring(r.redact(SafeET.fromstring(xml), rules), encoding="unicode")


def failure(xml: str, rules: Ruleset = RULES) -> RedactionFailed:
    r, out = redact(xml, rules)
    with pytest.raises(RedactionFailed) as exc:
        r.verify(out, "doc", "xml")
    return exc.value


def passes(xml: str, rules: Ruleset = RULES) -> str:
    r, out = redact(xml, rules)
    r.verify(out, "doc", "xml")
    return out


def assert_no_value(text: str, value: str, n: int = 6) -> None:
    """No n-character piece of the value (so no prefix, suffix or middle) is in text."""
    pieces = {value[i : i + n] for i in range(len(value) - n + 1)}
    assert not [p for p in pieces if p in text]


def where(exc: RedactionFailed) -> list[tuple[str, str, str]]:
    return [(h.detector, h.path, h.part) for h in exc.hits]


# --- part 1: the report ---------------------------------------------------------------------


def test_char_classes():
    assert char_classes(PROFILES_PATH) == "lower,'/'"
    assert char_classes("Ab9+/=_- x") == "lower,upper,digits,space,'+','-','/','=','_'"
    assert char_classes("é") == "non-ascii"
    assert char_classes("") == "none"


def test_hit_reports_location_length_and_classes_never_the_value():
    exc = failure(f"<doc><kept><a><b>x</b>{BLOB}</a></kept></doc>")
    assert exc.detector == "blob"
    (hit,) = exc.hits
    assert (hit.document, hit.path, hit.part) == ("doc", "doc/kept/a/b", "tail")
    assert hit.length == len(BLOB) and hit.classes == "lower,upper,digits"
    for text in (hit.describe(), str(exc), repr(exc), repr(hit)):
        assert_no_value(text, BLOB)


def test_every_hit_is_reported_in_detector_order():
    r = Redactor(Pseudonymizer(KEY))
    text = f'<doc><a x="00:00:5e:00:53:01">{BLOB}</a><b>198.51.100.7</b></doc>'
    with pytest.raises(RedactionFailed) as exc:
        r.verify(text, "doc")
    assert exc.value.detector == "mac"
    assert where(exc.value) == [
        ("mac", "doc/a", "attr:x"),
        ("blob", "doc/a", "text"),
        ("ip", "doc/b", "text"),
    ]


def test_known_value_hit_is_located():
    r, out = redact(
        "<doc><kept><password>Hunter2wsfake</password><n>Hunter2wsfake</n></kept></doc>"
    )
    with pytest.raises(RedactionFailed) as exc:
        r.verify(out, "doc")
    assert where(exc.value) == [("known-value", "doc/kept/n", "text")]
    (hit,) = exc.value.hits
    assert hit.length is None and "length=" not in hit.describe()
    assert hit.describe() == (
        "detector=known-value document=doc path=doc/kept/n part=text classes=lower,upper,digits"
    )
    assert_no_value(hit.describe(), "Hunter2wsfake")


@pytest.mark.parametrize(
    ("value", "detector", "length"),
    [
        (BLOB, "blob", len(BLOB)),
        ("-----BEGIN PRIVATE KEY-----", "pem", 27),
        ("-AQ==WSFAKEenc", "encrypted", 14),
        ("$6$salt$WSFAKEhash", "hash", 18),
        ("00:00:5e:00:53:01", "mac", 17),
        ("0b7e2a59-1c3d-4e0c-9d2b-3f1c6a7e8d90", "uuid", 36),
        ("015351000099", "serial", 12),
        ("198.51.100.7", "ip", 12),
    ],
)
def test_pattern_detector_hits_keep_their_length(value, detector, length):
    with pytest.raises(RedactionFailed) as exc:
        # The trailing space ends the match: `encrypted` and `hash` use \S+ (see below).
        Redactor(Pseudonymizer(KEY)).verify(f"<doc><a>{value} </a></doc>", "doc")
    hit = exc.value.hits[0]
    assert hit.detector == detector and hit.length == length
    assert (hit.path, hit.part) == ("doc/a", "text")
    assert f" length={length} " in hit.describe()


def test_greedy_detectors_run_into_markup():
    """Current behaviour: `encrypted` and `hash` match up to the next whitespace, so a value
    followed by an end tag is reported as `markup` with the end tags in its length and
    classes. Read such a line as "starts in this element"."""
    with pytest.raises(RedactionFailed) as exc:
        Redactor(Pseudonymizer(KEY)).verify("<doc><a>-AQ==WSFAKEenc</a></doc>", "doc")
    hit = exc.value.hits[0]
    assert (hit.detector, hit.path, hit.part, hit.length) == ("encrypted", "", "markup", 24)
    assert "'<'" in hit.classes and "'>'" in hit.classes


def test_json_location_never_names_the_matching_key():
    text = json.dumps({"redactions": {"running-config": {PROFILES_PATH: 1}}})
    with pytest.raises(RedactionFailed) as exc:
        Redactor(Pseudonymizer(KEY)).verify(text, "manifest", "json")
    (hit,) = exc.value.hits
    assert (hit.path, hit.part, hit.length) == ("redactions/running-config", "key", 40)
    assert hit.classes == "lower,'/'" and "profiles" not in hit.describe()


def test_match_inside_a_tag_name_reports_the_parent_path_only():
    tag = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnop"
    exc = failure(f"<doc><kept><{tag}>x</{tag}></kept></doc>")
    assert {(h.path, h.part) for h in exc.hits} == {("doc/kept", "tag-name")}
    assert all(tag[:6] not in h.describe() for h in exc.hits)


def test_a_tag_name_that_is_a_hit_is_hidden_in_other_hits_paths():
    tag = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnop"
    exc = failure(f"<doc><kept><{tag}><a>x</a>{BLOB}</{tag}></kept></doc>")
    assert ("blob", "doc/kept/<hit>/a", "tail") in where(exc)
    assert all(tag[:6] not in h.describe() for h in exc.hits)


def test_locator_survives_unexpected_input():
    with pytest.raises(RedactionFailed) as exc:
        Redactor(Pseudonymizer(KEY)).verify(f"<<{BLOB}", "doc")
    assert exc.value.hits[0].part in ("text", "unknown")


# --- part 2: candidate paths that bypass the value rules (current behaviour) ---------------


def test_manifest_unrecognised_path_passes():
    """Unrecognised tag paths go into manifest.json and are never value-checked. A real
    vsys with security profiles gives `config/devices/entry/vsys/entry/profiles`: 40
    letters and slashes, which BLOB_RE matches as a whole. Until 0.2.1 this failed the
    final check (mon1, 2026-12-08); from 0.2.2 each '/' segment is checked instead."""
    r, _ = redact(
        '<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
        "<profiles><virus><entry name='x'/></virus></profiles>"
        "<address><entry name='y'/></address>"
        "</entry></vsys></entry></devices></config>",
        RUNNING_CONFIG,
    )
    unrec = dict(r.reports["running-config"].unrecognised)
    assert set(unrec) == {PROFILES_PATH, "config/devices/entry/vsys/entry/address"}
    text = json.dumps({"unrecognised": {"running-config": unrec}})
    assert BLOB_RE.search(text)
    r.verify(text, "manifest", "json")


@pytest.mark.parametrize(
    "path",
    [
        "config/devices/entry/vsys/entry/rulebase/decryption",  # 51
        "config/devices/entry/vsys/entry/application",  # 43
        "config/devices/entry/vsys/entry/rulebase#text",  # 40 before '#'
    ],
)
def test_candidate_other_unrecognised_paths_match_blob(path):
    assert BLOB_RE.search(json.dumps({path: 1}))


@pytest.mark.parametrize(
    "path",
    [
        "config/devices/entry/vsys/entry/address",  # 39
        "config/devices/entry/vsys/entry/application-group",  # '-' stops the match
        "config/devices/entry/network/virtual-router",
        "config/shared/log-settings/syslog",
    ],
)
def test_unrecognised_paths_that_do_not_match_blob(path):
    assert not BLOB_RE.search(json.dumps({path: 1}))


def test_candidate_tail_text_in_kept_subtree():
    """_kept() value-checks el.text and attributes, never el.tail."""
    exc = failure(f"<doc><kept><a>ok</a>{BLOB}</kept></doc>")
    assert where(exc) == [("blob", "doc/kept/a", "tail")]


def test_candidate_tag_name():
    tag = "x" * 40
    exc = failure(f"<doc><kept><{tag}>ok</{tag}></kept></doc>")
    assert {(h.path, h.part) for h in exc.hits} == {("doc/kept", "tag-name")}


def test_candidate_tag_name_of_unrecognised_element():
    """The element is replaced but its tag name stays in the output."""
    tag = "y" * 40
    exc = failure(f"<doc><{tag}>v</{tag}></doc>")
    assert {(h.path, h.part) for h in exc.hits} == {("doc", "tag-name")}


def test_candidate_attribute_name():
    exc = failure(f'<doc><kept><a {"z" * 40}="1">ok</a></kept></doc>')
    assert where(exc) == [("blob", "doc/kept/a", "attr-name")]


def test_candidate_free_text_tag_with_attributes_only():
    """A free-text tag with no text and no children is left as it is, attributes too."""
    exc = failure(f'<doc><kept><description x="{BLOB}" /></kept></doc>')
    assert where(exc) == [("blob", "doc/kept/description", "attr:x")]


def test_not_a_candidate_substring_in_kept_text_and_attributes():
    """Value rules substitute substrings, so a blob inside a longer value is replaced."""
    out = passes(f'<doc><kept><a n="pre {BLOB} post">before {BLOB}.after</a></kept></doc>')
    assert out.count("[REDACTED:blob]") == 2


def test_not_a_candidate_keep_ancestor_attrs():
    out = passes(f'<doc version="{BLOB}"><kept /></doc>')
    assert 'version="[REDACTED:blob]"' in out


def test_not_a_candidate_escaping_does_not_create_matches():
    passes(f'<doc><kept><a n="{BLOB[:30]}&amp;{BLOB[30:]}">{BLOB[:30]}&lt;x</a></kept></doc>')


# --- blob regex against ordinary long strings ----------------------------------------------


@pytest.mark.parametrize(
    ("value", "matches"),
    [
        # Config-log `path` in the space-separated form: no match.
        (" vsys  vsys1 rulebase security rules allow-lab-servers-to-internet-web-and-dns", False),
        # XPath with predicates: brackets, quotes and '@' break every run below 40.
        ("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']", False),
        # XPath with hyphenated steps: no match.
        ("/config/mgt-config/users/entry/permissions/role-based/superuser", False),
        # XPath with 40+ letters and slashes and no hyphen: MATCHES.
        ("/config/shared/log/settings/system/match/list/entry/actions", True),
        # Long hyphenated object names: '-' is excluded on both sides, so never a match.
        ("allow-lab-servers-to-internet-web-and-dns-outbound-rule-0001", False),
        # Long object name with no separator: MATCHES.
        ("AllowOutboundWebTrafficFromLabNetworkToInternet", True),
        # Version strings.
        ("9.1.15-h1", False),
        ("8420-7012", False),
        ("PAN-OS 9.1.15-h1 app 8420-7012 threat 8420-7012 av 4321-4815 wildfire 0", False),
    ],
)
def test_blob_regex_on_ordinary_strings(value, matches):
    assert bool(BLOB_RE.search(value)) is matches


def test_matching_xpath_in_config_log_path_is_over_redacted_not_failed():
    """A kept `path` goes through the value rules, so a matching run is replaced (a silent
    over-redaction) and the final check passes."""
    xpath = "/config/shared/log/settings/system/match/list/entry/actions"
    r, out = redact(f"<logs><entry><path>{xpath}</path></entry></logs>", CONFIG_LOG)
    r.verify(out, "config-log")
    assert "<path>[REDACTED:blob]</path>" in out


def test_long_rule_name_is_over_redacted_not_failed():
    r, out = redact(
        '<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
        '<rulebase><security><rules><entry name="AllowOutboundWebTrafficFromLabNetworkToInternet">'
        "<action>allow</action></entry></rules></security></rulebase>"
        "</entry></vsys></entry></devices></config>",
        RUNNING_CONFIG,
    )
    r.verify(out, "running-config")
    assert '<entry name="[REDACTED:blob]">' in out


# --- end to end: log lines and canaries ------------------------------------------------------


@pytest.fixture(autouse=True)
def _restore_umask():
    old = os.umask(0o022)
    os.umask(old)
    yield
    os.umask(old)


@pytest.fixture
def snap_lab(fake_lab):
    fake_lab.system_info_fixture = "panos/system_info.xml"
    return fake_lab


def serve_config(snap_lab, old: str, new: str) -> None:
    body = fixture_bytes("panos/running_config.xml").decode()
    assert old in body
    patched = body.replace(old, new, 1).encode()
    snap_lab.overrides[("10.20.10.3", "/api/?config")] = lambda r: httpx.Response(
        200, content=patched
    )


def run(lab, snap_lab) -> int:
    return fw1_snapshot.main(
        ["--config", str(lab)],
        http_transport=snap_lab.transport,
        sleep=lambda s: None,
        now=lambda: FIXED_NOW,
    )


def test_e2e_manifest_blob_segment_fails_with_location(lab, snap_lab, capsys, caplog):
    """A tag path with one base64-like segment still stops the run, located in the manifest
    (and at the tag name in the running config, which is checked whole as before)."""
    serve_config(snap_lab, "<rulebase>", f"<{BLOB40} /><rulebase>")
    assert run(lab, snap_lab) == 3
    out_dir = Path(config.load(lab)["snapshot"]["output_dir"])
    assert list(out_dir.iterdir()) == []
    err = capsys.readouterr().err + caplog.text
    assert "redaction-failed (detector=blob); nothing written" in err
    assert (
        "detector=blob document=manifest path=unrecognised/running-config "
        "part=key length=40 classes=lower,upper,digits" in err
    )
    assert_no_value(err, BLOB40)


def test_e2e_hit_lines_carry_no_value_canary(lab, snap_lab, capsys, caplog):
    caplog.set_level("DEBUG")
    serve_config(snap_lab, "<action>allow</action>", f"<action>allow</action>{BLOB}")
    assert run(lab, snap_lab) == 3
    captured = capsys.readouterr()
    logs = "\n".join([captured.out, captured.err, caplog.text])
    assert "document=running-config" in logs and "part=tail" in logs
    assert_no_value(logs, BLOB)
    assert not [c for c in SNAPSHOT_CANARIES if c.lower() in logs.lower()]


def test_e2e_known_value_line_has_no_length(lab, snap_lab, capsys, caplog):
    """A secret reused as a rule name: the hit line locates it but gives no length."""
    caplog.set_level("DEBUG")
    secret = "WsFakeReuse9"
    serve_config(
        snap_lab,
        '<entry name="allow-lab-out"',
        f'<entry name="{secret}"><password>{secret}</password></entry><entry name="allow-lab-out"',
    )
    assert run(lab, snap_lab) == 3
    captured = capsys.readouterr()
    logs = "\n".join([captured.out, captured.err, caplog.text])
    lines = [
        line for line in logs.splitlines() if "detector=known-value" in line and ": hit " in line
    ]
    assert lines and all("length=" not in line for line in lines)
    assert any("part=attr:name" in line and "document=running-config" in line for line in lines)
    assert_no_value(logs, secret)
    assert "wsfake" not in logs.lower()


def test_e2e_hit_lines_are_capped(lab, snap_lab, capsys, caplog):
    serve_config(
        snap_lab,
        "<action>allow</action>",
        "<action>allow</action>" + "\n".join(f"{BLOB[:-2]}{i:02d}" for i in range(25)),
    )
    assert run(lab, snap_lab) == 3
    err = caplog.text
    lines = [line for line in err.splitlines() if ": hit " in line]
    assert len(lines) == 20 and "hit 20/25:" in lines[-1]
    assert "5 more hit(s) not shown" in err
    assert_no_value(err, BLOB)


# --- part 3 (0.2.2): manifest tag-path keys get the blob check per '/' segment ---------------

# 40 base64 characters, a valid XML tag name, marked WSFAKE.
BLOB40 = BLOB[:40]


def manifest(keys: dict[str, int], section: str = "unrecognised") -> str:
    return json.dumps({section: {"running-config": keys}})


def manifest_hits(text: str) -> list[tuple[str, str, str, str, int | None]]:
    with pytest.raises(RedactionFailed) as exc:
        Redactor(Pseudonymizer(KEY)).verify(text, "manifest", "json")
    return [(h.detector, h.document, h.path, h.part, h.length) for h in exc.value.hits]


@pytest.mark.parametrize(
    "path",
    [
        PROFILES_PATH,  # 40, mon1 hit length
        "config/devices/entry/vsys/entry/application",  # 43, mon1 hit length
        "config/devices/entry/vsys/entry/rulebase/pbf",  # 45
        "config/devices/entry/vsys/entry/rulebase/decryption",  # 51
        "config/devices/entry/vsys/entry/rulebase#text",
        "config/devices/entry/vsys/entry/rulebase/decryption@name",
        "config/devices/entry/vsys/entry/profiles/virus/entry/decoder/entry/action",
    ],
)
def test_real_shaped_tag_path_keys_pass(path):
    assert len(path.split("#")[0].split("@")[0]) >= 40
    assert BLOB_RE.search(manifest({path: 1}))  # the whole string still looks like a blob
    Redactor(Pseudonymizer(KEY)).verify(manifest({path: 1}), "manifest", "json")


@pytest.mark.parametrize(
    "path",
    [
        f"config/devices/entry/vsys/entry/{BLOB40}",
        f"{BLOB40}/devices/entry",
        f"config/{BLOB40}/entry#text",
        f"config/devices/{BLOB40}@name",
        f"config/devices/entry/{BLOB}",  # 46
    ],
)
def test_tag_path_key_with_one_blob_segment_fails(path):
    (hit,) = manifest_hits(manifest({PROFILES_PATH: 1, path: 2}))
    assert hit[:4] == ("blob", "manifest", "unrecognised/running-config", "key")
    assert hit[4] == (46 if BLOB in path else 40)


def test_blob_key_without_slash_fails():
    assert manifest_hits(manifest({BLOB40: 1})) == [
        ("blob", "manifest", "unrecognised/running-config", "key", 40)
    ]


@pytest.mark.parametrize(
    "key",
    [
        "config/devices/entry/vsys/entry/prof+iles",  # '+' is not a tag character
        "config/devices/entry/vsys/entry/profiles/",  # empty segment
        "/config/devices/entry/vsys/entry/profiles",
        "config//devices/entry/vsys/entry/profiles",
        "config/devices/entry/vsys/entry/profiles=",
        "config/devices/entry/vsys/entry/profiles#tail",  # only '#text' is a tag-path suffix
    ],
)
def test_key_that_is_not_a_tag_path_gets_whole_string_check(key):
    assert manifest_hits(manifest({key: 1}))[0][:4] == (
        "blob",
        "manifest",
        "unrecognised/running-config",
        "key",
    )


@pytest.mark.parametrize("section", ["redactions", "files", "running-config"])
def test_tag_path_keys_elsewhere_in_the_manifest_get_whole_string_check(section):
    assert manifest_hits(manifest({PROFILES_PATH: 1}, section))[0][0] == "blob"


def test_tag_path_as_a_manifest_value_gets_whole_string_check():
    text = json.dumps({"unrecognised": {"running-config": {"x": PROFILES_PATH}}})
    assert manifest_hits(text) == [
        ("blob", "manifest", "unrecognised/running-config/x", "value", 40)
    ]


def test_tag_path_key_in_xml_documents_gets_whole_string_check():
    """The per-segment rule is for the JSON manifest only."""
    text = f'<doc><a k="{PROFILES_PATH}">{PROFILES_PATH}</a></doc>'
    with pytest.raises(RedactionFailed) as exc:
        Redactor(Pseudonymizer(KEY)).verify(text, "doc", "xml")
    assert [h.detector for h in exc.value.hits] == ["blob", "blob"]


def test_other_detectors_still_see_tag_path_keys():
    # A valid tag path: only the blob detector changes, the MAC detector still runs.
    key = "config/devices/entry/vsys/entry/profiles/aa:bb:cc:dd:ee:ff"
    assert manifest_hits(manifest({key: 1})) == [
        ("mac", "manifest", "unrecognised/running-config", "key", 17)
    ]
    # Not a tag path (a tag name cannot start with a digit): serial and whole-string blob.
    key = "config/devices/entry/vsys/entry/profiles/015351000099"
    assert [h[0] for h in manifest_hits(manifest({key: 1}))] == ["serial", "blob"]


def test_key_scan_failure_falls_back_to_whole_string(monkeypatch):
    from sensor.redaction import engine

    def boom(text):
        raise ValueError

    monkeypatch.setattr(engine, "json_keys", boom)
    assert manifest_hits(manifest({PROFILES_PATH: 1}))[0][0] == "blob"
