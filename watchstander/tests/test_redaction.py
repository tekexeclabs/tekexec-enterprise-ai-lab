"""SEN-07 redaction engine unit tests (synthetic inline XML only)."""

from __future__ import annotations

import ipaddress
from xml.etree import ElementTree as ET

import pytest
from defusedxml import ElementTree as SafeET

from sensor.common import CollectorError
from sensor.redaction import Pseudonymizer, RedactionFailed, Redactor, Ruleset
from sensor.redaction.panos_rules import CONFIG_LOG, RUNNING_CONFIG

KEY = bytes(range(32))
RULES = Ruleset(
    name="t",
    root="doc",
    keep_subtrees=("doc/kept",),
    keep_ancestor_attrs=frozenset({("doc", "version")}),
    user_attrs=frozenset({("doc/kept/users/entry", "name")}),
    user_text=frozenset({"doc/kept/user"}),
    user_path_text=frozenset({"doc/kept/path"}),
    redact_text=frozenset({"doc/kept/cmd"}),
)


def redactor(**kw) -> Redactor:
    return Redactor(Pseudonymizer(KEY), **kw)


def run(xml: str, r: Redactor | None = None, rules: Ruleset = RULES) -> str:
    r = r or redactor()
    out = ET.tostring(r.redact(SafeET.fromstring(xml), rules), encoding="unicode")
    r.verify(out)
    return out


# --- layer 1: path rules ------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag",
    [
        "phash",
        "password",
        "key",
        "secret",
        "pre-shared-key",
        "authentication-key",
        "community",
        "authpwd",
        "privpwd",
        "private-key",
        "public-key",
        "serial",
        "mac-address",
    ],
)
def test_secret_tags_replaced_in_kept_subtree(tag):
    out = run(f"<doc><kept><{tag}>wsfake-value</{tag}></kept></doc>")
    assert f"<{tag}>[REDACTED:{tag}]</{tag}>" in out
    assert "wsfake" not in out


def test_secret_tag_with_children_is_replaced_whole():
    out = run("<doc><kept><pre-shared-key><key>wsfake-psk</key></pre-shared-key></kept></doc>")
    assert (
        out == "<doc><kept><pre-shared-key>[REDACTED:pre-shared-key]</pre-shared-key></kept></doc>"
    )


@pytest.mark.parametrize(
    ("tag", "value"), [("foo-secret", "WsFake1"), ("new-api-key", "short"), ("X-PSK", "wsf")]
)
def test_secret_name_rule_catches_unknown_tags_with_short_plain_values(tag, value):
    """R3 review: a new secret-named element in a kept subtree whose value matches no value
    pattern must still be redacted (layer 1 name rule, before the value rules)."""
    r = redactor()
    out = run(f"<doc><kept><entry><{tag}>{value}</{tag}></entry></kept></doc>", r)
    assert f"<{tag}>[REDACTED:secret-name]</{tag}>" in out and value not in out
    assert r.reports["t"].counts["secret-name"] == 1


def test_secret_name_rule_replaces_children_and_attributes():
    r = redactor()
    xml = (
        '<doc version="1" api-key="wsfakeA"><kept><entry name="e" Private-Token="wsfakeB">'
        '<ike-passwd mode="x"><v>wsfakeC</v></ike-passwd><ok>kept</ok></entry></kept></doc>'
    )
    out = run(xml, r)
    assert "wsfake" not in out and "<ok>kept</ok>" in out
    assert 'api-key="[REDACTED:secret-name]"' in out
    assert 'Private-Token="[REDACTED:secret-name]"' in out
    assert "<ike-passwd>[REDACTED:secret-name]</ike-passwd>" in out


def test_secret_name_rule_applies_outside_kept_subtrees():
    r = redactor()
    out = run("<doc><shared-secret>wsfake</shared-secret></doc>", r)
    assert out == "<doc><shared-secret>[REDACTED:secret-name]</shared-secret></doc>"
    assert not r.reports["t"].unrecognised


def test_known_secret_tags_keep_their_own_label():
    out = run("<doc><kept><password>wsfake-pw</password></kept></doc>")
    assert "<password>[REDACTED:password]</password>" in out


def test_secret_name_value_reused_elsewhere_fails_final_check():
    r = redactor()
    xml = "<doc><kept><foo-secret>Reused9wsf</foo-secret><name>Reused9wsf</name></kept></doc>"
    out = ET.tostring(r.redact(SafeET.fromstring(xml), RULES), encoding="unicode")
    with pytest.raises(RedactionFailed) as exc:
        r.verify(out)
    assert exc.value.detector == "known-value"


@pytest.mark.parametrize("tag", ["description", "comment", "cmd"])
def test_free_text_replaced(tag):
    out = run(f"<doc><kept><{tag}>call wsfake at home</{tag}></kept></doc>")
    assert "[REDACTED:free-text]" in out and "wsfake" not in out


def test_unknown_subtree_is_replaced_and_recorded_by_path_only():
    r = redactor()
    out = run('<doc version="1"><other a="wsfake"><deep>wsfake</deep></other></doc>', r)
    assert out == '<doc version="1"><other>[REDACTED:unrecognised]</other></doc>'
    assert dict(r.reports["t"].unrecognised) == {"doc/other": 1}


def test_ancestor_attributes_are_unrecognised_unless_allowed():
    r = redactor()
    out = run('<doc version="9.1" name="wsfake"><kept/></doc>', r)
    assert 'version="9.1"' in out and 'name="[REDACTED:unrecognised]"' in out
    assert r.reports["t"].unrecognised["doc@name"] == 1


def test_wrong_root_is_a_parse_error():
    with pytest.raises(CollectorError) as exc:
        redactor().redact(SafeET.fromstring("<nope/>"), RULES)
    assert exc.value.kind == "parse"


# --- pseudonyms ---------------------------------------------------------------------------


def test_usernames_pseudonymised_consistently_across_documents():
    r = redactor()
    p = Pseudonymizer(KEY).user("alice-wsfake")
    out1 = run('<doc><kept><users><entry name="alice-wsfake"/></users></kept></doc>', r)
    out2 = run(
        "<doc><kept><user>alice-wsfake</user><path>edit alice-wsfake x</path></kept></doc>", r
    )
    assert f'name="{p}"' in out1 and f"<user>{p}</user>" in out2 and f"edit {p} x" in out2


def test_username_after_users_in_path_is_pseudonymised():
    out = run("<doc><kept><path> mgt-config  users  carol-wsfake</path></kept></doc>")
    assert "carol" not in out and "users  user-" in out


def test_user_keywords_are_kept():
    out = run("<doc><kept><user>any</user></kept></doc>")
    assert "<user>any</user>" in out


def test_pseudonym_is_deterministic_and_keyed():
    a, b = Pseudonymizer(KEY), Pseudonymizer(bytes(32))
    assert a.user("alice") == Pseudonymizer(KEY).user("alice")
    assert a.user("alice") != b.user("alice") and a.user("alice") != a.user("bob")
    assert a.user("alice").startswith("user-") and len(a.user("alice")) == 17
    assert "key" in repr(a) and KEY.hex() not in repr(a)


def test_pseudonym_key_too_short_or_not_hex(tmp_path):
    with pytest.raises(CollectorError):
        Pseudonymizer(b"short")
    bad = tmp_path / "k"
    bad.write_text("not-hex")
    bad.chmod(0o600)
    with pytest.raises(CollectorError) as exc:
        Pseudonymizer.from_file(bad)
    assert exc.value.kind == "pseudonym-key"


# --- layer 2: value rules -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "placeholder"),
    [
        ("-----BEGIN RSA PRIVATE KEY-----WSFAKE-----END RSA PRIVATE KEY-----", "[REDACTED:pem]"),
        ("-AQ==WSFAKEencrypted=", "[REDACTED:encrypted]"),
        ("$1$salt$WSFAKEhash", "[REDACTED:hash]"),
        ("$6$salt$WSFAKEhash", "[REDACTED:hash]"),
        ("00:00:5e:00:53:0a", "[MAC]"),
        ("00-00-5E-00-53-0A", "[MAC]"),
        ("0000.5e00.530a", "[MAC]"),
        ("0b7e2a59-1c3d-4e0c-9d2b-3f1c6a7e8d90", "[REDACTED:uuid]"),
        ("015351000099", "[REDACTED:serial]"),
        ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq", "[REDACTED:blob]"),
    ],
)
def test_value_rules(value, placeholder):
    out = run(f"<doc><kept><x>{value}</x></kept></doc>")
    assert f"<x>{placeholder}</x>" in out


def test_value_rules_apply_to_attributes():
    out = run('<doc><kept><entry name="00:00:5e:00:53:0b" /></kept></doc>')
    assert 'name="[MAC]"' in out


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("192.168.50.2/24", "[UNTRUST-IP]"),
        ("192.168.50.10", "[HOME-NET]"),
        ("192.0.2.9", "[HOME-NET]"),
        ("198.51.100.7", "[PUBLIC-IP]"),
        ("8.8.8.8", "[PUBLIC-IP]"),
        ("2001:db8::1", "[PUBLIC-IP]"),
        ("10.20.10.1/24", "10.20.10.1/24"),
        ("172.16.0.1", "172.16.0.1"),
        ("fe80::1", "fe80::1"),
        ("fd00::1", "fd00::1"),
        ("255.255.255.0", "255.255.255.0"),
        ("0.0.0.0/0", "0.0.0.0/0"),
        ("9.1.15-h1", "9.1.15-h1"),
    ],
)
def test_ip_classification(ip, expected):
    nets = [ipaddress.ip_network("192.168.50.0/24"), ipaddress.ip_network("192.0.2.0/24")]
    r = redactor(home_networks=nets, untrust_ips=[ipaddress.ip_address("192.168.50.2")])
    assert f"<x>{expected}</x>" in run(f"<doc><kept><x>{ip}</x></kept></doc>", r)


def test_learn_untrust_from_zone_and_interface():
    cfg = SafeET.fromstring(
        "<config><devices><entry><network><interface><ethernet>"
        '<entry name="ethernet1/1"><layer3><ip><entry name="172.31.0.2/30"/></ip></layer3>'
        '<layer3><units><entry name="ethernet1/1.5"><ip><entry name="addr-obj"/></ip>'
        "</entry></units></layer3></entry>"
        "</ethernet></interface></network><vsys><entry><zone>"
        '<entry name="untrust"><network><layer3><member>ethernet1/1</member>'
        "<member>ethernet1/1.5</member></layer3></network></entry>"
        "</zone></entry></vsys></entry></devices></config>"
    )
    r = redactor()
    assert r.learn_untrust(cfg, ["untrust"]) == 1  # the address-object reference
    out = ET.tostring(r.redact(cfg, RUNNING_CONFIG), encoding="unicode")
    assert "172.31.0.2" not in out and "[UNTRUST-IP]" in out


# --- layer 3: final check -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "detector"),
    [
        ("-----BEGIN PRIVATE KEY-----WSFAKE", "pem"),
        ("-AQ==abc", "encrypted"),
        ("$1$a$b", "hash"),
        ("00:00:5e:00:53:01", "mac"),
        ("0b7e2a59-1c3d-4e0c-9d2b-3f1c6a7e8d90", "uuid"),
        ("015351000099", "serial"),
        ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq", "blob"),
        ("198.51.100.7", "ip"),
    ],
)
def test_verify_catches_and_never_echoes(text, detector):
    with pytest.raises(RedactionFailed) as exc:
        redactor().verify(f"<x>{text}</x>")
    assert exc.value.kind == "redaction-failed" and exc.value.detector == detector
    assert text not in str(exc.value)


def test_verify_catches_secret_that_reappears_elsewhere():
    """A password reused as a rule name passes the value rules but not the final check."""
    r = redactor()
    xml = "<doc><kept><password>Hunter2wsfake</password><name>Hunter2wsfake</name></kept></doc>"
    out = ET.tostring(r.redact(SafeET.fromstring(xml), RULES), encoding="unicode")
    with pytest.raises(RedactionFailed) as exc:
        r.verify(out)
    assert exc.value.detector == "known-value"


def test_config_log_rules_keep_only_approved_fields():
    r = redactor()
    xml = (
        "<logs><entry><time_generated>2026/12/06 17:20:01</time_generated>"
        "<admin>alice-wsfake</admin><result>Succeeded</result><cmd>set</cmd>"
        "<before-change-detail>x wsfake</before-change-detail><host>10.20.20.50</host>"
        "</entry></logs>"
    )
    out = ET.tostring(r.redact(SafeET.fromstring(xml), CONFIG_LOG), encoding="unicode")
    assert "<time_generated>2026/12/06 17:20:01</time_generated>" in out
    assert "<result>Succeeded</result>" in out and "wsfake" not in out
    assert "<cmd>[REDACTED:free-text]</cmd>" in out
    assert "<host>[REDACTED:unrecognised]</host>" in out
