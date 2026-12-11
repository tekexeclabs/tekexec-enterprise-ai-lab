"""KNOW-01: product/version normalization. 60 cases (numbers match the PR test plan)."""

from __future__ import annotations

import pytest

from console.know.normalize import (
    Product,
    VersionError,
    cpe_candidates,
    normalize_row,
    parse_version,
)


def v(scheme: str, text: str):
    return parse_version(scheme, text)


IDRAC_CPES = (
    "cpe:2.3:o:dell:idrac8_firmware:2.86.86.86:*:*:*:*:*:*:*",
    "cpe:2.3:o:dell:integrated_dell_remote_access_controller_8_firmware:2.86.86.86:*:*:*:*:*:*:*",
)

# --- PAN-OS (1-14) ------------------------------------------------------------------------


def test_01_panos_hotfix_parts():
    ver = v("panos", "9.1.15-h1")
    assert (ver.release, ver.hotfix) == ((9, 1, 15), 1)


def test_02_panos_base_has_no_hotfix():
    assert v("panos", "9.1.15").hotfix is None


def test_03_panos_hotfix_cpe():
    assert cpe_candidates("paloaltonetworks:pan-os", v("panos", "9.1.15-h1")) == (
        "cpe:2.3:o:paloaltonetworks:pan-os:9.1.15:h1:*:*:*:*:*:*",
    )


def test_04_panos_base_cpe_update_dash():
    assert cpe_candidates("paloaltonetworks:pan-os", v("panos", "9.1.15")) == (
        "cpe:2.3:o:paloaltonetworks:pan-os:9.1.15:-:*:*:*:*:*:*",
    )


def test_05_panos_row():
    (p,) = normalize_row("PA-220", "PAN-OS 9.1.15-h1")
    assert p.key == "paloaltonetworks:pan-os"
    assert p.version == v("panos", "9.1.15-h1")
    assert p.error is None


def test_06_panos_base_lt_hotfix_lt_next():
    assert v("panos", "9.1.15") < v("panos", "9.1.15-h1") < v("panos", "9.1.16")


def test_07_panos_h1_lt_h2():
    assert v("panos", "9.1.15-h1") < v("panos", "9.1.15-h2")


def test_08_panos_hotfix_numeric():
    assert v("panos", "9.1.15-h9") < v("panos", "9.1.15-h10")


def test_09_panos_major():
    assert v("panos", "10.0.0") > v("panos", "9.1.16")


def test_10_ios_throttle_letter():
    ver = v("ios", "15.0(2a)SE9")
    assert (ver.release, ver.throttle, ver.train, ver.rebuild) == ((15, 0, 2), "a", "SE", 9)
    assert cpe_candidates("cisco:ios", ver) == (
        "cpe:2.3:o:cisco:ios:15.0\\(2a\\)se9:*:*:*:*:*:*:*",
    )


@pytest.mark.parametrize("text", ["9.1", "9.1.15-h", "9.1.15-hx", "9.1.15h1"])  # 11-14
def test_11_14_panos_malformed(text):
    with pytest.raises(VersionError):
        v("panos", text)


# --- IOS (15-28) --------------------------------------------------------------------------


def test_15_ios_parts():
    ver = v("ios", "15.0(2)SE10a")
    assert (ver.release, ver.throttle, ver.train, ver.rebuild, ver.respin) == (
        (15, 0, 2),
        "",
        "SE",
        10,
        "a",
    )


def test_16_ios_cpe_escaped():
    (p,) = normalize_row("WS-C2960G-24TC-L", "IOS 15.0(2)SE10a")
    assert p.key == "cisco:ios"
    assert p.cpes == ("cpe:2.3:o:cisco:ios:15.0\\(2\\)se10a:*:*:*:*:*:*:*",)


def test_17_ios_lowercase_nvd_equal():
    assert v("ios", "15.0(2)se10a") == v("ios", "15.0(2)SE10a")


def test_18_ios_rebuild_lt_respin():
    assert v("ios", "15.0(2)SE10") < v("ios", "15.0(2)SE10a")


def test_19_ios_respin_a_lt_b():
    assert v("ios", "15.0(2)SE10a") < v("ios", "15.0(2)SE10b")


def test_20_ios_rebuild_numeric():
    assert v("ios", "15.0(2)SE9") < v("ios", "15.0(2)SE10")


def test_21_ios_maintenance():
    assert v("ios", "15.0(1)SE3") < v("ios", "15.0(2)SE")


def test_22_ios_train_base_lt_rebuild():
    assert v("ios", "15.0(2)SE") < v("ios", "15.0(2)SE1")


def test_23_ios_cross_train_and_throttle_raise():
    with pytest.raises(TypeError):
        _ = v("ios", "15.0(2)SE10") < v("ios", "15.0(2)EX5")
    with pytest.raises(TypeError):
        _ = v("ios", "15.0(2)SE9") < v("ios", "15.0(2a)SE9")
    assert v("ios", "15.0(2)SE9") != v("ios", "15.0(2a)SE9")


def test_24_ios_mainline():
    ver = v("ios", "12.4(25)")
    assert (ver.release, ver.train, ver.rebuild) == ((12, 4, 25), "", None)


@pytest.mark.parametrize("text", ["15.0(2", "15.0(2)SEa", "15.0SE10", "15.0(x)SE1"])  # 25-28
def test_25_28_ios_malformed(text):
    with pytest.raises(VersionError):
        v("ios", text)


# --- iDRAC (29-38) ------------------------------------------------------------------------


def test_29_idrac_parses():
    assert v("dotted", "2.86.86.86").release == (2, 86, 86, 86)


def test_30_idrac_row_two_products():
    keys = [p.key for p in normalize_row("PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0")]
    assert keys == ["dell:idrac8", "dell:poweredge_r730_bios"]


def test_31_idrac8_two_cpes_fixed_order():
    idrac, _bios = normalize_row("PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0")
    assert idrac.cpes == IDRAC_CPES


def test_32_idrac_ordering():
    assert v("dotted", "2.86.86.86") > v("dotted", "2.85.85.85")


def test_33_idrac_numeric_not_text():
    assert v("dotted", "2.9.0.0") < v("dotted", "2.10.0.0")


def test_34_idrac_unknown_model_no_cpe():
    idrac, bios = normalize_row("PowerEdge R999", "iDRAC 2.86.86.86 / BIOS 2.19.0")
    assert (idrac.key, idrac.cpes) == ("dell:idrac", ())
    assert (bios.key, bios.cpes) == ("dell:poweredge_bios", ())


def test_35_idrac_malformed_keeps_bios():
    idrac, bios = normalize_row("PowerEdge R730", "iDRAC 2.86.x / BIOS 2.19.0")
    assert (idrac.version, idrac.cpes, idrac.error) == (None, (), "unparsed")
    assert bios.error is None and bios.version == v("dotted", "2.19.0")


@pytest.mark.parametrize("text", ["2.86.86.x", "2..86", ""])  # 36-38
def test_36_38_idrac_malformed(text):
    with pytest.raises(VersionError):
        v("dotted", text)


# --- BIOS (39-46) -------------------------------------------------------------------------


def test_39_bios_parses():
    assert v("dotted", "2.19.0").release == (2, 19, 0)


def test_40_bios_no_cpe():
    _idrac, bios = normalize_row("PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0")
    assert bios.cpes == ()


def test_41_bios_ordering():
    assert v("dotted", "2.19.0") > v("dotted", "2.9.1")


def test_42_bios_trailing_zero_equal():
    assert v("dotted", "2.19") == v("dotted", "2.19.0")


def test_43_bios_key():
    _idrac, bios = normalize_row("PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0")
    assert bios.key == "dell:poweredge_r730_bios"


@pytest.mark.parametrize("text", ["2.19.0-beta", "v2.19.0", "2.19.0.1.2"])  # 44-46
def test_44_46_bios_malformed(text):
    with pytest.raises(VersionError):
        v("dotted", text)


# --- Proxmox (47-56) ----------------------------------------------------------------------


def test_47_pve_parse_and_cpe():
    ver = v("pve", "9.3.1")
    assert ver.release == (9, 3, 1)
    assert cpe_candidates("proxmox:virtual_environment", ver) == (
        "cpe:2.3:a:proxmox:virtual_environment:9.3.1:*:*:*:*:*:*:*",
    )


def test_48_pve_package_style_keeps_raw_in_cpe():
    ver = v("pve", "7.2-3")
    assert ver.release == (7, 2, 3)
    assert cpe_candidates("proxmox:virtual_environment", ver) == (
        "cpe:2.3:a:proxmox:virtual_environment:7.2-3:*:*:*:*:*:*:*",
    )


def test_49_pve_package_order():
    assert v("pve", "7.2-3") < v("pve", "7.2-4") < v("pve", "7.3-1")


def test_50_pve_package_numeric():
    assert v("pve", "7.4-3") < v("pve", "7.4-17")


def test_51_pve_dash_equals_dot():
    assert v("pve", "7.2-3") == v("pve", "7.2.3")


def test_52_pve_across_styles():
    assert v("pve", "7.4-17") < v("pve", "8.0.3") < v("pve", "9.3.1")


def test_53_pve_row():
    (p,) = normalize_row("Proxmox VE (node srv1, online)", "9.3.1")
    assert p.key == "proxmox:virtual_environment"
    assert p.cpes == ("cpe:2.3:a:proxmox:virtual_environment:9.3.1:*:*:*:*:*:*:*",)


@pytest.mark.parametrize("text", ["9", "9.3.1-", "pve-manager/9.3.1/abc"])  # 54-56
def test_54_56_pve_malformed(text):
    with pytest.raises(VersionError):
        v("pve", text)


# --- General (57-60) ----------------------------------------------------------------------


def test_57_cross_scheme_raises():
    with pytest.raises(TypeError):
        _ = v("panos", "9.1.15") < v("dotted", "9.1.15")


def test_58_unrecognised_row():
    assert normalize_row("Some Box", "Firmware 1.0") == (
        Product("unknown", "Firmware 1.0", None, (), "unrecognised"),
    )


def test_59_bad_text_unparsed():
    (ctrl,) = normalize_row("PA-220", "PAN-OS 9.1.15\x1b[2J")
    (long,) = normalize_row("PA-220", "PAN-OS " + "9." * 40 + "1")
    assert ctrl.error == long.error == "unparsed"


def test_60_deterministic_and_sorted():
    row = ("PowerEdge R730", "iDRAC 2.86.86.86 / BIOS 2.19.0")
    assert normalize_row(*row) == normalize_row(*row)
    expected = ["9.1.15", "9.1.15-h1", "9.1.15-h2", "9.1.15-h10", "9.1.16", "10.0.0"]
    shuffled = ["9.1.16", "10.0.0", "9.1.15-h10", "9.1.15", "9.1.15-h2", "9.1.15-h1"]
    assert [x.raw for x in sorted(v("panos", s) for s in shuffled)] == expected
