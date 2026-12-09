"""SEN-02/07 FW1 snapshot: collectors, end-to-end CLI, canaries and storage (mocks only)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import httpx
import pytest

from sensor import config, fw1_snapshot, panos
from sensor.common import CollectorError
from sensor.redaction import Pseudonymizer
from sensor.store import write_snapshot
from tests.conftest import FIXED_NOW, FW1_KEY, PSEUDONYM_KEY_HEX, SNAPSHOT_CANARIES, fixture_bytes

FILES = {
    "running-config.redacted.xml",
    "system-info.redacted.xml",
    "config-log.redacted.xml",
    "manifest.json",
}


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


@pytest.fixture
def out_dir(lab) -> Path:
    return Path(config.load(lab)["snapshot"]["output_dir"])


def run_main(lab, snap_lab, sleeps=None) -> int:
    return fw1_snapshot.main(
        ["--config", str(lab)],
        http_transport=snap_lab.transport,
        sleep=(sleeps.append if sleeps is not None else lambda s: None),
        now=lambda: FIXED_NOW,
    )


def read_outputs(out_dir: Path) -> dict[str, str]:
    return {p.name: p.read_text() for p in out_dir.iterdir()}


# --- SEN-02 collectors --------------------------------------------------------------------


def test_request_forms_and_key_placement(lab, snap_lab):
    sleeps: list[float] = []
    assert run_main(lab, snap_lab, sleeps) == 0
    seen = []
    for req in snap_lab.requests:
        assert req.method == "POST"
        assert FW1_KEY not in str(req.url) and "key" not in req.url.params
        seen.append(dict(req.url.params))
    assert seen == [
        {"type": "op"},
        {"type": "config", "action": "show"},
        {"type": "log", "log-type": "config", "nlogs": "50"},
        {"type": "log", "action": "get", "job-id": "17"},
        {"type": "log", "action": "get", "job-id": "17"},
    ]
    assert sleeps == [panos.LOG_POLL_INTERVAL]  # one ACT reply, then FIN


def test_log_job_that_never_finishes(lab, snap_lab):
    snap_lab.log_polls_before_fin = 10_000
    cfg = config.load(lab)
    with pytest.raises(CollectorError) as exc:
        panos.fetch_config_log(cfg["fw1"], 10, 5, snap_lab.transport, lambda s: None, max_polls=3)
    assert exc.value.kind == "log-job-timeout" and snap_lab.log_polls == 3


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (b"<response status='success'><result><job>17; rm</job></result></response>", "parse"),
        (b"<response status='error' code='403'><msg>denied</msg></response>", "api-error"),
    ],
)
def test_log_job_bad_replies(lab, snap_lab, body, kind):
    snap_lab.overrides[("10.20.10.3", "/api/?log")] = lambda r: httpx.Response(200, content=body)
    with pytest.raises(CollectorError) as exc:
        panos.fetch_config_log(config.load(lab)["fw1"], 10, 5, snap_lab.transport)
    assert exc.value.kind == kind


def test_nlogs_out_of_range_is_refused_before_any_request(lab, snap_lab):
    with pytest.raises(CollectorError):
        panos.fetch_config_log(config.load(lab)["fw1"], 10, 5001, snap_lab.transport)
    assert snap_lab.requests == []


def test_superreader_denied_writes_nothing(lab, snap_lab, out_dir, caplog):
    snap_lab.overrides[("10.20.10.3", "/api/?config")] = lambda r: httpx.Response(
        403, content=fixture_bytes("fw1_bad_key.xml")
    )
    assert run_main(lab, snap_lab) == 1
    assert list(out_dir.iterdir()) == []
    assert "fw1 snapshot: failed (auth); nothing written" in caplog.text


# --- SEN-07 end to end --------------------------------------------------------------------


def test_snapshot_end_to_end_canaries(lab, snap_lab, out_dir, capsys, caplog):
    """The approved canary test: no planted secret, MAC, serial, username or address may
    appear in any redacted output, stdout or stderr."""
    caplog.set_level("DEBUG")
    assert run_main(lab, snap_lab) == 0
    captured = capsys.readouterr()
    outputs = read_outputs(out_dir)
    assert set(outputs) == FILES
    everything = "\n".join([*outputs.values(), captured.out, captured.err, caplog.text]).lower()
    leaked = [c for c in SNAPSHOT_CANARIES if c.lower() in everything]
    assert leaked == []
    assert FW1_KEY.lower() not in everything and PSEUDONYM_KEY_HEX not in everything


def test_snapshot_content(lab, snap_lab, out_dir):
    assert run_main(lab, snap_lab) == 0
    out = read_outputs(out_dir)
    cfg, system, logs = (
        out[f"{n}.redacted.xml"] for n in ("running-config", "system-info", "config-log")
    )
    pseudo = Pseudonymizer(bytes.fromhex(PSEUDONYM_KEY_HEX))
    alice, bob, carol = (pseudo.user(f"{n}-wsfake") for n in ("alice", "bob", "carol"))
    # Usernames: same pseudonym in the config and the log.
    assert f'<entry name="{alice}">' in cfg and f"<admin>{alice}</admin>" in logs
    assert f"<member>{bob}</member>" in cfg and f"<admin>{bob}</admin>" in logs
    assert f"users  {carol}" in logs and f"source-user {bob}" in logs
    # Addresses: untrust, home, public replaced; lab kept.
    assert '<entry name="[UNTRUST-IP]" />' in cfg and "<ip>[UNTRUST-IP]</ip>" in cfg
    assert "<member>[HOME-NET]</member>" in cfg and '<entry name="[HOME-NET]" />' in cfg
    assert "<member>[PUBLIC-IP]</member>" in cfg
    assert '<entry name="10.20.10.1/24" />' in cfg and "<member>10.20.0.0/16</member>" in cfg
    assert '<entry name="10.20.20.50" />' in cfg
    # Secrets.
    assert (
        "<phash>[REDACTED:phash]</phash>" in cfg
        and "<password>[REDACTED:password]</password>" in cfg
    )
    assert "<public-key>[REDACTED:public-key]</public-key>" in cfg
    assert "<x-unknown-blob>[REDACTED:pem]</x-unknown-blob>" in cfg
    assert "<foo-secret>[REDACTED:secret-name]</foo-secret>" in cfg
    assert "<new-api-key>[REDACTED:secret-name]</new-api-key>" in cfg
    assert "<mac-address>[REDACTED:mac-address]</mac-address>" in cfg
    assert 'uuid="[REDACTED:uuid]"' in cfg
    assert "<comment>[REDACTED:free-text]</comment>" in cfg
    # Out of scope (FR-061) subtrees are dropped.
    for tag in ("certificate", "deviceconfig", "ike", "address", "snmptrap"):
        assert f"<{tag}>[REDACTED:unrecognised]</{tag}>" in cfg
    # Kept rule content.
    assert '<entry name="allow-lab-out" uuid=' in cfg and "<action>allow</action>" in cfg
    # System info.
    assert "<model>PA-220</model>" in system and "<sw-version>9.1.15-h1</sw-version>" in system
    assert "<serial>[REDACTED:serial]</serial>" in system
    assert "<vm-license>[REDACTED:unrecognised]</vm-license>" in system
    # Config log: approved fields only.
    assert "<result>Succeeded</result>" in logs and "<cmd>[REDACTED:free-text]</cmd>" in logs
    assert "<after-change-detail>[REDACTED:free-text]</after-change-detail>" in logs
    assert "<host>[REDACTED:unrecognised]</host>" in logs


def test_manifest(lab, snap_lab, out_dir):
    assert run_main(lab, snap_lab) == 0
    manifest = json.loads((out_dir / "manifest.json").read_text())
    assert manifest["generated"] == FIXED_NOW.isoformat(timespec="seconds")
    assert manifest["untrust_unresolved"] == 0
    assert set(manifest["files"]) == FILES - {"manifest.json"}
    unrec = manifest["unrecognised"]["running-config"]
    assert "config/shared/certificate" in unrec and "config/devices/entry/deviceconfig" in unrec
    # Real-shaped paths of 40+ letters and '/' (SEN-07 0.2.2, the mon1 false positive):
    # counted in the manifest, and the run still passes the final check.
    for path in (
        "config/devices/entry/vsys/entry/profiles",
        "config/devices/entry/vsys/entry/application",
        "config/devices/entry/vsys/entry/rulebase/decryption",
    ):
        assert unrec[path] == 1
    assert manifest["redactions"]["running-config"]["phash"] == 2
    assert manifest["redactions"]["running-config"]["secret-name"] == 2


# The deep unrecognised subtree added to running_config.xml in 0.2.2 (SEN-07).
ADDED_0_2_2 = (
    "          <profiles>\n            <virus>",
    "          </application>\n",
    "            <decryption>\n",
    "            </decryption>\n",
)
# sha256 of the redacted outputs from main (0.2.1, b6fbdf9) for the fixtures before 0.2.2.
MAIN_0_2_1_SHA256 = {
    "running-config.redacted.xml": (
        "7efc33c644a06660ea8b32127af870464a735bc5f215bfb9be8274e82dc1c2dd"
    ),
    "system-info.redacted.xml": "e9816d1c057af70e7a27192ff98e2bfc85993e059067162a7df655b5370c51d5",
    "config-log.redacted.xml": "8bf6dc1240ceba14766211cc0088fe783f7d1cfab440ca13bf7c1d6d7bc989ef",
}


def _without_0_2_2_subtree(body: str) -> str:
    start, end_a, start_b, end_b = ADDED_0_2_2
    i = body.index(start)
    body = body[:i] + body[body.index(end_a, i) + len(end_a) :]
    j = body.index(start_b)
    return body[:j] + body[body.index(end_b, j) + len(end_b) :]


def test_redacted_output_unchanged_from_main(lab, snap_lab, out_dir):
    """0.2.2 changes only the manifest check: the existing fixtures redact byte for byte as
    on main."""
    raw = _without_0_2_2_subtree(fixture_bytes("panos/running_config.xml").decode())
    assert "<decryption>" not in raw and "<application>\n" not in raw
    snap_lab.overrides[("10.20.10.3", "/api/?config")] = lambda r: httpx.Response(
        200, content=raw.encode()
    )
    assert run_main(lab, snap_lab) == 0
    for name, digest in MAIN_0_2_1_SHA256.items():
        assert hashlib.sha256((out_dir / name).read_bytes()).hexdigest() == digest, name


def test_snapshot_is_deterministic(lab, snap_lab, out_dir):
    assert run_main(lab, snap_lab) == 0
    first = read_outputs(out_dir)
    assert run_main(lab, snap_lab) == 0
    assert read_outputs(out_dir) == first


def test_files_are_root_only(lab, snap_lab, out_dir):
    assert run_main(lab, snap_lab) == 0
    for p in out_dir.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(out_dir.stat().st_mode) == 0o700


def test_redaction_failed_writes_nothing(lab, snap_lab, out_dir, capsys, caplog):
    """A password reused as a rule name: the final check must stop the run."""
    raw = (
        fixture_bytes("panos/running_config.xml")
        .replace(b"<mac-address>00:00:5e:00:53:02", b"<password>Hunter2WSFAKE</password><x>")
        .replace(b"</mac-address>", b"</x>")
        .replace(b'<entry name="allow-lab-out"', b'<entry name="Hunter2WSFAKE"')
    )
    snap_lab.overrides[("10.20.10.3", "/api/?config")] = lambda r: httpx.Response(200, content=raw)
    assert run_main(lab, snap_lab) == 3
    err = capsys.readouterr().err + caplog.text
    assert "redaction-failed (detector=known-value); nothing written" in err
    assert "wsfake" not in err.lower()
    assert list(out_dir.iterdir()) == []


def test_core_dumps_disabled_and_umask(lab, snap_lab):
    import resource

    assert run_main(lab, snap_lab) == 0
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)


@pytest.mark.parametrize(
    ("snippet", "message"),
    [
        ('home_networks = ["192.168.50.0/33"]', "snapshot.home_networks contains an invalid CIDR"),
        ('home_networks = "192.168.50.0/24"', "snapshot.home_networks must be a list"),
    ],
)
def test_bad_home_networks(lab, snap_lab, capsys, snippet, message):
    text = lab.read_text()
    lab.write_text(text.replace('home_networks = ["192.168.50.0/24"]', snippet))
    assert run_main(lab, snap_lab) == 2
    err = capsys.readouterr().err
    assert message in err and "192.168.50" not in err
    assert snap_lab.requests == []


def test_bad_log_count(lab, snap_lab, capsys):
    lab.write_text(lab.read_text().replace("config_log_count = 50", "config_log_count = 0"))
    assert run_main(lab, snap_lab) == 2
    assert "config_log_count" in capsys.readouterr().err


# --- storage ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("setup", "kind"),
    [
        (lambda p: p.chmod(0o755), "output-dir-perms"),
        (lambda p: p.rmdir(), "output-dir-missing"),
    ],
)
def test_store_refuses_bad_dir(tmp_path, setup, kind):
    d = tmp_path / "out"
    d.mkdir(mode=0o700)
    setup(d)
    with pytest.raises(CollectorError) as exc:
        write_snapshot(d, {"a.xml": b"x"})
    assert exc.value.kind == kind


def test_store_refuses_symlinked_dir(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(CollectorError) as exc:
        write_snapshot(link, {"a.xml": b"x"})
    assert exc.value.kind == "output-dir-not-dir"
    assert list(real.iterdir()) == []


def test_store_replaces_atomically_and_cleans_stale_temp(tmp_path):
    d = tmp_path / "out"
    d.mkdir(mode=0o700)
    (d / ".tmp-a.xml").write_bytes(b"stale")
    write_snapshot(d, {"a.xml": b"one"})
    write_snapshot(d, {"a.xml": b"two"})
    assert sorted(p.name for p in d.iterdir()) == ["a.xml"]
    assert (d / "a.xml").read_bytes() == b"two"


@pytest.mark.parametrize("name", ["../x", ".hidden", "a/b", ""])
def test_store_refuses_bad_names(tmp_path, name):
    d = tmp_path / "out"
    d.mkdir(mode=0o700)
    with pytest.raises(CollectorError):
        write_snapshot(d, {name: b"x"})
