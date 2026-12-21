"""KNOW-09: the Monday brief. No network, no AI: fixture score + explain files."""

from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest

from console.ai import ledger as ld
from console.ai import provider as p
from console.know import brief, explain, score
from tests.test_know_explain import (  # noqa: F401  (pytest fixtures)
    LATER,
    bad_answer,
    good_answer,
    no_network,
    reply,
    score_file,
)

KEY = "WSFAKE-ANTHROPIC-KEY-0009"  # fake canary (gitleaks marker WSFAKE)


def make_explain(tmp_path, score_path, replies, *extra) -> dict:
    out = tmp_path / "explain.json"
    explain.main(
        [
            "--score", str(score_path), "--cache-dir", str(tmp_path / "cache"),
            "--ai-cache-dir", str(tmp_path / "ai-cache"), "--state-dir", str(tmp_path / "state"),
            "--json", str(out), "--refresh", *extra,
        ],
        environ={explain.KEY_ENV: KEY},
        now=lambda: LATER,
        provider_factory=lambda key, cfg: p.FakeProvider(replies),
    )  # fmt: skip
    return json.loads(out.read_text())


@pytest.fixture
def files(tmp_path, score_file):  # noqa: F811
    doc = make_explain(tmp_path, score_file, [reply(good_answer)] * 3)
    path = tmp_path / "explain.json"
    return score_file, path, doc


def build(tmp_path, score_path, explain_path, *extra, now=LATER):
    out = tmp_path / "brief.html"
    code = brief.main(
        ["--score", str(score_path), "--explain", str(explain_path), "--out", str(out), *extra],
        now=lambda: now,
    )
    return code, (out.read_text() if out.exists() else "")


def section(page: str, title: str) -> str:
    start = page.index(f"<h2>{title}</h2>")
    nxt = page.find("<h2>", start + 4)
    return page[start : nxt if nxt != -1 else len(page)]


def text_of(fragment: str) -> str:
    return re.sub(r"<[^>]+>", "", fragment)


# --- happy path ----------------------------------------------------------------------------------


def test_renders_every_section(tmp_path, files, capsys):
    score_path, explain_path, doc = files
    code, page = build(tmp_path, score_path, explain_path)
    out = capsys.readouterr().out
    assert code == 0
    assert f"wrote {tmp_path / 'brief.html'}" in out and "devices: 3" in out
    assert page.startswith("<!DOCTYPE html>")
    for title in ("This week at a glance", "Do these first", "Device by device",
                  "What we have not checked yet"):  # fmt: skip
        assert f"<h2>{title}</h2>" in page
    assert "<h1>Watchstander Monday brief</h1>" in page and "TEK EXEC lab" in page
    assert "AI-generated, check before acting." in page
    assert brief.REVIEW_NOTE in page
    assert "claude-sonnet-5-5" in page and "device_explanation" not in page
    assert "device_exposure/v1" in page
    for d in ("FW1", "SW1", "Proxmox"):
        assert f"<h3>{d}</h3>" in page


def test_acronyms_are_spelled_out_before_use(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    body = text_of(page[page.index("<body>") :])
    for short, _long in brief.TERMS:
        first = body.index(short)
        assert body[first : first + len(short) + 2] == f"{short} =", short


def test_org_option(tmp_path, files):
    _, page = build(tmp_path, *files[:2], "--org", "Acme & Sons <Ltd>")
    assert "Acme &amp; Sons &lt;Ltd&gt;" in page


def test_top_five_matches_the_score_order(tmp_path, files):
    score_path, explain_path, _ = files
    _, page = build(tmp_path, score_path, explain_path)
    rows = json.loads(score_path.read_text())["rows"][:5]
    top = section(page, "Do these first")
    found = re.findall(r"<tr><td class='num'>(\d+)</td><td>([^<]+)</td><td>([^<]+)</td>", top)
    assert found == [(str(r["rank"]), r["device"], r["id"]) for r in rows]
    for r in rows:
        assert f"{r['score']:.1f}" in top and brief.reason(r) in text_of(top)


def test_reason_is_built_from_components():
    row = {
        "components": {"kev": 30.0, "likely_exploit": 0.0, "eol": 10.0, "controls": 0.0},
        "inputs": {"exposure": "unknown", "percentile": 0.995},
        "cvss_used": 9.8,
        "applicability": "listed",
    }
    assert brief.reason(row) == (
        "on the known-exploited list (KEV); in the top 1% for predicted attacks (EPSS); "
        "critical severity (CVSS 9.8); vendor no longer fixes this software (EOL); "
        "exposure not yet checked; listed by NVD, not confirmed"
    )
    row2 = {
        "components": {"kev": 0.0, "likely_exploit": 15.0, "eol": 0.0, "controls": -10.0},
        "inputs": {"exposure": "management-only", "percentile": 0.99},
        "cvss_used": 5.9,
        "applicability": "confirmed",
    }
    assert brief.reason(row2) == (
        "likely to be exploited soon (EPSS); reachable only from the management network; "
        "compensating controls recorded; confirmed by the vendor"
    )


def test_numbers_come_from_the_score_file_not_the_ai(tmp_path, files):
    score_path, explain_path, doc = files
    s = json.loads(score_path.read_text())
    fw1_first = doc["devices"][0]["findings"]["F1"]
    doc["devices"][0]["findings"]["F1"] = dict(fw1_first, band="Low", score=1.0)
    doc["devices"][0]["answer"]["headline"]["text"] = "FW1 has 999 findings, all Low."
    explain_path.write_text(json.dumps(doc))
    _, page = build(tmp_path, score_path, explain_path)
    glance = section(page, "This week at a glance")
    fw1 = [r for r in s["rows"] if r["device"] == "FW1"]
    crit = sum(r["band"] == "Critical" for r in fw1)
    assert f"<td>FW1</td><td class='num'>{len(fw1)}</td><td class='num'>{crit}</td>" in glance
    assert "999" not in glance
    row = next(r for r in fw1 if r["id"] == fw1_first["id"])
    dev = section(page, "Device by device")
    assert f"{row['id']} {brief.band_tag(row['band'])} score {row['score']:.1f}" in dev
    assert "score 1.0" not in dev


def test_iDRAC8_without_findings_is_named(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    assert "No ranked findings: iDRAC8." in page


def test_unknown_default_exposure_lines(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    part = text_of(section(page, "What we have not checked yet"))
    assert "FW1: Nobody has checked yet which of its services" in part
    assert "SW1: Nobody has checked yet which of its services" in part
    assert "Proxmox: Nobody has checked yet which" not in part
    assert "How these flaws can be reached is not proven." in part  # an AI unknown


def test_citations_are_small_gray_tags(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    assert '<span class="cite">[C1]</span>' in page
    assert ".cite { color: #777;" in page


def test_band_word_is_always_printed():
    for b in score.BANDS:
        assert brief.band_tag(b) == f'<span class="band {b.lower()}">{b}</span>'


# --- unavailable, warnings, exit codes -----------------------------------------------------------


def test_unavailable_device_shows_its_fallback(tmp_path, score_file, capsys):  # noqa: F811
    doc = make_explain(
        tmp_path, score_file, [reply(bad_answer), reply(bad_answer), reply(good_answer),
                               reply(good_answer)],
    )  # fmt: skip
    assert doc["devices"][0]["status"] == "unavailable"
    code, page = build(tmp_path, score_file, tmp_path / "explain.json")
    err = capsys.readouterr().err
    assert code == 1 and "not available for: FW1" in err
    fw1 = page[page.index("<h3>FW1</h3>") : page.index("<h3>SW1</h3>")]
    assert "The AI explanation for FW1 was not available." in fw1
    for line in doc["devices"][0]["fallback"]:
        assert brief.esc(line) in fw1
    assert "CVE-2099-0001" not in page  # the rejected answer never appears
    assert "<td>FW1</td>" in page and "not available</td>" in page


def test_mismatched_runs_warning(tmp_path, files, capsys):
    score_path, explain_path, doc = files
    doc["score_generated_at"] = "2026-12-01T00:00:00Z"
    explain_path.write_text(json.dumps(doc))
    code, page = build(tmp_path, score_path, explain_path)
    assert code == 1
    assert (
        '<p class="warn">Warning: The score file and the explain file come from different runs.'
        in page
    )
    assert "different runs" in capsys.readouterr().err


def test_stale_warning(tmp_path, files, capsys):
    code, page = build(tmp_path, *files[:2], now=LATER + timedelta(hours=25))
    assert code == 1 and "more than 24 hours old" in page
    assert "more than 24 hours old" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("which", "content", "message"),
    [
        ("score", None, "--score: file not found"),
        ("score", "{bad", "--score: not readable JSON"),
        ("score", '{"kind": "know-explain", "schema": 1}', "--score: not a know-score schema 1"),
        ("score", '{"kind": "know-score", "schema": 2}', "--score: not a know-score schema 1"),
        ("explain", '{"kind": "know-score", "schema": 1}', "--explain: not a know-explain"),
        (
            "explain",
            '{"kind": "know-explain", "schema": 1, "devices": [{"device": "FW1", '
            '"status": "odd"}]}',
            "unknown status",
        ),  # fmt: skip
        (
            "explain",
            '{"kind": "know-explain", "schema": 1, "devices": [{"device": "FW1", '
            '"status": "validated", "answer": null}]}',
            "validated but has no answer",
        ),  # fmt: skip
    ],
)
def test_bad_files_exit_2(tmp_path, files, capsys, which, content, message):
    score_path, explain_path, _ = files
    bad = tmp_path / "bad.json"
    if content is not None:
        bad.write_text(content)
    args = (bad, explain_path) if which == "score" else (score_path, bad)
    code, _ = build(tmp_path, *args)
    assert code == 2 and message in capsys.readouterr().err
    assert not (tmp_path / "brief.html").exists()


def test_inputs_are_never_changed(tmp_path, files):
    score_path, explain_path, _ = files
    before = (score_path.read_bytes(), explain_path.read_bytes())
    build(tmp_path, score_path, explain_path)
    assert (score_path.read_bytes(), explain_path.read_bytes()) == before


# --- safety --------------------------------------------------------------------------------------

EVIL = "<script>alert('x')</script> \"quoted\" & &amp; &lt;b&gt;"


def test_malicious_text_is_escaped_and_still_readable(tmp_path, files):
    score_path, explain_path, doc = files
    dev = doc["devices"][1]
    dev["answer"]["headline"]["text"] = EVIL
    dev["answer"]["risks"][0]["plain_english"]["text"] = EVIL
    dev["answer"]["actions"][0]["kind"] = "<img src=http://x.example/a.png>"
    dev["answer"]["headline"]["citations"] = ["<script>C1</script>"]
    dev["evidence"]["D1"] = "description: <script>steal()</script> EVIL-D-TEXT"
    dev["device"] = "SW1"
    doc["model"] = '"><script>m()</script>'
    explain_path.write_text(json.dumps(doc))
    s = json.loads(score_path.read_text())
    s["rows"][0]["id"] = "CVE-<b>1</b>"
    s["rows"][0]["inputs"]["notes"] = ["<script>n()</script>"]
    s["freshness"] = ["<script>f()</script>"]
    s["notice"] = "NVD & <i>notice</i>"
    score_path.write_text(json.dumps(s))
    _, page = build(tmp_path, score_path, explain_path)
    assert "<script" not in page.lower() and "<img" not in page and "<b>1</b>" not in page
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt; &quot;quoted&quot; &amp; " \
        "&amp;amp; &amp;lt;b&amp;gt;" in page  # fmt: skip
    import html

    assert EVIL in html.unescape(text_of(page))  # reads exactly as written
    assert "CVE-&lt;b&gt;1&lt;/b&gt;" in page and "NVD &amp; &lt;i&gt;notice&lt;/i&gt;" in page
    assert "EVIL-D-TEXT" not in page and "steal()" not in page and "n()" not in page


def test_nothing_loads_from_outside(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    assert "<script" not in page.lower()
    assert not re.search(r"(src|href)\s*=", page, re.I)
    assert "@import" not in page and "url(" not in page and "<link" not in page.lower()
    assert "http://" not in page and "https://" not in page


def test_no_evidence_descriptions_paths_or_reasons(tmp_path, score_file):  # noqa: F811
    doc = make_explain(tmp_path, score_file, [reply(bad_answer), reply(good_answer),
                                              reply(good_answer), reply(good_answer)])  # fmt: skip
    _, page = build(tmp_path, score_file, tmp_path / "explain.json")
    for dev in doc["devices"]:
        for key, value in dev["evidence"].items():
            if key.startswith("D") and "no description available" not in value:
                body = value.split(": ", 1)[1][:60]
                assert brief.esc(body) not in page, key
        for att in dev["attempts"]:
            for r in att["reasons"]:
                assert brief.esc(r) not in page
    for bad in (str(tmp_path), "/home/", ".toml", "docs/", "WSFAKE", ld.USAGE_FILE,
                "evidence_hash", "rejected"):  # fmt: skip
        assert bad not in page, bad


# --- output file ---------------------------------------------------------------------------------


def test_output_inside_repo_is_refused(tmp_path, files, capsys):
    target = score.REPO_ROOT / "watchstander" / "brief-test-output.html"
    code = brief.main(
        ["--score", str(files[0]), "--explain", str(files[1]), "--out", str(target)],
        now=lambda: LATER,
    )
    assert code == 2 and not target.exists()
    assert "outside the repository" in capsys.readouterr().err


def test_output_is_private(tmp_path, files):
    out = tmp_path / "brief.html"
    out.write_text("old")
    out.chmod(0o644)
    build(tmp_path, *files[:2])
    assert ld.mode_of(out) == 0o600 and out.read_text().startswith("<!DOCTYPE html>")


def test_same_input_same_bytes_except_built_line(tmp_path, files):
    _, first = build(tmp_path, *files[:2])
    _, second = build(tmp_path, *files[:2], now=LATER + timedelta(minutes=7))
    assert first != second
    built = [line for line in first.splitlines() if line.startswith(brief.BUILT_PREFIX)]
    assert len(built) == 1

    def strip(page):
        return "\n".join(
            "BUILT" if line.startswith(brief.BUILT_PREFIX) else line for line in page.splitlines()
        )

    assert strip(first) == strip(second)


def test_print_css_keeps_device_sections_together(tmp_path, files):
    _, page = build(tmp_path, *files[:2])
    assert ".device { break-inside: avoid; page-break-inside: avoid; }" in page
    assert "@page { size: letter;" in page
