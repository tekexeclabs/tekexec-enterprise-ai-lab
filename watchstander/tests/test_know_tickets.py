"""INT-01: findings -> ServiceNow tickets. No network, no AI: fixture files + a fake instance."""

from __future__ import annotations

import json
import logging
from datetime import timedelta

import httpx
import pytest

from console.integrations import servicenow as sn
from console.know import brief, tickets
from tests.test_int_servicenow import ENV, PASSWORD, FakeSnow
from tests.test_know_brief import files  # noqa: F401  (pytest fixture)
from tests.test_know_explain import LATER, no_network, score_file  # noqa: F401


def run(score_path, explain_path, *extra, fake=None, environ=None, now=LATER, sleeps=None):
    transport = httpx.MockTransport(fake.handler) if fake else None
    return tickets.main(
        ["--score", str(score_path), "--explain", str(explain_path), *extra],
        environ=ENV if environ is None else environ,
        now=lambda: now,
        transport=transport,
        sleep=(sleeps if sleeps is not None else []).append,
    )


def posted(fake) -> list[dict]:
    return [json.loads(r.content) for r in fake.posts]


def top_rows(score_path, n=5):
    return sorted(json.loads(score_path.read_text())["rows"], key=lambda r: r["rank"])[:n]


# --- preview -------------------------------------------------------------------------------------


def test_preview_makes_no_request_and_needs_no_settings(files, capsys, monkeypatch):  # noqa: F811
    score_path, explain_path, _ = files
    monkeypatch.setattr(httpx.Client, "__init__", lambda *a, **k: pytest.fail("client built"))
    code = run(score_path, explain_path, environ={})
    out = capsys.readouterr().out
    assert code == 0
    assert "Preview: 5 ticket(s)" in out
    for r in top_rows(score_path):
        assert f"short_description: [{r['band']}] {r['device']}: {r['id']}" in out
        assert f"=== watchstander:know:{r['device']}:{r['id']}" in out


def test_preview_stale_warns_and_exits_1(files, capsys):  # noqa: F811
    code = run(*files[:2], environ={}, now=LATER + timedelta(hours=25))
    captured = capsys.readouterr()
    assert code == 1 and "more than 24 hours old" in captured.err and "Preview" in captured.out


def test_top_and_single_finding(files, capsys):  # noqa: F811
    score_path, explain_path, _ = files
    assert run(score_path, explain_path, "--top", "7", environ={}) == 0
    assert "Preview: 7 ticket(s)" in capsys.readouterr().out
    r = top_rows(score_path, 9)[8]
    assert run(score_path, explain_path, "--device", r["device"], "--id", r["id"]) == 0
    out = capsys.readouterr().out
    assert "Preview: 1 ticket(s)" in out and f"{r['device']}:{r['id']}" in out


@pytest.mark.parametrize(
    "extra",
    [["--top", "0"], ["--top", "21"], ["--top", "x"], ["--device", "FW1"], ["--id", "CVE-1"],
     ["--top", "2", "--device", "FW1", "--id", "CVE-2026-0257"],
     ["--device", "FW1", "--id", "CVE-0000-0000"]],
)  # fmt: skip
def test_bad_arguments_exit_2(files, extra, capsys):  # noqa: F811
    try:
        code = run(*files[:2], *extra)
    except SystemExit as exc:  # argparse rejects --top values itself
        code = exc.code
    assert code == 2


def test_bad_key_is_skipped_with_exit_1(tmp_path, files, capsys):  # noqa: F811
    score_path, explain_path, _ = files
    doc = json.loads(score_path.read_text())
    first = min(doc["rows"], key=lambda r: r["rank"])
    first["device"] = "FW 1<script>"
    score_path.write_text(json.dumps(doc))
    fake = FakeSnow()
    code = run(score_path, explain_path, "--create", fake=fake)
    captured = capsys.readouterr()
    assert code == 1 and "correlation key is not valid" in captured.err
    assert len(fake.posts) == 4 and "problems 1" in captured.out


# --- payload -------------------------------------------------------------------------------------


def test_payload_matches_the_spec(files, capsys):  # noqa: F811
    score_path, explain_path, explain_doc = files
    fake = FakeSnow()
    assert run(score_path, explain_path, "--create", fake=fake) == 0
    bodies = posted(fake)
    rows = top_rows(score_path)
    assert len(bodies) == 5
    expect = {"Critical": ("1", "1"), "High": ("2", "1"), "Medium": ("2", "2"), "Low": ("3", "3")}
    score_time = json.loads(score_path.read_text())["generated_at"]
    for body, r in zip(bodies, rows, strict=True):
        key = f"watchstander:know:{r['device']}:{r['id']}"
        assert set(body) == {"short_description", "description", "impact", "urgency",
                             "correlation_id", "correlation_display"}  # fmt: skip
        assert "priority" not in body
        assert body["short_description"] == f"[{r['band']}] {r['device']}: {r['id']}"
        assert (body["impact"], body["urgency"]) == expect[r["band"]]
        assert body["correlation_id"] == key and body["correlation_display"] == "Watchstander Know"
        d = body["description"]
        assert d.startswith(f"Why: {brief.reason(r)}\nScore: {r['score']:.1f} ({r['band']})\n"
                            f"Score time: {score_time}\n")  # fmt: skip
        assert d.endswith(f"{brief.REVIEW_NOTE}\nCorrelation ID: {key}")
        assert tickets.AI_HEADING in d or tickets.NO_AI in d


def test_ai_text_is_the_cited_risks_and_actions(files):  # noqa: F811
    score_path, _, explain_doc = files
    dev = next(d for d in explain_doc["devices"] if d["status"] == "validated")
    alias, f = next(iter(dev["findings"].items()))
    row = next(r for r in json.loads(score_path.read_text())["rows"]
               if r["device"] == dev["device"] and r["id"] == f["id"])  # fmt: skip
    t = tickets.build_ticket(row, "k", explain_doc, "T")
    ans = dev["answer"]
    risks = [r["plain_english"]["text"] for r in ans["risks"] if alias in r["finding_ids"]]
    steps = [a["step"]["text"] for a in dev["answer"]["actions"] if alias in a["finding_ids"]]
    assert risks or steps
    block = "\n".join([tickets.AI_HEADING] + [f"Risk: {x}" for x in risks]
                      + [f"Action: {x}" for x in steps])  # fmt: skip
    assert block in t["description"]
    others = [
        r["plain_english"]["text"]
        for r in dev["answer"]["risks"]
        if alias not in r["finding_ids"] and r["plain_english"]["text"] not in risks
    ]
    for text in others:
        assert text not in t["description"]


def test_unavailable_explanation_says_so(files):  # noqa: F811
    score_path, _, explain_doc = files
    for d in explain_doc["devices"]:
        d["status"], d["answer"] = "unavailable", None
    row = top_rows(score_path, 1)[0]
    t = tickets.build_ticket(row, "k", explain_doc, "T")
    assert tickets.NO_AI in t["description"] and tickets.AI_HEADING not in t["description"]


def test_no_evidence_d_items_paths_env_or_costs_in_any_payload(files, tmp_path):  # noqa: F811
    score_path, explain_path, explain_doc = files
    fake = FakeSnow()
    run(score_path, explain_path, "--create", "--top", "20", fake=fake)
    blob = json.dumps(posted(fake))
    d_items = [v for d in explain_doc["devices"] for k, v in (d.get("evidence") or {}).items()
               if k.startswith("D")]  # fmt: skip
    assert d_items
    for text in d_items:
        assert text not in blob
    for bad in (str(tmp_path), str(score_path), PASSWORD, ENV[sn.ENV_USER], "usd", "cost",
                "attempt", "dev00000"):  # fmt: skip
        assert bad not in blob


# --- duplicate safety, end to end ----------------------------------------------------------------


def test_running_twice_creates_once(files, capsys):  # noqa: F811
    fake = FakeSnow()
    assert run(*files[:2], "--create", fake=fake) == 0
    first = capsys.readouterr().out
    assert "totals: created 5, exists 0, problems 0, stopped 0, not run 0" in first
    assert run(*files[:2], "--create", fake=fake) == 0
    second = capsys.readouterr().out
    assert "totals: created 0, exists 5" in second and len(fake.incidents) == 5
    assert "watchstander:know:" in second and "  exists  INC00100" in second


def test_changed_rank_score_date_and_ai_text_still_create_once(files, capsys):  # noqa: F811
    score_path, explain_path, explain_doc = files
    fake = FakeSnow()
    assert run(score_path, explain_path, "--create", "--top", "3", fake=fake) == 0
    doc = json.loads(score_path.read_text())
    top = sorted(doc["rows"], key=lambda r: r["rank"])[:3]
    for n, r in enumerate(reversed(top), 1):
        r["rank"], r["score"] = n, r["score"] - 1.5
    doc["generated_at"] = "2026-12-16T22:30:00Z"
    score_path.write_text(json.dumps(doc))
    explain_doc["score_generated_at"] = doc["generated_at"]
    for d in explain_doc["devices"]:
        for risk in (d.get("answer") or {}).get("risks") or []:
            risk["plain_english"]["text"] = "Reworded by a newer AI run."
    explain_path.write_text(json.dumps(explain_doc))
    assert run(score_path, explain_path, "--create", "--top", "3", fake=fake) == 0
    assert len(fake.posts) == 3 and len(fake.incidents) == 3
    assert "exists 3" in capsys.readouterr().out


def test_unknown_outcome_tells_the_user_to_run_again(files, capsys):  # noqa: F811
    fake = FakeSnow()
    fake.post_script = [httpx.ReadTimeout]
    sleeps: list = []
    code = run(*files[:2], "--create", "--top", "1", fake=fake, sleeps=sleeps)
    out = capsys.readouterr().out
    assert code == 1 and "  unknown (timeout)  -" in out and "run the same command again" in out
    assert len(fake.posts) == 1 and sleeps == [2.0, 5.0, 10.0]
    assert run(*files[:2], "--create", "--top", "1", fake=fake) == 0
    assert len(fake.posts) == 2 and len(fake.incidents) == 1


def test_stopped_run_reports_and_creates_nothing_more(files, capsys):  # noqa: F811
    fake = FakeSnow()
    reply = {"result": {"number": "INC0099999"}}
    fake.post_script = [httpx.Response(201, json=reply)]
    code = run(*files[:2], "--create", fake=fake)
    out = capsys.readouterr().out
    assert code == 1 and len(fake.posts) == 1
    assert "stopped: read-back-failed ticket INC0099999" in out
    assert "stopped 1, not run 4" in out


def test_401_prints_the_roles_hint(files, capsys):  # noqa: F811
    fake = FakeSnow()
    code = run(*files[:2], "--create", fake=fake, environ={**ENV, sn.ENV_PASSWORD: "nope"})
    out = capsys.readouterr().out
    assert code == 1 and len(fake.requests) == 1
    assert "stopped: auth" in out and "itil" in out and "snc_basic_auth_api_access" in out


@pytest.mark.parametrize("problem", ["stale", "mismatch"])
def test_stale_or_mismatched_files_with_create_make_no_request(files, problem, capsys):  # noqa: F811
    score_path, explain_path, explain_doc = files
    now = LATER
    if problem == "stale":
        now = LATER + timedelta(hours=25)
    else:
        explain_doc["score_generated_at"] = "2026-12-01T00:00:00Z"
        explain_path.write_text(json.dumps(explain_doc))
    fake = FakeSnow()
    code = run(score_path, explain_path, "--create", fake=fake, now=now)
    assert code == 2 and fake.requests == []
    assert "--create refused" in capsys.readouterr().err


@pytest.mark.parametrize(
    "environ",
    [{}, {**ENV, sn.ENV_INSTANCE: "http://dev00000.service-now.com"},
     {**ENV, sn.ENV_INSTANCE: "https://dev1.service-now.com.example.org"},
     {**ENV, sn.ENV_PASSWORD: ""}],
)  # fmt: skip
def test_bad_settings_exit_2_before_any_request(files, environ, capsys):  # noqa: F811
    fake = FakeSnow()
    assert run(*files[:2], "--create", fake=fake, environ=environ) == 2
    assert fake.requests == []
    err = capsys.readouterr().err
    assert "WATCHSTANDER_SNOW_" in err and "example.org" not in err


def test_password_canary_absent_everywhere(files, capsys, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    for script in ([], [httpx.ReadTimeout], [httpx.Response(401)]):
        fake = FakeSnow()
        fake.post_script = list(script)
        run(*files[:2], "--create", fake=fake)
    out = capsys.readouterr()
    for text in (out.out, out.err, caplog.text):
        assert PASSWORD not in text and "Authorization" not in text and "Basic " not in text
