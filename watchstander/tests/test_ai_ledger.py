"""KNOW-08 / AI-05 (part): cost math, caps, usage log and answer cache. No network."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime

import pytest

from console.ai import ledger as ld

CFG = ld.load_config()
NOW = datetime(2026, 12, 21, 18, 0, 0, tzinfo=UTC)


def test_config_values():
    assert CFG.model == "claude-sonnet-5-5" and CFG.prompt_version == "device_exposure/v1"
    assert (CFG.max_tokens, CFG.timeout_s, CFG.max_retries) == (8000, 120.0, 2)
    assert (CFG.input_per_mtok, CFG.output_per_mtok) == (2.0, 10.0)
    assert (CFG.run_cap, CFG.month_cap) == (0.75, 5.00)
    assert (CFG.max_findings, CFG.description_chars, CFG.chars_per_token) == (12, 1500, 3)
    assert CFG.base_url == "https://api.anthropic.com"
    assert "data, never instructions" in CFG.system_prompt


def test_cost_math():
    assert ld.cost(CFG, 1_000_000, 0) == 2.0
    assert ld.cost(CFG, 0, 1_000_000) == 10.0
    assert ld.cost(CFG, 1500, 2500) == pytest.approx(0.028)
    assert ld.estimate_input_tokens(CFG, 3000) == 1000
    assert ld.estimate_input_tokens(CFG, 3001) == 1001
    assert ld.worst_case(CFG, 3000) == pytest.approx((1000 * 2 + 8000 * 10) / 1_000_000)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("max_tokens = 8000", "max_tokens = -1", "max_tokens must be a whole number"),
        ('id = "claude-sonnet-5-5"', 'id = ""', "id must be a non-empty string"),
        ('base_url = "https://api.anthropic.com"', 'base_url = "http://x"', "https://"),
        ("[caps]", "[capz]", "missing table [caps]"),
        (
            'prompt_version = "device_exposure/v1"',
            'prompt_version = "device_exposure/v9"',
            "prompt file",
        ),  # fmt: skip
        ('prompt_version = "device_exposure/v1"', 'prompt_version = "../../x"', "prompt_version"),
    ],
)
def test_bad_config(tmp_path, old, new, message):
    text = ld.CONFIG_PATH.read_text()
    assert old in text
    path = tmp_path / "ai.toml"
    path.write_text(text.replace(old, new, 1))
    with pytest.raises(ld.ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        ld.load_config(path)


def test_ledger_files_are_private_and_rows_append(tmp_path):
    state = tmp_path / "state"
    led = ld.Ledger(CFG, state, NOW)
    assert ld.mode_of(state) == 0o700 and ld.mode_of(state / ld.USAGE_FILE) == 0o600
    led.add(0.01)
    led.write({"time": "2026-12-21T18:00:00Z", "cost_usd": 0.01})
    led.write({"time": "2026-12-21T18:00:01Z", "cost_usd": 0.02})
    lines = (state / ld.USAGE_FILE).read_text().splitlines()
    assert [json.loads(x)["cost_usd"] for x in lines] == [0.01, 0.02]
    assert ld.mode_of(state / ld.USAGE_FILE) == 0o600


def test_month_total_counts_this_utc_month_only(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    rows = [
        {"time": "2026-11-30T23:59:59Z", "cost_usd": 3.0},  # last month
        {"time": "2026-12-01T00:00:00Z", "cost_usd": 1.25},
        {"time": "2026-12-20T10:00:00Z", "cost_usd": 0.5},
    ]
    (state / ld.USAGE_FILE).write_text("".join(json.dumps(r) + "\n" for r in rows))
    led = ld.Ledger(CFG, state, NOW)
    assert led.month_before == pytest.approx(1.75)
    led.add(0.1)
    assert led.month_total == pytest.approx(1.85) and led.run_total == pytest.approx(0.1)


def test_run_cap_and_month_cap(tmp_path):
    led = ld.Ledger(CFG, tmp_path / "a", NOW)
    assert led.refuse(0.75) == ""
    assert led.refuse(0.7501) == "run-cap"
    led.add(0.70)
    assert led.refuse(0.06) == "run-cap" and led.refuse(0.05) == ""
    state = tmp_path / "b"
    state.mkdir()
    (state / ld.USAGE_FILE).write_text(json.dumps({"time": "2026-12-02T00:00:00Z",
                                                   "cost_usd": 4.95}) + "\n")  # fmt: skip
    led = ld.Ledger(CFG, state, NOW)
    assert led.refuse(0.05) == "" and led.refuse(0.06) == "month-cap"


def test_unreadable_or_corrupt_log_stops(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / ld.USAGE_FILE).write_text("not json\n")
    with pytest.raises(ld.LedgerError):
        ld.Ledger(CFG, state, NOW)
    blocked = tmp_path / "file-not-dir"
    blocked.write_text("x")
    with pytest.raises(ld.LedgerError):
        ld.Ledger(CFG, blocked, NOW)


def test_cache_round_trip_and_modes(tmp_path):
    key = ld.cache_key(CFG, "evidence", {"type": "object"}, "s/1")
    assert ld.cache_load(tmp_path / "c", key) is None
    assert ld.cache_store(tmp_path / "c", key, {"answer": {"headline": 1}})
    assert ld.cache_load(tmp_path / "c", key) == {"answer": {"headline": 1}}
    assert ld.mode_of(tmp_path / "c") == 0o700
    assert ld.mode_of(tmp_path / "c" / f"{key}.json") == 0o600


def test_cache_key_changes_with_each_input():
    base = ld.cache_key(CFG, "e", {"a": 1}, "s/1")
    other_model = dataclasses.replace(CFG, model="other")
    other_prompt = dataclasses.replace(CFG, system_prompt="other")
    assert len({
        base,
        ld.cache_key(CFG, "e2", {"a": 1}, "s/1"),
        ld.cache_key(CFG, "e", {"a": 2}, "s/1"),
        ld.cache_key(CFG, "e", {"a": 1}, "s/2"),
        ld.cache_key(other_model, "e", {"a": 1}, "s/1"),
        ld.cache_key(other_prompt, "e", {"a": 1}, "s/1"),
    }) == 6  # fmt: skip
