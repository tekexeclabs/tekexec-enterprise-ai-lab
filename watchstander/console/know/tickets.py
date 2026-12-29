"""INT-01: turn the top findings into ServiceNow incidents, never creating a duplicate.

Inputs: the console.know.score JSON and the console.know.explain JSON (both read only, loaded
and checked with the KNOW-09 brief code). Without --create this is a preview: no network, no
credentials, every ticket printed in full. --create is the human approval step: it writes, one
ticket per finding, through console.integrations.servicenow.

The ticket key is correlation_id = "watchstander:know:<device>:<finding id>", built from the
score file only, so it does not change with rank, score, date or AI text. Never in a ticket:
evidence D items (raw NVD descriptions), file paths, environment values, costs or attempt
reasons.

Exit codes: 0 all created or already there (or a clean preview); 1 anything else that ran (a
stale or mismatched preview, a skipped finding, unknown, duplicates, rejected, a stopped run);
2 bad arguments, settings or files, or stale/mismatched files with --create.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path

import httpx

from console.integrations import servicenow as sn

from . import brief, sync

KEY_PREFIX = "watchstander:know"
KEY_RE = re.compile(r"[A-Za-z0-9:._-]{1,100}")
MAX_TOP = 20
SHORT_MAX = 160
AI_HEADING = "AI-generated, check before acting."
NO_AI = "No AI explanation is available for this finding."
CORRELATION_DISPLAY = "Watchstander Know"
# Band -> (impact, urgency). ServiceNow works out the priority; we never send it.
IMPACT_URGENCY = {
    "Critical": ("1", "1"),
    "High": ("2", "1"),
    "Medium": ("2", "2"),
    "Low": ("3", "3"),
}


class BadKey(ValueError):
    """A correlation key that does not match KEY_RE."""


def correlation_key(row: Mapping) -> str:
    key = f"{KEY_PREFIX}:{row['device']}:{row['id']}"
    if not KEY_RE.fullmatch(key):
        raise BadKey(key)
    return key


def select(score_doc: Mapping, top: int | None, device: str | None, fid: str | None) -> list:
    """The rows to ticket: one named finding, the top N, or the brief's top 5 by rank."""
    rows = score_doc["rows"]
    if device is not None:
        return [r for r in rows if r["device"] == device and r["id"] == fid][:1]
    ordered = sorted(rows, key=lambda r: r["rank"])
    return ordered[:top] if top is not None else brief.top_rows(rows)


def _text(st: object) -> str:
    if isinstance(st, dict) and isinstance(st.get("text"), str):
        return st["text"].strip()
    return ""


def _cites(item: object, aliases: set[str]) -> bool:
    ids = item.get("finding_ids") if isinstance(item, dict) else None
    return isinstance(ids, list) and any(i in aliases for i in ids)


def ai_lines(explain_doc: Mapping, device: str, fid: str) -> list[str]:
    """The validated plain_english of each risk and step of each action that cites `fid`."""
    for dev in explain_doc["devices"]:
        if dev["device"] != device or dev.get("status") != "validated":
            continue
        ans = dev.get("answer")
        findings = dev.get("findings")
        if not isinstance(ans, dict) or not isinstance(findings, dict):
            return []
        aliases = {k for k, f in findings.items() if isinstance(f, dict) and f.get("id") == fid}
        if not aliases:
            return []
        lines = [f"Risk: {t}" for r in ans.get("risks") or [] if _cites(r, aliases)
                 if (t := _text(r.get("plain_english")))]  # fmt: skip
        lines += [f"Action: {t}" for a in ans.get("actions") or [] if _cites(a, aliases)
                  if (t := _text(a.get("step")))]  # fmt: skip
        return lines
    return []


def _score_text(v: object) -> str:
    return f"{float(v):.1f}" if isinstance(v, int | float) else str(v)


def build_ticket(row: Mapping, key: str, explain_doc: Mapping, score_time: str) -> dict:
    band = str(row["band"])
    impact, urgency = IMPACT_URGENCY.get(band, IMPACT_URGENCY["Low"])
    lines = [
        f"Why: {brief.reason(row)}",
        f"Score: {_score_text(row['score'])} ({band})",
        f"Score time: {score_time}",
        "",
    ]
    ai = ai_lines(explain_doc, row["device"], row["id"])
    lines += [AI_HEADING, *ai] if ai else [NO_AI]
    lines += ["", brief.REVIEW_NOTE, f"Correlation ID: {key}"]
    return {
        "short_description": f"[{band}] {row['device']}: {row['id']}"[:SHORT_MAX],
        "description": "\n".join(lines),
        "impact": impact,
        "urgency": urgency,
        "correlation_id": key,
        "correlation_display": CORRELATION_DISPLAY,
    }


def _top(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number") from None
    if not 1 <= n <= MAX_TOP:
        raise argparse.ArgumentTypeError(f"must be 1 to {MAX_TOP}")
    return n


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    now: Callable[[], datetime] = sync.utc_now,
    transport: httpx.BaseTransport | None = None,
    sleep: sn.Sleep = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.tickets",
        description="Preview (default) or create (--create) ServiceNow incidents for the top "
        "findings, never creating a duplicate.",
    )
    parser.add_argument("--score", type=Path, required=True,
                        help="console.know.score --json file")  # fmt: skip
    parser.add_argument("--explain", type=Path, required=True,
                        help="console.know.explain --json file")  # fmt: skip
    parser.add_argument("--top", type=_top, help=f"the top N findings by rank (1 to {MAX_TOP})")
    parser.add_argument("--device", help="with --id: exactly one finding")
    parser.add_argument("--id", dest="fid", help="with --device: exactly one finding")
    parser.add_argument(
        "--create", action="store_true", help="create the tickets (default: preview, no network)"
    )
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ

    def fail(message: str) -> int:
        print(f"error: {message}", file=sys.stderr)
        return 2

    if (args.device is None) != (args.fid is None):
        return fail("--device and --id go together")
    if args.device is not None and args.top is not None:
        return fail("use --top or --device/--id, not both")
    try:
        score_doc = brief.load_score(args.score)
        explain_doc = brief.load_explain(args.explain)
    except brief.InputError as exc:
        return fail(str(exc))
    checks = brief.check_inputs(score_doc, explain_doc, now())
    rows = select(score_doc, args.top, args.device, args.fid)
    if args.device is not None and not rows:
        return fail("--device/--id: no such finding in the score file")

    problems = 0
    items: list[tuple[str, dict]] = []
    for row in rows:
        try:
            key = correlation_key(row)
        except BadKey:
            print(f"error: finding #{row['rank']} skipped: its correlation key is not valid",
                  file=sys.stderr)  # fmt: skip
            problems += 1
            continue
        items.append((key, build_ticket(row, key, explain_doc, score_doc["generated_at"])))

    if not args.create:
        for w in checks.warnings:
            print(f"warning: {w}", file=sys.stderr)
        print(f"Preview: {len(items)} ticket(s). Nothing is sent without --create.")
        for key, fields in items:
            print()
            print(f"=== {key}")
            for name in ("short_description", "impact", "urgency", "correlation_id",
                         "correlation_display"):  # fmt: skip
                print(f"{name}: {fields[name]}")
            print("description:")
            print("\n".join(f"  {line}" if line else "" for line in
                            fields["description"].split("\n")))  # fmt: skip
        return 1 if checks.stale or checks.mismatch or problems else 0

    if checks.stale or checks.mismatch:
        for w in checks.warnings:
            print(f"warning: {w}", file=sys.stderr)
        return fail("--create refused: refresh the score and explain files first")
    try:
        settings = sn.Settings.from_env(environ)
    except sn.SettingsError as exc:
        return fail(str(exc))

    with sn.Connector(settings, transport=transport, sleep=sleep) as conn:
        outcomes, stop = sn.run(conn, items)
    for o in outcomes:
        detail = f" ({o.kind})" if o.kind and not o.ok else ""
        print(f"{o.key}  {o.status}{detail}  {o.number or '-'}")
        if o.status == sn.UNKNOWN:
            print("  the outcome is not known: run the same command again later (it searches "
                  "first, so this is safe)")  # fmt: skip
        if o.hint:
            print(f"  hint: {o.hint}")
    not_run = len(items) - len(outcomes) - (stop is not None)
    if stop is not None:
        stopped_key = items[len(outcomes)][0]
        number = f" ticket {stop.number}" if stop.number else ""
        print(f"{stopped_key}  stopped: {stop.kind}{number}")
        if stop.hint:
            print(f"  hint: {stop.hint}")
        print("the run stopped; nothing more was created")
    created = sum(o.status in (sn.CREATED, sn.CREATED_CONFIRMED) for o in outcomes)
    exists = sum(o.status in (sn.EXISTS, sn.EXISTS_CLOSED) for o in outcomes)
    other = len(outcomes) - created - exists
    print(f"totals: created {created}, exists {exists}, problems {other + problems}, "
          f"stopped {int(stop is not None)}, not run {not_run}")  # fmt: skip
    return 0 if stop is None and not other and not problems else 1


if __name__ == "__main__":
    sys.exit(main())
