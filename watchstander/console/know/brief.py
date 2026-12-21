"""KNOW-09: the Monday brief, a one-page HTML report built from the score and explain files.

Inputs: the console.know.score JSON (`know-score`, schema 1) and the console.know.explain JSON
(`know-explain`, schema 1). Both are read only. No AI calls, no network, standard library only.
Every string taken from either file goes through html.escape. The page has inline CSS only: no
JavaScript, no external fonts, images or links. Print it to PDF from a browser.

Numbers (counts, bands, scores) always come from the score file, never from AI text. The raw
NVD descriptions (explain evidence D items), file paths, environment values, usage-log contents
and attempt reasons are never put in the page.

Exit codes: 0 ok; 1 the score file is older than 24 hours, the two files come from different
runs, or a device's explanation is unavailable; 2 bad arguments or input files.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html import escape
from pathlib import Path

from . import cache, score, sync

DEFAULT_ORG = "TEK EXEC lab"
TITLE = "Watchstander Monday brief"
TOP = 5
STALE_AFTER = timedelta(hours=24)
FILE_MODE = 0o600
BUILT_PREFIX = '<p class="built">Built at '
REVIEW_NOTE = (
    "AI-generated text is checked against the evidence by code, but a person should review it "
    "before acting. Not a compliance or certification statement."
)
TERMS = (
    ("KEV", "the CISA Known Exploited Vulnerabilities list: flaws attackers are known to use"),
    ("EPSS", "the Exploit Prediction Scoring System: the predicted chance of an attack soon"),
    ("CVSS", "the Common Vulnerability Scoring System: how severe a flaw is, from 0 to 10"),
    ("NVD", "the US National Vulnerability Database, where the flaw descriptions come from"),
    ("EOL", "end of life: the vendor no longer ships fixes for the software"),
)
EXPOSURE_REASON = {
    score.UNKNOWN: "exposure not yet checked",
    score.REACHABLE: "reachable",
    score.MANAGEMENT_ONLY: "reachable only from the management network",
    score.FEATURE_OFF: "the feature it needs is off",
}
APPLICABILITY_REASON = {
    "confirmed": "confirmed by the vendor",
    "listed": "listed by NVD, not confirmed",
    "unknown": "not confirmed for this device",
}


class InputError(ValueError):
    """An input file is missing, unreadable or of the wrong kind or schema."""


def esc(value: object) -> str:
    return escape(str(value), quote=True)


# --- input ---------------------------------------------------------------------------------------


def _load(path: Path, kind: str, flag: str) -> dict:
    try:
        doc = json.loads(path.expanduser().read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InputError(f"{flag}: file not found") from exc
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise InputError(f"{flag}: not readable JSON") from exc
    if not isinstance(doc, dict) or doc.get("kind") != kind or doc.get("schema") != 1:
        raise InputError(f"{flag}: not a {kind} schema 1 file")
    return doc


def load_score(path: Path) -> dict:
    doc = _load(path, "know-score", "--score")
    rows = doc.get("rows")
    if not isinstance(rows, list) or not isinstance(doc.get("generated_at"), str):
        raise InputError("--score: rows or generated_at missing")
    need = {"rank", "device", "id", "band", "score", "components", "applicability", "inputs"}
    for n, row in enumerate(rows, 1):
        ok = isinstance(row, dict) and need <= row.keys()
        if not ok or not isinstance(row["components"], dict) or not isinstance(row["inputs"], dict):
            raise InputError(f"--score: row {n} is incomplete")
    if not isinstance(doc.get("assets", {}), dict):
        raise InputError("--score: assets is not a table")
    return doc


def load_explain(path: Path) -> dict:
    doc = _load(path, "know-explain", "--explain")
    devices = doc.get("devices")
    if not isinstance(devices, list):
        raise InputError("--explain: devices missing")
    for n, d in enumerate(devices, 1):
        if not isinstance(d, dict) or not isinstance(d.get("device"), str):
            raise InputError(f"--explain: device {n} is incomplete")
        if d.get("status") == "validated":
            ans = d.get("answer")
            if not isinstance(ans, dict) or not isinstance(d.get("findings"), dict):
                raise InputError(f"--explain: device {n} is validated but has no answer")
        elif d.get("status") != "unavailable":
            raise InputError(f"--explain: device {n} has an unknown status")
    return doc


def _parse_time(text: object) -> datetime | None:
    try:
        return datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


@dataclass(frozen=True)
class Checks:
    stale: bool
    mismatch: bool
    unavailable: tuple[str, ...]

    @property
    def warnings(self) -> list[str]:
        out = []
        if self.stale:
            out.append(
                "The score file is more than 24 hours old (or has no time). Run "
                "console.know.score again before acting on it."
            )
        if self.mismatch:
            out.append(
                "The score file and the explain file come from different runs. The "
                "explanations may describe older or newer data than the numbers shown."
            )
        if self.unavailable:
            out.append(
                "The AI explanation was not available for: " + ", ".join(self.unavailable) + "."
            )
        return out


def check_inputs(score_doc: Mapping, explain_doc: Mapping, now: datetime) -> Checks:
    when = _parse_time(score_doc.get("generated_at"))
    stale = when is None or now - when > STALE_AFTER
    mismatch = explain_doc.get("score_generated_at") != score_doc.get("generated_at")
    unavailable = tuple(
        d["device"] for d in explain_doc["devices"] if d.get("status") != "validated"
    )
    return Checks(stale, mismatch, unavailable)


# --- code-built text -----------------------------------------------------------------------------


def _num(v: object) -> float:
    return float(v) if isinstance(v, int | float) else 0.0


def reason(row: Mapping) -> str:
    """One short reason built only from the row's components and inputs."""
    c, i = row["components"], row["inputs"]
    parts = []
    if _num(c.get("kev")) > 0:
        parts.append("on the known-exploited list (KEV)")
    if _num(c.get("likely_exploit")) > 0:
        parts.append("likely to be exploited soon (EPSS)")
    elif isinstance(i.get("percentile"), int | float) and i["percentile"] >= 0.9:
        parts.append(f"in the top {max(1, round((1 - i['percentile']) * 100))}% for predicted "
                     "attacks (EPSS)")  # fmt: skip
    cvss = row.get("cvss_used")
    if isinstance(cvss, int | float) and cvss >= 7:
        parts.append(f"{'critical' if cvss >= 9 else 'high'} severity (CVSS {cvss:g})")
    if _num(c.get("eol")) > 0:
        parts.append("vendor no longer fixes this software (EOL)")
    exposure = i.get("exposure") or score.UNKNOWN
    parts.append(EXPOSURE_REASON.get(exposure, "exposure not recorded"))
    if _num(c.get("controls")) < 0:
        parts.append("compensating controls recorded")
    parts.append(APPLICABILITY_REASON.get(row.get("applicability"), "applicability not stated"))
    return "; ".join(parts)


def band_tag(band: object) -> str:
    b = str(band)
    cls = b.lower() if b in score.BANDS else "none"
    return f'<span class="band {esc(cls)}">{esc(b)}</span>'


def _score_text(v: object) -> str:
    return f"{float(v):.1f}" if isinstance(v, int | float) else esc(v)


# --- page ----------------------------------------------------------------------------------------

CSS = """
@page { size: letter; margin: 0.5in; }
body { font-family: Georgia, "Times New Roman", serif; color: #1a1a1a; max-width: 7.6in;
  margin: 0 auto; padding: 0.3in; font-size: 9.5pt; line-height: 1.3; }
h1 { font-size: 20pt; margin: 0 0 2pt; }
h2 { font-size: 12.5pt; border-bottom: 1.5px solid #333; margin: 12pt 0 4pt; padding-bottom: 2pt; }
h3 { font-size: 11pt; margin: 8pt 0 3pt; }
h4 { font-size: 9.5pt; margin: 5pt 0 1pt; }
p { margin: 3pt 0; }
ul, ol { margin: 3pt 0 3pt 16pt; padding: 0; }
li { margin: 1pt 0; }
table { border-collapse: collapse; width: 100%; font-size: 9.5pt; }
th, td { border: 1px solid #999; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #eee; }
td.num { text-align: right; white-space: nowrap; }
.meta { color: #444; margin: 0; }
.label { display: inline-block; border: 1.5px solid #333; padding: 1pt 6pt; font-weight: bold;
  font-size: 9.5pt; margin-top: 4pt; }
.terms { font-size: 9pt; color: #333; border-left: 3px solid #999; padding-left: 8pt;
  margin-top: 8pt; }
.warn { border: 2px solid #8a1c1c; background: #fdecea; padding: 5pt 8pt; margin: 8pt 0;
  font-weight: bold; }
.band { display: inline-block; padding: 0 5pt; border-radius: 3pt; font-weight: bold;
  font-size: 9pt; border: 1px solid #333; font-family: Arial, Helvetica, sans-serif; }
.band.critical { background: #8a1c1c; color: #fff; }
.band.high { background: #e0752d; color: #000; }
.band.medium { background: #f2d24b; color: #000; }
.band.low { background: #cfe3cf; color: #000; }
.band.none { background: #fff; color: #000; }
.cite { color: #777; font-size: 8pt; font-family: Arial, Helvetica, sans-serif; }
.findings { font-size: 8.5pt; color: #222; margin: 1pt 0; }
.finding { white-space: nowrap; }
.kind { font-weight: bold; text-transform: uppercase; font-size: 8.5pt; }
.device { break-inside: avoid; page-break-inside: avoid; }
.unavailable { border: 1.5px dashed #555; padding: 4pt 8pt; }
footer { margin-top: 18pt; border-top: 1px solid #999; padding-top: 6pt; font-size: 8.5pt;
  color: #333; }
footer ul { margin-left: 14pt; }
.built { color: #666; }
@media print { body { padding: 0; } h2 { break-after: avoid; page-break-after: avoid; } }
""".strip()


def _cites(ids: object) -> str:
    if not isinstance(ids, list) or not ids:
        return ""
    return " " + " ".join(f'<span class="cite">[{esc(i)}]</span>' for i in ids)


def _statement(st: object) -> str:
    if not isinstance(st, dict):
        return ""
    return esc(st.get("text", "")) + _cites(st.get("citations"))


def _rows_by_key(score_doc: Mapping) -> dict[tuple[str, str], dict]:
    return {(r["device"], r["id"]): r for r in score_doc["rows"]}


def _finding_line(dev: Mapping, fid: str, by_key: Mapping) -> str:
    f = (dev.get("findings") or {}).get(fid)
    if not isinstance(f, dict):
        return f'<span class="finding">{esc(fid)}: not in the explain file</span>'
    row = by_key.get((dev["device"], f.get("id")))
    if row is None:
        return (f'<span class="finding"><span class="cite">[{esc(fid)}]</span> {esc(f.get("id"))}: '
                "not in this score file</span>")  # fmt: skip
    kev = "; on KEV" if row["inputs"].get("kev") == "yes" else ""
    return (
        f'<span class="finding"><span class="cite">[{esc(fid)}]</span> {esc(row["id"])} '
        f"{band_tag(row['band'])} score {_score_text(row['score'])}; "
        f"{esc(APPLICABILITY_REASON.get(row['applicability'], row['applicability']))}{kev}</span>"
    )


def _device_section(dev: Mapping, by_key: Mapping) -> list[str]:
    name = esc(dev["device"])
    out = ['<section class="device">', f"<h3>{name}</h3>"]
    ans = dev.get("answer")
    if dev.get("status") != "validated" or not isinstance(ans, dict):
        out.append('<div class="unavailable">')
        out.append(
            f"<p><strong>The AI explanation for {name} was not available.</strong> "
            "The lines below are built by code from the score file.</p>"
        )
        lines = dev.get("fallback") or []
        out.append("<ul>" + "".join(f"<li>{esc(x)}</li>" for x in lines if str(x).strip())
                   + "</ul>")  # fmt: skip
        out += ["</div>", "</section>"]
        return out
    out.append(f"<p><strong>{_statement(ans.get('headline'))}</strong></p>")
    out.append("<h4>Situation</h4><ul>")
    out += [f"<li>{_statement(s)}</li>" for s in ans.get("situation") or []]
    out.append("</ul><h4>Risks</h4><ol>")
    for r in ans.get("risks") or []:
        if not isinstance(r, dict):
            continue
        ids = [x for x in r.get("finding_ids") or [] if isinstance(x, str)]
        out.append(
            f"<li><strong>{_statement(r.get('title'))}</strong>"
            + '<p class="findings">'
            + " &middot; ".join(_finding_line(dev, fid, by_key) for fid in ids)
            + "</p>"
            f"<p>{_statement(r.get('plain_english'))}</p>"
            f"<p><em>Why it ranks here:</em> {_statement(r.get('why_ranked_here'))}</p></li>"
        )
    out.append("</ol><h4>Actions, in order</h4><ol>")
    for a in ans.get("actions") or []:
        if isinstance(a, dict):
            out.append(f'<li><span class="kind">{esc(a.get("kind", ""))}</span> '
                       f"{_statement(a.get('step'))}</li>")  # fmt: skip
    out.append("</ol>")
    out.append(f'<p class="label">{esc(dev.get("label") or "AI-generated, check before acting.")}'
               "</p>")  # fmt: skip
    out.append("</section>")
    return out


def render(
    score_doc: Mapping, explain_doc: Mapping, checks: Checks, org: str, built_at: str
) -> str:
    """The whole page. Pure: the same inputs give the same bytes."""
    rows = score_doc["rows"]
    by_key = _rows_by_key(score_doc)
    assets = score_doc.get("assets") or {}
    devices = explain_doc["devices"]
    label = explain_doc.get("label") or "AI-generated, check before acting."
    when = _parse_time(score_doc.get("generated_at"))
    date = when.strftime("%A %d %B %Y, %H:%M UTC") if when else "unknown"
    h: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{esc(TITLE)}</title>",
        f"<style>\n{CSS}\n</style>",
        "</head>",
        "<body>",
        "<header>",
        f"<h1>{esc(TITLE)}</h1>",
        f'<p class="meta">{esc(org)}</p>',
        f'<p class="meta">Score generated {esc(date)}</p>',
        f'<p class="label">Device explanations: {esc(label)}</p>',
        '<p class="terms">Terms used: '
        + "; ".join(f"<strong>{esc(k)}</strong> = {esc(v)}" for k, v in TERMS)
        + ".</p>",
        "</header>",
    ]
    h += [f'<p class="warn">Warning: {esc(w)}</p>' for w in checks.warnings]

    # At a glance (numbers from the score file only)
    h += [
        "<h2>This week at a glance</h2>",
        "<table><thead><tr><th>Device</th><th>Findings</th><th>Critical</th><th>High</th>"
        "<th>On KEV</th><th>Explanation</th></tr></thead><tbody>",
    ]
    shown = [d["device"] for d in devices]
    for name in shown:
        mine = [r for r in rows if r["device"] == name]
        crit = sum(r["band"] == "Critical" for r in mine)
        high = sum(r["band"] == "High" for r in mine)
        kev = sum(r["inputs"].get("kev") == "yes" for r in mine)
        dev = next(d for d in devices if d["device"] == name)
        status = ("validated (AI)" if dev.get("status") == "validated"
                  else "not available")  # fmt: skip
        h.append(
            f"<tr><td>{esc(name)}</td><td class='num'>{len(mine)}</td>"
            f"<td class='num'>{crit}</td><td class='num'>{high}</td><td class='num'>{kev}</td>"
            f"<td>{esc(status)}</td></tr>"
        )
    h.append("</tbody></table>")
    quiet = [d for d in score.DEVICES if d not in shown and not any(r["device"] == d
             for r in rows)]  # fmt: skip
    if quiet:
        h.append(f"<p>No ranked findings: {esc(', '.join(quiet))}.</p>")

    # Do these first (code only)
    h += [
        "<h2>Do these first</h2>",
        "<p>The five highest-ranked findings across all devices, from the score file. "
        "No AI text in this section.</p>",
        "<table><thead><tr><th>#</th><th>Device</th><th>ID</th><th>Band</th><th>Score</th>"
        "<th>Why</th></tr></thead><tbody>",
    ]
    for row in top_rows(rows):
        h.append(
            f"<tr><td class='num'>{esc(row['rank'])}</td><td>{esc(row['device'])}</td>"
            f"<td>{esc(row['id'])}</td><td>{band_tag(row['band'])}</td>"
            f"<td class='num'>{_score_text(row['score'])}</td><td>{esc(reason(row))}</td></tr>"
        )
    h.append("</tbody></table>")

    # Per device
    h.append("<h2>Device by device</h2>")
    h.append(
        '<p>Gray tags such as <span class="cite">[F1]</span> name the evidence each '
        "sentence was checked against. Band and score come from the score file.</p>"
    )
    for dev in devices:
        h += _device_section(dev, by_key)

    # Not checked yet
    h += ["<h2>What we have not checked yet</h2>", "<ul>"]
    for dev in devices:
        ans = dev.get("answer") if dev.get("status") == "validated" else None
        for u in (ans or {}).get("unknowns") or []:
            h.append(f"<li><strong>{esc(dev['device'])}:</strong> {_statement(u)}</li>")
    for name in score.DEVICES:
        a = assets.get(name)
        if isinstance(a, dict) and a.get("exposure") == score.UNKNOWN:
            h.append(
                f"<li><strong>{esc(name)}:</strong> Nobody has checked yet which of its "
                "services can be reached, so its default exposure is unknown "
                "(built by code from the device facts).</li>"
            )
    h.append("</ul>")

    # Footer
    cost = explain_doc.get("run_total_usd")
    month = explain_doc.get("month_total_usd")
    reqs = explain_doc.get("requests")
    cost_text = (
        f"${float(cost):.4f} for {esc(reqs)} requests"
        if isinstance(cost, int | float)
        else "not recorded"
    )
    if isinstance(cost, int | float) and cost == 0 and reqs == 0:
        cost_text += " (answers came from the cache)"
    if isinstance(month, int | float):
        cost_text += f"; month to date ${float(month):.4f}"
    h += [
        "<footer>",
        f"<p><strong>{esc(REVIEW_NOTE)}</strong></p>",
        f"<p>Model: {esc(explain_doc.get('model', 'unknown'))}; prompt version: "
        f"{esc(explain_doc.get('prompt_version', 'unknown'))}; AI cost of the explain run: "
        f"{cost_text}.</p>",
        f"<p>Score config: {esc(score_doc.get('config_version', 'unknown'))}; explain run: "
        f"{esc(explain_doc.get('generated_at', 'unknown'))}.</p>",
        "<p>Data freshness:</p><ul>",
    ]
    h += [f"<li>{esc(x)}</li>" for x in score_doc.get("freshness") or []]
    h += [
        "</ul>",
        f"<p>{esc(score_doc.get('notice', ''))}</p>",
        f"{BUILT_PREFIX}{esc(built_at)}</p>",
        "</footer>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(h)


def top_rows(rows: Sequence[Mapping]) -> list[Mapping]:
    return sorted(rows, key=lambda r: r["rank"])[:TOP]


# --- output and CLI ------------------------------------------------------------------------------


def write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
    try:
        os.fchmod(fd, FILE_MODE)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def main(argv: Sequence[str] | None = None, now: Callable[[], datetime] = sync.utc_now) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m console.know.brief",
        description="Build the Monday brief (one HTML page) from the score and explain files.",
    )
    parser.add_argument("--score", type=Path, required=True, help="console.know.score --json file")
    parser.add_argument("--explain", type=Path, required=True,
                        help="console.know.explain --json file")  # fmt: skip
    parser.add_argument("--out", type=Path, required=True, help="the HTML file to write")
    parser.add_argument(
        "--org", default=DEFAULT_ORG, help=f"organization (default {DEFAULT_ORG!r})"
    )
    args = parser.parse_args(argv)

    def fail(message: str) -> int:
        print(f"error: {message}", file=sys.stderr)
        return 2

    if not args.org.strip():
        return fail("--org must not be empty")
    if problem := score.json_path_problem(args.out):
        return fail(f"--out {problem}; write it outside the repository")
    try:
        score_doc = load_score(args.score)
        explain_doc = load_explain(args.explain)
    except InputError as exc:
        return fail(str(exc))
    when = now()
    checks = check_inputs(score_doc, explain_doc, when)
    page = render(score_doc, explain_doc, checks, args.org.strip(), cache.format_time(when))
    out = args.out.expanduser()
    try:
        write_private(out, page)
    except OSError:
        return fail("--out could not be written")
    print(f"wrote {out}")
    print(f"devices: {len(explain_doc['devices'])}")
    for w in checks.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 1 if checks.stale or checks.mismatch or checks.unavailable else 0


if __name__ == "__main__":
    sys.exit(main())
