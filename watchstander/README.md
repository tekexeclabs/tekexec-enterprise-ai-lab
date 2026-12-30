# Watchstander sensor

Part of TEK EXEC Watchstander (plan v4): the **sensor** runs in the lab on mon1 and only reads
from lab devices. This first piece is task **SEN-01 "hello inventory"**, the milestone M1 gate:
one screen showing FW1, SW1, the SRV1 iDRAC and SRV1 Proxmox with model, software version,
status and last-seen time.

The console code (starting with the vulnerability-triage module, `console/know/`) runs on the laptop for now and later in the cloud console; it never runs on mon1.

Version 0.2.0 adds **SEN-02 / SEN-07**: `python -m sensor.fw1_snapshot` collects FW1's system
info, running config and config log, redacts them in memory, and stores only the redacted
output, root-only, in `/var/lib/watchstander/fw1/`. See
[ADR 0002](docs/decisions/0002-redaction-and-pseudonyms.md).

Version 0.2.1 changes only diagnostics: when the final redaction check fails, it logs **where**
each hit is (document, tag path, part, length, character classes), never the value.
Redaction itself is unchanged.

Version 0.2.2 fixes the false positive that 0.2.1 located on mon1: tag paths of unrecognised
fields such as `config/devices/entry/vsys/entry/profiles` (40 letters and `/`) looked like a
base64 blob in `manifest.json`. These manifest keys now get the blob check one `/` segment at
a time. Redacted running-config, system-info and config-log output is unchanged.

Version 0.3.0 adds **KNOW-01**, the first console code: `console/know/normalize.py` turns a
hello_inventory row into a product key, parsed version parts (PAN-OS hotfix `-hN`; IOS
throttle, train, rebuild and respin letters), a comparable ordering and a list of NVD CPE 2.3
candidates. Standard library only, no imports from `sensor`, and nothing on mon1 calls it yet.

Version 0.4.0 adds **KNOW-02**: the Palo Alto Networks advisories that affect a PAN-OS version.
Run it from `watchstander/` on the dev machine (or later the console), **not on mon1**:

```sh
uv run python -m console.know.feeds.panos_adv --version 9.1.15-h1 --platform PA-220
```

It reads the public `https://security.paloaltonetworks.com/json` feed (User-Agent
`know-feed-client/1.0`, or `--user-agent`) and keeps the raw items in
`~/.cache/watchstander/know` (or `--cache-dir`). `--offline` uses only that cache. If a refresh
fails, the old cache is kept and shown as `stale=yes`; a cache older than 24 h is also stale.
- **RESULT:** `affected`; `other-platform` (the version matches, but the advisory names other
  platforms: read these, because names are compared literally and `PA-800` does not match
  `PA-820`); or `unknown` (the feed's text was not understood: check it by hand).
- **Exit code:** 0 ok; 1 stale data, any unknown, or cache not written; 2 no data or bad
  arguments.

Version 0.5.0 adds **KNOW-05**: CISA KEV and FIRST EPSS, synced into the same cache and joined
with the KNOW-02 list. Run from `watchstander/` on the laptop, **not on mon1**:

```sh
uv run python -m console.know.sync            # [--cve CVE-2024-3400 ...] [--offline]
uv run python -m console.know.enrich --version 9.1.15-h1 --platform PA-220   # [--offline]
```

- **sync** refreshes the KEV catalog (one GET of
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`,
  conditional on the cached copy), collects the CVE IDs from every cached
  `panos_adv/*.json` plus `--cve`, and fetches their scores from
  `https://api.first.org/data/v1/epss` (at most 100 CVEs and 1900 URL characters per request).
  It prints one `kev:` and one `epss:` line. **Exit code:** 0 ok; 1 degraded (stale, a cache not
  written, malformed KEV rows, a failed or partial EPSS refresh, CVEs without an EPSS lookup);
  2 no usable data or bad arguments.
- **enrich** refreshes the advisories and runs the same sync (or, with `--offline`, reads the
  caches), then prints `ID RESULT SEVERITY SCORE KEV KEV_ADDED KEV_DUE RANSOMWARE EPSS PCTL
  EPSS_DATE NOTE`. Rows keep the KNOW-02 order (CVSS score, then ID), which is **not a priority
  order**. The footer gives the KEV `catalogVersion`/`dateReleased`, `fetched_at` and `stale` of
  each source, the PAN-SA IDs that have no CVE (so no KEV or EPSS), and counts. **Exit code** as
  KNOW-02; an unknown KEV or EPSS answer counts as unknown.
- **Unknown is never safe:** `KEV` is `yes`, `no` or `unknown` (no catalog, or the CVE is named in
  a malformed row: NOTE `kev-malformed-row`). A CVE without an EPSS score shows `unknown` with
  NOTE `epss-not-in-epss`, `epss-not-looked-up` or `epss-malformed`, never `0`. `RANSOMWARE` is
  KEV's `knownRansomwareCampaignUse`: `Known`, `Unknown`, or `?` for any other value.
- **Failures:** an EPSS refresh writes the cache only if every batch succeeded; otherwise the old
  cache is used and shown as stale. A KEV reply whose `count` differs from its rows is treated as
  truncated and rejected. Logs go to stderr as short classes (`kev: refresh failed (timeout)`,
  `epss: batch 2 of 3 failed (http-503)`).
- **Daily run:** the future hook is a scheduled console-worker job that calls `sync.main()`
  (architecture doc 03), not a timer on mon1. Until the console exists, run sync by hand on the
  laptop.
- **Fact (verified 2026-12-16 with curl):** the KEV feed answers 304 to `If-Modified-Since`, but
  not to `If-None-Match` alone; sync sends both. The EPSS API's default `limit` is 100 (header
  `x-limit: 100`), so sync always sets `limit` and checks `total`.

Version 0.6.0 adds **KNOW-04**: an NVD CVE API 2.0 connector and a cross-check report. Run it
from `watchstander/` on the laptop, **not on mon1**. The NVD API key is read from the
environment variable `NVD_API_KEY`; uv loads it from the git-ignored `watchstander/.env` file,
with no new dependency:

```sh
uv run --env-file .env python -m console.know.crosscheck --panos 9.1.15-h1 --platform PA-220 \
    --ios "15.0(2)SE10a" --idrac8 2.86.86.86 --pve 9.3.1          # [--offline]
uv run --env-file .env python -m console.know.sync --nvd paloaltonetworks:pan-os=9.1.15-h1
```

- **What it asks NVD** (`https://services.nvd.nist.gov/rest/json/cves/2.0`):
  - PAN-OS, both iDRAC8 product names and Proxmox VE: every CVE listed for the product
    (`virtualMatchString=cpe:2.3:o:paloaltonetworks:pan-os`, no version). Each record's
    `configurations` are judged locally with the KNOW-01 ordering (`feeds/nvd_config.py`).
  - Also NVD's own match for the KNOW-01 CPE (`cpeName=...`), shown as `NVD_MATCH`.
  - **SW1 IOS: only `cpeName`**. The result is NVD's own match; Cisco openVuln (KNOW-03) will
    become the IOS authority.
  - For PAN-OS CVEs that Palo Alto lists but the product query did not return: one `cveIds=`
    lookup, to give the reason.
- **Results:** `affected`, `not-affected`, `conditional` or `unknown`.
  - `conditional`: the configuration needs another product we can't see (an `AND` with a
    hardware platform, or a component running on our product).
  - A range bound or version that does not parse is `unknown`, never `not-affected`.
  - PAN-OS update field: `-` = no hotfix, `hN` = that hotfix, `*` = any hotfix.
  - PAN-OS two-part bounds such as `7.1` (common in older NVD records) are compared at
    major.minor only, never read as `7.1.0`: 9.1 against an end of `7.1` or a start of `10.0`
    is decided; an equal major.minor (9.1 against `9.1`) stays `unknown` (NOTE
    `two-part-bound`). Each bound gives yes, no or unknown, and one definite "no" decides.
  - NOTE `ordering-differs`: our result and NVD's `cpeName` match disagree.
- **crosscheck** prints:
  - for PAN-OS, the groups `both` / `nvd-only` / `vendor-only` / `unknown`, with a reason
    (`vendor-feed-no-row`, `nvd-open-start-range`, `vendor-other-platform`,
    `vendor-not-affected`, `nvd-no-product-cpe`, `nvd-not-affected`, `not-analyzed:<status>`,
    `not-in-nvd`, ...);
  - unranked sections (CVE ID order) for SW1, iDRAC8 and Proxmox;
  - the footer `api-key=present|absent` and NVD's notice: "This product uses data from the NVD
    API but is not endorsed or certified by the NVD."
  - **Exit code:** 0 ok; 1 stale data, a failed query, a cache not written, or any `unknown` or
    `conditional` row; 2 no data or bad arguments.
- **sync** refreshes every cached NVD query (`~/.cache/watchstander/know/nvd/*.json`) plus the
  queries for each `--nvd KEY=VERSION`. It prints an `nvd:` line only when there are NVD
  queries, so a sync without NVD looks as in 0.5.0. A failed query makes the run degraded
  (exit 1).
- **API key:**
  - Sent as given, only in the `apiKey` header. It never goes into a URL, log line, cache file
    or error, and `api-key=present|absent` is all that is ever printed about it.
  - No key: requests are 6.5 s apart (NVD: 5 requests per rolling 30 s). With a key: 1.0 s
    (50 per 30 s).
  - A key NVD rejects (404 `message: Invalid apiKey.`) is reported as `api-key-invalid`. There
    is no retry and no silent retry without the key; the stale cache is used if there is one
    (exit 1), otherwise exit 2.
- **Rate limits and failures:** 403, 429 and 5xx are retried twice, 35 s apart (NVD does not
  document which status it uses when over the limit). Every page is checked: `startIndex`, a
  `totalResults` that matches page 1, and the item count. A run that fails leaves the cache
  as it was.
- **Cache:** one JSON file per query, raw records, 24 h until stale. A cache younger than 2 h is
  used without a request (NVD best practice). NVD sends no ETag or Last-Modified, so a refresh
  is always a full fetch.
- **Size limit:** the largest reply recorded on 2026-12-16 was **7,745,170 bytes** (the `cpeName`
  reply for IOS 15.0(2)SE10a, 101 CVEs). The full PAN-OS product reply was 2,685,420 bytes
  (239 CVEs). The per-page limit is 32 MiB, about 4x the largest.
- **Facts (verified 2026-12-16):**
  - From the NVD developer pages (read from the site's own script bundle, because the pages
    load their text with JavaScript): endpoint, `apiKey` header, rate limits, 2,000 results
    per page maximum, the `cpeName`/`virtualMatchString` rules, and the notice.
  - From NVD's JSON schema: the field names (`cvssMetricV31`/`V40`/`V30`/`V2`,
    `type` Primary/Secondary, `versionStart*`/`versionEnd*`).
  - From live requests without a key:
    - no ETag or Last-Modified;
    - 404 plus a `message` header for a bad key or parameter;
    - `cpeName` also matches ranges for versions missing from the CPE dictionary;
    - `virtualMatchString` **with** a version gave wrong answers both ways, so it is not used;
    - the escaped IOS parentheses, sent as `15.0%5C%282%5C%29se10a`, return the same 101 CVEs
      as the recording that sent literal parentheses (live crosscheck run with the key);
    - NVD does **not** treat Proxmox `7.2-3` as `7.2.3` (KNOW-01 does).
- **Primary CVSS:** v3.1, then v4.0, v3.0, v2. Within one version: NVD's own Primary score, then
  any Primary, then Secondary. The `VER` column says which version was used.
- **Assumption:** NVD uses 403 or 429 when over the limit (not documented; both handled).
- **Known gap:** CVEs that NVD has not analysed have no CPEs, so no CPE query finds them.
- **Daily run:** console worker later; laptop now, through `console.know.sync` (as KEV/EPSS).

Version 0.7.0 adds **KNOW-07**: a deterministic exposure score that ranks every finding on the
four lab devices ("patch this first") and shows how each score was made. Run it from
`watchstander/` on the laptop, **not on mon1**:

```sh
uv run --env-file .env python -m console.know.score --panos 9.1.15-h1 --platform PA-220 \
    --ios "15.0(2)SE10a" --idrac8 2.86.86.86 --pve 9.3.1 \
    [--top 15] [--json ~/know-score.json] [--offline]
```

- **No new feed code.** Rows come from the KNOW-04 fetch/evaluate code and the KNOW-02/04
  cross-check (`crosscheck.gather_panos`, which crosscheck itself also uses). KEV and EPSS come
  from `sync.run`, called with **every ranked CVE ID**: SW1's CVEs and FW1's NVD-only CVEs are
  now looked up too (before, only FW1's vendor CVEs were).
- **What is ranked** (one row per device + ID):
  - FW1: the vendor says `affected` or `unknown`, or NVD says `affected`, `conditional` or
    `unknown` (this includes NVD-only CVEs). Only rows the vendor marks `other-platform` are
    left out; the footer counts and names them. Palo Alto advisories without a CVE ID (PAN-SA)
    are ranked with the vendor's score; KEV and EPSS are `n/a` for them.
  - SW1: every CVE from NVD's own `cpeName` match.
  - iDRAC8 and Proxmox: `affected`, `conditional` and `unknown`.
  - `not-affected` rows are not ranked.
- **APPLICABILITY:** `confirmed` (the vendor says affected), `listed` (only NVD says affected or
  conditional), `unknown`. The NOTE column keeps the existing crosscheck group, results and
  reason.
- **Score** (0-100, rounded to 1 decimal). The weights live in `console/know/scoring.toml`
  (read with the standard library's `tomllib`):

  | Component | Points |
  | --- | --- |
  | `cvss` | CVSS / 10 x 40. NVD's score (`nvd.pick_cvss`) first, else the vendor's |
  | `kev` | +30 if on CISA KEV |
  | `epss` | EPSS percentile x 20 |
  | `likely_exploit` | +15 if the EPSS probability is >= 0.50 and the CVE is not on KEV |
  | `exposure` | +10 reachable; +10 unknown (assumed); -15 management-only; -30 feature-off (0.7.1) |
  | `eol` | +10 if the device's software no longer gets fixes |
  | `controls` | -10 per recorded compensating control, at most -20 |

  Bands: Critical >= 70, High >= 50, Medium >= 30, Low < 30. The components always add up to
  the score before it is clamped to 0-100.
- **Unknown is never low.** A missing CVSS counts as 7.0 and a missing or `n/a` EPSS percentile
  as 0.50. An unknown KEV answer adds nothing. Each of these, plus an unknown exposure or
  support status, is named in the ASSUMED column. A row with unknown applicability or any
  assumption is never banded below Medium; the number itself is not changed, and the band is
  marked `*`.
- **Why `likely_exploit` exists:** without it, Terrapin (CVE-2023-48795: CVSS 6.0, EPSS 0.94,
  management-only on FW1) scores 39 = Medium, although it is FW1's most likely flaw to be
  exploited. With it, it scores 54 = High. (Live on 2026-12-21, with NVD's CVSS 5.9, it was 53.6
  High.) KEV and `likely_exploit` are never both added: KEV already says "exploited".
- **Order:** band, score, EPSS probability, CVSS (each descending), then device (FW1, SW1,
  iDRAC8, Proxmox), then ID. The same input always gives the same order.
- **Device facts** live in `console/know/assets.toml`: support status (`fixes`), exposure (a
  device default plus per-CVE overrides) and compensating controls, each with a source and a
  review date (2026-12-21). An unreadable, incomplete or invalid `scoring.toml` or
  `assets.toml` stops the run with a clear `error: config: ...` line and exit 2.
  - Fact: FW1 PAN-OS 9.1 reached end of life on 2024-06-30. PAN-OS 10.2 is the last supported
    OS for the PA-220 (hardware end of life 2028-01-31). Whether we can download it: Must
    check (needs vendor support access).
  - Fact: SW1's Catalyst 2960G software maintenance ended 2015-07-31 (last support
    2017-07-31). iDRAC8 software maintenance ended February 2024 (last firmware 2.86.86.86).
  - Assumption: Proxmox VE 9 still gets fixes (end-of-life date: Must check).
  - Exposure: FW1 and SW1 `unknown` (Must check); iDRAC8 and Proxmox `management-only`
    ([FW1 policy](../docs/network/fw1-policy.md)). Terrapin on FW1 is `management-only`: it
    concerns FW1's SSH server, and no FW1 data interface has a management profile allowing SSH
    (checked 2026-12-21 in the [power-on log](../docs/inventory/power-on-log.md) and
    [FW1 outside interface](../docs/network/fw1-outside.md)).
  - **0.7.1 (KNOW-07b): proven exposure facts.** New exposure value `feature-off`, weight
    `exposure_feature_off = -30` (`scoring.toml` version `know-07.2`; no other weight changed).
    It means the feature this CVE needs is proven off on this device. It is not an
    assumption, and it is a per-CVE override only: `assets.toml` refuses it as a device
    default (`error: config: ...`, exit 2). Four overrides, each checked on 2026-12-21 against
    the repo documents named here:
    - FW1 CVE-2026-109618, CVE-2026-109619 and CVE-2026-0322: `management-only`. Each concerns
      the PAN-OS management web interface. FW1's outside interface has no management profile,
      and a TCP 443 test from the home network failed (Day 10;
      [FW1 outside interface](../docs/network/fw1-outside.md),
      [FW1 policy](../docs/network/fw1-policy.md)). Vendor pages:
      https://security.paloaltonetworks.com/CVE-2026-109618 and
      https://security.paloaltonetworks.com/CVE-2026-0322.
    - SW1 CVE-2017-3881: `feature-off`. The attack needs an incoming Telnet connection; SW1's
      VTY lines 0-15 are `transport input ssh` ([SW1 hardening](../docs/network/sw1-hardening.md)).
      Vendor page: https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-20170317-cmp.html.
  - **Must check in the next lab session** (not proven yet, so these stay `unknown`): SNMP,
    Smart Install and DHCP on SW1; GlobalProtect on FW1.
  - No compensating controls are recorded. Network restriction is already counted in
    `exposure`, so it is never recorded again as a control.
- **Table:** RANK, DEVICE, ID, BAND, SCORE, the seven components, APPLICABILITY, ASSUMED, NOTE.
  Top 15 by default (`--top N`). The footer always shows, for all rows: totals per device and
  band, KEV hits per device, assumption counts, applicability counts, excluded rows, a lookup
  line (`ranked-cves`, `kev-answered`, `epss-looked-up`, `epss-scored`), data freshness per
  feed, the config version, `api-key=present|absent`, and NVD's notice.
- **Exit code** (as crosscheck): 0 ok; 1 stale or degraded data, or any unknown or assumed
  input; 2 no data, bad arguments or bad configuration.
- **`--json PATH`** writes **all** rows. KNOW-08 and KNOW-09 read this file. The path must be
  outside the repository, or git-ignored inside it; otherwise the run stops with exit 2 before
  any request. Fields:
  - `schema` (1), `kind` (`know-score`), `generated_at` (UTC), `config_version`, `config`
    (weights, bands, assumptions), `assets` (the facts used, with sources and review dates),
    `arguments` (versions and platform given), `exit_code`, `freshness` (the footer's feed
    lines), `excluded` (`device`, `id`, `reason`), `notice`.
  - `rows[]`, in rank order: `rank`, `device`, `id`, `band`, `band_unfloored`, `score`,
    `raw_score` (before clamping), `components` (name -> points), `applicability`, `assumed`
    (names), `cvss_used`, and `inputs`: `device`, `id`, `applicability`, `notes`, `cvss`
    (null if missing), `cvss_version`, `cvss_source` (`nvd` or `vendor`; the vendor feed does
    not state its CVSS version, so it reads `unstated`), `kev` (`yes`, `no`, `unknown` or
    `n/a`), `kev_added`, `ransomware`, `epss` (the probability), `percentile`, `epss_date`,
    `epss_reason` (empty when scored; else `not-in-epss`, `not-looked-up`, `malformed` or
    `n/a`), `exposure`, `exposure_source`, `fixes`, `fixes_source`, `controls`.
  - `score.inputs_from_json(row)` plus `score.score_row(...)` recomputes a row exactly (tested).
- The NVD key is never in the table, the JSON or the logs (tested with a fake key).

Version 0.8.0 adds **KNOW-08**: Claude explains the ranked findings in plain English, one
request per device, and code rejects any answer the evidence does not support. Run it from
`watchstander/` on the laptop, **not on mon1**, after `console.know.score --json`:

```sh
uv run --env-file .env python -m console.know.explain --score ~/know-score.json \
    [--json ~/know-explain.json] [--device FW1] [--dry-run] [--refresh]
```

- **What it prints, per device:** a headline, the situation, the risks (with band, score and
  applicability added by code from the score file, never by the model), the actions in order,
  the unknowns, the label **"AI-generated, check before acting."**, then tokens and cost. The
  last line gives the run total and the month total. Every sentence carries the IDs of the
  evidence it cites, in brackets.
- **Honesty: what the validator proves and what it does not.** It proves that every cited
  fact exists in the evidence that was sent: each CVE, version, date and number in a sentence
  is in an item that sentence cites. It does **not** prove that the wording is fair or that the
  advice is right. A person still reviews every explanation before acting on it.
- **Model:** `claude-sonnet-5-5`, at $2 per million input tokens and $10 per million output
  tokens (checked on 2026-12-21 at https://platform.claude.com/docs/en/about-claude/pricing).
  Why not Sonnet 5.6: the same price, but the structured-output docs guarantee that the answer
  matches the JSON schema only for models up to 5.5. `max_tokens` is 8000 (thinking counts
  toward it and cannot be turned off), the timeout 120 s, SDK retries 2, no temperature or
  other sampling settings. All of it is in `console/ai/ai.toml`, read with `tomllib`.
- **Key:** only the environment variable `WATCHSTANDER_ANTHROPIC_API_KEY` (in the git-ignored
  `.env`), passed to the SDK explicitly with an explicit `base_url`. `ANTHROPIC_*` variables
  have no effect (tested with fake values, including `ANTHROPIC_BASE_URL` and
  `ANTHROPIC_CUSTOM_HEADERS`). A missing key: a clear message, exit 2, no request. The key is
  never in the output, the JSON, the usage log or the cache (tested with a fake key).
- **Dependency:** `anthropic` is in a `console` dependency group, not a project dependency, so
  the wheel and mon1 never get it (`uv export --no-default-groups`; CI and
  `tests/test_ai_packaging.py` check this). `console/ai/anthropic_provider.py` is the only file
  that imports it. pip-audit in CI covers every group (`--all-groups`).
- **Evidence** (`--dry-run` prints it exactly; no key, no request). Built from the score file
  and the NVD descriptions already in the KNOW-04 cache (no feed requests), from an explicit
  allow-list of fields. At most 12 findings per device: every KEV row first, in rank order,
  then the others in rank order; the count left out is stated.
  - `F1..Fn`: ID, band, score, points per component, applicability, assumptions, KEV and its
    date, EPSS, CVSS, exposure and its reason (the override's reason, or a fixed phrase).
  - `D1..Dn`: the English NVD description of the same finding, cut at 1,500 characters,
    control characters removed; otherwise "no description available".
  - `A1..A6`: software; support status and end of life; upgrade path; upgrade download
    status; default exposure; compensating controls.
  - `C1`: counts by band, KEV count, shown and left out.
  - Never sent: file paths, source documents, URLs from `assets.toml`, environment values,
    home-network details, whole JSON rows. NVD descriptions are untrusted: they sit in one
    `<evidence>` block whose `<`, `>` and `&` are escaped, so nothing inside can close it, and
    the prompt (`console/ai/prompts/device_exposure/v1.md`) says the block is data, never
    instructions.
- **Answer** (JSON schema, Pydantic `extra="forbid"`): `headline`, `situation` (2-4),
  `risks` (1-6: `title`, `finding_ids`, `plain_english`, `why_ranked_here`), `actions` (1-6:
  `kind` = verify, mitigate, patch, replace or accept; `step`; `finding_ids`), `unknowns`
  (0-5). Each text is a statement with `citations`. The model never outputs bands, scores,
  ranks or applicability.
- **Validator** (`console/ai/validator.py`, pure functions). After NFKC normalization, dash
  and quote folding and removal of invisible characters, it rejects the whole answer, with
  exact reasons, when: a statement has no citation or cites an unknown ID; a CVE or PAN-SA ID
  is not in the evidence that statement cites; any other token with a digit is not in the
  cited evidence (except whole numbers 1-12 as counts, the device's own name, evidence IDs,
  the year of a cited date, and a rounded cited number such as 0.94 -> 94%); another device's
  name appears; `finding_ids` holds an unknown ID (or a risk has none); a KEV finding that was
  sent is in no risk; the text holds a URL, a backtick, a character outside plain ASCII, or
  "not affected", "not vulnerable", "no risk", "fully secure", "compliant", "certified" (whole
  words, any case); a list length is out of range; a text is empty.
- **On rejection:** one retry that sends the reasons. A second rejection makes the device
  `unavailable`, shown with a fixed text built by code from its top findings (labeled "Built by
  code from the score file (not AI-generated)."). A rejected answer is never shown, cached or
  written to `--json`; its reasons are.
- **Errors** (refusal, `max-tokens`, timeout, connection, `auth` (401), `rate-limit` (429),
  `http-5xx`, ...) are a short class, never exception text. That device becomes unavailable
  and the others continue. A 401 stops all further requests (`auth-stopped`). There is no
  automatic fallback to another model: a refusal is reported, not hidden.
- **Cost caps** (`ai.toml`): before each request, retries included, the worst case is
  (characters / 3) input tokens + `max_tokens` output at list price. A request that would take
  the run past **$0.75** or the calendar month (UTC) past **$5.00** is refused (`run-cap`,
  `month-cap`).
- **Usage log:** `~/.local/state/watchstander/ai_usage.jsonl` (folder 0700, file 0600), one
  line per request: `time`, `task`, `device`, `model`, `prompt_version`, `evidence_hash`,
  `attempt`, `input_tokens`, `output_tokens`, `cost_usd`, `latency_s`, `stop_reason`, `error`,
  `validation` (`passed`, `rejected`, `not-run`), `reasons`. Usage is recorded before
  validation, so cut-off and rejected answers are counted too. Never the key or a header. If
  the log cannot be read or written, no request is made (exit 2). The month total comes from
  this log.
- **Cache:** validated answers only, in `~/.cache/watchstander/ai/` (0700/0600), keyed by a
  hash of the evidence, prompt, prompt version, model and schema. The same input makes no
  request and costs $0.00 (a cached answer is validated again before use). `--refresh`
  ignores the cache.
- **Exit code:** 0 ok; 1 any device unavailable, or the score file is older than 24 hours
  (a warning is printed); 2 bad arguments, config, input file, usage log or a missing key.
- **`--json PATH`** (outside the repository, or git-ignored, as for score). KNOW-09 and INT-01
  read this file. Fields:
  - `schema` (1), `kind` (`know-explain`), `generated_at`, `score_generated_at`,
    `score_config_version`, `score_stale`, `model`, `prompt_version`, `schema_version`
    (`device_explanation/1`), `label`, `run_total_usd`, `month_total_usd`, `requests`,
    `exit_code`.
  - `devices[]`: `device`, `status` (`validated` or `unavailable`), `source` (`request`,
    `cache` or empty), `error` (the class, or `rejected`, `run-cap`, `month-cap`,
    `auth-stopped`), `label`, `findings_total`, `findings_shown`, `findings_left_out`,
    `findings` (F ID -> `id`, `rank`, `band`, `score`, `applicability`, `kev`), `evidence` (ID
    -> the exact text sent, HTML-escaped), `evidence_hash`, `answer` (null unless validated),
    `fallback` (the code-built lines when unavailable), `attempts[]` (`number`,
    `input_tokens`, `output_tokens`, `cost_usd`, `latency_s`, `stop_reason`, `error`,
    `validation`, `reasons`), `cost_usd`.
- Explanations never change a score, a band, a rank or a device: the score file is read only.

Version 0.9.0 adds **KNOW-09**: the Monday brief, one self-contained HTML page for a business
owner first and an IT lead second, built from the score and explain files. No AI calls, no
network, standard library only. Run it on the laptop after `score --json` and `explain --json`:

```sh
uv run python -m console.know.brief --score ~/know-score.json \
    --explain ~/know-explain.json --out ~/monday-brief.html [--org NAME]
```

- **The page:** a title with the organization (`--org`, default "TEK EXEC lab"), the date the
  score was generated and the AI label, then a "Terms used" line that spells out KEV, EPSS,
  CVSS, NVD and EOL. Then:
  - **This week at a glance:** per device, findings, Critical, High, KEV count and the
    explanation status. Numbers come from the score file only.
  - **Do these first:** the top 5 rows of the score file (its rank order), with device, ID,
    band, score and a reason built by code from the components and inputs (for example "on the
    known-exploited list (KEV); vendor no longer fixes this software (EOL); exposure not yet
    checked"). No AI text.
  - **Device by device:** the validated headline, situation, risks and actions, with band and
    score for each finding taken from the score file and the citations as small gray `[F1]`
    tags. An unavailable device shows its code-built fallback lines and says plainly that the
    AI explanation was not available.
  - **What we have not checked yet:** each device's AI unknowns, plus a code-built line for
    every device whose default exposure is `unknown`.
  - **Footer:** model, prompt version, the explain run's AI cost (and month to date), the score
    file's freshness lines and NVD notice, and the review note.
- **Printing:** "Print to PDF" in a browser gives about 2 to 3 US Letter pages. Bands are
  colored and always carry the band word, so a black-and-white print still reads. A device
  section is kept on one page where possible.
- **Safety:** every string from either file goes through `html.escape` (AI text, IDs, notes,
  freshness, notice). Inline CSS only: no JavaScript, no fonts, images or links that load
  anything. Never in the page: the raw NVD descriptions (evidence D items), file paths,
  environment values, usage-log contents or attempt reasons. Both input files are read only.
- **Warnings** (in the page and on stderr): the score file is older than 24 hours; the explain
  file's `score_generated_at` differs from the score file's `generated_at` (built anyway); a
  device's explanation is unavailable.
- **`--out`:** outside the repository, or git-ignored, as for `--json`; else exit 2. Written
  with mode 0600. The same inputs give the same bytes, except the single `Built at` line.
- **Exit code:** 0 ok; 1 stale or mismatched inputs, or any unavailable device; 2 bad
  arguments or files (wrong `kind` or `schema`, unreadable JSON, incomplete rows).

Version 0.10.0 adds **INT-01**: ServiceNow incidents for the top findings, never creating a
duplicate. This is the first code that writes to an outside system. No AI calls, no lab
connections. **Not yet tested against a real ServiceNow instance**: so far it has been tested
only against a fake instance in the test suite (`tests/test_int_servicenow.py`).

```sh
# preview: no network, no credentials, prints every ticket in full
uv run python -m console.know.tickets --score ~/know-score.json --explain ~/know-explain.json
# create (the --create flag is the human approval step)
uv run --env-file .env python -m console.know.tickets --score ~/know-score.json \
    --explain ~/know-explain.json [--top N | --device DEVICE --id FINDING_ID] --create
```

- **Settings** (environment only, in the git-ignored `.env`): `WATCHSTANDER_SNOW_INSTANCE`
  (`https://<name>.service-now.com`, nothing else: no user, port, path or query; one trailing
  slash is fine), `WATCHSTANDER_SNOW_USER`, `WATCHSTANDER_SNOW_PASSWORD`. The user needs the
  roles `itil` and `snc_basic_auth_api_access`. HTTP Basic auth over TLS, certificate checks on,
  redirects never followed. The password, the Authorization header and reply bodies never appear
  in output, logs or errors. A bad or missing setting: exit 2 before any request.
- **Which findings:** by default the brief's "Do these first" list (top 5 by rank); `--top N`
  (1 to 20); or `--device` with `--id` for exactly one finding. One ticket per finding.
- **The key:** `correlation_id = watchstander:know:<device>:<finding id>`, from the score file
  only. It does not change with rank, score, date or AI text, so a later run finds the same
  ticket. A key outside `[A-Za-z0-9:._-]{1,100}` is skipped with an error (exit 1).
- **The ticket** (table `incident`): `short_description` `[<band>] <device>: <finding id>`; a
  plain-text `description` with the code-built reason, score and band, the score time, then the
  validated AI risks and actions that cite this finding under "AI-generated, check before
  acting." (or "No AI explanation is available for this finding."), the review note and the
  correlation ID; `impact`/`urgency` by band (Critical 1/1, High 2/1, Medium 2/2, Low 3/3);
  `correlation_id`; `correlation_display` "Watchstander Know". No `priority`: ServiceNow works
  it out. Never in a ticket: the raw NVD descriptions, file paths, environment values, costs or
  attempt reasons.
- **How it avoids duplicates:** for each finding it first searches by `correlation_id`, and
  every returned row must carry exactly that ID (ServiceNow ignores an invalid query part and
  returns other rows). It creates only when nothing matches, sends at most one POST per finding
  per run, and confirms every create by searching again.
- **Outcomes** (one line per finding, then totals):
  - `created`: posted, then found by search.
  - `created, confirmed by search`: the POST outcome was unknown (timeout, connection lost after
    sending, 3xx, 5xx, or a 2xx that is not JSON), and a search after 2, 5 or 10 seconds found it.
  - `exists` (with the number); `exists, closed, but the finding is still present`.
  - `duplicates`: two or more tickets carry this key. Nothing is created; a person should merge
    them.
  - `unknown`: the POST outcome was unknown and the ticket was still not found. Run the same
    command again later: it searches first, so that is safe.
  - `not created`: a 429, or the connection was never opened.
  - `rejected (http-NNN)`: any other 4xx.
- **The run stops at once** (nothing more is created) on: `auth` (401/403, so repeated failures
  do not lock the account; check the user, the password and the two roles); `filter-ignored`;
  `read-back-failed` (a created ticket is not found by search, or the reply did not carry our
  ID; the ticket number is printed if there is one, so a person can check it); and any search
  that still fails after retries. `not-json` means the instance answered with a web page: the
  developer instance may be asleep, so open it from developer.servicenow.com.
- **Stale inputs:** if the score file is more than 24 hours old, or the two files come from
  different runs, the preview warns (exit 1) and `--create` refuses (exit 2) before any request.
- **Exit code:** 0 all created or already there (or a clean preview); 1 anything else that ran;
  2 bad arguments, settings or files.
- **Limits:** tickets are never updated or closed by Watchstander: once a ticket exists, later
  runs only report it. Two runs at the same moment could both create a ticket (the search and
  the create are not one atomic step); run one at a time.

Version 0.11.0 adds **EVAL-01** (gate G-M2): a measurement of how accurately the two matchers
decide whether a version is affected by an advisory: the Palo Alto range matcher
(`console/know/feeds/panos_ranges.py`) and the NVD evaluator (`console/know/feeds/nvd_config.py`).
The matchers themselves are unchanged. Dev only: `evals/` is not in the wheel. No network, no AI
calls, standard library only.

```sh
uv run python -m evals.run_matching                                # print the numbers
uv run python -m evals.run_matching --report-dir evals/reports     # also write the report
```

- **The cases:** `evals/datasets/matching.jsonl`, 60 hand-labeled cases (40 PAN-OS, 20 NVD:
  8 IOS, 6 iDRAC8, 6 Proxmox VE; 30 affected, 30 not-affected), each with the published range
  that proves its label and a link. The labels were frozen in a commit before the matchers ran
  on them. A person checked 12 of the cases (20%) against the source pages, and all 12 were
  right. The 9 cases that the sources do not settle are listed in `matching_left_out.md`.
  The advisory items the cases use are copied from the public feeds into `evals/fixtures/`
  (244 KB, NVD notice included).
- **Scoring:** positive class = affected. Precision = correct affected answers / all affected
  answers; recall = correct affected answers / all truly affected cases. An `unknown` answer for
  an affected case counts as a miss; for a not-affected case it is counted but is not a false
  alarm. PAN-OS `other-platform` counts as not-affected; a conditional answer counts as affected.
  Thresholds (overall): precision >= 0.95, recall >= 0.90. Exit 0 pass, 1 below a threshold,
  2 bad data. `tests/test_eval_matching.py` runs it in CI, so a matcher change that makes
  matching worse fails the build.
- **Result (2026-12-29, fact: from the run above):** PASS. Overall precision 1.000, recall
  0.933 (TP 28, FP 0, FN 2, TN 27; 3 more unknowns on not-affected cases). PAN-OS 40/40 correct.
  NVD precision 1.000, recall 0.800: all 5 non-correct NVD answers are `unknown` on IOS records
  whose bounds are bare release numbers such as `15.0` or `15.1` (4 cases, `unparsed-bound`) or
  in another train (1 case, `other-train`). Report:
  [evals/reports/matching-2026-12-29.md](evals/reports/matching-2026-12-29.md).
- **Limits:** 60 cases is a small set. The labels were drafted by AI and a person checked 12 of
  them. NVD labels test our reading of NVD, not whether NVD is right.

```
DEVICE        MODEL                           VERSION                         STATUS  LAST_SEEN
------------  ------------------------------  ------------------------------  ------  -----------------------
FW1           PA-220                          PAN-OS 9.1.x                    ok      2026-12-06 17:30:12 EST
SW1           WS-C2960G-24TC-L                IOS 15.0(2)SE10a                ok      2026-12-06 17:30:14 EST
SRV1 iDRAC    PowerEdge R730                  iDRAC 2.86.86.86 / BIOS x.y.z   ok      2026-12-06 17:30:12 EST
SRV1 Proxmox  Proxmox VE (node srv1, online)  9.3.1                           ok      2026-12-06 17:30:12 EST
```

*(Illustrative layout from the test fixtures, not a capture from the lab.)*

## What it talks to (read-only)

| Device | Address (from sensor.toml) | Protocol | Calls | Secret file on mon1 |
| --- | --- | --- | --- | --- |
| FW1 PAN-OS 9.1 | 10.20.10.3:443 | HTTPS XML API | `POST /api/?type=version` (key in body); `POST /api/?type=op` `<show><system><info></info></system></show>` (key and cmd in body); snapshot only: `POST /api/?type=config&action=show`, `POST /api/?type=log&log-type=config&nlogs=N` then `type=log&action=get&job-id=ID` (never `action=finish`) | `/etc/watchstander/fw1.key` |
| SW1 IOS 15.0(2)SE10a | 10.20.10.2:22 | SSH (Netmiko `cisco_ios`) | `show version` as a privilege-5 user | `/etc/watchstander/sw1.password` |
| SRV1 iDRAC8 2.86.86.86 | 10.20.10.20:443 | HTTPS Redfish | `GET /redfish/v1/Managers/iDRAC.Embedded.1`, `GET /redfish/v1/Systems/System.Embedded.1` | `/etc/watchstander/idrac.netrc` |
| SRV1 Proxmox VE 9.3.1 | 10.20.10.21:8006 | HTTPS API | `GET /api2/json/version`, `GET /api2/json/nodes` | `/etc/watchstander/pve-api.header` |

Only model and version fields are extracted. Serial numbers, service tags, SKUs, UUIDs and MAC
addresses are in some replies; they are never printed, logged or stored (enforced by a test).

## Facts and assumptions

**Facts (verified Dec 6, 2026):**

- mon1 exists: Debian 13.8 VM at 10.20.20.50 on VLAN 20.
- The four read-only accounts and their secret files exist on mon1; each was proven from mon1
  with curl or ssh.
- FW1 rules from mon1 are committed and logged: `allow-mon1-fw1-api` (https),
  `allow-mon1-ssh-sw1` (ssh), `allow-mon1-idrac-api` (dell-drac + ssl, 443),
  `allow-mon1-pve-api` (ssl, tcp/8006). SSH from mon1 to SW1 as the privilege-5 user works, so no
  SW1 ACL change is needed.
- The FW1 key must be sent in the POST body (`key=`), with `type` in the URL. The `X-PAN-KEY`
  header returned HTTP 400 on PAN-OS 9.1.
- `type=op` `show system info` returned an empty reply from the terminal. The sensor logs its
  HTTP status and PAN-OS status/code/msg to stderr for debugging; it never affects the table.
- On mon1 the diagnostic logged `http=400 panos_status=error panos_code=400
  msg=Illegal parameter [request]`. Cause: the `cmd` XML was malformed (`<info>` was never
  closed). Fixed in the SEN-01 follow-up; re-run on mon1 on Dec 7, 2026: `http=200 panos_status=success`.
- paramiko 5.x removed `diffie-hellman-group14-sha1` and `ssh-rsa`; paramiko 4.0 implements and
  offers both, plus `aes256-cbc` (checked against the installed packages on Dec 6, 2026).

- Fact (Dec 6, 2026): mon1 downloads from PyPI; GitHub is blocked by FW1's App-ID allow list on
  purpose, so Option A works and code arrives as a wheel copied through pi1.
- Fact: each run logs `sw1 ssh negotiated: hostkey=ssh-rsa cipher=aes128-cbc`; the key exchange
  isn't logged because paramiko 4.x doesn't keep it after the handshake.

## Install on mon1

The sensor runs as root via sudo, because the secret files are root-only. Its venv is
therefore **root-owned** (`/opt/watchstander/.venv`): if a normal user could write to it, that
user could change code that root runs.

Prerequisite on mon1 (apt-get is allowed through FW1):

```sh
sudo apt-get install python3-venv      # Debian 13 ships Python 3.13
```

### Step 1, on the laptop: build the wheel and the locked requirements

```sh
cd watchstander
uv build --wheel                      # dist/watchstander_sensor-0.2.2-py3-none-any.whl
uv export --no-default-groups --no-emit-project --format requirements-txt -o dist/requirements.txt
cp sensor.example.toml dist/
```

`dist/requirements.txt` pins every dependency with hashes from `uv.lock`.
`--no-default-groups` (0.8.0) leaves out both the dev tools and the laptop-only `console` group
(the Anthropic SDK); CI checks that this export holds no `anthropic` or `pydantic`.

### Option A: mon1 downloads dependencies from PyPI

Copy `dist/` to mon1 (for example as in Option B, step 3), then on mon1:

```sh
sudo python3 -m venv /opt/watchstander/.venv
sudo /opt/watchstander/.venv/bin/pip install --require-hashes -r /tmp/watchstander-dist/requirements.txt
sudo /opt/watchstander/.venv/bin/pip install --no-deps /tmp/watchstander-dist/watchstander_sensor-0.2.2-py3-none-any.whl
```

### Option B (fallback): no internet needed on mon1

1. On the laptop, download every wheel (no secrets are involved):

   ```sh
   uvx --python 3.13 pip download --only-binary=:all: --require-hashes \
       -r dist/requirements.txt -d dist/wheelhouse
   ```

2. The laptop and mon1 are both x86_64 Linux, so these wheels install on mon1 as they are.

3. Copy through the pi1 jump box:

   ```sh
   scp -o ProxyJump=<you>@pi1 -r dist <you>@mon1:/tmp/watchstander-dist
   ```

4. On mon1:

   ```sh
   sudo python3 -m venv /opt/watchstander/.venv
   sudo /opt/watchstander/.venv/bin/pip install --no-index --find-links /tmp/watchstander-dist/wheelhouse \
       --require-hashes -r /tmp/watchstander-dist/requirements.txt
   sudo /opt/watchstander/.venv/bin/pip install --no-index --no-deps \
       /tmp/watchstander-dist/watchstander_sensor-0.2.2-py3-none-any.whl
   ```

Option B was rehearsed on the laptop on Dec 6, 2026 (fresh Python 3.13 venv, `--no-index`):
it installed with paramiko 4.0.0 and netmiko 4.8.0. mon1 has used Option A (PyPI with hash checking) since Dec 6, 2026; Option B stays as the fallback.

## Configure

`/etc/watchstander/` already exists on mon1 with mode 700 (root only); keep it that way.

```sh
sudo install -m 0600 -o root -g root /tmp/watchstander-dist/sensor.example.toml /etc/watchstander/sensor.toml
sudoedit /etc/watchstander/sensor.toml        # replace CHANGE_ME with the SW1 username
rm -rf /tmp/watchstander-dist
```

`sensor.toml` is mode 0600 because it holds the SW1 username, which we keep private.

`sensor.toml` holds no secrets (hosts, the SW1 username, paths to secret files).
The secret files already exist on mon1. They must be root-only (`chmod 600`, owner root); the
sensor refuses a secret file that is group- or world-readable (`error (secret-perms)`).
Formats: `fw1.key` and `sw1.password` hold the value only; `idrac.netrc` is a standard netrc
whose `machine` equals the iDRAC host in sensor.toml; `pve-api.header` is one line,
`Authorization: PVEAPIToken=...`.

See [sensor.example.toml](sensor.example.toml).

### FW1 snapshot (SEN-02 / SEN-07), once on mon1

```sh
# Pseudonym key: 32 random bytes, hex, root-only. Never copy it off mon1.
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/watchstander/pseudonym.key'
# Output directory: root-only. The sensor refuses to write anywhere else.
sudo install -d -m 0700 -o root -g root /var/lib/watchstander /var/lib/watchstander/fw1
sudoedit /etc/watchstander/sensor.toml   # add [snapshot] and the [fw1] snapshot keys
```

Set `home_networks` in `/etc/watchstander/sensor.toml` to the real home-network CIDRs behind
FW1's untrust side. They go only in that file, never in the repo.

## Run

```sh
cd /
sudo /opt/watchstander/.venv/bin/python -m sensor.hello_inventory
# or with another config file:
sudo /opt/watchstander/.venv/bin/python -m sensor.hello_inventory --config /path/to/sensor.toml
```

- **stdout**: the table. **stderr**: short log lines (FW1 diagnostic, SW1 negotiated SSH
  algorithms). Neither ever contains secrets, serials or raw device replies.
- **Exit code**: 0 if all four devices are ok, 1 if any failed, 2 if the config can't be loaded.
- `last_seen` is the local time (with time zone) of a successful reply **during this run**;
  `-` on error. Nothing is stored between runs yet.

### Behavior on failure

Each device runs independently, in parallel. One failure never stops the others. A failed
device shows `error (<class>)`, never the exception text:

| Class | Meaning |
| --- | --- |
| `timeout` | No answer within `timeout_seconds` (or the run's hard cap, see below) |
| `connect` / `tls` / `ssh` | Network, TLS or SSH negotiation failure |
| `auth` | Credentials rejected (HTTP 401/403, SSH auth) |
| `http-<code>` | Any other HTTP error status |
| `api-error` / `empty-reply` / `parse` | Reply not in the expected shape |
| `config` | Missing key or section in sensor.toml |
| `secret-missing` / `secret-unreadable` / `secret-perms` / `secret-empty` / `secret-format` / `secret-no-entry` | Problem with a secret file (its content is never shown) |

`timeout_seconds` (default 10) applies to each operation: each HTTP request, and SSH connect,
auth and command. SW1 does several of these, so the hard cap per device for the whole run is
3 x timeout + 5 s (35 s by default). A device still running then is shown as `error (timeout)`.

### FW1 snapshot

```sh
sudo /opt/watchstander/.venv/bin/python -m sensor.fw1_snapshot
```

The snapshot prints the output directory and the number of redactions per document. It
never prints config content. Exit codes:
- 0: ok
- 1: collection or storage error (for example `auth`, `timeout`, `log-job-timeout`,
  `output-dir-perms`)
- 2: config error
- 3: `redaction-failed`

On any failure **nothing is written** and the previous snapshot stays.

On `redaction-failed`, one stderr line per hit (at most 20, then a count of the rest) says
where the hit is, never what it is:

```
ERROR fw1 snapshot: redaction-failed (detector=blob); nothing written
ERROR fw1 snapshot: hit 1/1: detector=blob document=manifest path=unrecognised/running-config part=key length=40 classes=lower,'/'
```

- `document`: `system-info`, `running-config`, `config-log` or `manifest`.
- `path`: the XML tag path, or the JSON key path in the manifest. A tag name or key that is
  itself part of a hit is shown as `<hit>`.
- `part`: `attr:<name>` (an attribute value), `text`, `tail` (text after the element's end
  tag), `tag-name`, `attr-name`, `key`, `value`, or `markup` (the match spans several parts).
- `length` (pattern detectors only) and `classes` (`lower`, `upper`, `digits`, `space`,
  `non-ascii`, and each punctuation character present). A `known-value` hit (a secret seen
  during redaction that appears again) has no `length`: it would be the secret's length.
- `encrypted` and `hash` match up to the next whitespace, so a value directly followed by an
  end tag is reported as `part=markup`, with the end tags in its length and classes.

Files in `/var/lib/watchstander/fw1/` (all 0600):
- `system-info.redacted.xml`
- `running-config.redacted.xml`
- `config-log.redacted.xml`
- `manifest.json`: time, engine version, redaction counts, and tag paths of unrecognised
  fields. It holds no values.

## Known limitations

- **TLS verification is off** for FW1, the iDRAC and Proxmox (self-signed certificates).
  Certificate pinning is planned.
- **SW1's SSH host key is not checked** (Netmiko accepts any key). Host key pinning is planned.
- **paramiko is pinned to `>=4,<5` for SW1 only.** SW1 needs legacy SSH: OpenSSH on mon1
  needed `+diffie-hellman-group14-sha1`, `+ssh-rsa` and `+aes256-cbc` to connect. paramiko 5.x
  removed the first two. SW1 is the only SSH device, so the legacy algorithms are only
  negotiated with SW1. The pin means we miss fixes released only in paramiko 5.x, and CI
  accepts CVE-2026-44405 (SHA-1 RSA) until 2027-03-31. `tests/test_ssh_algos.py` fails if an
  upgrade drops the algorithms. See
  [ADR 0001](docs/decisions/0001-pin-paramiko-4.md).
- No history: `last_seen` covers this run only.
- **FW1 snapshot:** usernames inside kept names (for example a rule called `allow-bob-laptop`)
  are not pseudonymised. Only the snapshot's latest run is kept. Superreader access to all
  three calls is confirmed on mon1 (2026-12-08). Checked on mon1 (Dec 9, 2026): the config log
  uses `logs/entry` with about 20 fields; 0.2.2 passed the final check and saved the first
  snapshot (two independent leak checks found nothing); FW1's untrust address is set by DHCP
  ([FW1 outside interface](../docs/network/fw1-outside.md)), so only the home-network rule can
  catch it; the leak checks found no home-network addresses. Default-deny also blacks out fields later modules need (version
  fields, the config log's change path and preview, address and service objects); a reviewed
  allow-list for structural fields is planned before the change-watchdog module.

  See ADR 0002.
- **KNOW-07 score:** a ranking aid, not a risk verdict. The weights are a judgment (see
  `scoring.toml`), not a standard. Exposure is known only for iDRAC8 and Proxmox (device
  defaults), for four FW1 CVEs (Terrapin, CVE-2026-109618, CVE-2026-109619, CVE-2026-0322:
  management-only) and for one SW1 CVE (CVE-2017-3881: feature-off). Every other FW1 and SW1
  row carries an assumed `+10` for unknown exposure. No compensating
  controls are recorded yet. SW1's rows are NVD's own `cpeName` match until Cisco openVuln
  (KNOW-03) is the IOS authority. Many old IOS CVEs on SW1 are on KEV, so SW1 fills most of the
  top of the list; that is the data, not a weighting choice.
- **KNOW-08 explanations:** the validator checks that cited facts exist, not that the wording
  is fair or the advice is right; a person reviews each one. At most 12 findings per device are
  explained (SW1 has 101). The prompt allows plain ASCII only, so a model that copies a symbol
  such as the registered mark from a description is rejected and retried. Prices in `ai.toml`
  are list prices checked on 2026-12-21; the caps are computed from them, not from the bill.

## Development (laptop)

```sh
cd watchstander
uv sync                 # Python 3.13 venv with dev tools
uv run pytest           # all tests use mocks/fixtures; nothing connects to the lab
uv run ruff check . && uv run ruff format --check .
```

Rules for AI-assisted work: [CLAUDE.md](CLAUDE.md).

## Rollback

The sensor changes nothing on lab devices. To remove it from mon1:

```sh
sudo rm -rf /opt/watchstander
```

Keep `/etc/watchstander/` (the secret files belong to the lab, not to this package).

To roll back 0.2.2 to 0.2.1 (manifest final check only; rehearsed on the laptop on 2026-12-08
with pip 26.3 `--force-reinstall` in a fresh Python 3.13 venv, 0.2.2 -> 0.2.1 -> 0.2.2):

```sh
sudo /opt/watchstander/.venv/bin/pip install --no-deps --force-reinstall \
    /tmp/watchstander-dist/watchstander_sensor-0.2.1-py3-none-any.whl
```

0.2.1 fails on FW1 with `redaction-failed (detector=blob)` and writes nothing, so after a
rollback no new snapshot is written until the fix is back. Nothing else changes.

To roll back 0.2.1 to 0.2.0 (diagnostics only; rehearsed on the laptop on 2026-12-08 with
`uv pip --reinstall` in a fresh venv; `pip --force-reinstall` on mon1 is untested):

```sh
sudo /opt/watchstander/.venv/bin/pip install --no-deps --force-reinstall \
    /tmp/watchstander-dist/watchstander_sensor-0.2.0-py3-none-any.whl
```

Nothing else changes: same files, settings and output paths.

To roll back 0.2.0 to 0.1.0 (rehearsed on the laptop on 2026-12-07 with `uv pip --reinstall` in a fresh venv; `pip --force-reinstall` on mon1 is untested):

```sh
sudo /opt/watchstander/.venv/bin/pip install --no-deps --force-reinstall \
    /tmp/watchstander-dist/watchstander_sensor-0.1.0-py3-none-any.whl
sudo rm -rf /var/lib/watchstander/fw1          # redacted snapshots only
sudo rm -f /etc/watchstander/pseudonym.key     # optional; new key = new pseudonyms
```

0.1.0 has no `fw1_snapshot`. `hello_inventory` behaves the same in both versions.

To roll back 0.5.0 (KNOW-05, laptop only; nothing on mon1 runs console code): revert the PR, and
optionally delete the two new cache folders. The KNOW-02 cache files are unchanged by 0.5.0.

```sh
rm -rf ~/.cache/watchstander/know/kev ~/.cache/watchstander/know/epss
```

To roll back 0.6.0 (KNOW-04, laptop only): revert the PR, and optionally delete the NVD cache
folder. The KNOW-02, KEV and EPSS caches are unchanged by 0.6.0. `.env` can stay: nothing reads
it unless `--env-file` is given.

```sh
rm -rf ~/.cache/watchstander/know/nvd
```

To roll back 0.7.0 (KNOW-07, laptop only): revert the PR. It adds no cache folder and changes
no cache file; crosscheck output is unchanged by 0.7.0. Delete any `--json` file you wrote, if
you no longer need it.

To roll back 0.7.1 (KNOW-07b, laptop only): revert the PR. Only `score.py`, `scoring.toml` and
`assets.toml` change; the four rows go back to an assumed unknown exposure.

To roll back 0.8.0 (KNOW-08, laptop only; mon1 never had the AI code or the SDK): revert the PR,
then `uv sync` removes `anthropic` and `pydantic` from the laptop venv. Optionally delete the
answer cache and the usage log (keep the log if you want the month's spend record), and the key
line in `.env`:

```sh
rm -rf ~/.cache/watchstander/ai
rm -f ~/.local/state/watchstander/ai_usage.jsonl
```

The score file, the KNOW caches and every earlier command are unchanged by 0.8.0.

To roll back 0.9.0 (KNOW-09, laptop only): revert the PR. It adds no dependency, cache or state
file. Delete any brief you wrote, if you no longer need it (`rm -f ~/monday-brief.html`).

To roll back 0.10.0 (INT-01, laptop only): revert the PR and remove the three
`WATCHSTANDER_SNOW_*` lines from `.env`. It adds no dependency, cache or state file. Tickets it
created stay in ServiceNow: find them with the filter `correlation_display=Watchstander Know`
and close them there by hand if they are not wanted.

To roll back 0.11.0 (EVAL-01, dev only): revert the PR. It adds only `evals/`, one test file
and docs; nothing ships in the wheel, and no dependency, cache or state file is added.
