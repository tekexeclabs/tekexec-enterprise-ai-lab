# ADR 0002: Redaction before storage, and keyed pseudonyms (SEN-07)

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** both builders (plan approved 2026-12-07)
- **Risk class:** R3 (redaction, secrets)

## Context

SEN-02 collects FW1's (PAN-OS 9.1.15-h1) system info, running config and config log through a
read-only superreader API key. These replies hold password hashes (`phash`), encrypted
secrets, pre-shared keys, SNMP communities, certificate private keys, serial numbers, MACs,
usernames, and the home-network addresses behind FW1's untrust side. CLAUDE.md rules 2 and 3
forbid storing or printing any of these. We need history of the config without its secrets.

## Decision

**1. Raw data never reaches disk.** Replies are parsed in memory (defusedxml) and redacted
in place. No temporary files hold raw data. Core dumps are disabled (`RLIMIT_CORE=0`) and the
umask is 077. Exceptions are reported as short classes, never as text.

**2. Deny by default, three layers** (`sensor/redaction/engine.py`):

1. *Secret-name rule, then path allowlist.*
   - **Secret-name rule** (added after R3 review, explain-back Q1). Anywhere in the document,
     an element or attribute whose name contains, case-insensitive, `secret`, `password`,
     `passwd`, `key`, `psk`, `community`, `phash` or `private` is replaced whole with
     `[REDACTED:secret-name]` and counted as `secret-name`. Its values are remembered for
     the final check. It runs before the value rules, so a new
     `<foo-secret>WsFake1</foo-secret>` in a kept subtree is caught even though its value
     matches no value pattern. Tags in the exact secret-tag list below keep their own
     label (`[REDACTED:password]`).
   - **Exceptions:** none. No tag or attribute in the FR-061 subtrees matches these words
     except real secrets. `SECRET_NAME_EXCEPTIONS` in `engine.py` is empty on purpose.
     Adding a name there is an R3 change and must give the reason.
   - **Path allowlist** (`panos_rules.py`), scoped to what Watchstander uses (FR-061):
     security rules, NAT, interfaces, zones, admins, management profiles, log forwarding;
     plus listed system-info fields and config-log fields (time, admin, path, result).
   - Inside the allowlist: exact secret tags (`phash`, `password`, `key`, `pre-shared-key`,
     `community`, `private-key`, `public-key`, `serial`, `mac-address`, ...) are replaced
     whole. Free text (`description`, `comment`, log `cmd`, `before/after-change-detail`)
     is replaced.
   - Outside the allowlist, anything is **unrecognised**: it becomes
     `[REDACTED:unrecognised]` and its tag path (never a value) is counted in `manifest.json`.
2. *Value rules* on every kept value: PEM blocks, `-AQ==` encrypted values, crypt hashes,
   MACs, UUIDs, serial-like numbers and long base64/hex blobs are redacted. IP addresses are
   classified:
   - FW1 untrust interface addresses (learned from the zones in `untrust_zones`) become
     `[UNTRUST-IP]`.
   - Addresses in `home_networks` (sensor.toml, real values only on mon1) become `[HOME-NET]`.
   - Any other address outside private, CGNAT, loopback and link-local ranges becomes
     `[PUBLIC-IP]`.
   - Lab addresses (10.20.0.0/16) and netmasks are kept.
3. *Final check* on each serialised output. It uses the same detectors, plus every sensitive
   value seen during redaction. One hit means **nothing is written**: exit 3,
   `redaction-failed (detector=<name>)`. The value itself is never logged.
   - *Failure location* (0.2.1, after the first mon1 run failed with `detector=blob`):
     every hit in every document is logged on its own line (at most 20) with the document,
     tag path or manifest key path, part (`attr:<name>`, `text`, `tail`, `tag-name`,
     `attr-name`, `key`, `value`, `markup`), length and character classes. No value, prefix
     or suffix is logged; a tag name or key that is itself part of a hit shows as `<hit>`.
     `known-value` hits have no length, because it would be the length of a secret
     (decided in review of PR #5, 2026-12-08). Pattern detectors keep it.
   - *Manifest tag-path keys* (0.2.2, after 0.2.1 located the mon1 failure in
     `manifest.json`): keys directly under `unrecognised` -> `<document>` that are tag paths
     (ASCII tag names `[A-Za-z_][A-Za-z0-9_.:-]*` joined by `/`, optionally ending in
     `@<attr>` or `#text`; `TAG_PATH_KEY_RE`) get the blob detector on each `/` segment
     instead of the whole key. A segment of 40+ blob characters still fails. Any other key,
     every manifest value, every other detector and the XML documents are checked whole, as
     before. If the key scan fails, every key gets the whole-string check.

**3. Usernames are pseudonymised with a key.**
- The pseudonym is `user-` plus the first 12 hex characters of
  HMAC-SHA256(key, `"user\0" + name`).
- The key is 32 random bytes in `/etc/watchstander/pseudonym.key` (root, 0600), created once
  on mon1 with `openssl rand -hex 32`.
- The same name gives the same pseudonym across runs and across config and log. No mapping is
  stored, and the repo holds only synthetic names.
- Without the key, a guessed name cannot be confirmed. Changing the key changes every
  pseudonym.
- Usernames are pseudonymised in: admin accounts, security-rule `source-user`, config-log
  `admin`, and usernames inside config-log `path`.

**4. Storage.**
- `/var/lib/watchstander/fw1/`, a directory owned by root with mode 0700; files are 0600.
- Only the latest snapshot is kept. Each file is written atomically (O_EXCL temp file, fsync,
  rename), with the manifest last.
- All-or-nothing: any failure keeps the previous snapshot.

**5. Test data.**
- Synthetic fixtures only, with every planted secret marked `WSFAKE`. The repo-root
  `.gitleaks.toml` allowlists only matches containing `WSFAKE`.
- A canary test asserts that no planted value appears in any output, stdout, stderr or the
  logs.

## Consequences

- New PAN-OS fields are safe by default but invisible until someone adds them to the
  allowlist. A new secret-named field inside a kept subtree is replaced by the
  secret-name rule. Adding a subtree is an R3 change with a fixture and a canary.
- `[REDACTED:unrecognised]` counts in the manifest show what is being dropped.
- The final check can stop a run because of a false positive, for example a 12-digit number
  in a kept field. That is the safe direction; the fix is a rule change by PR.

## Known limitations (not covered)

- **Secret fields whose names contain none of the secret words** (for example a new
  `<token>` or `<otp-seed>`) inside a kept subtree are caught only if the value matches a
  value rule. Add the word or the tag when such a field is found.
- The secret-name rule can redact a field that is not secret (for example a future
  `<keyword>` tag). That is the safe direction; the fix is an exception by PR.
- **Usernames inside names we keep** (for example a rule called `allow-bob-laptop`) are not
  detected. Only the username fields listed above are pseudonymised. Rule, zone, interface
  and profile names are kept as they are.
- `[HOME-NET]` depends on `home_networks` being correct on mon1. The untrust address is also
  learned from the config as a second layer, but an untrust address set by DHCP is not in the
  config.
- The pseudonym key is a secret like the others. If it leaks, someone holding the redacted
  output can test guessed names. Changing the key fixes this for future snapshots only.
- **Content that reaches the final check without the value rules** (found 2026-12-08,
  pinned by `tests/test_failure_location.py`): unrecognised tag paths in `manifest.json`,
  tag names, attribute names, tail text inside kept subtrees, and attributes of an empty
  free-text tag. The blob detector matches any run of 40 or more letters, digits, `/` and
  `+` not touching `-`, `_` or `=`, for example `config/devices/entry/vsys/entry/profiles`
  (exactly 40). Kept values that go through the value rules are over-redacted instead (for
  example a 40-character rule name without hyphens becomes `[REDACTED:blob]`).
  - Fixed in 0.2.2 for the manifest tag-path keys only (per-segment blob check, above).
    The others are unchanged and still fail closed.
- **Per-segment check limits (0.2.2):** in a manifest tag-path key, a blob-like run that
  `/` splits into pieces each under 40 characters is not flagged by the blob detector (for
  example two 25-character base64-looking tag names in one path). Accepted because these keys
  are built only from element tag names (schema words), never from values, and an
  unrecognised element keeps its own tag name in the redacted XML, where the whole-string
  check still runs on it. A single segment of 40+ blob characters still fails. Any other
  manifest key or value, and every other detector, is unchanged.

## Assumptions and Must check

- **Fact (mon1, 2026-12-08, 0.2.1 run against FW1 PAN-OS 9.1.15-h1):** the run stopped
  with `redaction-failed (detector=blob)` and two hits, both
  `document=manifest path=unrecognised/running-config part=key classes=lower,'/'`, lengths
  43 and 40. No hits in running-config or config-log. Fixed by the 0.2.2 per-segment check;
  the same failure is reproduced on the laptop by running 0.2.1 on the 0.2.2 fixture.
- **Must check:** that 0.2.2 passes the final check on FW1 and writes a snapshot.
- **Fact (mon1, 2026-12-09):** yes: 0.2.2 passed the final check and saved the first snapshot;
  two independent leak checks found nothing.
- **Fact (mon1, 2026-12-08, 0.2.0 run against FW1 PAN-OS 9.1.15-h1):** superreader can
  call `type=op` (system info), `type=config action=show` and `type=log` (200 config-log
  entries). The run collected all three, then stopped at the final check with
  `redaction-failed (detector=blob)` and wrote nothing.
- **Must check:** whether superreader output includes `phash` and `-AQ==` values. The engine
  assumes it does.
- **Fact (mon1, 2026-12-09, 0.2.2):** yes: the running config held 2 `phash` values and 3
  secret-named fields; all were redacted, and a search for `-AQ==`, `$N$` hashes and private
  keys across the saved files found 0.
- **Assumption:** the config log reply layout (`result/job`, `result/job/status`,
  `result/log/logs/entry`) and its field names. The 9.1 doc pages show neither. The mon1 run
  on 2026-12-08 found 200 entries at this layout; the field names are still unverified.
- **Assumption:** PAN-OS encrypted values start with `-AQ==`.
- **Must check:** whether FW1's untrust address is static (learned) or set by DHCP (then only
  `home_networks` catches it).
- **Fact:** DHCP (FW1's outside interface runs a DHCP client since Day 10; see
  docs/network/fw1-outside.md), so only `home_networks` catches it; the 2026-12-09 leak checks
  found no home-network addresses.
- **Must check:** whether `/var/lib` on mon1 is included in backups or VM snapshots.

## Revisit when

- A new consumer needs a field outside the allowlist.
- FW1 is upgraded beyond PAN-OS 9.1. Re-check the element layout and the log fields.
- A false-positive `redaction-failed` happens on mon1.
