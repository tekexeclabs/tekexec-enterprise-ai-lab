# ADR 0001: Pin paramiko to `>=4,<5` for SW1

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** both builders
- **Review by:** 2027-03-31

## Context

The sensor reads `show version` from SW1 (Cisco IOS 15.0(2)SE10a) over SSH with Netmiko, which
uses paramiko. SW1 is the only SSH device the sensor talks to.

**Facts (verified on mon1, Dec 2026):**

- OpenSSH on mon1 could connect to SW1 only after adding `+diffie-hellman-group14-sha1`,
  `+ssh-rsa` and `+aes256-cbc` to its kex, host key and cipher options.
- The sensor, using paramiko 4.0.0, negotiated host key `ssh-rsa` and cipher `aes128-cbc` with
  SW1. The kex is not logged: paramiko 4.x keeps no record of it after the handshake.

**Facts (checked in the repo, Dec 2026):**

- paramiko 4.0.0 implements and offers `diffie-hellman-group14-sha1`, `ssh-rsa`, `aes128-cbc`
  and `aes256-cbc` (`tests/test_ssh_algos.py` checks this).
- paramiko 5.0.0 removes `ssh-rsa` (stated in the CVE-2026-44405 fix below). The README records
  that paramiko 5.x also removes `diffie-hellman-group14-sha1`.

We have not recorded the full algorithm list SW1 offers. This ADR does not claim that SW1 offers
only these algorithms.

## Decision

Pin `paramiko>=4,<5` in `pyproject.toml`, for SW1 only. `tests/test_ssh_algos.py` fails if the
installed paramiko is not 4.x or stops offering the legacy algorithms.

## Consequences

- We miss fixes released only in paramiko 5.x.
- A future Netmiko release that requires paramiko 5 cannot be installed.
- SHA-1 RSA host-key signatures stay enabled in the sensor (see the risk acceptance below).

## Alternatives considered

- **paramiko 5 with `disabled_algorithms`:** not possible. That option only removes algorithms;
  it cannot restore ones paramiko 5 deleted.
- **System OpenSSH with legacy options:** works (see facts), but means swapping out Netmiko and
  writing a new parser path. Rejected for now under Minimum Viable Complexity.
- **Replace SW1, or upgrade its IOS to a release with modern kex:** the real fix. It is out of
  scope for the sensor.

## Risk acceptance: PYSEC-2026-2858 / CVE-2026-44405 / GHSA-r374-rxx8-8654

pip-audit 2.10.1 reports paramiko 4.0.0: *"In Paramiko through 4.0.0 before a448945, rsakey.py
allows the SHA-1 algorithm."* The pip-audit job in `.github/workflows/watchstander-ci.yml` ignores
this ID only. Any other finding fails CI.

The figures below were recorded by the builders on 2026-12-07:

- **Severity:** CVSS 3.1 base 3.4 (AV:A, AC:H). EPSS about 0.01%. CISA SSVC exploitation: none.
- **What it affects:** SHA-1 RSA signatures (`ssh-rsa`), which SW1 requires.
- **Scope:** the sensor's SSH session to SW1 only, over the management VLAN behind FW1. No other
  device uses SSH.
- **Fix:** only in paramiko 5.0.0, which removes `ssh-rsa`. Upgrading would cut the sensor off
  from SW1.
- **Accepted by:** both builders, on 2026-12-07.

## Assumptions (not verified)

- **Assumption:** no 4.x fix found. No paramiko 4.x release with the fix was found; the advisory
  names commit a448945 and fixed version 5.0.0 only.
- **Assumption:** whether paramiko 4.x still gets security fixes. No source was found either
  way.
- **Assumption:** the IOS release that would give SW1 modern kex (for example
  `diffie-hellman-group14-sha256` or ECDH), and whether SW1's hardware can run it. Not checked.

## Revisit when any of these happens

- SW1 is replaced, or its IOS is upgraded to a release with modern kex and host keys.
- A paramiko 4.x vulnerability is published with no 4.x fix, other than PYSEC-2026-2858.
- pip-audit reports any new paramiko finding (CI fails on it).
- The severity or exploitation status of CVE-2026-44405 changes (for example a CISA KEV
  listing).
- Netmiko requires paramiko 5.
- **2027-03-31** at the latest. At that point either renew the risk acceptance with fresh figures
  or remove the pin.
