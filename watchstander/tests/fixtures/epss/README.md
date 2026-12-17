# FIRST EPSS API: recorded response (KNOW-05)

Recorded on 2026-12-16 (score date `2026-12-16`) from the public, unauthenticated API
(one GET during the build). Public data only; nothing from the lab.

| File | Request | Kept |
| --- | --- | --- |
| `reply_15_requested.json` | `/data/v1/epss?cve=<15 CVEs>&limit=100` | whole reply, unchanged |

The 15 CVEs were the 13 CVE IDs in `../panos_adv/`, CVE-2024-3400, and CVE-2099-99999, which
does not exist: the reply has `total` 14 and no row for it. The tests serve the rows of this
reply that a request asks for, with `total` set to match.
