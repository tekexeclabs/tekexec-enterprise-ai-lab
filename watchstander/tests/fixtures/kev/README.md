# CISA KEV catalog: recorded response (KNOW-05)

Recorded on 2026-12-16 (catalogVersion `2026.12.16`) from the public, unauthenticated feed at
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
(one GET during the build). Public data only; nothing from the lab.

| File | Kept |
| --- | --- |
| `catalog_trimmed.json` | 5 of 1850 rows: the 2 newest, one more with `knownRansomwareCampaignUse` `Known`, and the PAN-OS rows CVE-2024-3400 and CVE-2020-2021 |

Trimming: `shortDescription`, `requiredAction` and `notes` cut to 160 characters; `count` set to
the 5 kept rows (so the fixture stays self-consistent). All other fields are unchanged, in the
live order. The live reply had `Last-Modified: Wed, 16 Dec 2026 20:17:57 GMT`.

Fact (verified 2026-12-16 with curl): a GET with that `If-Modified-Since` returned 304; with
only `If-None-Match` and the live ETag it returned 200; with both it returned 304.
