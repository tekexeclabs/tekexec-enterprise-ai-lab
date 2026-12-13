# Palo Alto security advisories: recorded responses (KNOW-02)

Recorded on 2026-12-11 from the public, unauthenticated JSON feed at
`https://security.paloaltonetworks.com/json` (one fetch per page, during planning).
Public advisory data only; nothing from the lab.

| File | Request | Kept |
| --- | --- | --- |
| `v91_page1.json` | `/json?version=PAN-OS%209.1` | 6 of 25 advisories |
| `v91_page2.json` | `/json?version=PAN-OS%209.1&page=2` | 7 of 25 (the first one repeats page 1's last one, as live) |
| `v91_page_end_empty.json` | `/json?version=PAN-OS%209.1&page=5` | `[]`, the live end-of-results reply |
| `latest_page1.json` | `/json` | 3 of 25 |

Trimming: `problem`, `solution` and `work_around` keep their first entry, cut to 160 characters;
`affected_list` keeps its first 2 entries plus every `PAN-OS 9.1*` entry. All other fields are
unchanged, in the live order.
