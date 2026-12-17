# NVD CVE API 2.0: recorded replies (KNOW-04)

Recorded on 2026-12-16 from `https://services.nvd.nist.gov/rest/json/cves/2.0` with curl,
**without an API key**, at least 7 s apart. Public data only. The queries carry product
versions and no other lab data.

| File | Query | Kept |
| --- | --- | --- |
| `panos_product.json` | `virtualMatchString=cpe:2.3:o:paloaltonetworks:pan-os` | 13 of 239 records: CVE-2020-1992, -2035, CVE-2021-3031, -3050, -3062, CVE-2023-0004, -6790, CVE-2024-0007, -3384, -3400, -8688, -9471, CVE-2026-0256 |
| `panos_cpename.json` | `cpeName=cpe:2.3:o:paloaltonetworks:pan-os:9.1.15:h1:*:*:*:*:*:*` | the 5 of 27 records that are also in `panos_product.json` |
| `ios_cpename.json` | `cpeName=cpe:2.3:o:cisco:ios:15.0\(2\)se10a:*:*:*:*:*:*:*` | 3 of 101 records (CVE-2009-2051 has ranges; CVE-2000-0486 and CVE-2006-3906 do not) |
| `idrac8_firmware_product.json` | `virtualMatchString=cpe:2.3:o:dell:idrac8_firmware` | all 10 |
| `idrac8_controller_product.json` | `virtualMatchString=cpe:2.3:o:dell:integrated_dell_remote_access_controller_8_firmware` | all 3 |
| `pve_product.json` | `virtualMatchString=cpe:2.3:a:proxmox:virtual_environment` | all 8 |
| `empty_cpename.json` | `cpeName=cpe:2.3:o:dell:idrac8_firmware:2.86.86.86:*:*:*:*:*:*:*` | the live reply with no results; the tests use it for every query not listed above |
| `cveids_vendor_only.json` | `cveIds=CVE-2020-1968,CVE-2023-38802,CVE-2023-48795` | all 3 |

How the files were trimmed:
- In the subsets, `resultsPerPage` and `totalResults` were set to the number of records kept,
  so each file is still a consistent reply. Kept records are unchanged, in live order.
- `ios_cpename.json` only: each node's `cpeMatch` list was cut to the criteria for
  `15.0\(2\)se10a`, any criteria with version ranges, and up to 4 others. The live records list
  thousands of exact IOS versions.

Facts verified on 2026-12-16 with the same curl session:
- No `ETag` or `Last-Modified` header on the replies.
- A made-up key (`apiKey: 00000000-0000-0000-0000-000000000000`) returned 404 with the header
  `message: Invalid apiKey.`
- `cpeName=notacpe` returned 404 with `message: Invalid cpeName parameter, see documentation.`
- The largest reply was the full IOS cpeName reply: 7,745,170 bytes for 101 records.
  The full PAN-OS product reply was 2,685,420 bytes for 239 records.
