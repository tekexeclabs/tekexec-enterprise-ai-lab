# EVAL-01: candidate cases left out (frozen with matching.jsonl)

Cases considered while labeling and left out because a careful person could not decide them
from the source alone. Count: 9.

1. CVE-2021-3037 on PAN-OS 10.1.5 (PA-220): the advisory has no PAN-OS 10.1 row. "Not listed"
   could mean "not affected" or "not assessed".
2. CVE-2021-44228 on PAN-OS 10.1.5 (Panorama): the 10.1 row reads "None on Panorama" /
   "All on Panorama"; it says nothing clear about firewalls and is unusual for Panorama.
3. CVE-2024-2433 on PAN-OS 9.1.15-h1 with platform unknown: the row is Panorama-only; without
   the platform the answer depends on the device.
4. CVE-2000-0486 on IOS 15.0(2)SE10a: NVD config is IOS AND a TACACS+ server version; whether
   that server is present is not in the source.
5. CVE-2013-6693 on IOS 15.0(2)SE10a: bound is versionEndIncluding 15.3(3)s (another train) AND
   a 7600 router. IOS trains are not one ordered line, so "15.0(2)SE10a <= 15.3(3)S" has no
   clear answer. The same applies to every IOS range whose bound is in another train of the same
   or a nearby release (for example CVE-2012-4651, CVE-2014-2143, CVE-2015-0592).
6. CVE-2017-12289 on IOS 15.0(2)SE10a: the IOS criterion has versionEndIncluding 16.7.1, an
   IOS XE style number; comparing it with a classic IOS version is not defined by the source.
7. CVE-2022-35507 on Proxmox VE 9.3.1: the virtual_environment criterion has version "-"
   (not applicable) next to a pve_http_server range; the source does not say which PVE releases.
8. CVE-2023-43320 on Proxmox VE 8.0.4: versionEndIncluding is "8.0"; whether 8.0.4 is "8.0" is
   not clear from the source.
9. CVE-2025-57538 on Proxmox VE 8.4.1: the only criterion is exact version "8.4"; whether 8.4.1
   counts as 8.4 is not clear from the source.

Product coverage: iDRAC8 2.86.86.86 and Proxmox VE 9.3.1 have no NVD records naming those
versions (the cached cpeName queries returned 0 results on 2026-12-21), so the cases for our
own iDRAC8 and Proxmox versions can only be not-affected. NVD has 13 iDRAC8 and 8 Proxmox VE
records in the cache; IOS has 101 records for 15.0(2)SE10a but most use cross-train bounds
(item 5), so the IOS cases use wildcard, exact-list and major.minor ranges only.
