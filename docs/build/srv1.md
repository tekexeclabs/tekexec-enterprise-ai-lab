# SRV1 build log: Dell PowerEdge R730

Role: virtualization host (Proxmox VE 9.3)
Status (Day 25): Proxmox VE 9.3 on a ZFS mirror with Secure Boot (Day 21), patched and SSD firmware current (Day 23), VLAN trunk, first VM (mon1) and time from pi1 (Day 24), auditor-only API token for the sensor (Day 25); iDRAC hardened, with a read-only account for the sensor (Day 25); old drives held for certified destruction

## Placement

Desk beside the rack, rated well above the server's maximum weight (about 69 lb). Front intake clear, open space behind for exhaust, no direct sunlight. It does not fit the 20"-deep wall cabinet.

## Rear panel (Dell PowerEdge R730 Owner's Manual, matched to our photos)

| Item | Location (facing the rear) | Our plan |
| --- | --- | --- |
| System ID button | Bottom far left ("i") | Not used |
| iDRAC8 dedicated port | Right of the ID button, labeled iDRAC | SW1 Gi0/5, VLAN 10, 10.20.10.20 (in use since Day 12; iDRAC8 Enterprise license) |
| Serial (9-pin) | Teal background | Not used |
| VGA | Blue background | Local monitor during setup |
| USB 3.0 (2) | Right of VGA | Keyboard; installer stick |
| Ethernet 1-4 | Bottom middle, labeled 1-4 | Port 1 (nic0): trunk (VLANs 10, 20, 30; native 999) -> SW1 Gi0/6 since Day 24 (access VLAN 10 Days 21-23); ports 2-4 unused |
| PCIe slots 1-7 | Top row (riser 1: 1-3, riser 2: 4-5, riser 3: 6-7) | Empty |
| PSU 1 and 2 | Bottom right, 750 W each | Redundant power |

## Inside (from photos)

| Component | Finding |
| --- | --- |
| Network | Broadcom 5720 quad-port 1 GbE network daughter card (rNDC) |
| Storage controller | PERC H730 Mini with cache battery (verified Day 14); HBA (pass-through) mode since Day 19 |
| Drive backplane | 2.5-inch, 8 bays. The carrier stickers said "1.92 TB SATA SSD" but were leftovers: the controller found 2 x 1 TB SAS hard drives (corrected Day 13). All 8 slots usable (slot 1 verified Day 16). Since Day 19: 2 x Intel D3-S4510 960 GB SSDs in bays 0 and 1 (Dell carriers), blanks in bays 2-7 |
| Other storage | 100 GB SATA SSD in the slim optical bay, on motherboard SATA (previous owner's boot disk; sanitized Day 17, removed Day 19). Bay now empty |
| Cooling | 6 hot-swap fans |

## Verified hardware (Days 12-23)

| Item | Finding | How verified |
| --- | --- | --- |
| Processors | 2 x Intel Xeon E5-2683 v4 (32 cores, 64 threads) | iDRAC inventory; Dell diagnostics |
| Memory | 128 GB DDR4-2400 ECC | Dell thorough memory test: 9 of 9 tests passed (Day 15) |
| Power supplies | 2 x 750 W, both healthy, about 154 W idle | iDRAC power readings (Day 14) |
| Firmware | BIOS 2.19.0; iDRAC/Lifecycle Controller 2.86.86.86 (final iDRAC8 release); PERC 25.5.9.0001; all current | Compared with Dell downloads (Day 14) |
| SSDs | 2 x Intel D3-S4510 960 GB: SMART PASSED, no reallocated or pending sectors, short self-tests passed (Day 20); firmware XCV10100 -> XCV10165 (Day 23); SMART PASSED again afterwards | Rescue disk (Day 20); Proxmox (Days 21 and 23) |
| Diagnostics | Dell hardware diagnostics reinstalled (missing); package checked by SHA-256 | Install job completed (Day 15) |

## Management (iDRAC8)

Laptop (10.20.10.200) -> SW1 Gi0/1 -> VLAN 10 -> SW1 Gi0/5 -> SRV1 iDRAC (10.20.10.20, `srv1-idrac.lab.internal`).
Same VLAN, so FW1 is not in this path.

Hardening (Days 12 and 14):
- Two named administrator accounts; the default root account disabled.
- Only HTTPS (TLS 1.2) and Redfish enabled; SSH, remote RACADM, SNMP and IPMI over LAN off; IPv6 off.
- Host header check kept on (the iDRAC answers only to its own name).
- Day 24: time from pi1 (NTP), time zone America/New_York (fixed the old 'UTC labeled -0600' timestamps).
- Day 25: a Read Only account for the monitoring sensor (Redfish only; no IPMI, no serial console).

Support status: iDRAC8 reached end of software maintenance in February 2024; 2.86.86.86 is its last release. Protection relies on isolation (management VLAN only, never reachable from home or the internet) and minimal services.

## Storage

Design: [ADR 0002](../decisions/0002-srv1-storage-and-boot.md). As built: two Intel D3-S4510 960 GB enterprise SSDs in bays 0 and 1 (Day 19), the PERC in HBA mode (Day 19; controller Optimal, both SSDs Non-RAID), a ZFS mirror in Proxmox (Day 21), UEFI with Secure Boot (UEFI Day 19, Secure Boot on since Day 21). Network boot (UEFI PXE and iSCSI) disabled Day 19.

SSD firmware: updated from XCV10100 to XCV10165 on Day 23 with the Solidigm Storage Tool 3.2, one drive at a time with a full power cycle between; the mirror stayed ONLINE after each drive, and the tool was removed afterwards. XCV10165 fixes CVE-2021-0148 (INTEL-SA-00535) and a known drive-hang issue. ADR 0002 called for this before use; it came after the Day 21 install.

Old drives: two cleared (the bay 0 HDD and the 100 GB SSD); the failing bay 2 HDD could not be read by the controller, so it could not be cleared. The HDDs were removed on Day 18 and the 100 GB SSD on Day 19; all three are held securely for certified destruction at the end of the build. See [media sanitization](../inventory/media-sanitization.md).

Lesson (Days 14-16): we first blamed slot 1 for a missing drive. The same drive later failed in another slot, and a known-good drive worked in slot 1. Test a suspect slot with a part you trust, and change one thing at a time.

## Proxmox VE (Days 21-25)

| Item | Value |
| --- | --- |
| Version | Proxmox VE 9.3, installed Day 21 |
| Boot and root | ZFS mirror `rpool` across both SSDs, ashift 12, lz4 compression; Secure Boot on |
| Host | `srv1.lab.internal`, 10.20.10.21 on tagged VLAN 10 (`vmbr0.10`), via rear NIC port 1 (nic0) -> SW1 Gi0/6 (trunk) |
| Network | `vmbr0` is a VLAN-aware bridge on nic0 (VLANs 2-4094) since Day 24; VMs attach with a VLAN tag |
| Web interface | Reachable only from inside the lab |
| Updates | Through FW1 rule `allow-srv1-updates` (Day 22); [FW1 security policy](../network/fw1-policy.md) |
| Package repository | Free no-subscription repository; enterprise repositories disabled (Day 23) |
| Patch level | 25 updates installed Day 23, including OpenSSL and kernel 7.0.14-32; rebooted, Secure Boot still on |
| Health | Pool ONLINE, no errors; SMART PASSED on both SSDs (Days 21 and 23) |
| Time | Synced from pi1 with chrony since Day 24 (internet time pools disabled; no NTP through FW1 by design) |
| Sensor access | Auditor-only user and API token (privilege separation on), read-only (Day 25) |
| Virtual machines | mon1 (VM 100, VLAN 20): [mon1 build log](mon1.md) |

Lesson (Day 24): a long one-line command copied from chat split into broken lines; reading the new network file back before applying it caught that. Short command lines, then `wc -l` and `diff` against the backup, before `ifreload -a`.

## Next

- ZFS monthly scrub and event alerts (planned, ADR 0002).
- Proxmox named administrator accounts with two-factor: deferred (we chose not to use authenticator apps). Compensating controls: the web interface is reachable only inside the lab, and FW1 blocks all inbound connections.
- Certified destruction of all retired media together at the end of the build.
