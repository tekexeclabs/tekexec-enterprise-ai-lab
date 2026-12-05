# TEK EXEC | Building the Enterprise AI Lab

A two-person build that turns retired enterprise hardware (Palo Alto PA-220, Cisco 2960G, Dell PowerEdge R730, Raspberry Pi) into a secure, documented hybrid-cloud AI platform. Every step is verified and logged.

## Current Status

**Day 23: Proxmox VE 9.3 runs on a mirrored pair of enterprise SSDs with Secure Boot, patched through a narrow firewall rule, with drive firmware current. Next: harden the Proxmox host, trunk its network port and build the first VM (mon1).**

- Day 1: every device identified from its labels and checked against manufacturer support dates.
- Day 2: fixed a server memory fault by reseating one DIMM.
- Day 3: reached the switch over its console and cleared a previous owner's leftover VLANs.
- Day 4: wrote the lab's IP plan, created its VLANs on the switch, and brought up a Raspberry Pi on a fixed lab address, isolated from the home network.
- Day 5: rebuilt the Pi as a minimal server with key-only SSH, hardened the switch (SSH-only management on the MGMT VLAN), and made the Pi the jump box for managing the switch.
- Day 6: first power-on of the firewall under supervision, read-only inventory of its software and licenses, and a new admin password committed.
- Day 7: rotated the switch's credentials after an exposure and audited this repository for leaked details.
- Day 8: secured the switch (named hostname, SSH-only management on the management VLAN, a trunk port ready for the firewall, unused ports locked), and set up the firewall's three lab zones on VLAN subinterfaces, with traffic between zones blocked by default.
- Day 9: moved the laptop and Raspberry Pi onto the management VLAN, connected the firewall to the switch with a VLAN trunk, and got the firewall's first reply from the lab.
- Day 10: connected the firewall's outside port to the home router, proved the home network can't reach the lab, and wrote the first three logged rules: the lab can never reach a home device, the jump box may fetch updates and time, and everything else is blocked. [Policy and proof](docs/network/fw1-policy.md).
- Day 11: designed the lab's addressing, internal names, time source and IPv6 stance before building them ([ADR 0001](docs/decisions/0001-lab-dhcp-dns-time-ipv6.md)).
- Day 12: reset the server's remote-management controller (iDRAC), gave it a lab address and cabled it to the switch.
- Day 13: read-only tour of the iDRAC: found the drive stickers were wrong and a previous owner's error history.
- Day 14: hardened the iDRAC (named admins, default account off, HTTPS and Redfish only), confirmed all firmware is current, and ran a first drive swap test.
- Day 15: reinstalled Dell's missing diagnostics, passed a 52-minute thorough memory test across 128 GB, and decided the storage design ([ADR 0002](docs/decisions/0002-srv1-storage-and-boot.md)).
- Day 16: proved the "faulty" drive slot was fine (the old drive was the fault), then signed off and began sanitizing the previous owner's drives.
- Day 17: booted a rescue disk through the iDRAC with no USB stick and finished sanitizing the last drive. [Media sanitization](docs/inventory/media-sanitization.md).
- Day 18: inspected the new SSDs and pulled the old hard drives.
- Day 19: removed the last old drive and bagged all retired media for certified destruction, installed the new SSDs, switched the storage controller to pass-through (HBA) mode and the server to UEFI boot with network boot off.
- Day 20: confirmed both SSDs are healthy on our own server, and signed plan v4: the product direction, Azure and the budget.
- Day 21: opened one switch port for the server and installed Proxmox VE 9.3 on a ZFS mirror with Secure Boot on, reachable only from inside the lab.
- Day 22: wrote a fourth logged firewall rule so the server can fetch updates, and proved it in the traffic log. The firewall's validation caught our first attempt.
- Day 23: saved a known-good firewall snapshot, installed 25 Proxmox updates, and updated both SSDs' firmware one at a time to close a security issue and a known drive-hang bug. [SRV1 build log](docs/build/srv1.md).

![Security rules overview](docs/diagrams/security-rules-overview.png)

*Security rules as of Day 10. The srv1 update rule (Day 22) is in the [FW1 security policy](docs/network/fw1-policy.md).*

Full record: [power-on log](docs/inventory/power-on-log.md).

## The lab

| Role | Device | Status |
| --- | --- | --- |
| Firewall and router between lab zones | Palo Alto PA-220 | Running: three lab zones plus an outside zone; four logged security rules (Day 10; srv1 updates rule Day 22) and outbound NAT |
| Lab switch | Cisco Catalyst 2960G-24TC-L | Running: VLANs 10, 20, 30 and 999; trunk to the firewall; SSH-only management |
| Virtualization server | Dell PowerEdge R730 | Running: Proxmox VE 9.3 on a ZFS mirror of 2 x 960 GB enterprise SSDs, Secure Boot on, patched (Day 23), SSD firmware current; iDRAC hardened on the management VLAN; old drives removed for certified destruction |
| Monitoring / jump box | Raspberry Pi 4 | Running: jump box on MGMT; updates and time through the firewall only |
| Cloud | Azure | Planned (AWS not before Feb 28, 2027) |

Shelved as spares: a second 2960G, a Catalyst 3560G and a Cisco ISR 4331. The lab runs only what earns its place.

## Roadmap

Current plan: v4, signed by both builders on Day 20 (Mon Nov 30, 2026).

1. Infrastructure: segmented network behind the firewall, Proxmox (running since Day 21), host hardening, backups.
2. Flagship product: an AI operations and security analyst for lean IT teams and MSPs, with three modules:
   - Know: exposure and patch triage
   - Notice: configuration change watchdog
   - Explain: incident timeline
3. Architecture: a sensor in the lab (mon1, a sensor and syslog receiver VM) and a console in Azure, connected outbound-only from the lab. The lab is never reachable from the internet.
4. Target: v1.0.0 by Feb 28, 2027. Development happens on the laptop for now (no separate dev VM).

## Repository Layout

- `docs/inventory/`: hardware inventory, verified specs and the power-on log
- `docs/network/`: IP plan, cabling and switch configuration notes
- `docs/build/`: build logs for each device
- `docs/diagrams/`: architecture diagrams
- `docs/decisions/`: one short file per architecture decision
