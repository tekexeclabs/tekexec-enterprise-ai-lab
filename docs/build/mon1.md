# MON1 build log: monitoring sensor VM

Role: runs the flagship product's sensor: reads the lab devices with read-only accounts and stores redacted firewall snapshots
Built: Day 24 (Sat Dec 5, 2026), on SRV1

## Result

| Item | Value |
| --- | --- |
| OS | Debian 13.8 (netinst ISO, SHA-256 checked on the Proxmox host before use), kernel 6.12 |
| VM | VM 100 on SRV1: 2 vCPU, 4 GiB RAM, 32 GiB disk on `local-zfs`, virtio network on `vmbr0` with VLAN tag 20 |
| Address | 10.20.20.50/24 on VLAN 20 (PLATFORM), gateway 10.20.20.1 (FW1), DNS 1.1.1.1 |
| Hostname | mon1.lab.internal |
| Packages | SSH server and standard utilities only (no desktop); qemu-guest-agent |
| Accounts | Root login disabled; one named administrator using sudo |
| Time | chrony from pi1 (Day 24), through the logged FW1 rule `allow-mon1-ntp-pi1` |
| Internet | Package updates only (`allow-mon1-updates`). Python packages download from PyPI; GitHub is blocked by App-ID on purpose |
| Remote access | SSH from pi1 only (`allow-pi1-ssh-mon1`) |

## Sensor (Days 25-28)

- Code arrives as a wheel built on the laptop and copied through pi1 (mon1 has no git access). Dependencies install from PyPI with hash checking (`pip install --require-hashes`).
- Installed in a Python virtual environment under `/opt/watchstander/`. Version 0.2.2 since Day 28.
- One root-only secret file per device in `/etc/watchstander/` (folder 700, files 600). Nothing else on mon1 can read them.
- `hello inventory` shows FW1, SW1, the iDRAC and Proxmox with model, version and status (milestone M1, Day 25).
- Firewall snapshots are redacted in memory and saved root-only to `/var/lib/watchstander/fw1/` (Day 28). See the [sensor README](../../watchstander/README.md).

## Lessons

- **Debian installer software selection:** Space toggles an item, Enter continues immediately. Untick the desktop and tick the SSH server before pressing Enter (the first install got a desktop and was redone).
- **The VLAN 20 gateway doesn't answer ping** (no management profile). Test the path with `apt update`.
- **Check the prompt before typing.** In a laptop to pi1 to mon1 window, commands twice ran on the wrong machine; both were caught and undone.
- **A silent copy can copy nothing.** Use `cp -v` and list the result before transferring files.

## Open items

- Narrow `allow-mon1-fw1-api` from "any application" (see [FW1 security policy](../network/fw1-policy.md)).
