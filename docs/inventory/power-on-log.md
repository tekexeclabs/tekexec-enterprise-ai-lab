# Power-on log

Rules: one device at a time, read-only before any change, every change logged with its risk and recovery plan, nothing connected to the home network.
Power: GE surge protector (Type 3 SPD, VPR 400 V, 15 A), plugged directly into a wall outlet.
Private details (Service Tag, serial numbers, MAC addresses, home network addresses, usernames, passwords, SSH key fingerprints, previous owners' configuration) are kept out of this repository.

## Day 1: Mon Oct 26, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Power | Chose outlet and surge protector | No heavy loads on the circuit; "protected" light on | Ready |
| SW1 (Catalyst 2960G, WS-C2960G-24TC-L) | First power-on, no network cables | SYST blinked green/amber during self-test; after 5 min SYST green, STAT green, RPS off; fan steady | PASS |
| SRV1 (PowerEdge R730) | Standby check, power button not pressed | Both power supply handles steady green | PASS |
| SRV1 | First full boot | Error UEFI0058: uncorrectable memory error; LCD amber, "error on DIMM_A1, reseat memory" | Fault found |
| SRV1 | Read-only System Setup (F2) inventory | System Event Log: critical multi-bit memory errors on DIMM_A1; 96 GB usable | No settings changed |

## Day 2: Tue Oct 27, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Removed cover and cooling shroud; located A1 from Dell's memory diagram | A1: middle bank, 6th socket from CPU 1, white tabs | Done |
| SRV1 | Reseated DIMM_A1 (Samsung 32 GB DDR4-2400 RDIMM) | Contacts clean; ejectors locked | Done |
| SRV1 | Verification boot to System Setup | No memory error; 128 GB usable; front LCD blue | **PASS: fault cleared** |

Note: one verification boot missed the F2 prompt and reached the previous owner's operating system login screen. It was not logged into, no network was connected, and it was shut down cleanly. The drives were sanitized on Days 16-17.

## Day 3: Tue Oct 27, 2026 (evening)

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Laptop | Set up console access: USB-to-RJ-45 console cable, PuTTY 0.85, serial 9600 baud, 8 data bits, no parity, 1 stop bit, no flow control; session logging to a private folder | Cable detected as a USB serial port | Ready |
| SW1 | Powered on with PuTTY open; watched the full boot over the console | Boot completed; initial configuration dialog appeared (answered `no`) | PASS |
| SW1 | `show version` (read-only) | IOS 15.0(2)SE10a, LAN Base K9; boot loader 12.2(44)SE5; 64 MB RAM. Sanitized copy: [sw1-show-version.md](sw1-show-version.md) | PASS |
| SW1 | Read-only health sweep | Fan, temperature and power OK; no saved configuration; password recovery enabled | PASS |
| SW1 | `show vlan brief` (read-only) | VLANs left by a previous owner were still stored in `flash:vlan.dat` | Finding |
| SW1 | Deleted `flash:vlan.dat`, then reloaded without saving | Only VLAN 1 and built-in VLANs 1002–1005 remain | **PASS: switch factory clean** |

Note: the previous owner's VLAN names and VTP domain are recorded in our private log only.

## Day 4: Wed Oct 28, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Laptop | `ipconfig` (read-only) | Home network size confirmed (/24) so lab subnets can avoid it; addresses kept private | PASS |
| GitHub | Drafted lab IP plan v1 and checked every subnet for overlap with the home network | No overlaps. [ip-plan.md](../network/ip-plan.md) | PASS |
| SW1 | `show vtp status` (read-only) | VTP in default Server mode, no domain name | PASS |
| SW1 | Set `vtp mode transparent`; created VLANs 10 MGMT, 20 PLATFORM, 30 APPS, 999 UNUSED | `show vlan brief`: all four active, no ports assigned yet | PASS |
| SW1 | Backed up `show running-config` to the private log, then `copy running-config startup-config` (first save) | `[OK]`; `show startup-config` contains VTP transparent and all four VLANs. [sw1-vlans.md](../network/sw1-vlans.md) | **PASS** |
| PI1 (Raspberry Pi 4, 4 GB) | Wrote Raspberry Pi OS Lite (64-bit) with Raspberry Pi Imager; no Wi-Fi configured; direct Ethernet cable to the laptop only | First boot completed but the Pi had no fixed address | FAIL |
| PI1 | Diagnosed from the laptop and then from the card | Notepad had saved our edit as `network-config.txt`, so cloud-init never read it. It only reads `network-config`, and only on first boot | Root cause found |
| PI1 | Re-imaged; edited `network-config` in place and saved with plain Save | First boot applied 10.20.10.10/24 on `eth0` | PASS |
| PI1 | SSH login from the laptop over the direct cable | Logged in; hostname `pi1`; `wlan0` down with no address; Debian GNU/Linux 13.7 (trixie), kernel 6.18.50, aarch64. [pi1.md](../build/pi1.md) | **PASS** |

## Day 5: Thu Oct 29, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| PI1 | Linux basics (read-only): checked the running system | Desktop packages present: the Day 4 card was the desktop image, not Lite | Finding |
| PI1 | Re-imaged with Raspberry Pi OS Lite (64-bit); same static address method | Debian 13.7 (trixie), multi-user target, no desktop packages | PASS |
| PI1 | Created a laptop ed25519 key (passphrase-protected); installed it in authorized_keys (700/600) | Key login works | PASS |
| PI1 | Drop-in 10-tekexec.conf: password, keyboard-interactive and root login off | `sshd -T` confirms all three; password-only login refused with `Permission denied (publickey)` | **PASS** |
| SW1 | Hardening: hostname, local admin user, enable secret, RSA 2048 keys, SSH v2 only, console and VTY login required, idle timeouts, built-in web servers off, time zone set | Details: [sw1-hardening.md](../network/sw1-hardening.md) | PASS |
| SW1 | Management address 10.20.10.2/24 on Vlan10; Vlan1 shut down | Vlan10 up/up | PASS |
| SW1 | Gi0/1 (laptop) and Gi0/2 (pi1): access VLAN 10, portfast. Gi0/3–24: VLAN 999, shut down | Only the two used ports are active | PASS |
| LAPTOP, PI1 | Cabled into SW1 Gi0/1 and Gi0/2 | Laptop reaches pi1 by SSH through the switch | PASS |
| PI1 | `~/.ssh/config` entry allowing SW1's older SSH algorithms for SW1 only | `ssh sw1` from pi1 reaches the switch | **PASS: jump box working** |
| SW1 | `copy running-config startup-config` | `[OK]` | PASS |

Note: a credential-handling mistake during SW1 hardening exposed its passwords. Risk accepted while SW1 was isolated; both passwords were rotated at the start of Day 7.

## Day 6: Fri Oct 30, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 (PA-220) | Adapter check, unpowered: compared a third-party 12 V adapter with Palo Alto's specs and FW1's label | 12 V DC, 3 A (FW1 needs 1.75 A), center-positive, threaded lock fits PWR 1; not Palo Alto's part | HOLD |
| FW1 | First power-on on PWR 1 (before the planned multimeter polarity test) | PWR LED green; no smell, sound or heat | PASS: supervised use only |
| FW1 | Console: RJ-45 CONSOLE, 9600 baud 8N1, no flow control; power-cycled to capture the full boot | Bootloader → PAN-OS; filesystem checks and self-tests passed; login prompt reached | PASS |
| FW1 | Waited for the STAT LED | Yellow (booting) for about 25 minutes, then green | PASS |
| FW1 | First login with factory credentials; forced password change | Logged in | PASS |
| FW1 | Read-only inventory: system info, licenses, environmentals | PAN-OS 9.1.15-h1; no licenses; factory-default management settings; all environmental alarms false; input rail 12.00 V | PASS. Details: [fw1.md](../build/fw1.md) |
| FW1 | `show config diff` (read-only) | New password pending, not yet committed | Finding |
| FW1 | Set a fresh admin password, then `commit` | `show config diff` empty afterwards | **PASS** |
| FW1 | `show running security-policy`, `show interface all` (read-only) | Factory-default rules only; just ethernet1/1–1/2 configured, both down | PASS: no reset needed |
| FW1 | `request shutdown system`, then power removed | "System halted" | PASS |


## Day 7: Sat Oct 31, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SW1 | Checked supported hash types (`enable algorithm-type ?`) | scrypt available; Day 5 had assumed type 5 (MD5) was the maximum | Finding |
| SW1 | Rotated enable secret and local user password (exposed Oct 29), hashed as type 9 (scrypt); PuTTY logging paused while typing secrets | Enable and console login tested with the new credentials before saving; `copy running-config startup-config` [OK] | **PASS** |
| GitHub | Audited the repository: file paths, links, and a scan for hashes, usernames, home addresses, serials and fingerprints | No private details found; fixed a filename case mismatch, stale notes and diagram labels | PASS |
| FW1 | Read-only checks: interfaces, clock, virtual wire, zones, system settings | Factory default-vwire bridges ethernet1/1 (untrust) and ethernet1/2 (trust); clock on US/Pacific and about 1 hour slow; Telnet and HTTP management already disabled | Finding |
| FW1 | `show config diff`, then `request shutdown system` | Empty diff; nothing changed; clean halt | PASS |
| Network | Wrote the Week 7 link plan: trunk FW1 ethernet1/2 ↔ SW1 Gi0/3, MGT ↔ Gi0/4 at 10.20.10.3, untrust ethernet1/1 ↔ home router | [fw1-sw1-link-plan.md](../network/fw1-sw1-link-plan.md) | PASS |

## Day 8: Mon Nov 2, 2026

Built both ends of the trunk between SW1 and FW1. SW1 now carries VLANs 10, 20 and 30 on one port, and FW1 has a Layer 3 subinterface and security zone for each VLAN. No cables are connected yet; that's the next session.

### SW1: trunk to FW1 and FW1 management port

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SW1 | Read-only check: `show running-config interface` for Gi0/3 and Gi0/4, `show running-config \| include default-gateway`, `dir flash:` | Gi0/3 and Gi0/4 in VLAN 999 and shut down; no default gateway set | PASS: clean starting state |
| SW1 | Safety copy: `copy running-config flash:sw1-before-day8.cfg` | Copy saved to flash | Done |
| SW1 | Gi0/3: `switchport mode trunk`, native VLAN 999, allowed VLANs 10,20,30, `switchport nonegotiate`, `no shutdown` | Two typos rejected by the switch with `% Invalid input`; nothing applied until retyped correctly | Done |
| SW1 | Gi0/4: access VLAN 10, `spanning-tree portfast`, `no shutdown` | Standard portfast warning (single-host ports only) | Done |
| SW1 | `ip default-gateway 10.20.10.1` (FW1's address on VLAN 10) | Accepted | Done |
| SW1 | Verified with `show interfaces Gi0/3 switchport`, `show interfaces status`, `show vlan brief` | Trunk administratively on, operationally down (no cable), negotiation off, native 999, allowed 10,20,30; Gi0/4 in VLAN 10 | PASS |
| SW1 | `copy running-config startup-config` | `[OK]` | **PASS: saved** |

Note: while unplugged, Gi0/3 still appears under VLAN 999 in `show vlan brief`. That's its dormant access setting; it should disappear from that list once the trunk is connected and up. Details: [sw1-vlans.md](../network/sw1-vlans.md).

### FW1: VLAN subinterfaces, zones and management address

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Boot and read-only check: `show clock`, `show system info`, `show interface all`, `show zone`, `show network virtual-router` | Clock correct (US/Eastern, EST); management port on its factory default address; no zones, profiles or subinterfaces | PASS |
| FW1 | Configured ethernet1/2 as Layer 3 (no IP on the parent port) with subinterfaces ethernet1/2.10, .20 and .30, VLAN tags 10, 20 and 30, addresses 10.20.10.1/24, 10.20.20.1/24 and 10.20.30.1/24 | Pasting several lines into the 9600-baud console garbled input; .20 received an extra invalid address (10.20.20.1/2) | Mistake |
| FW1 | Zones `mgmt`, `platform`, `apps` (one per subinterface); all three added to virtual router `default`; interface management profile `allow-ping` (ping only) on ethernet1/2.10 only; management port moved to 10.20.10.3/24, gateway 10.20.10.1 | Settings in the candidate configuration | Done |
| FW1 | `validate full`, then `commit` | Validation result read while the job was still running; both commits failed: "address 10.20.20.1/2 ... is invalid" | FAIL: caught before going live |
| FW1 | `set cli pager off`; deleted 10.20.20.1/2; read back interfaces, zones, virtual router, profile and system settings line by line | All correct; .20 has only 10.20.20.1/24 | Fixed |
| FW1 | `validate full`, `commit` | Configuration committed successfully | **PASS** |
| FW1 | `show interface all`, `show system info` | .10/.20/.30 in zones mgmt/platform/apps, virtual router default, correct tags and addresses; ethernet1/2 down (no cable); management port 10.20.10.3 | **PASS: committed** |
| FW1 | `request shutdown system` | System halted; powered off | Done |

### What we learned

- **The commit is a safety net.** PAN-OS checks the whole configuration before making it live, and it refused an invalid address instead of applying a broken setup.
- **One line at a time on a console.** The firewall's console runs at 9600 baud. Pasting a block of commands overran it, dropped characters (`/24` became `/2`), and sent stray keystrokes into the output pager.
- **Read the right job, and wait for it.** A validation result is final only when its status is `FIN`. Check the job ID the command just printed, not an older one.
- **Take the "before" snapshot once.** A second save under the same name overwrote it. The earlier Day 7.5 snapshot served as the rollback point instead.
- **Firewall zones start closed.** With no security rules yet, FW1's built-in defaults allow traffic within a zone and deny traffic between zones. VLANs 10, 20 and 30 are already isolated from each other until rules are written.

## Day 9: Tue Nov 3, 2026

The laptop and pi1 moved onto VLAN 10 through SW1, and SW1 was connected to FW1 by a VLAN trunk. FW1 answered its first ping from the lab. No configuration was changed on either device.

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SW1, PI1, Laptop | Cable trace; laptop USB Ethernet adapter to SW1 Gi0/1, pi1 to Gi0/2 | Port 2 stayed dark until pi1 was powered on; then ports 1 and 2 green | Done |
| SW1 | `show ip interface brief` (Vlan lines) | Vlan10 10.20.10.2 up/up; Vlan1 administratively down by design | PASS |
| SW1 | `show interfaces status` | Gi0/1 and Gi0/2 connected, VLAN 10, 1000 Mb/s full duplex; Gi0/3 trunk and Gi0/4 not connected yet; Gi0/5-24 disabled in VLAN 999 | PASS |
| Laptop, PI1 | Ping SW1 (10.20.10.2) and pi1 (10.20.10.10) | 4/4 replies each, 0% loss; first reply slower while ARP resolved | PASS |
| PI1, SW1 | SSH from pi1 to SW1; `show privilege`, `show users` | Privilege 15; one SSH session from 10.20.10.10 | **PASS: first network management of SW1** |
| FW1 | Console moved to FW1; `show interface management` and `show interface ethernet1/2` (before) | Both links down (no cables) | PASS (look only) |
| FW1 | `show deviceconfig system service` (read-only, configure mode, exited without changes) | Telnet and HTTP disabled; ping, SSH and HTTPS still allowed on MGT (factory defaults) | Recorded |
| SW1, FW1 | Cable: SW1 Gi0/4 to FW1 MGT | MGT link 1000/full/up; laptop ping to 10.20.10.3: 4/4 | PASS |
| SW1, FW1 | Cable: SW1 Gi0/3 (trunk) to FW1 port 2 | ethernet1/2 link 1000/full/up, confirming the jack labeled 2 is ethernet1/2 | PASS |
| SW1 | `show interfaces trunk` | Gi0/3 mode on, 802.1q, trunking, native VLAN 999, VLANs 10, 20, 30 allowed and forwarding | PASS |
| PI1, FW1 | pi1 ping to 10.20.10.1; FW1 `ping source 10.20.10.1 host 10.20.10.10` | 4/4 and 19/19, 0% loss | **PASS: first traffic through the trunk to FW1** |
| PI1 | SSH to SW1 by address instead of the saved shortcut | "No matching key exchange method": SW1 offers only older SHA-1 methods that current OpenSSH refuses by default | Finding: use the saved `sw1` SSH shortcut |
| FW1 | Reviewed ethernet1/2 counters | 51 receive errors on the parent interface; likely untagged spanning-tree and CDP frames from SW1, dropped because the parent has no untagged subinterface. Ping traffic unaffected | Watch |
| All | Shutdown: FW1 `request shutdown system`, pi1 `sudo poweroff`, SW1 off at the strip | Clean shutdown; all cables left in place | Done |

Notes:
- pi1 has no time source (no internet by design), so its clock is wrong. A lab time source is planned before monitoring starts, because log timestamps matter.
- Standard cabling is now recorded in [lab-cabling.md](../network/lab-cabling.md).

## Day 10: Sat Nov 7, 2026

Goal: finish Week 7 by connecting FW1's outside port to the home router, then start Week 8 with FW1's first security rules, proven with real traffic and the traffic log.

### Session 1: outside interface, built while unplugged

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Read-only checks: application content version, zones, virtual wires, ethernet1/1 | Zones mgmt, platform, apps only; no virtual wire; ethernet1/1 unconfigured | PASS |
| Laptop | Accidental paste into the FW1 console; closed PuTTY and reconnected | Reset the draft with `load config from running-config.xml`; nothing had been committed | Recovered |
| FW1 | Snapshot `day10-before-s1.xml`; ethernet1/1 set to Layer 3 DHCP client with default route; added to virtual router `default`; new zone `untrust`; no interface management profile | `validate full` FIN/OK; commit FIN/OK | PASS |
| FW1 | `show interface ethernet1/1` | Zone untrust, management profile N/A, link down (no cable yet) | PASS |

### Session 2: connect, then test from both sides

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Outside cable: home router LAN port to FW1 port 1 | 1000/full/up; address received by DHCP; default route via the home router | PASS |
| FW1 | Ping from the outside interface to 1.1.1.1 | 4/4 replies, about 5 ms | PASS |
| Laptop (home Wi-Fi) | Ping FW1's outside address; TCP 443 test; ping 10.20.10.1 with the lab cable unplugged | All failed | PASS: home network cannot reach FW1 or the lab |
| PI1 | Default gateway 10.20.10.1 and DNS 1.1.1.1 / 9.9.9.9 set with nmcli; cloud-init network config disabled | `default via 10.20.10.1`; resolv.conf correct | PASS |
| PI1 | Ping 1.1.1.1 and the home router | 0 of 4 replies each | PASS: built-in interzone deny blocks the lab |
| FW1 | `show log traffic` | No entries | Finding: the built-in deny doesn't log, so blocks were invisible |

### Sessions 3 and 4: first security rules, NAT and proof

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Snapshot `day10-before-s3.xml`; address objects `home-lan` (home network, kept private) and `pi1` (10.20.10.10/32) | Created | Done |
| FW1 | Security rules, top to bottom: `deny-lab-to-home`, `allow-pi1-updates` (dns, ntp, ping, web-browsing, ssl, apt-get on their default ports), `deny-lab-outbound-other`; all log at session end | Created | Done |
| FW1 | NAT rule `nat-lab-outbound`: lab zones to untrust, dynamic IP and port on ethernet1/1 | Created | Done |
| FW1 | Commit (job 5). The separate validate job was still running; a commit runs its own full validation | FIN/OK, no warnings | PASS |
| PI1 | Time sync (automatic) | `ntp-base` allowed within seconds of the commit; clock synchronized; time zone set to America/New_York | PASS |
| PI1 | Ping 1.1.1.1; DNS lookup of deb.debian.org; HTTPS to www.debian.org | 4/4; resolved; HTTP/2 200 | PASS |
| PI1 | `sudo apt update` (package list only) | App-ID identified it as `apt-get`; 35 packages upgradable, not installed yet | PASS |
| PI1 | Ping the home router | 0/4; logged under `deny-lab-to-home` | PASS |
| PI1 | SSH to github.com | Timed out; 5 retries logged under `deny-lab-outbound-other` | PASS |
| FW1 | `show log traffic direction equal backward` | Every allow and deny recorded with its rule name | **PASS: Day 10 proven** |

Details: [FW1 outside interface](../network/fw1-outside.md) · [FW1 security policy and NAT](../network/fw1-policy.md) · [Decision record](../decisions/2026-11-07-outside-connection-and-first-rules.md)

Note: home network addresses, FW1's outside address and usernames are kept in private notes.

## Day 11: Sun Nov 8, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Design | Lab addressing, DHCP, DNS, time source and IPv6 stance decided before building | [ADR 0001](../decisions/0001-lab-dhcp-dns-time-ipv6.md) | Accepted |
| Docs | Security-rules overview diagram added | [security-rules-overview.png](../diagrams/security-rules-overview.png) | Done |

## Day 12: Mon Nov 9, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Pre-flight placement check (no power) | Desk beside the rack, rated well above the server's weight; front and rear clear; no direct sunlight; 5 ft Cat6 reaches SW1 | PASS |
| SRV1 | Rear panel matched to Dell's R730 Owner's Manual | All 11 back-panel items located; PCIe slots 1-7 empty. [srv1.md](../build/srv1.md) | PASS |
| SRV1 | Internal components identified from photos | Broadcom 5720 4-port 1 GbE network daughter card; Mini-PERC with cache battery; 2.5" 8-bay backplane; 6 fans | PASS |
| SRV1 | Connection and undo plan reviewed | Planned: iDRAC 10.20.10.20 on SW1 Gi0/5 (VLAN 10); Gi0/6 reserved for the NIC 1 trunk | Done |
| FW1 | `check pending-changes` (configure mode) | no | PASS: draft matches live config |
| FW1 | Web UI: listed saved configuration snapshots (Cancel) | day10-after.xml present | PASS: FW1 unchanged |
| FW1 | Read-only interface check, ethernet1/1 and ethernet1/2 | No IPv6 on any interface; subinterfaces .10/.20/.30 match the IP plan; ping allowed only on .10 | PASS |
| FW1 | Web UI: DHCP Relay (Add, Cancel) | ethernet1/2.30 offered as a relay interface | PASS: relay available for svc1 |
| PI1 | `timedatectl status`, `ip -6 addr show eth0`, `apt-cache policy chrony` | Clock synced; link-local IPv6 only; chrony not installed yet | PASS |
| SW1 | `show clock detail` | Clock at its 1993 default, no time source | Finding: needs pi1 as time source |
| SRV1 | Read-only System Setup (F2) | BIOS 2.19.0, legacy BIOS boot; one RAID 1 virtual disk "Degraded"; drive in bay 1 "Failed" | Recorded; nothing changed |
| SRV1 iDRAC | Factory reset, static address 10.20.10.20, new administrator password | Reset completed; address set from the server's own setup screen | PASS |
| SW1 | Safety copy, then Gi0/5 moved from locked VLAN 999 to VLAN 10 | Port connected at 1 Gbps | PASS |
| SRV1 iDRAC | Cabled to SW1 Gi0/5; ping, HTTPS check, web login | All succeeded from the admin laptop | PASS |
| SRV1 iDRAC | License check in the web UI | iDRAC8 Enterprise | Verified |

## Day 13: Tue Nov 10, 2026 (read-only iDRAC tour)

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 iDRAC | Browsed by name (`https://srv1-idrac`) | 400 Bad Request: the iDRAC only answers to the name it believes it has (Host header check) | Finding; fixed Day 14 by renaming, check kept on |
| SRV1 iDRAC | Firmware inventory | BIOS 2.19.0; iDRAC/Lifecycle Controller 2.86.86.86; PERC H730 Mini 25.5.9.0001; NIC 22.00.6; backplane 2.25; CPLD 1.0.1 | Recorded |
| SRV1 iDRAC | System Inventory, storage | 2 x 1 TB (931 GB) Seagate SAS hard drives (2013, non-Dell firmware) + 1 x 100 GB Micron SATA SSD on the motherboard's SATA port. The "1.92 TB SATA SSD" stickers on the carriers were leftovers | Corrects the Day 1 inventory |
| SRV1 iDRAC | System Event Log (read only, nothing cleared) | Previous owner cleared the log Feb 2026; later memory errors on DIMM_B2; our Day 1 DIMM_A1 errors; intermittent faults on the drive in bay 1 | Recorded |
| SRV1 iDRAC | Services table | SNMP with a default community, SSH and remote RACADM enabled | Finding; trimmed Day 14 |

## Day 14: Wed Nov 11, 2026

### Session 1: iDRAC hardening

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 iDRAC | Created two named administrator accounts | Both logged in successfully | PASS |
| SRV1 iDRAC | Disabled the default root account | Root login refused | PASS |
| SRV1 iDRAC | Services trimmed to HTTPS (TLS 1.2 only) and Redfish; SSH, remote RACADM, SNMP off | SSH 22 closed, HTTPS 443 open | PASS |
| SRV1 iDRAC | Set DNS name srv1-idrac, domain lab.internal | Browser by name loads the login page (Host header check kept on) | PASS |

### Session 2: firmware against Dell's latest

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Compared every component with Dell's downloads (browsed by model) | BIOS, iDRAC (final iDRAC8 release), PERC, NIC, backplane and CPLD all current; only a 2020 "Recommended" power-supply update is newer | No updates applied (policy: critical only) |
| SRV1 iDRAC | Checked Dell security advisories DSA-2024-089, -295, -021 | All fixed in the installed iDRAC version and further mitigated by our settings (IPMI over LAN and SSH off) | Covered |

### Session 3: first power-on and live health check

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Powered on from the iDRAC; stopped at System Setup | No operating system started | PASS |
| SRV1 | Power supplies under load | Both supplies carrying load, health OK, about 154 W | PASS |
| SRV1 | Storage controller utility (look only) | PERC H730 Mini in RAID mode, HBA mode available; one RAID 1 virtual disk degraded; only the bay 0 drive detected | Recorded |
| SRV1 | Boot settings (look only) | Network boot first, then the 100 GB SSD | Finding: old system boots from the SSD |

### Session 4: drive reseat and swap test

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Read the bay 1 drive's label; inspected its connector | Seagate 1 TB SAS, made Sept 2013, IBM firmware; contacts clean | Recorded |
| SRV1 | Lid off with power fully cut; checked backplane cables | Both backplane data cables seated | PASS |
| SRV1 | Reseated the bay 1 drive | Still not detected | Fault persists |
| SRV1 | Moved the drive to bay 2 | Detected as "Foreign" (old RAID membership) | Concluded "slot 1 faulty" at the time. **Overturned Day 16** |

## Day 15: Thu Nov 12, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Lid off with power fully cut; looked for the 100 GB SSD | A slim optical-bay box at the front left, cabled to the motherboard, not the storage controller; the SSD is very likely inside (the drive itself was not seen; BIOS lists it on motherboard SATA) | Likely located |
| SRV1 iDRAC | Read the System Event Log (nothing cleared) | Day 14 amber front-panel message = the drive-removed event from the swap test | PASS |
| SRV1 | Started Dell hardware diagnostics | "Unable to find diagnostics application": removed by a previous owner's system erase (likely) | Blocked |
| SRV1 iDRAC | Reinstalled Dell hardware diagnostics; SHA-256 checked against Dell's published value before upload | Install job completed | PASS |
| SRV1 | Dell diagnostics, quick run | CPU, memory, fans, power, backplane, network ports and the bay 0 drive pass; the old drive in bay 2 fails | PASS (old drive: Fail) |
| SRV1 | Dell memory test, thorough mode (128 GB, 9 tests, about 52 minutes) | All tests passed | PASS |
| SRV1 iDRAC | System Event Log after testing | The old drive in bay 2 faults intermittently; no memory errors | Finding: the drive is suspect, not only the slot |
| Design | Storage and boot design decided | [ADR 0002](../decisions/0002-srv1-storage-and-boot.md) | Accepted |

## Day 16: Fri Nov 13 to Sat Nov 14, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Slot-1 retest: known-good drive (passed Dell diagnostics) moved from bay 0 to slot 1, server off | Listed by the controller as Online in slot 1; carrier lights steady green | **PASS: slot 1 works.** The old drive was the fault |
| SRV1 | Drive moved back | Original layout restored | Done |
| SRV1 | Wipe checkpoint: reviewed 2 x 1 TB SAS HDD and 1 x 100 GB SATA SSD (previous owner's data only) | Both builders signed off; method per NIST SP 800-88 Rev. 2 | PASS |
| SRV1 | Deleted the previous owner's RAID configuration; storage controller one-pass erase on the bay 0 HDD | Erase completed; the bay 2 HDD was not visible to the controller | Clear done; both HDDs queued for certified destruction |

## Day 17: Sun Nov 15, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Laptop | Downloaded SystemRescue 13.03; SHA-256 checked against the project's published value | Match | PASS |
| SRV1 | Booted SystemRescue through iDRAC virtual media (no USB stick) | Booted after choosing the virtual CD in the boot menu (F11) | PASS: rehearsal for the Proxmox install |
| SRV1 | Checked the SSD's built-in erase options | Sanitize not supported; Security Erase blocked ("frozen" by the server at startup) | Purge not possible |
| SRV1 | Zero-overwrite of the whole 100 GB SSD, then full read-back | Every byte reads zero, to the last byte | Clear done; SSD queued for certified destruction |

Sanitization summary: [media-sanitization.md](media-sanitization.md).

## Day 18: Mon Nov 23, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Inspected the two new Intel D3-S4510 960 GB enterprise SSDs | No damage; labels match the seller's listing | PASS |
| SRV1 | Removed the two old 1 TB SAS HDDs (bays 0 and 2), server off | Both drives out | Done |
| SRV1 | Lid off with power fully cut; looked for the 100 GB SSD | Located in the slim optical bay (confirms the Day 15 finding) | Done |

## Day 19: Tue Nov 24, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Removed the 100 GB SATA SSD from the slim optical bay | SSD out | Done |
| SRV1 | Bagged all retired media (2 x 1 TB SAS HDD, 1 x 100 GB SSD) and stored it for certified destruction | Held securely | Done |
| SRV1 | Installed the new SSDs in bays 0 and 1 in Dell carriers; blanks in bays 2-7 | The seller's carriers were a different design and were not used | Done |
| SRV1 | PERC H730 Mini switched from RAID to HBA (pass-through) mode | Controller Optimal; both SSDs Non-RAID | PASS |
| SRV1 | Boot mode legacy BIOS -> UEFI; network boot (UEFI PXE and iSCSI) disabled | Settings changed | Done |

Media status: [media-sanitization.md](media-sanitization.md).

## Day 20: Mon Nov 30, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SRV1 | Read-only SMART check of both SSDs from a rescue disk | Health PASSED; no reallocated or pending sectors; short self-tests passed | PASS |
| Plan | Plan v4 (product direction, Azure, budget) | Signed by both builders | Accepted |

## Day 21: Wed Dec 2, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SW1 | Safety copy, then Gi0/6 opened on VLAN 10 (access, portfast) for the SRV1 host network port; configuration saved | Saved | Done |
| SRV1 | Installed Proxmox VE 9.3 on a ZFS mirror across both SSDs (ashift 12, lz4), Secure Boot on | Install completed | PASS |
| SRV1 | Host network: srv1.lab.internal, 10.20.10.21 on VLAN 10, rear NIC port 1 (nic0) -> SW1 Gi0/6 | Web interface reachable, only from inside the lab | PASS |
| SRV1 | `zpool status`; SMART in Proxmox | Pool ONLINE, no errors; SMART PASSED on both SSDs | **PASS: Proxmox running** |

## Day 22: Thu Dec 3, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Address object `srv1` (10.20.10.21/32); rule `allow-srv1-updates`: mgmt -> untrust, source `srv1`, destination any, applications dns, web-browsing, ssl, apt-get, service application-default, allow, log at session end; placed above `deny-lab-outbound-other` | Created | Done |
| FW1 | First commit | Rejected by validation: missing destination zone | FAIL: caught before going live |
| FW1 | Fixed the destination zone; read back the rule, which narrowed the source zone to mgmt; commit | Committed | PASS |
| SRV1, FW1 | DNS lookup from srv1; FW1 traffic log | Lookup succeeded; logged 2026/12/03 21:43:27, `dns-base`, mgmt -> untrust, 10.20.10.21 -> 1.1.1.1 port 53, rule `allow-srv1-updates`, allow | **PASS: rule proven** |

Rule order is now 1 `deny-lab-to-home`, 2 `allow-pi1-updates`, 3 `allow-srv1-updates`, 4 `deny-lab-outbound-other`. srv1 gets no NTP or ping: its time will come from pi1 ([ADR 0001](../decisions/0001-lab-dhcp-dns-time-ipv6.md)). Details: [FW1 security policy](../network/fw1-policy.md).

## Day 23: Fri Dec 4, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| FW1 | Saved known-good snapshot `day22-after.xml` | Saved | Done |
| SRV1 | Switched Proxmox to the free no-subscription repository; enterprise repositories disabled | Repository switched | Done |
| SRV1 | Installed 25 updates (including OpenSSL and kernel 7.0.14-32); rebooted | Secure Boot still on; ZFS mirror ONLINE, no errors | PASS |
| SRV1 | SSD firmware XCV10100 -> XCV10165 with the Solidigm Storage Tool 3.2, one drive at a time, full power cycle between | Mirror ONLINE after each drive | PASS |
| SRV1 | SMART check after the update; tool removed | SMART PASSED on both SSDs | **PASS: firmware current** |

Note: XCV10165 fixes CVE-2021-0148 (INTEL-SA-00535) and a known drive-hang issue. Per [ADR 0002](../decisions/0002-srv1-storage-and-boot.md), firmware was meant to be updated before use; it came on Day 23, after the Day 21 install.

## Day 24: Sat Dec 5, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| GitHub | Turned on branch protection for main: every change goes through a pull request | Direct pushes, force pushes and branch deletion blocked | PASS |
| SW1 | Changed port Gi0/6 (SRV1) from a single-VLAN access port to a trunk carrying VLANs 10, 20 and 30, native VLAN 999 | Safety copy taken first; read-back caught one missed line (native VLAN) before saving | PASS |
| SRV1 | Made the Proxmox bridge VLAN-aware and moved host management to tagged VLAN 10 | New file checked line by line before applying; SRV1 reaches its gateway; web interface back | PASS |
| FW1 | Added rule allow-mon1-updates: only mon1, only DNS, web, HTTPS and apt to the internet, logged | Placed above the outbound deny; mon1 package updates succeed | PASS |
| SRV1 | Created mon1 (Debian 13.8 VM, VLAN 20, 10.20.20.50) for the monitoring sensor; installer checksum verified on the host | Minimal server (no desktop), SSH only, root login disabled, fully updated | PASS |
| FW1 | Added rule allow-pi1-ssh-mon1: SSH from the jump box to mon1 only, logged | SSH login to mon1 from pi1 works | PASS |
| pi1 | Made pi1 the lab's time source (chrony), serving the lab network only | Synced to internet time within a fraction of a millisecond | PASS |
| SRV1, mon1, SW1, FW1, iDRAC | Pointed every lab device at pi1 for time; set the lab time zone; added a logged FW1 rule for mon1 time requests | All devices synced; SW1 no longer resets to 1993; logs now carry matching timestamps | PASS |
| FW1 | Created a read-only (superreader) API account for the sensor and a logged rule letting only mon1 reach the firewall's management API | Version read from mon1 with the key; key stored root-only on mon1, never displayed | PASS |

## Day 25: Sun Dec 6, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| SW1 | Created a reduced-privilege (level 5) account for the monitoring sensor: it can read version, configuration, interfaces and logs but cannot change anything | Configuration mode refused for the new account; safety copy taken first | PASS |
| SRV1 iDRAC | Created a Read Only Redfish account for the sensor (no IPMI, no serial console) | Firmware version read through the API | PASS |
| SRV1 Proxmox | Created an auditor-only user and API token (privilege separation on) for the sensor | Version and node list read with the token | PASS |
| FW1 | Added logged rules letting only mon1 reach SW1 (SSH), the iDRAC (HTTPS) and Proxmox (port 8006); narrowed the iDRAC rule to the Dell management application | Traffic log shows each rule; first narrowing attempt blocked the connection until the SSL dependency was allowed | PASS |
| mon1 | First product code (sensor "hello inventory", PR #2) installed and run: FW1, SW1, iDRAC and Proxmox models and versions on one screen | All four devices ok; no serials or secrets in output; 32 automated tests | PASS: Milestone M1 |

## Day 26: Mon Dec 7, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Fixed the sensor's firewall question (malformed XML in an operational command) and made the test firewall reject malformed XML like the real one | 37 automated tests pass | PASS |
| Repo | Added continuous integration on every pull request: lint, tests, dependency vulnerability audit and secret scanning, with actions pinned to exact versions | All three checks green on the first run | PASS |
| Repo | Dependency audit flagged a low-severity CVE in the SSH library the old switch requires; recorded a scoped, dated risk acceptance in an architecture decision record instead of disabling the check | Review date set; any other finding still fails the build | PASS |
| mon1 | Deployed the fix and re-ran hello inventory | Firewall operational query now succeeds; all four devices ok | PASS |
| Repo | Built the firewall snapshot collector and a deny-by-default redaction engine (secrets, home and public addresses, hardware IDs, usernames pseudonymised) with synthetic test data only | 128 tests; a reviewer question exposed a gap (new secret fields with plain values), fixed with a name-based rule and a test that fails without it | PASS |

## Day 27: Tue Dec 8, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| mon1 | Deployed the firewall snapshot sensor with a root-only pseudonym key and output folder | Firewall system info, full configuration and 200 change-log entries collected with the read-only account | PASS |
| mon1 | First real redaction run | Final safety check found a suspicious long string and saved nothing (fail-safe) | PASS (by design) |
| Repo | Added value-free failure diagnostics (where, not what) | Pinpointed the cause: the engine's own long configuration-path labels, not firewall data | PASS |
| Repo | Fixed the false positive by checking configuration-path labels word by word; reproduced the real failure in a synthetic test first | 203 tests; real secrets still caught; output otherwise byte-identical | PASS (merged Day 28) |

## Day 28: Wed Dec 9, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Merged the false-positive fix for the redaction engine after CI and review | Version 0.2.2 on main | PASS |
| mon1 | Deployed 0.2.2 and took a firewall snapshot | System info, full configuration and 200 change-log entries saved, redacted, readable by root only | PASS |
| mon1 | Two independent leak checks on the saved files | Zero home-network addresses; zero password hashes, encrypted keys or private keys | PASS |
| mon1 | Re-ran hello inventory | All four devices ok | PASS |

## Day 29: Fri Dec 11, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Added version normalization: device versions (firewall hotfix builds, switch software trains, server firmware, hypervisor) become standard product names used by the National Vulnerability Database | 60 new automated tests including malformed input; CI green; reviewed and merged | PASS |
| Repo | Planned the firewall vendor advisory connector against the live public feed | Found the default feed returns only recent advisories; the version-filtered query returns the full history for our release | PASS |
| Repo | Built the advisory range matcher on recorded feed data (no network in tests) | 44 new tests; unreadable ranges are reported as unknown, never as safe | PASS (merged Day 30) |

## Day 30: Sun Dec 13, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Finished the firewall vendor advisory connector: fetches the public feed page by page, re-uses unchanged pages, retries politely, validates every reply and saves a cache only when the whole download checks out | 67 new automated tests (no network in CI); CI green; reviewed and merged | PASS |
| Repo | First live run for our end-of-life firewall release | 76 advisories retrieved; 17 apply to our exact build, 3 apply only to the management product, 0 unreadable | PASS |
| Repo | Privacy checks before merge | No network addresses or secrets in the change; tests prove raw error text never reaches logs | PASS |

## Day 31: Tue Dec 15, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Planned exploited-vulnerability (CISA KEV) and exploit-likelihood (FIRST EPSS) enrichment against the live feeds | Found that one feed ignores cache tags (date-based caching works) and the other silently returns only 100 results unless asked for more | PASS |

## Day 32: Wed Dec 16, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Built KEV + EPSS sync and a joined report for our firewall | 93 new automated tests (no network in CI); CI green; reviewed and merged | PASS |
| Repo | First live enrichment for our end-of-life firewall | 17 applicable advisories; none on CISA's actively-exploited list; the most likely to be exploited is a medium-severity SSH flaw (EPSS 0.94) | PASS |
| Repo | Built a National Vulnerability Database connector and a vendor-vs-NVD cross-check for all lab devices | More than 110 new tests; API key kept out of code, logs and caches (verified); NVD lists newer flaws for our end-of-life firewall that the vendor no longer assesses | PASS (merged Day 33) |

## Day 33: Thu Dec 17, 2026

| Device | Action | Observed | Result |
| --- | --- | --- | --- |
| Repo | Merged the NVD connector after CI, privacy checks and a live cross-check (key handling covered by automated tests) | Version 0.6.0 on main | PASS |
| Docs | Brought the public documentation up to date for Days 24-33: front page, power-on log, firewall policy, build logs, network docs; added a mon1 build log and a current lab diagram | Privacy checks passed | PASS |
