# FW1 build log: Palo Alto PA-220

Role: firewall and router between lab zones; the lab's only path to the outside
First power-on: Day 6 (Fri Oct 30, 2026)
Status (Day 25): running under supervision; lab zones built Day 8, trunk to SW1 Day 9, outside connection and first logged rules Day 10, srv1 updates rule Day 22, mon1 rules and time from pi1 Day 24, sensor access rules Day 25

## Current configuration

- Zones and VLAN subinterfaces: [lab cabling](../network/lab-cabling.md) and [IP plan](../network/ip-plan.md)
- Outside interface: [FW1 outside interface](../network/fw1-outside.md)
- Security rules and NAT: [FW1 security policy](../network/fw1-policy.md)
- Known-good configuration snapshot: `day25-after.xml` (saved Day 25; replaces `day22-after.xml`)

## As found

| Item | Value |
| --- | --- |
| PAN-OS | 9.1.15-h1 (9.1 is end of life; no support contract, so no upgrades) |
| Content | App-ID 8635; no threat, antivirus, URL or WildFire content |
| Licenses | None |
| Configuration | Factory default: hostname PA-220, MGT 192.168.1.1/24, only rule1 plus default rules |
| Health | All environmental alarms False; 39–44 °C; 12 V input rail reading 12.00 V |
| Interfaces | Only ethernet1/1 and 1/2 configured, both down; port LEDs lit without link (cosmetic) |

## Power

Runs on a third-party 12 V DC, 3 A, center-positive adapter with a threaded locking plug, bought for FW1 (Palo Alto's own part is PAN-PA-220-PWR-AC). Before use we checked it against FW1's label and Palo Alto's specifications: same voltage, more current than the 1.75 A FW1 needs, matching polarity and plug. It has run FW1 since Day 6 with no power, temperature or connectivity problems. Decision (Nov 23, 2026): keep this adapter. FW1 is used under supervision and shut down cleanly after each session.

## Access

Console: RJ-45 CONSOLE port, 9600 baud, 8N1, no flow control. Boot to a usable login takes about 25 minutes (wait for STAT green).
Default admin password changed and committed. Shut down with `request shutdown system`, then remove power.

SSH from Windows: PAN-OS 9.1 offers only `ssh-rsa` host keys, which current Windows OpenSSH refuses by default. Allow it for FW1 only, per connection: `ssh -o HostKeyAlgorithms=+ssh-rsa <admin-user>@10.20.10.3`.

## Time (Day 24)

FW1 takes its time from pi1 (NTP server 10.20.10.10, no authentication), with time zone America/New_York. After the change, `show ntp` showed "rejected" for several minutes, then synched.

Lesson: wait about 10 minutes before troubleshooting a new NTP server.

## Read-only sensor account (Day 24)

A role-based superreader administrator, used only by the sensor on mon1, through an API key stored root-only on mon1 (never displayed). Only mon1 can reach the management API, through the logged rule `allow-mon1-fw1-api` ([FW1 security policy](../network/fw1-policy.md)).

- On PAN-OS 9.1 the request type goes in the URL query string and the key in the POST body; an `X-PAN-KEY` header returned HTTP 400.
- The `type=version` reply is one line that also contains the serial number, so the sensor extracts only the fields it needs.

## Lessons

- The login prompt appears before the firewall is ready. STAT green is the real signal.
- On PAN-OS, a change isn't saved until it's committed. `show config diff` shows what's still pending.
