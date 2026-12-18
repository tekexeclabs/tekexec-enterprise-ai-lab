# FW1 security policy and NAT
![Security rules overview](../diagrams/security-rules-overview.png)

*Overview as of Day 10 (three rules). Rule 3, `allow-srv1-updates`, was added on Day 22 and is shown in the tables below. The mon1 rules (Days 24-25) are also in the tables below.*

Device: FW1, Palo Alto PA-220, PAN-OS 9.1.15-h1
Committed: Day 10 (Sat Nov 7, 2026), commit job 5, no warnings. Rule 3 `allow-srv1-updates` added Day 22 (Thu Dec 3, 2026). Rules for mon1 added Day 24 (updates, SSH from pi1, time, firewall API) and Day 25 (switch SSH, iDRAC and Proxmox APIs).
Related: [FW1 outside interface](fw1-outside.md) · [IP plan](ip-plan.md)

The rules follow least privilege: the lab may never start a connection to a home device, three named hosts (pi1, srv1 and mon1) may run a short list of named errands to the internet, and everything else leaving the lab is blocked and logged. mon1, the monitoring sensor, may also reach only the management interfaces it reads and pi1's time service.

## Address objects

| Name | Value | Purpose |
| --- | --- | --- |
| `home-lan` | The home network (kept private) | Lets rules name the home network without publishing its address |
| `pi1` | 10.20.10.10/32 | The jump box, a single address |
| `srv1` | 10.20.10.21/32 | The Proxmox VE host, a single address (Day 22) |
| `mon1` | 10.20.20.50/32 | The monitoring sensor VM (Day 24) |
| `fw1-mgt` | 10.20.10.3/32 | FW1's management interface, for the sensor's read-only API access (Day 24) |
| `sw1` | 10.20.10.2/32 | SW1's management address (existed before Day 25) |
| `srv1-idrac` | 10.20.10.20/32 | SRV1's iDRAC (existed before Day 25) |

## Service objects

| Name | Value | Purpose |
| --- | --- | --- |
| `svc-pve-8006` | TCP 8006 | Proxmox API (Day 25) |

## Security rules (read top to bottom; first match wins)

| Order | Rule | From zone | To zone | Source | Destination | Applications | Service | Action | Log |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `deny-lab-to-home` | mgmt, platform, apps | untrust | any | `home-lan` | any | any | deny | yes |
| 2 | `allow-pi1-updates` | mgmt | untrust | `pi1` | any | dns, ntp, ping, web-browsing, ssl, apt-get | application-default | allow | yes |
| 3 | `allow-srv1-updates` | mgmt | untrust | `srv1` | any | dns, web-browsing, ssl, apt-get | application-default | allow | yes |
| 4 | `allow-mon1-updates` | platform | untrust | `mon1` | any | dns, web-browsing, ssl, apt-get | application-default | allow | yes |
| 5 | `deny-lab-outbound-other` | mgmt, platform, apps | untrust | any | any | any | any | deny | yes |
| between zones | `allow-pi1-ssh-mon1` | mgmt | platform | `pi1` | `mon1` | ssh | application-default | allow | yes |
| between zones | `allow-mon1-ntp-pi1` | platform | mgmt | `mon1` | `pi1` | ntp | application-default | allow | yes |
| between zones | `allow-mon1-fw1-api` | platform | mgmt | `mon1` | `fw1-mgt` | any | service-https | allow | yes |
| between zones | `allow-mon1-ssh-sw1` | platform | mgmt | `mon1` | `sw1` | ssh | application-default | allow | yes |
| between zones | `allow-mon1-idrac-api` | platform | mgmt | `mon1` | `srv1-idrac` | dell-drac, ssl | service-https | allow | yes |
| between zones | `allow-mon1-pve-api` | platform | mgmt | `mon1` | `srv1` | ssl | `svc-pve-8006` | allow | yes |
| built in | `intrazone-default` | same zone | same zone | | | | | allow | no |
| built in | `interzone-default` | all other | | | | | | deny | no |

### Why this order

- **Rule 1 is on top** because the destination of rules 2 to 4 is "any", which includes the home network. With rule 1 first, no later mistake (even an "allow any") can reach a home device.
- **Rule 5 is last** because it would otherwise block the traffic rules 2 to 4 allow.
- **srv1 gets no NTP or ping.** Its time comes from pi1 on VLAN 10 since Day 24 ([ADR 0001](../decisions/0001-lab-dhcp-dns-time-ipv6.md)), so it needs only DNS and package downloads.
- **Rules 1 and 5 duplicate the built-in deny on purpose.** The built-in deny writes nothing to the traffic log; these two make every block visible, with a rule name.
- **mon1's access rules sit between lab zones** (platform to mgmt, plus pi1's SSH from mgmt to platform). The outbound deny only covers traffic to untrust, so it never matches them, and their order among themselves doesn't matter because each names a different source and destination pair. They replace the built-in silent deny with named, logged allows, one per job.
- **`application-default`** means each application is allowed only on its normal ports, so DNS on port 53, HTTPS on 443.

## NAT

| Rule | From | To | Translation |
| --- | --- | --- | --- |
| `nat-lab-outbound` | mgmt, platform, apps | untrust | Source: dynamic IP and port, using ethernet1/1's address |

The home router has no route to 10.20.x, so lab traffic leaves with FW1's outside address. NAT changes only the return address; the security rules still decide what may leave, so one NAT rule safely covers all three lab zones.

## Commands (FW1 configure mode, one line at a time)

```
set address home-lan ip-netmask <HOME-SUBNET>
set address home-lan description "Family network: the lab may never start connections here"
set address pi1 ip-netmask 10.20.10.10/32
set address pi1 description "PI1 jump box"

set rulebase security rules deny-lab-to-home from [ mgmt platform apps ]
set rulebase security rules deny-lab-to-home to untrust
set rulebase security rules deny-lab-to-home source any
set rulebase security rules deny-lab-to-home destination home-lan
set rulebase security rules deny-lab-to-home application any
set rulebase security rules deny-lab-to-home service any
set rulebase security rules deny-lab-to-home action deny
set rulebase security rules deny-lab-to-home log-end yes

set rulebase security rules allow-pi1-updates from mgmt
set rulebase security rules allow-pi1-updates to untrust
set rulebase security rules allow-pi1-updates source pi1
set rulebase security rules allow-pi1-updates destination any
set rulebase security rules allow-pi1-updates application [ dns ntp ping web-browsing ssl apt-get ]
set rulebase security rules allow-pi1-updates service application-default
set rulebase security rules allow-pi1-updates action allow
set rulebase security rules allow-pi1-updates log-end yes

set rulebase security rules deny-lab-outbound-other from [ mgmt platform apps ]
set rulebase security rules deny-lab-outbound-other to untrust
set rulebase security rules deny-lab-outbound-other source any
set rulebase security rules deny-lab-outbound-other destination any
set rulebase security rules deny-lab-outbound-other application any
set rulebase security rules deny-lab-outbound-other service any
set rulebase security rules deny-lab-outbound-other action deny
set rulebase security rules deny-lab-outbound-other log-end yes

set rulebase nat rules nat-lab-outbound from [ mgmt platform apps ]
set rulebase nat rules nat-lab-outbound to untrust
set rulebase nat rules nat-lab-outbound source any
set rulebase nat rules nat-lab-outbound destination any
set rulebase nat rules nat-lab-outbound service any
set rulebase nat rules nat-lab-outbound source-translation dynamic-ip-and-port interface-address interface ethernet1/1
```

Each Day 10 rule also has a one-line description. Snapshot before the change: `day10-before-s3.xml`.

### Day 22: srv1 updates rule

```
set address srv1 ip-netmask 10.20.10.21/32

set rulebase security rules allow-srv1-updates from mgmt
set rulebase security rules allow-srv1-updates to untrust
set rulebase security rules allow-srv1-updates source srv1
set rulebase security rules allow-srv1-updates destination any
set rulebase security rules allow-srv1-updates application [ dns web-browsing ssl apt-get ]
set rulebase security rules allow-srv1-updates service application-default
set rulebase security rules allow-srv1-updates action allow
set rulebase security rules allow-srv1-updates log-end yes

move rulebase security rules allow-srv1-updates before deny-lab-outbound-other
```

These commands reproduce the committed rule; they are not a transcript of the session. The first commit was rejected by validation (missing destination zone) and fixed; reading the rule back before the successful commit narrowed its source zone to mgmt. Known-good snapshot after the change: `day22-after.xml` (saved Day 23).

### Days 24-25: mon1 rules

```
set address mon1 ip-netmask 10.20.20.50/32
set address fw1-mgt ip-netmask 10.20.10.3/32
set service svc-pve-8006 protocol tcp port 8006

set rulebase security rules allow-mon1-updates from platform
set rulebase security rules allow-mon1-updates to untrust
set rulebase security rules allow-mon1-updates source mon1
set rulebase security rules allow-mon1-updates destination any
set rulebase security rules allow-mon1-updates application [ dns web-browsing ssl apt-get ]
set rulebase security rules allow-mon1-updates service application-default
set rulebase security rules allow-mon1-updates action allow
set rulebase security rules allow-mon1-updates log-end yes

move rulebase security rules allow-mon1-updates before deny-lab-outbound-other

set rulebase security rules allow-pi1-ssh-mon1 from mgmt
set rulebase security rules allow-pi1-ssh-mon1 to platform
set rulebase security rules allow-pi1-ssh-mon1 source pi1
set rulebase security rules allow-pi1-ssh-mon1 destination mon1
set rulebase security rules allow-pi1-ssh-mon1 application ssh
set rulebase security rules allow-pi1-ssh-mon1 service application-default
set rulebase security rules allow-pi1-ssh-mon1 action allow
set rulebase security rules allow-pi1-ssh-mon1 log-end yes

set rulebase security rules allow-mon1-ntp-pi1 from platform
set rulebase security rules allow-mon1-ntp-pi1 to mgmt
set rulebase security rules allow-mon1-ntp-pi1 source mon1
set rulebase security rules allow-mon1-ntp-pi1 destination pi1
set rulebase security rules allow-mon1-ntp-pi1 application ntp
set rulebase security rules allow-mon1-ntp-pi1 service application-default
set rulebase security rules allow-mon1-ntp-pi1 action allow
set rulebase security rules allow-mon1-ntp-pi1 log-end yes

set rulebase security rules allow-mon1-fw1-api from platform
set rulebase security rules allow-mon1-fw1-api to mgmt
set rulebase security rules allow-mon1-fw1-api source mon1
set rulebase security rules allow-mon1-fw1-api destination fw1-mgt
set rulebase security rules allow-mon1-fw1-api application any
set rulebase security rules allow-mon1-fw1-api service service-https
set rulebase security rules allow-mon1-fw1-api action allow
set rulebase security rules allow-mon1-fw1-api log-end yes

set rulebase security rules allow-mon1-ssh-sw1 from platform
set rulebase security rules allow-mon1-ssh-sw1 to mgmt
set rulebase security rules allow-mon1-ssh-sw1 source mon1
set rulebase security rules allow-mon1-ssh-sw1 destination sw1
set rulebase security rules allow-mon1-ssh-sw1 application ssh
set rulebase security rules allow-mon1-ssh-sw1 service application-default
set rulebase security rules allow-mon1-ssh-sw1 action allow
set rulebase security rules allow-mon1-ssh-sw1 log-end yes

set rulebase security rules allow-mon1-idrac-api from platform
set rulebase security rules allow-mon1-idrac-api to mgmt
set rulebase security rules allow-mon1-idrac-api source mon1
set rulebase security rules allow-mon1-idrac-api destination srv1-idrac
set rulebase security rules allow-mon1-idrac-api application [ dell-drac ssl ]
set rulebase security rules allow-mon1-idrac-api service service-https
set rulebase security rules allow-mon1-idrac-api action allow
set rulebase security rules allow-mon1-idrac-api log-end yes

set rulebase security rules allow-mon1-pve-api from platform
set rulebase security rules allow-mon1-pve-api to mgmt
set rulebase security rules allow-mon1-pve-api source mon1
set rulebase security rules allow-mon1-pve-api destination srv1
set rulebase security rules allow-mon1-pve-api application ssl
set rulebase security rules allow-mon1-pve-api service svc-pve-8006
set rulebase security rules allow-mon1-pve-api action allow
set rulebase security rules allow-mon1-pve-api log-end yes
```

These commands reproduce the committed rules; they are not a transcript of the session. Snapshot before the changes: `day24-before.xml`. Known-good snapshot after: `day25-after.xml`.

## Proof with real traffic (from pi1)

| Test | From pi1 to | Expected | Actual | Rule FW1 logged |
| --- | --- | --- | --- | --- |
| ping | 1.1.1.1 | allow | 4/4 replies | `allow-pi1-updates` (ping) |
| DNS | 1.1.1.1 and 9.9.9.9 | allow | deb.debian.org resolved | `allow-pi1-updates` (dns-base) |
| NTP | internet time servers | allow | Clock synchronized | `allow-pi1-updates` (ntp-base) |
| HTTPS | www.debian.org:443 | allow | HTTP/2 200 | `allow-pi1-updates` (ssl) |
| apt update | Debian and Raspberry Pi package servers | allow | 1.9 MB fetched; 35 packages upgradable | `allow-pi1-updates` (apt-get) |
| ping | the home router | deny | 0/4 replies | `deny-lab-to-home` |
| SSH | github.com:22 | deny | Connection timed out | `deny-lab-outbound-other` |

### Day 22 proof (from srv1)

| Test | From srv1 to | Expected | Actual | Rule FW1 logged |
| --- | --- | --- | --- | --- |
| DNS | 1.1.1.1 | allow | Lookup succeeded | `allow-srv1-updates` (dns-base) |

Traffic log entry: 2026/12/03 21:43:27, `dns-base`, mgmt -> untrust, 10.20.10.21 -> 1.1.1.1 port 53, rule `allow-srv1-updates`, action allow, end reason aged-out.

### Days 24-25 proof (from mon1 and pi1)

| Test | From | Expected | Actual | Rule FW1 logged |
| --- | --- | --- | --- | --- |
| apt update | mon1 | allow | Debian package servers reached; system fully updated | `allow-mon1-updates` |
| SSH | pi1 to mon1 | allow | mon1 login banner | `allow-pi1-ssh-mon1` |
| NTP | mon1 to pi1 | allow | mon1 synced to pi1 (chrony) | `allow-mon1-ntp-pi1` |
| Firewall API (read-only key) | mon1 to FW1 MGT | allow | Model and software version returned | `allow-mon1-fw1-api` |
| SSH (read-only account) | mon1 to SW1 | allow | `show version` returned; configuration mode refused | `allow-mon1-ssh-sw1` |
| Redfish | mon1 to iDRAC | allow | Firmware version returned (App-ID `dell-drac`) | `allow-mon1-idrac-api` |
| Proxmox API (token) | mon1 to SRV1 port 8006 | allow | Version and node list returned | `allow-mon1-pve-api` |

## Traffic log excerpt (sanitized, newest first)

```
Time                 App             From   To       Dst Port  Destination      Rule                     Action  End Reason
2026/11/08 00:15:17  ping            mgmt   untrust  0         <HOME-ROUTER>    deny-lab-to-home         deny    policy-deny
2026/11/07 23:49:28  not-applicable  mgmt   untrust  22        140.82.114.3     deny-lab-outbound-other  deny    policy-deny
2026/11/07 23:47:23  apt-get         mgmt   untrust  80        151.101.194.132  allow-pi1-updates        allow   tcp-fin
2026/11/07 23:46:06  ssl             mgmt   untrust  443       194.177.211.216  allow-pi1-updates        allow   tcp-rst-from-client
2026/11/07 23:43:08  ping            mgmt   untrust  0         1.1.1.1          allow-pi1-updates        allow   aged-out
2026/11/07 23:31:31  dns-base        mgmt   untrust  53        9.9.9.9          allow-pi1-updates        allow   aged-out
2026/11/07 23:31:29  ntp-base        mgmt   untrust  123       23.131.76.162    allow-pi1-updates        allow   aged-out
```

Source for every row: 10.20.10.10 (pi1). Rows are written when a session ends. The SSH attempt produced five identical rows, one per retry, and only one is shown here.

## What the log taught us

- **NTP started syncing within seconds of the commit.** pi1 had been trying all along, silently blocked by the built-in deny.
- **App-ID names what the traffic really is.** Package downloads appeared as `apt-get`, not `web-browsing`, which is why `apt-get` is on the list. DNS and NTP appear as `dns-base` and `ntp-base`.
- **Validation catches an incomplete rule (Day 22).** The first commit of `allow-srv1-updates` was rejected for a missing destination zone, before anything went live.
- **The blocked SSH attempt shows `not-applicable`.** It was denied on its first packet, before any application data existed to identify. A ping carries its type in the first packet, so it was named.
- **App-ID dependencies (Day 25).** Narrowing the iDRAC rule to `dell-drac` alone blocked the connection, because the traffic is first identified as `ssl`. Allowing `[ dell-drac ssl ]` fixed it. Start narrow with known dependencies and read the traffic log's application column to tighten.
- **The VLAN 20 gateway doesn't answer ping** (no management profile on ethernet1/2.20). Test mon1's path with a real errand such as `apt update`.

## Recovery

`load config from day25-after.xml` (known-good, saved Day 25), then validate and commit. Unplugging the outside cable stops all outside traffic instantly.

## Open items

- pi1, srv1 and mon1 have outbound access. Hosts on APPS get rules when they exist.
- Traffic between lab zones is denied by the built-in rule except for the six logged mon1 rules above; the built-in deny itself still isn't logged.
- `allow-mon1-fw1-api` still allows any application on HTTPS; narrowing it the same way as the iDRAC rule is planned.
- The lab is IPv4-only: FW1 routes no IPv6 traffic. Decided in [ADR 0001](../decisions/0001-lab-dhcp-dns-time-ipv6.md) (Day 11).
