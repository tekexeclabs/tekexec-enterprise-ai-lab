# SW1 hardening notes

Device: SW1, Cisco Catalyst 2960G (WS-C2960G-24TC-L), IOS 15.0(2)SE10a
Configured: Day 5 (Thu Oct 29, 2026), over the console port
Builds on: [SW1 VLAN notes](sw1-vlans.md) and [IP plan v1](ip-plan.md)

## What changed

| Change | Why |
| --- | --- |
| Hostname `SW1` | Matches the lab's device tags and diagrams |
| `no ip domain-lookup` | A mistyped command no longer freezes the console while the switch looks it up as a hostname |
| `ip domain-name lab.home.arpa` | Required before SSH keys can be generated. `home.arpa` is reserved for home networks |
| Enable secret and a local admin account | Privileged mode and every login now need credentials (kept privately, never in this repository) |
| RSA 2048 keys, `ip ssh version 2` | Encrypted remote management |
| VTY lines 0–15: `login local`, `transport input ssh`, 10-minute idle timeout | Remote access by SSH only, with a named account |
| Console: `login local`, 15-minute idle timeout | Physical access also needs the account |
| `no ip http server`, `no ip http secure-server` | Turns off the built-in web page |
| `interface Vlan10` 10.20.10.2/24 | Management address in the MGMT VLAN |
| Time zone EST with EDT summer time | Readable log timestamps |

## Port plan

| Port | Device | VLAN | State |
| --- | --- | --- | --- |
| Gi0/1 | Admin laptop | 10 MGMT | Access, portfast, on |
| Gi0/2 | pi1 (jump box) | 10 MGMT | Access, portfast, on |
| Gi0/3–24 | Unused | 999 UNUSED | Shut down |

As configured on Day 5. Gi0/3, Gi0/4 and Gi0/5 were brought into use on Days 8 and 12, and Gi0/6 on Day 21 (trunk since Day 24); current state: [lab cabling](lab-cabling.md).

## Commands (credentials replaced with placeholders)

```
configure terminal
hostname SW1
no ip domain-lookup
ip domain-name lab.home.arpa
enable secret <enable-secret>
username <admin-user> privilege 15 secret <admin-password>
crypto key generate rsa modulus 2048
ip ssh version 2
line vty 0 15
 login local
 transport input ssh
 exec-timeout 10 0
line con 0
 login local
 exec-timeout 15 0
exit
no ip http server
no ip http secure-server
interface vlan 10
 ip address 10.20.10.2 255.255.255.0
 no shutdown
interface range GigabitEthernet0/1 - 2
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 no shutdown
interface range GigabitEthernet0/3 - 24
 switchport mode access
 switchport access vlan 999
 shutdown
end
copy running-config startup-config
```

## Verification

- `show ip ssh`: SSH enabled, version 2.0
- `show ip interface brief`: Vlan10 10.20.10.2 up/up once a VLAN 10 port is connected
- Console login and `enable` both tested **before** saving
- SSH from pi1 reached `SW1#`; `show users` listed the console session and a VTY session from 10.20.10.10

## Legacy SSH (scoped to this switch)

This IOS release only offers SHA-1 key exchange, `ssh-rsa` host keys and CBC ciphers, which modern OpenSSH disables by default. We allowed them **for SW1 only** in pi1's `~/.ssh/config`:

```
Host sw1
    HostName 10.20.10.2
    User <admin-user>
    KexAlgorithms +diffie-hellman-group14-sha1
    HostKeyAlgorithms +ssh-rsa
    Ciphers +aes256-cbc
```

Every other SSH connection keeps modern defaults. This is acceptable only because SW1's management address sits on an isolated management VLAN.

## Day 25: read-only account for the monitoring sensor

A local account at privilege level 5 that may run only `show running-config view full`, `show logging` and `show interfaces status` (IOS adds the parent `show` commands itself). Configuration mode is refused for it (verified). Only mon1 can reach SW1's SSH for it, through the logged FW1 rule `allow-mon1-ssh-sw1`. Safety copy first: `flash:sw1-before-day25.cfg`; saved to startup-config.

```
privilege exec level 5 show running-config view full
privilege exec level 5 show logging
privilege exec level 5 show interfaces status
username <sensor-account> privilege 5 algorithm-type scrypt secret <sensor-password>
```

Lesson: at level 5, plain `show running-config` shows almost nothing; `view full` shows the whole configuration.

## Known gaps

- On Day 5 the secrets were stored as type 5 (MD5) hashes. On Day 7 (Oct 31, 2026) both credentials were rotated after an exposure and are now stored as type 9 (scrypt), the strongest this release supports; values are kept privately, never in this repository.
- Time: since Day 24, SW1 syncs from pi1 (`ntp server 10.20.10.10`), uses Eastern time with daylight saving, and stamps logs with milliseconds and the time zone ([ADR 0001](../decisions/0001-lab-dhcp-dns-time-ipv6.md)). It still has no battery-backed clock, so it corrects itself from pi1 after each boot.
- Default gateway 10.20.10.1 (FW1) set on Day 8.
- The IP domain name is `lab.home.arpa` (set only so SSH keys could be generated); the lab's DNS domain is now `lab.internal` (ADR 0001).
- A leftover self-signed certificate entry from the old web server remains in the config (harmless; to be removed).

## Recovery

Before saving: power-cycle to return to the last saved configuration. After saving: password recovery is enabled on this switch.
