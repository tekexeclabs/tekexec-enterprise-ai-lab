# Lab topology (as of Day 33)

Logical view of the running lab. Addresses are lab-internal (10.20.x); the home network and FW1's outside address are never published. `physical-v1.png` in this folder is a historical early sketch (first committed Day 7).

```mermaid
flowchart TB
  HOME["Home router (private)"] ---|"FW1 ethernet1/1, untrust zone, DHCP"| FW1["FW1: Palo Alto PA-220<br/>zones mgmt, platform, apps<br/>gateways 10.20.10.1 / 10.20.20.1 / 10.20.30.1"]
  FW1 ---|"ethernet1/2 trunk: VLANs 10, 20, 30 (native 999)"| SW1["SW1: Catalyst 2960G<br/>10.20.10.2"]
  SW1 ---|"Gi0/4, VLAN 10"| FW1MGT["FW1 MGT<br/>10.20.10.3"]
  SW1 ---|"Gi0/1, VLAN 10"| LAP["Admin laptop<br/>10.20.10.200"]
  SW1 ---|"Gi0/2, VLAN 10"| PI1["pi1: jump box and lab time source<br/>10.20.10.10"]
  SW1 ---|"Gi0/5, VLAN 10"| IDRAC["SRV1 iDRAC8<br/>10.20.10.20"]
  SW1 ---|"Gi0/6 trunk: VLANs 10, 20, 30"| SRV1["SRV1: Proxmox VE 9.3 host<br/>10.20.10.21 (tagged VLAN 10)"]
  SRV1 --- MON1["mon1 VM: product sensor<br/>10.20.20.50 (VLAN 20)"]
  MON1 -.->|"planned: outbound HTTPS only"| AZ["Cloud console (Azure, planned)"]
```

Every connection between zones passes through FW1 and is either a named, logged rule or blocked. See the [FW1 security policy](../network/fw1-policy.md) and [lab cabling](../network/lab-cabling.md).
