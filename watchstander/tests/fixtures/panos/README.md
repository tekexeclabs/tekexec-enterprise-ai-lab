# Synthetic PAN-OS 9.1 fixtures (SEN-02 / SEN-07)

Hand-written. **No real FW1 data.** Every planted secret contains the marker `WSFAKE`
(allowlisted in the repo-root `.gitleaks.toml`); usernames end in `-wsfake`. One exception:
`<new-api-key>short</new-api-key>` tests the secret-name rule with a short plain value that
no scanner flags; `short` is a canary. Addresses:
lab `10.20.0.0/16` (kept), home `192.168.50.0/24` (RFC 1918, set as `home_networks` in the
tests; FW1 untrust is `192.168.50.2`), public `198.51.100.0/24` and `203.0.113.0/24`
(documentation ranges, treated as public). MACs use `00:00:5e:00:53:xx` (RFC 7042).

**Assumptions (Must check against FW1):** the element layout of the config log job replies
(`result/job`, `result/job/status`, `result/log/logs/entry`) and the config log field names.
The running-config layout follows PAN-OS 9.1 XPaths (`/config/devices/entry/vsys/entry/...`).
