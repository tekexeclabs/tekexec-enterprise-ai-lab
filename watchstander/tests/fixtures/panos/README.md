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

`running_config.xml` also holds a real-shaped unrecognised subtree (vsys `profiles`,
`application`, `rulebase/decryption`; added in 0.2.2) whose tag paths are 40, 43 and 51
characters of letters and `/`, the shape of the mon1 false positive (SEN-07). It holds no
secrets. `test_redacted_output_unchanged_from_main` removes it to compare with 0.2.1 output.
