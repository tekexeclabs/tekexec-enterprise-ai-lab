"""Path rules for FW1 (PAN-OS 9.1) documents.

Allowlist scoped to what Watchstander uses (FR-061): security rules, NAT, interfaces, zones,
admins, management profiles, log forwarding; plus system info fields and config log fields.
Everything else is unrecognised and redacted (see engine.py). Adding a subtree here is an R3
change: it needs a PR, a fixture and a canary test.
"""

from __future__ import annotations

from .engine import Ruleset

_VSYS = "config/devices/entry/vsys/entry"
_DEV = "config/devices/entry"

RUNNING_CONFIG = Ruleset(
    name="running-config",
    root="config",
    keep_subtrees=(
        f"{_VSYS}/rulebase/security",
        f"{_VSYS}/rulebase/nat",
        f"{_DEV}/network/interface",
        f"{_VSYS}/zone",
        "config/mgt-config/users",
        f"{_DEV}/network/profiles/interface-management-profile",
        f"{_VSYS}/log-settings/profiles",
        "config/shared/log-settings/profiles",
    ),
    keep_ancestor_attrs=frozenset({("config", "version"), (_DEV, "name"), (_VSYS, "name")}),
    user_attrs=frozenset({("config/mgt-config/users/entry", "name")}),
    user_text=frozenset({f"{_VSYS}/rulebase/security/rules/entry/source-user/member"}),
)

SYSTEM_INFO = Ruleset(
    name="system-info",
    root="system",
    keep_subtrees=tuple(
        f"system/{f}"
        for f in (
            "hostname",
            "ip-address",
            "netmask",
            "default-gateway",
            "model",
            "family",
            "sw-version",
            "app-version",
            "av-version",
            "threat-version",
            "uptime",
            "multi-vsys",
            "operational-mode",
            # Secret tags: listed so they are redacted as their own class, not "unrecognised".
            "serial",
            "mac-address",
        )
    ),
)

# Assumption: PAN-OS 9.1 config log XML field names, as in tests/fixtures/panos/. Must check.
_LOG = "logs/entry"
CONFIG_LOG = Ruleset(
    name="config-log",
    root="logs",
    keep_subtrees=tuple(
        f"{_LOG}/{f}"
        for f in (
            "time_generated",
            "receive_time",
            "admin",
            "path",
            "result",
            "cmd",
            "before-change-detail",
            "after-change-detail",
        )
    ),
    keep_ancestor_attrs=frozenset({("logs", "count"), ("logs", "progress")}),
    user_text=frozenset({f"{_LOG}/admin"}),
    user_path_text=frozenset({f"{_LOG}/path"}),
    redact_text=frozenset(
        {f"{_LOG}/cmd", f"{_LOG}/before-change-detail", f"{_LOG}/after-change-detail"}
    ),
)
