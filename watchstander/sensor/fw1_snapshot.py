"""SEN-02/07 FW1 snapshot: system info, running config and config log, redacted and stored.

Run on mon1:  sudo /opt/watchstander/.venv/bin/python -m sensor.fw1_snapshot

All-or-nothing: if any collection, redaction or final check fails, nothing is written and
the previous snapshot stays in place. Raw replies live only in memory (no temp files, core
dumps disabled). Output: redacted files plus manifest.json, root-only, latest only.
Exit codes: 0 ok, 1 collection/storage error, 2 config error, 3 redaction-failed.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import resource
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from . import config, panos
from .common import classify
from .hello_inventory import local_now
from .redaction import Pseudonymizer, RedactionFailed, Redactor
from .redaction.engine import IPNetwork
from .redaction.panos_rules import CONFIG_LOG, RUNNING_CONFIG, SYSTEM_INFO
from .store import write_snapshot

log = logging.getLogger("sensor")
MAX_HIT_LINES = 20  # redaction-failed location lines printed per run

DEFAULT_OUTPUT_DIR = Path("/var/lib/watchstander/fw1")
DEFAULT_PSEUDONYM_KEY = "/etc/watchstander/pseudonym.key"
DEFAULT_LOG_COUNT = 200
MANIFEST = "manifest.json"


@dataclass(frozen=True)
class Settings:
    output_dir: Path
    pseudonym_key_file: str
    home_networks: tuple[IPNetwork, ...]
    untrust_zones: tuple[str, ...]
    config_log_count: int


def load_settings(cfg: dict[str, Any]) -> Settings:
    """Validate the [snapshot] and [fw1] snapshot settings. Errors never echo values."""
    snap = cfg.get("snapshot", {})
    fw1 = cfg.get("fw1", {})
    home = snap.get("home_networks", [])
    if not isinstance(home, list) or not all(isinstance(h, str) for h in home):
        raise config.ConfigError("snapshot.home_networks must be a list of CIDR strings")
    try:
        nets = tuple(ipaddress.ip_network(h, strict=False) for h in home)
    except ValueError as exc:
        raise config.ConfigError("snapshot.home_networks contains an invalid CIDR") from exc
    zones = fw1.get("untrust_zones", ["untrust"])
    if not isinstance(zones, list) or not zones or not all(isinstance(z, str) for z in zones):
        raise config.ConfigError("fw1.untrust_zones must be a non-empty list of zone names")
    count = fw1.get("config_log_count", DEFAULT_LOG_COUNT)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 5000:
        raise config.ConfigError("fw1.config_log_count must be an integer from 1 to 5000")
    return Settings(
        output_dir=Path(snap.get("output_dir", DEFAULT_OUTPUT_DIR)),
        pseudonym_key_file=snap.get("pseudonym_key_file", DEFAULT_PSEUDONYM_KEY),
        home_networks=nets,
        untrust_zones=tuple(zones),
        config_log_count=count,
    )


def _engine_version() -> str:
    try:
        return metadata.version("watchstander-sensor")
    except metadata.PackageNotFoundError:
        return "unknown"


def take_snapshot(
    cfg: dict[str, Any],
    settings: Settings,
    transport: Any = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = local_now,
) -> dict[str, bytes]:
    """Collect, redact and verify. Returns {file name: redacted bytes}, manifest last."""
    t = cfg["timeout_seconds"]
    fw1 = cfg["fw1"]
    pseudo = Pseudonymizer.from_file(settings.pseudonym_key_file)

    system = panos.fetch_system_info(fw1, t, transport)
    log.info("fw1 snapshot: system-info collected")
    running = panos.fetch_running_config(fw1, t, transport)
    log.info("fw1 snapshot: running-config collected")
    logs = panos.fetch_config_log(fw1, t, settings.config_log_count, transport, sleep)
    log.info("fw1 snapshot: config-log collected (%d entries)", len(logs.findall("entry")))

    redactor = Redactor(pseudo, settings.home_networks)
    unresolved = redactor.learn_untrust(running, settings.untrust_zones)
    if unresolved:
        log.warning("fw1 snapshot: %d untrust interface address(es) not resolved", unresolved)
    # The config goes first, so usernames it defines are known when the log is redacted.
    docs = [
        ("running-config.redacted.xml", running, RUNNING_CONFIG),
        ("system-info.redacted.xml", system, SYSTEM_INFO),
        ("config-log.redacted.xml", logs, CONFIG_LOG),
    ]
    files: dict[str, bytes] = {}
    for name, element, rules in docs:
        redactor.redact(element, rules)
        files[name] = ET.tostring(element, encoding="unicode").encode("utf-8")
    del system, running, logs, docs

    manifest = {
        "schema": 1,
        "engine_version": _engine_version(),
        "generated": now().isoformat(timespec="seconds"),
        "files": {
            name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files.items()
        },
        "redactions": {k: dict(sorted(r.counts.items())) for k, r in redactor.reports.items()},
        "unrecognised": {
            k: dict(sorted(r.unrecognised.items())) for k, r in redactor.reports.items()
        },
        "untrust_unresolved": unresolved,
    }
    files[MANIFEST] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    # Final check after everything is redacted, so every sensitive value seen anywhere is known.
    # The manifest is checked without its sha256 digests (hex digests look like blobs).
    # Every document is checked even after a failure, so all hits are reported at once.
    hits = []
    detector = None
    checks = [
        (name.removesuffix(".redacted.xml"), data.decode("utf-8"), "xml")
        for name, data in files.items()
        if name != MANIFEST
    ]
    checks.append(
        ("manifest", json.dumps({k: v for k, v in manifest.items() if k != "files"}), "json")
    )
    for document, text, fmt in checks:
        try:
            redactor.verify(text, document, fmt)
        except RedactionFailed as exc:
            detector = detector or exc.detector
            hits.extend(exc.hits)
    if detector is not None:
        raise RedactionFailed(detector, tuple(hits))
    return files


def summary(files: dict[str, bytes]) -> str:
    manifest = json.loads(files[MANIFEST])
    lines = []
    for doc, counts in manifest["redactions"].items():
        unrec = sum(manifest["unrecognised"].get(doc, {}).values())
        lines.append(f"{doc}: {sum(counts.values())} redactions, {unrec} unrecognised")
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    http_transport: Any = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = local_now,
) -> int:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # raw config must never land in a core
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="python -m sensor.fw1_snapshot", description=__doc__)
    parser.add_argument("--config", default=str(config.DEFAULT_PATH), help="path to sensor.toml")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    try:
        cfg = config.load(args.config)
        settings = load_settings(cfg)
    except config.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        files = take_snapshot(cfg, settings, http_transport, sleep, now)
    except RedactionFailed as exc:
        log.error("fw1 snapshot: redaction-failed (detector=%s); nothing written", exc.detector)
        for i, hit in enumerate(exc.hits[:MAX_HIT_LINES], 1):
            log.error("fw1 snapshot: hit %d/%d: %s", i, len(exc.hits), hit.describe())
        if len(exc.hits) > MAX_HIT_LINES:
            log.error("fw1 snapshot: %d more hit(s) not shown", len(exc.hits) - MAX_HIT_LINES)
        return 3
    except Exception as exc:
        log.error("fw1 snapshot: failed (%s); nothing written", classify(exc))
        return 1

    try:
        write_snapshot(settings.output_dir, files)
    except Exception as exc:
        log.error("fw1 snapshot: store failed (%s)", classify(exc))
        return 1
    print(f"fw1 snapshot written to {settings.output_dir}")
    print(summary(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
