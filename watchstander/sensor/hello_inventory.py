"""SEN-01 hello inventory: one table with model, version, status and last-seen time
for FW1, SW1, the SRV1 iDRAC and SRV1 Proxmox.

Run on mon1:  sudo /opt/watchstander/.venv/bin/python -m sensor.hello_inventory
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import config, ios, panos, pve, redfish
from .common import classify

log = logging.getLogger("sensor")

MAX_CELL = 60


@dataclass(frozen=True)
class Row:
    device: str
    model: str = "-"
    version: str = "-"
    status: str = "ok"
    last_seen: str = "-"


Job = tuple[str, Callable[[], tuple[str, str]]]


def local_now() -> datetime:
    return datetime.now().astimezone()


def format_time(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S %Z")


def build_jobs(
    cfg: dict[str, Any],
    http_transport: Any = None,
    ssh_connect: Callable[..., Any] | None = None,
) -> tuple[list[Job], list[Callable[[], None]]]:
    """Return (table jobs, background diagnostics). Order of jobs = order of rows."""
    t = cfg["timeout_seconds"]
    fw1, sw1, idrac, pve_cfg = (cfg.get(k, {}) for k in ("fw1", "sw1", "idrac", "pve"))
    jobs: list[Job] = [
        ("FW1", lambda: panos.collect(fw1, t, http_transport)),
        ("SW1", lambda: ios.collect(sw1, t, ssh_connect)),
        ("SRV1 iDRAC", lambda: redfish.collect(idrac, t, http_transport)),
        ("SRV1 Proxmox", lambda: pve.collect(pve_cfg, t, http_transport)),
    ]
    background = [lambda: panos.log_system_info_diagnostic(fw1, t, http_transport)]
    return jobs, background


def _run_one(name: str, fn: Callable[[], tuple[str, str]], now: Callable[[], datetime]) -> Row:
    try:
        model, version = fn()
    except Exception as exc:  # one device's failure must never stop the others
        return Row(name, status=f"error ({classify(exc)})")
    return Row(name, model, version, "ok", format_time(now()))


def run_inventory(
    jobs: Sequence[Job],
    deadline: float,
    background: Sequence[Callable[[], None]] = (),
    now: Callable[[], datetime] = local_now,
) -> list[Row]:
    """Run every device in parallel. A device still running at `deadline` is marked timeout.

    Background diagnostics run alongside but are never waited on for the table.
    """
    pool = ThreadPoolExecutor(max_workers=len(jobs) + len(background))
    futures = [pool.submit(_run_one, name, fn, now) for name, fn in jobs]
    for task in background:
        pool.submit(task)
    done, _ = wait(futures, timeout=deadline)
    rows = [
        fut.result() if fut in done else Row(name, status="error (timeout)")
        for fut, (name, _fn) in zip(futures, jobs, strict=True)
    ]
    pool.shutdown(wait=False, cancel_futures=True)
    return rows


def _clean(value: str) -> str:
    """Device-supplied text: printable characters only (no terminal escapes), bounded length."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text if len(text) <= MAX_CELL else text[: MAX_CELL - 3] + "..."


def render_table(rows: Sequence[Row]) -> str:
    header = ("DEVICE", "MODEL", "VERSION", "STATUS", "LAST_SEEN")
    body = [
        tuple(_clean(v) for v in (r.device, r.model, r.version, r.status, r.last_seen))
        for r in rows
    ]
    widths = [max(len(line[i]) for line in [header, *body]) for i in range(len(header))]
    sep = tuple("-" * w for w in widths)

    def fmt(cells: Sequence[str]) -> str:
        return "  ".join(c.ljust(w) for c, w in zip(cells, widths, strict=True)).rstrip()

    return "\n".join(fmt(line) for line in [header, sep, *body])


def main(
    argv: Sequence[str] | None = None,
    http_transport: Any = None,
    ssh_connect: Callable[..., Any] | None = None,
    now: Callable[[], datetime] = local_now,
) -> int:
    parser = argparse.ArgumentParser(prog="python -m sensor.hello_inventory", description=__doc__)
    parser.add_argument("--config", default=str(config.DEFAULT_PATH), help="path to sensor.toml")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    for noisy in ("httpx", "httpcore", "paramiko", "netmiko"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    try:
        cfg = config.load(args.config)
    except config.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    jobs, background = build_jobs(cfg, http_transport, ssh_connect)
    # Each operation has its own timeout; SW1 has several (connect, auth, command), so the
    # hard per-run cap is 3x the timeout plus slack.
    deadline = cfg["timeout_seconds"] * 3 + 5
    rows = run_inventory(jobs, deadline, background, now)
    print(render_table(rows))
    return 0 if all(r.status == "ok" for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
