"""Load the non-secret sensor config (TOML)."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path("/etc/watchstander/sensor.toml")
DEFAULT_TIMEOUT = 10.0


class ConfigError(Exception):
    pass


def load(path: str | Path = DEFAULT_PATH) -> dict[str, Any]:
    p = Path(path)
    try:
        with p.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {p}") from exc
    except PermissionError as exc:
        raise ConfigError(f"config file not readable: {p}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"config file is not valid TOML: {p}") from exc
    timeout = data.get("timeout_seconds", DEFAULT_TIMEOUT)
    if not isinstance(timeout, int | float) or not 0 < timeout <= 120:
        raise ConfigError("timeout_seconds must be a number between 0 and 120")
    data["timeout_seconds"] = float(timeout)
    return data
