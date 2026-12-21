"""AI-05 (part): cost, spending caps, the usage log and the answer cache.

- Worst case of a request = (prompt characters / chars_per_token) input tokens + max_tokens output
  tokens, at list price. A request is refused if that would take the run past the run cap or the
  calendar month (UTC) past the month cap.
- Usage log: ~/.local/state/watchstander/ai_usage.jsonl (folder 0700, file 0600), one JSON line per
  request. It never holds a key or a header. If it cannot be read or written, no request is made.
- Answer cache: ~/.cache/watchstander/ai/<hash>.json (folder 0700, files 0600), validated answers
  only, keyed by a hash of evidence + prompt + model + schema.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

CONFIG_PATH = Path(__file__).with_name("ai.toml")
PROMPTS_DIR = Path(__file__).with_name("prompts")
STATE_DIR = Path("~/.local/state/watchstander")
CACHE_DIR = Path("~/.cache/watchstander/ai")
USAGE_FILE = "ai_usage.jsonl"
DIR_MODE, FILE_MODE = 0o700, 0o600


class ConfigError(ValueError):
    """ai.toml or the prompt file is missing or invalid."""


class LedgerError(OSError):
    """The usage log cannot be read or written: make no request."""


# --- configuration -------------------------------------------------------------------------------


@dataclass(frozen=True)
class AIConfig:
    prompt_version: str
    model: str
    max_tokens: int
    timeout_s: float
    max_retries: int
    base_url: str
    input_per_mtok: float
    output_per_mtok: float
    run_cap: float
    month_cap: float
    max_findings: int
    description_chars: int
    chars_per_token: int
    system_prompt: str


def _num(table: Mapping, key: str, where: str, *, integer: bool = False) -> float:
    value = table.get(key)
    ok = type(value) is int if integer else type(value) in (int, float)
    if not ok or value != value or value < 0 or (not integer and math.isinf(value)):
        kind = "a whole number" if integer else "a number"
        raise ConfigError(f"ai.toml {where}: {key} must be {kind} >= 0")
    return value


def _table(data: Mapping, key: str) -> dict:
    value = data.get(key)
    if not isinstance(value, dict):
        raise ConfigError(f"ai.toml: missing table [{key}]")
    return value


def load_config(path: Path = CONFIG_PATH, prompts_dir: Path = PROMPTS_DIR) -> AIConfig:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"{path.name}: not found") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path.name}: not readable or not valid TOML") from exc
    version = data.get("prompt_version")
    if not isinstance(version, str) or not version or ".." in version or version.startswith("/"):
        raise ConfigError("ai.toml: prompt_version must be a name such as device_exposure/v1")
    m, pr, caps, ev = (_table(data, k) for k in ("model", "prices", "caps", "evidence"))
    model, base_url = m.get("id"), m.get("base_url")
    if not isinstance(model, str) or not model:
        raise ConfigError("ai.toml [model]: id must be a non-empty string")
    if not isinstance(base_url, str) or not base_url.startswith("https://"):
        raise ConfigError("ai.toml [model]: base_url must be an https:// URL")
    prompt_path = prompts_dir / f"{version}.md"
    try:
        system = prompt_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"prompt file for {version}: not found") from exc
    cfg = AIConfig(
        prompt_version=version,
        model=model,
        max_tokens=int(_num(m, "max_tokens", "[model]", integer=True)),
        timeout_s=float(_num(m, "timeout_s", "[model]")),
        max_retries=int(_num(m, "max_retries", "[model]", integer=True)),
        base_url=base_url,
        input_per_mtok=float(_num(pr, "input_per_mtok", "[prices]")),
        output_per_mtok=float(_num(pr, "output_per_mtok", "[prices]")),
        run_cap=float(_num(caps, "run_usd", "[caps]")),
        month_cap=float(_num(caps, "month_usd", "[caps]")),
        max_findings=int(_num(ev, "max_findings", "[evidence]", integer=True)),
        description_chars=int(_num(ev, "description_chars", "[evidence]", integer=True)),
        chars_per_token=int(_num(ev, "chars_per_token", "[evidence]", integer=True)),
        system_prompt=system,
    )
    if cfg.max_tokens < 1 or cfg.chars_per_token < 1 or cfg.max_findings < 1:
        raise ConfigError("ai.toml: max_tokens, chars_per_token and max_findings must be >= 1")
    return cfg


# --- cost ----------------------------------------------------------------------------------------


def cost(cfg: AIConfig, input_tokens: int, output_tokens: int) -> float:
    return (input_tokens * cfg.input_per_mtok + output_tokens * cfg.output_per_mtok) / 1_000_000


def estimate_input_tokens(cfg: AIConfig, chars: int) -> int:
    return math.ceil(chars / cfg.chars_per_token)


def worst_case(cfg: AIConfig, chars: int) -> float:
    return cost(cfg, estimate_input_tokens(cfg, chars), cfg.max_tokens)


# --- private files -------------------------------------------------------------------------------


def _private_dir(path: Path) -> None:
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    os.chmod(path, DIR_MODE)


def _write_private(path: Path, data: bytes, *, append: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, FILE_MODE)
    try:
        os.fchmod(fd, FILE_MODE)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- usage log -----------------------------------------------------------------------------------


def month_key(when: datetime) -> str:
    return when.strftime("%Y-%m")


class Ledger:
    """Run and month totals, and the usage log. Opening it reads (and creates) the log."""

    def __init__(self, cfg: AIConfig, state_dir: Path, now: datetime) -> None:
        self.cfg = cfg
        self.month = month_key(now)
        self.path = state_dir.expanduser() / USAGE_FILE
        self.run_total = 0.0
        self.requests = 0
        try:
            _private_dir(self.path.parent)
            _write_private(self.path, b"", append=True)  # create; prove we can write
            text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise LedgerError("usage-log") from exc
        before = 0.0
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if str(row["time"])[:7] == self.month:
                    before += float(row["cost_usd"])
            except (ValueError, KeyError, TypeError) as exc:
                raise LedgerError("usage-log") from exc
        self.month_before = before

    @property
    def month_total(self) -> float:
        return self.month_before + self.run_total

    def refuse(self, worst: float) -> str:
        """'' if a request with this worst case may be made, else the cap it would pass."""
        if self.run_total + worst > self.cfg.run_cap:
            return "run-cap"
        if self.month_total + worst > self.cfg.month_cap:
            return "month-cap"
        return ""

    def add(self, amount: float) -> None:
        """Count a request's cost at once, before anything else can fail."""
        self.run_total += amount
        self.requests += 1

    def write(self, row: Mapping) -> None:
        line = json.dumps(dict(row), sort_keys=True, ensure_ascii=True) + "\n"
        try:
            _write_private(self.path, line.encode("ascii"), append=True)
        except OSError as exc:
            raise LedgerError("usage-log") from exc


# --- answer cache --------------------------------------------------------------------------------


def cache_key(cfg: AIConfig, evidence_block: str, schema: Mapping, schema_version: str) -> str:
    material = json.dumps(
        {
            "evidence": evidence_block,
            "prompt": cfg.system_prompt,
            "prompt_version": cfg.prompt_version,
            "model": cfg.model,
            "schema": schema,
            "schema_version": schema_version,
        },
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def cache_load(cache_dir: Path, key: str) -> dict | None:
    path = cache_dir.expanduser() / f"{key}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("answer"), dict) else None


def cache_store(cache_dir: Path, key: str, data: Mapping) -> bool:
    directory = cache_dir.expanduser()
    try:
        _private_dir(directory)
        body = json.dumps(dict(data), sort_keys=True, indent=1, ensure_ascii=True) + "\n"
        tmp = directory / f".{key}.tmp"
        _write_private(tmp, body.encode("ascii"), append=False)
        os.replace(tmp, directory / f"{key}.json")
    except OSError:
        return False
    return True
