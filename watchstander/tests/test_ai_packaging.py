"""KNOW-08: the sensor never gets the AI code or its dependency. No network."""

from __future__ import annotations

import ast
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:  # relative: resolve against the file's package
                pkg = path.relative_to(ROOT).with_suffix("").parts[: -node.level]
                base = ".".join([*pkg, base]) if base else ".".join(pkg)
            names.add(base)
            names |= {f"{base}.{a.name}" for a in node.names}
    return names


def test_only_the_provider_imports_the_sdk():
    users = []
    for path in sorted((ROOT / "console").rglob("*.py")) + sorted((ROOT / "sensor").rglob("*.py")):
        if any(n == "anthropic" or n.startswith("anthropic.") for n in _imports(path)):
            users.append(path.relative_to(ROOT).as_posix())
    assert users == ["console/ai/anthropic_provider.py"]


def test_sensor_and_scoring_never_import_console_ai():
    allowed = {"console/know/explain.py"}
    for path in sorted((ROOT / "sensor").rglob("*.py")) + sorted(
        (ROOT / "console/know").rglob("*.py")
    ):
        rel = path.relative_to(ROOT).as_posix()
        if rel in allowed:
            continue
        bad = {n for n in _imports(path) if n.startswith("console.ai") or n == "anthropic"}
        assert not bad, f"{rel} imports {bad}"


def test_importing_the_sensor_loads_no_ai_module():
    code = (
        "import sys, sensor.hello_inventory, sensor.fw1_snapshot, console.know.score;"
        "bad=[m for m in sys.modules if m.startswith(('console.ai','anthropic','pydantic'))];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    res = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


def _closure(lock: dict, roots: set[str]) -> set[str]:
    by_name = {p["name"]: p for p in lock["package"]}
    seen, todo = set(), list(roots)
    while todo:
        name = todo.pop()
        if name in seen or name not in by_name:
            continue
        seen.add(name)
        todo += [d["name"] for d in by_name[name].get("dependencies", [])]
    return seen


def test_mon1_export_has_no_anthropic_or_pydantic():
    """What `uv export --no-default-groups` installs: the project's own dependencies only."""
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    project = next(p for p in lock["package"] if p["name"] == "watchstander-sensor")
    runtime = _closure(lock, {d["name"] for d in project.get("dependencies", [])})
    assert "paramiko" in runtime and "httpx" in runtime
    assert not runtime & {"anthropic", "pydantic", "pydantic-core", "httpx2"}
    console = {d["name"] for d in project["dev-dependencies"]["console"]}
    assert console == {"anthropic"}


def test_console_group_is_a_group_not_a_dependency():
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert not any(d.startswith("anthropic") for d in py["project"]["dependencies"])
    assert py["dependency-groups"]["console"] == ["anthropic>=2.24,<3"]
    assert py["tool"]["uv"]["default-groups"] == ["dev", "console"]


def test_package_ships_config_and_prompt():
    assert (ROOT / "console/ai/ai.toml").is_file()
    assert (ROOT / "console/ai/prompts/device_exposure/v1.md").is_file()
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "console" in py["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
