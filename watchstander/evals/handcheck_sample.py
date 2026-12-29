"""EVAL-01: choose the 12 cases (20%) a person checks by hand. Dev tool, not shipped.

The choice uses a fixed seed and depends only on the case IDs, so it is the same every run:
8 of the 40 panos cases and 4 of the 20 nvd cases (at least 3 nvd, as the task requires).

    uv run python -m evals.handcheck_sample
"""

from __future__ import annotations

import json
import random
from pathlib import Path

SEED = 20261229
DATASET = Path(__file__).parent / "datasets" / "matching.jsonl"
PER_SOURCE = {"panos": 8, "nvd": 4}


def sample(cases: list[dict]) -> list[dict]:
    rng = random.Random(SEED)
    picked = []
    for source, count in PER_SOURCE.items():
        ids = sorted(c["id"] for c in cases if c["source"] == source)
        picked += rng.sample(ids, count)
    chosen = set(picked)
    return [c for c in cases if c["id"] in chosen]


def main() -> None:
    cases = [json.loads(line) for line in DATASET.read_text().splitlines() if line.strip()]
    print("| # | case | advisory | version | platform | our label | range (basis) | link |")
    print("|---|---|---|---|---|---|---|---|")
    for n, c in enumerate(sample(cases), 1):
        print(
            f"| {n} | {c['id']} | {c['advisory_id']} | {c['version']} | {c['platform'] or '-'} "
            f"| {c['expected']} | {c['basis']} | {c['source_url']} |"
        )


if __name__ == "__main__":
    main()
