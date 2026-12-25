"""CI runs every gate, in as many shards as it says, and a release waits for all of CI."""
from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).parents[1] / ".github/workflows"
CI = (WORKFLOWS / "ci.yml").read_text()
RELEASE = (WORKFLOWS / "release-aliases.yml").read_text()


def jobs(text: str) -> dict[str, str]:
    parts = re.split(r"^  ([a-z0-9-]+):\n", text.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_the_matrix_holds_every_mutation_shard() -> None:
    job = jobs(CI)["mutations"]
    command = r"mutation_check\.py --jobs 4 --shard \$\{\{ matrix\.shard \}\}/(\d+)$"
    total = re.search(command, job, re.M)
    matrix = re.search(r"shard: \[([\d, ]+)\]", job)
    assert total and matrix
    assert [int(shard) for shard in matrix[1].split(",")] == list(range(1, int(total[1]) + 1))


def test_ci_runs_every_gate_and_no_job_may_fail_quietly() -> None:
    for command in ("ruff check .", "python scripts/boundary_check.py", "mypy", "pytest",
                    "python scripts/consumer_mutation_check.py --jobs 4"):
        assert re.search(rf"^      - run: uv run {re.escape(command)}$", CI, re.M), command
    assert "continue-on-error" not in CI + RELEASE
    assert not re.search(r"^    if:", CI, re.M)


def test_a_release_publishes_only_after_all_of_ci() -> None:
    assert re.search(r"^  workflow_call:$", CI, re.M)
    release = jobs(RELEASE)
    assert release["checks"].strip() == "uses: ./.github/workflows/ci.yml"
    assert "    needs: [checks, build]\n" in release["publish"]
