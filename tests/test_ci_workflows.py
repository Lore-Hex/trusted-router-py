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


SETUP = """    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v3
        with:
          version: "latest"
      - run: uv sync --group dev
"""


def effective(job: str) -> str:
    """The job without its comment lines and blank lines."""
    return "".join(line + "\n" for line in job.splitlines()
                   if line.strip() and not line.lstrip().startswith("#"))


def test_the_mutation_jobs_are_exactly_these() -> None:
    # Whole jobs: an `exclude`, an `if` or a commented command would leave a shard out
    # and CI green.
    shards = range(1, 5)
    command = ("uv run python scripts/mutation_check.py --jobs 4 "
               f"--shard ${{{{ matrix.shard }}}}/{len(shards)}")
    assert effective(jobs(CI)["mutations"]) == f"""    strategy:
      fail-fast: false
      matrix:
        shard: [{", ".join(map(str, shards))}]
{SETUP}      - run: {command}
"""
    assert effective(jobs(CI)["consumer-mutations"]) == (
        SETUP + "      - run: uv run python scripts/consumer_mutation_check.py --jobs 4\n")


def test_ci_runs_every_gate_and_no_job_may_fail_quietly() -> None:
    for command in ("ruff check .", "python scripts/boundary_check.py", "mypy", "pytest",
                    "python scripts/consumer_mutation_check.py --jobs 4"):
        assert re.search(rf"^      - run: uv run {re.escape(command)}$", CI, re.M), command
    assert "continue-on-error" not in CI + RELEASE
    assert not re.search(r"^    if:", CI, re.M)


def test_a_release_publishes_only_after_all_of_ci() -> None:
    assert re.search(r"^  workflow_call:$", CI, re.M)
    release = jobs(RELEASE)
    assert effective(release["checks"]).strip() == "uses: ./.github/workflows/ci.yml"
    # A job that needs others runs only when they all succeed, unless it has an `if`:
    # these are all its settings, wherever in the job they stand.
    publish = effective(release["publish"])
    assert re.findall(r"^    ([\w-]+):", publish, re.M) == [
        "needs", "runs-on", "environment", "permissions", "steps"]
    assert publish.startswith("    needs: [checks, build]\n")
    assert "gh-action-pypi-publish" not in "".join(
        body for name, body in release.items() if name != "publish")


def test_no_check_can_be_left_out_or_fail_unseen() -> None:
    # A condition or a tolerated failure on any job or step of CI would leave a check out
    # of a release, and CI green. Only two conditions stand: a report is uploaded after a
    # failure too, and the release page is for a tag.
    lines = [line.strip().removeprefix("- ") for line in effective(CI + RELEASE).splitlines()]
    conditions = [line for line in lines
                  if re.match(r"[\"']?(if|continue-on-error)[\"']?\s*:", line)]
    assert conditions == [
        "if: always()",
        "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"]
