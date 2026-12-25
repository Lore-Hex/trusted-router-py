"""Fail-closed mutation proofs on temporary copies; stdlib only.

Each manifest entry must match exactly. Baselines must pass, mutants must fail
with pytest exit 1 (not import/collection errors), and original bytes are restored
from memory in finally even on subprocess failure or interruption.

--jobs runs that many proofs at once, each worker in a copy of its own, so no
proof ever sees another's mutation. --shard I/N proves the manifest entries whose
index is I-1 modulo N, so shards 1/N to N/N prove every entry once. Every shard
checks the whole manifest for stale entries; shard 1 also runs the static proofs.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from queue import SimpleQueue
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def mutated(root: Path, mutation: dict[str, Any]) -> Iterator[None]:
    path = root / mutation["file"]
    original = path.read_bytes()
    before = mutation["before"].encode()
    after = mutation["after"].encode()
    count = original.count(before)
    expected = mutation.get("expected_count", 1)
    occurrence = mutation.get("occurrence", 0)
    if not before or count != expected or not 0 <= occurrence < count:
        raise ValueError(f"STALE {mutation['name']}: expected {expected} matches, got {count}")
    pieces = original.split(before)
    changed = before.join(pieces[:occurrence + 1]) + after + before.join(pieces[occurrence + 1:])
    if changed == original:
        raise ValueError(f"Invalid no-op mutation: {mutation['name']}")
    try:
        path.write_bytes(changed)
        yield
    finally:
        path.write_bytes(original)
        if path.read_bytes() != original:
            raise OSError(f"Failed to restore {path}")


def run(root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Fixed argv from our manifest; never a shell command or external input.
    return subprocess.run(  # noqa: S603 -- Fixed Python module argv, shell disabled.
        [sys.executable, *args], cwd=root, env=env, capture_output=True, text=True,
        timeout=120, check=False,
    )


def pytest_args(test: str) -> list[str]:
    # Disable full-suite coverage threshold for focused proofs, not for CI pytest.
    return ["-m", "pytest", "-q", "-o", "addopts=", "--no-cov", test]


def require_killed(result: subprocess.CompletedProcess[str], name: str) -> None:
    if result.returncode == 0:
        raise ValueError(f"SURVIVED {name}")
    if result.returncode != 1 or "FAILED " not in result.stdout:
        raise ValueError(f"Invalid proof {name}: pytest did not report a test failure\n"
                         f"{result.stdout}\n{result.stderr}")


def static_proofs(root: Path) -> list[dict[str, object]]:
    probes = [
        ("unproven-object", "mypy", "attr-defined", '''
import httpx

def unsafe(response: httpx.Response) -> object:
    payload: object = response.json()
    return payload.get("key")
'''),
        ("untyped-decode", "boundary", "BND001", '''
import json
payload = json.loads("[]")
'''),
        ("cast-laundering", "boundary", "BND002", '''
from typing import cast
payload: object = []
record = cast(dict[str, object], payload)
'''),
        ("scalar-laundering", "boundary", "BND002", '''
payload: dict[str, object] = {"key": 7}
key = str(payload.get("key") or "")
'''),
        ("plain-header-read", "boundary", "BND003", '''
headers: dict[str, str] = {"authorization": "x"}
key = headers["Authorization"]
'''),
        ("plain-header-copy", "boundary", "BND003", '''
headers: dict[str, str] = {}
merged = dict(headers)
'''),
        ("blind-except", "ruff", "BLE001", '''
try:
    raise ValueError("bad shape")
except Exception:
    pass
'''),
        ("blanket-type-ignore", "ruff", "PGH003", 'x = 1  # type: ignore\n'),
        ("blanket-noqa", "ruff", "PGH004", 'x = 1  # noqa\n'),
    ]
    results: list[dict[str, object]] = []
    path = root / "src/trustedrouter/_boundary_probe.py"
    for name, gate, diagnostic, source in probes:
        path.write_text(source)
        try:
            if gate == "mypy":
                args = ["-m", "mypy", "--strict", str(path)]
            elif gate == "ruff":
                args = ["-m", "ruff", "check", str(path)]
            else:
                args = ["scripts/boundary_check.py", str(path)]
            result = run(root, args)
            if result.returncode != 1 or diagnostic not in result.stdout:
                raise ValueError(f"Static probe {name} escaped {diagnostic}: {result.stdout}")
            print(f"STATIC REJECTED {name} ({diagnostic})", flush=True)
            results.append({"name": name, "diagnostic": diagnostic, "result": "rejected"})
        finally:
            path.unlink()
    return results


def copy_tree(root: Path) -> None:
    for directory in ("src", "tests", "scripts"):
        shutil.copytree(ROOT / directory, root / directory,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copyfile(ROOT / "pyproject.toml", root / "pyproject.toml")
    # Lost-job guidance is checked against the shipped README.
    shutil.copyfile(ROOT / "README.md", root / "README.md")


def parse_shard(text: str) -> tuple[int, int]:
    index, separator, total = text.partition("/")
    if not (separator and index.isascii() and index.isdigit()
            and total.isascii() and total.isdigit() and 1 <= int(index) <= int(total)):
        raise argparse.ArgumentTypeError(f"--shard is I/N with 1 <= I <= N, not {text!r}")
    return int(index), int(total)


def select(manifest: Sequence[dict[str, Any]], shard: tuple[int, int]) -> list[dict[str, Any]]:
    index, total = shard
    return [entry for at, entry in enumerate(manifest) if at % total == index - 1]


def check(report_path: Path | None = None, *, jobs: int = 1,
          shard: tuple[int, int] = (1, 1)) -> None:
    started = time.monotonic()
    manifest = json.loads((ROOT / "scripts/mutations.json").read_bytes())
    selected = select(manifest, shard)
    if not selected:
        raise ValueError(f"Shard {shard[0]}/{shard[1]} holds no mutation")
    static: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="trustedrouter-mutations-") as temporary:
        roots = [Path(temporary) / str(worker) for worker in range(jobs)]
        for root in roots:
            copy_tree(root)
        gate = run(roots[0], ["scripts/boundary_check.py"])
        if gate.returncode:
            raise ValueError(f"Boundary baseline failed: {gate.stdout}\n{gate.stderr}")
        # Check all stale patterns up front, including entries whose tests share a baseline.
        for mutation in manifest:
            with mutated(roots[0], mutation):
                pass
        # A worker takes a copy for each proof and returns it with its bytes restored.
        free: SimpleQueue[Path] = SimpleQueue()
        for root in roots:
            free.put(root)

        def baseline(test: str) -> None:
            root = free.get()
            try:
                result = run(root, pytest_args(test))
            finally:
                free.put(root)
            if result.returncode:
                raise ValueError(f"Baseline failed: {test}\n{result.stdout}\n{result.stderr}")

        def proof(mutation: dict[str, Any]) -> dict[str, object]:
            root = free.get()
            try:
                tick = time.monotonic()
                with mutated(root, mutation):
                    require_killed(run(root, pytest_args(mutation["test"])), mutation["name"])
                elapsed = time.monotonic() - tick
            finally:
                free.put(root)
            print(f"KILLED {mutation['name']} ({elapsed:.2f}s)", flush=True)
            return {"name": mutation["name"], "file": mutation["file"],
                    "test": mutation["test"], "result": "killed", "seconds": round(elapsed, 3)}

        with ThreadPoolExecutor(jobs) as pool:
            try:
                list(pool.map(baseline, dict.fromkeys(entry["test"] for entry in selected)))
                print("All focused baselines passed", flush=True)
                results = list(pool.map(proof, selected))
            except BaseException:
                # Report the first failure now; the proofs not yet started add nothing.
                pool.shutdown(wait=True, cancel_futures=True)
                raise
        if shard[0] == 1:
            static = static_proofs(roots[0])
    elapsed = time.monotonic() - started
    report = {"mutations": results, "static_proofs": static, "seconds": round(elapsed, 3)}
    if report_path is not None:
        report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(results)} of {len(manifest)} mutations killed (shard {shard[0]}/{shard[1]}); "
          f"{len(static)} static probes rejected; wall time {elapsed:.2f}s", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 65), metavar="JOBS")
    parser.add_argument("--shard", type=parse_shard, default=(1, 1), metavar="I/N")
    args = parser.parse_args()
    try:
        check(args.report, jobs=args.jobs, shard=args.shard)
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Mutation gate FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
