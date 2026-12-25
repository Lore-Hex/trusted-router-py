"""Prove consumer release guards fail, without modifying the worktree.

--jobs runs that many proofs at once, each worker in a copy of its own.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import SimpleQueue

ROOT = Path(__file__).resolve().parents[1]
CLI = "tests/test_consumer.py::test_installed_cli"
DOCS = "tests/test_consumer.py::test_documented_examples"


def pytest(root: Path, target: str, *, failures: bool = False, every: bool = False) -> int:
    env = dict(os.environ, PYTHONPATH=str(root / "src"), PYTHONDONTWRITEBYTECODE="1")
    report = root / "results.xml"
    result = subprocess.run(  # noqa: S603 -- Fixed test command, no shell.
        [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "--no-cov",
         "--junitxml", str(report), target],
        cwd=root, env=env, capture_output=True, text=True, timeout=600, check=False,
    )
    # This XML was just emitted by our own pytest subprocess in a private directory.
    cases = ET.parse(report).findall(".//testcase")  # noqa: S314 -- Trusted local report.
    if not failures:
        if result.returncode:
            raise ValueError(f"Baseline failed:\n{result.stdout}\n{result.stderr}")
        return len(cases)
    failed = [case for case in cases if case.find("failure") is not None]
    if (result.returncode != 1 or not failed or
            any(case.find("error") is not None for case in cases) or
            (every and len(failed) != len(cases))):
        raise ValueError(f"Invalid mutation proof:\n{result.stdout}\n{result.stderr}")
    if every:
        for case in failed:
            print(f"  REJECTED {case.attrib['name']}", flush=True)
    return len(failed)


def copy_tree(root: Path) -> None:
    for name in ("src", "tests", "docs"):
        shutil.copytree(ROOT / name, root / name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for name in ("README.md", "LICENSE", "pyproject.toml", ".gitignore"):
        shutil.copyfile(ROOT / name, root / name)


def prove(root: Path, name: str, filename: str, before: str | None, after: str | None,
          target: str, every: bool) -> None:
    path = root / filename
    original = path.read_bytes() if path.exists() else None
    try:
        if before is None:
            if after is None:
                path.unlink()
            else:
                path.write_text(after)
        else:
            assert original is not None and after is not None
            text = original.decode()
            if text.count(before) != 1:
                raise ValueError(f"STALE mutation: {name}")
            path.write_text(text.replace(before, after, 1))
        count = pytest(root, target, failures=True, every=every)
        print(f"KILLED {name}: {count} assertion failures", flush=True)
    finally:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(original)
        assert (path.read_bytes() if path.exists() else None) == original


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 65), metavar="JOBS")
    jobs = parser.parse_args().jobs
    with tempfile.TemporaryDirectory(prefix="trustedrouter-consumer-mutations-") as temporary:
        roots = [Path(temporary) / str(worker) for worker in range(jobs)]
        for each in roots:
            each.mkdir()
            copy_tree(each)
        root = roots[0]
        count = pytest(root, "tests/test_consumer.py")
        print(f"BASELINE {count} consumer checks passed", flush=True)
        mutations = [
            ("alias-artifact-stray", "src/trusted_router/stray.txt", None, "scratch must not ship",
             "tests/test_consumer.py::test_artifact_listing", True),
            ("alias-wheel-omitted", "pyproject.toml",
             'packages = ["src/trustedrouter", "src/trusted_router"]',
             'packages = ["src/trustedrouter"]',
             "tests/test_consumer.py::test_artifact_listing", False),
            ("artifact-stray", "src/trustedrouter/stray.txt", None, "scratch must not ship",
             "tests/test_consumer.py::test_artifact_listing", True),
            ("metadata-keywords", "pyproject.toml", '"trustedrouter", "llm", "sdk"',
             '"trustedrouter", "llm"', "tests/test_consumer.py::test_artifact_metadata", False),
            ("typed-marker", "src/trustedrouter/py.typed", None, None,
             "tests/test_consumer.py::test_scratch_consumer", False),
            ("consumer-type", "tests/consumer/smoke.py", "content: str | None",
             "content: int", "tests/test_consumer.py::test_scratch_consumer", False),
            ("consumer-runtime", "tests/consumer/smoke.py", 'assert content == "hello consumer"',
             'assert content == "wrong response"', "tests/test_consumer.py::test_scratch_consumer",
             False),
            ("readme-python", "README.md", "resp = client.chat_completions(",
             "resp = client.nonexistent_method(", DOCS, False),
            ("readme-shell", "README.md", "pip install trustedrouter ",
             'pip install "trustedrouter ', DOCS, False),
            ("readme-json", "README.md", '"id":"chatcmpl-example"', '"id":invalid', DOCS, False),
            ("cli-exit-every-case", "tests/test_consumer.py", "expected_code = case.code",
             "expected_code = case.code + 99", CLI, True),
            ("cli-output-every-case", "tests/test_consumer.py", "expected_marker = case.marker",
             'expected_marker = "WRONG-OUTPUT-SHAPE"', CLI, True),
        ]
        metadata_changes = [
            ("description", 'description = "Official Python SDK and CLI for TrustedRouter."',
             'description = "wrong description"'),
            ("minimum-python", 'requires-python = ">=3.10"', 'requires-python = ">=3.9"'),
            ("license", 'license = "Apache-2.0"', 'license = "MIT"'),
            ("license-file", 'license-files = ["LICENSE"]', 'license-files = []'),
            ("typing-classifier", '  "Typing :: Typed",', ""),
        ]
        project_text = (root / "pyproject.toml").read_text()
        for url in ("Homepage", "Documentation", "Issues", "Repository", "Trust"):
            line = next(line for line in project_text.splitlines() if line.startswith(url + " ="))
            metadata_changes.append((url.lower() + "-url", line, f'{url} = "https://invalid.test"'))
        for version in range(10, 15):
            metadata_changes.append((f"python-3.{version}",
                                     f'  "Programming Language :: Python :: 3.{version}",', ""))
        for name, before, after in metadata_changes:
            mutations.append((f"metadata-{name}", "pyproject.toml", before, after,
                              "tests/test_consumer.py::test_artifact_metadata", False))
        mutations.extend([
            ("metadata-readme", "README.md", "# TrustedRouter Python SDK",
             "# Wrong README", "tests/test_consumer.py::test_artifact_metadata", False),
            ("consumer-docstrings", "tests/consumer/smoke.py",
             "assert client.chat_completions.__doc__", "assert not client.chat_completions.__doc__",
             "tests/test_consumer.py::test_scratch_consumer", False),
        ])
        # A worker takes a copy for each proof and returns it with its bytes restored.
        free: SimpleQueue[Path] = SimpleQueue()
        for each in roots:
            free.put(each)

        def proof(entry: tuple[str, str, str | None, str | None, str, bool]) -> None:
            taken = free.get()
            try:
                prove(taken, *entry)
            finally:
                free.put(taken)

        with ThreadPoolExecutor(jobs) as pool:
            try:
                list(pool.map(proof, mutations))
            except BaseException:
                pool.shutdown(wait=True, cancel_futures=True)
                raise
        print(f"All {len(mutations)} consumer mutations killed; all original bytes restored.",
              flush=True)


if __name__ == "__main__":
    main()
