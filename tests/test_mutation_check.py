"""The proof runner must fail closed and restore bytes even on interruption."""
from __future__ import annotations

import argparse
import json
import runpy
import subprocess
from pathlib import Path

import pytest

_RUNNER = runpy.run_path(str(Path(__file__).parents[1] / "scripts/mutation_check.py"))


def test_mutation_restores_original_bytes_on_interruption(tmp_path) -> None:
    path = tmp_path / "source.py"
    original = b"first\r\nsecond\r\n"
    path.write_bytes(original)
    mutation = {"name": "proof", "file": "source.py", "before": "second", "after": "changed"}
    with pytest.raises(KeyboardInterrupt), _RUNNER["mutated"](tmp_path, mutation):
        assert path.read_bytes() == b"first\r\nchanged\r\n"
        raise KeyboardInterrupt
    assert path.read_bytes() == original


def test_stale_mutation_fails_without_touching_source(tmp_path) -> None:
    path = tmp_path / "source.py"
    path.write_bytes(b"original")
    mutation = {"name": "stale", "file": "source.py", "before": "absent", "after": "changed"}
    with pytest.raises(ValueError, match="STALE"), _RUNNER["mutated"](tmp_path, mutation):
        pytest.fail("stale mutation ran")
    assert path.read_bytes() == b"original"


@pytest.mark.parametrize("status,stdout", [(0, ""), (1, "collection problem"), (2, "FAILED test")])
def test_survivors_and_invalid_proofs_fail(status, stdout) -> None:
    result = subprocess.CompletedProcess([], status, stdout=stdout, stderr="")
    with pytest.raises(ValueError):
        _RUNNER["require_killed"](result, "probe")


def test_the_shards_prove_every_mutation_once() -> None:
    manifest = json.loads(
        (Path(__file__).parents[1] / "scripts/mutations.json").read_bytes())
    for total in (1, 4, 7):
        shards = [_RUNNER["select"](manifest, (index, total)) for index in range(1, total + 1)]
        proved = [entry["name"] for shard in shards for entry in shard]
        assert sorted(proved) == sorted(entry["name"] for entry in manifest)


@pytest.mark.parametrize("text", ["", "1", "0/4", "5/4", "1/0", "-1/4", "1/4/2", "a/b", "1 /4"])
def test_a_shard_that_does_not_exist_is_refused(text) -> None:
    with pytest.raises(argparse.ArgumentTypeError, match="shard"):
        _RUNNER["parse_shard"](text)
    assert _RUNNER["parse_shard"]("3/4") == (3, 4)


def _fake_runner(monkeypatch, tmp_path, *, survivor=None, failing_baseline=None):
    """check() over a small manifest, with the subprocess replaced by a stand-in."""
    names = [f"m{index}" for index in range(12)]
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/mutations.json").write_text(json.dumps([
        {"name": name, "file": f"{name}.py", "before": "good", "after": "bad",
         "test": f"test_{name}"} for name in names]))
    seen: list[tuple[Path, list[str]]] = []

    def copy_tree(root: Path) -> None:
        root.mkdir()
        for name in names:
            (root / f"{name}.py").write_bytes(b"good")

    def run(root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
        if args == ["scripts/boundary_check.py"]:
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        broken = [name for name in names if (root / f"{name}.py").read_bytes() != b"good"]
        seen.append((root, broken))
        target = args[-1].removeprefix("test_")
        # A copy holds this proof's mutation, or none in a baseline, and never another's.
        assert broken in ([], [target])
        killed = broken == [target] and target != survivor
        failed = killed or (not broken and target == failing_baseline)
        return subprocess.CompletedProcess(
            args, int(failed), stdout="FAILED x" if failed else "", stderr="")

    scope = _RUNNER["check"].__globals__
    monkeypatch.setitem(scope, "ROOT", tmp_path)
    monkeypatch.setitem(scope, "copy_tree", copy_tree)
    monkeypatch.setitem(scope, "run", run)
    monkeypatch.setitem(scope, "static_proofs", lambda _root: [{"name": "static"}])
    return names, seen


def test_parallel_proofs_never_share_a_copy_and_all_report(monkeypatch, tmp_path) -> None:
    names, seen = _fake_runner(monkeypatch, tmp_path)
    static = []
    proved = []
    for index in (1, 2, 3):
        report = tmp_path / f"report-{index}.json"
        _RUNNER["check"](report, jobs=4, shard=(index, 3))
        data = json.loads(report.read_text())
        proved += [entry["name"] for entry in data["mutations"]]
        static.append(len(data["static_proofs"]))
    assert sorted(proved) == sorted(names)
    assert static == [1, 0, 0]
    assert sorted(broken[0] for _root, broken in seen if broken) == sorted(names)


@pytest.mark.parametrize("wrong,message", [
    ({"survivor": "m7"}, "SURVIVED m7"), ({"failing_baseline": "m7"}, "Baseline failed: test_m7"),
])
def test_a_parallel_run_fails_on_one_bad_proof(monkeypatch, tmp_path, wrong, message) -> None:
    _fake_runner(monkeypatch, tmp_path, **wrong)
    with pytest.raises(ValueError, match=message):
        _RUNNER["check"](jobs=4)


def test_a_stale_mutation_of_another_shard_fails_every_shard(monkeypatch, tmp_path) -> None:
    _fake_runner(monkeypatch, tmp_path)
    path = tmp_path / "scripts/mutations.json"
    manifest = json.loads(path.read_bytes())
    manifest[1]["before"] = "absent"
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="STALE m1"):
        _RUNNER["check"](shard=(1, 2))


def test_an_empty_shard_is_an_error(monkeypatch, tmp_path) -> None:
    _fake_runner(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="holds no mutation"):
        _RUNNER["check"](shard=(13, 13))
