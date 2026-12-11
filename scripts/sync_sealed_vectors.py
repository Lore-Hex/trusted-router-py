"""Copy the sealed batch test vectors from the gateway repository; stdlib only.

The gateway repository (Lore-Hex/quill-cloud-proxy) makes the vectors in
``testdata/sealed-batches/``; every SDK runs a copy of them (sealed batches,
step 4, "Test vectors"). This script keeps the copy under
``tests/fixtures/sealed-batches/`` and the record of what was copied.

    python scripts/sync_sealed_vectors.py --gateway ../quill-cloud-proxy          # check
    python scripts/sync_sealed_vectors.py --gateway ../quill-cloud-proxy --write  # copy

The vectors are read from a commit of the gateway repository through git
(``--ref``, ``origin/main`` by default), never from its working tree, so a
change that is not committed there cannot be copied, and the record names
the commit the bytes came from. The check exits 1 when the copy is stale: a
file that differs, one that is missing, or one the gateway no longer has.
The record (``tests/fixtures/sealed-batches.source.json``) holds the commit
and each file's SHA-256; the SDK's tests check the committed copy against
it, so a vector cannot be changed by hand unnoticed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COPY = ROOT / "tests" / "fixtures" / "sealed-batches"
RECORD = ROOT / "tests" / "fixtures" / "sealed-batches.source.json"
SOURCE = "testdata/sealed-batches"


def git(gateway: Path, *args: str) -> bytes:
    result = subprocess.run(  # noqa: S603 -- Fixed git argv, shell disabled.
        ["git", "-C", str(gateway), *args],  # noqa: S607 -- git from PATH.
        capture_output=True, timeout=60, check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise SystemExit(f"git {' '.join(args[:2])} failed: {detail}")
    return result.stdout


def commit_of(gateway: Path, ref: str) -> str:
    commit = git(gateway, "rev-parse", "--verify", f"{ref}^{{commit}}").decode("ascii").strip()
    if len(commit) != 40:
        raise SystemExit(f"{ref} does not name a commit")
    return commit


def committed_files(gateway: Path, commit: str) -> dict[str, bytes]:
    """Every regular file below ``testdata/sealed-batches`` at ``commit``."""
    out: dict[str, bytes] = {}
    listing = git(gateway, "ls-tree", "-r", "-z", "--full-tree", commit, f"{SOURCE}/")
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, _ = meta.split(b" ")
        path = name.decode("utf-8")
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise SystemExit(f"not a regular file in the gateway's vectors: {path}")
        out[path[len(SOURCE) + 1:]] = git(gateway, "show", f"{commit}:{path}")
    if not out:
        raise SystemExit(f"no vectors at {commit}:{SOURCE}")
    return out


def files(directory: Path) -> dict[str, bytes]:
    """Every regular file below ``directory`` by its path relative to it."""
    out: dict[str, bytes] = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise SystemExit(f"a link is not a vector: {path.relative_to(directory)}")
        if path.is_file():
            out[path.relative_to(directory).as_posix()] = path.read_bytes()
    return out


def differences(source: dict[str, bytes], copy: dict[str, bytes]) -> list[str]:
    out = [f"missing from the copy: {name}" for name in sorted(source.keys() - copy.keys())]
    out += [f"no longer in the gateway: {name}" for name in sorted(copy.keys() - source.keys())]
    out += [f"differs: {name}" for name in sorted(source.keys() & copy.keys())
            if source[name] != copy[name]]
    return out


def record(source: dict[str, bytes], commit: str) -> bytes:
    document = {
        "source": "Lore-Hex/quill-cloud-proxy testdata/sealed-batches",
        "commit": commit,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(source.items())},
    }
    return (json.dumps(document, indent=2) + "\n").encode("ascii")


def sync(gateway: Path, ref: str, *, copy: Path, record_path: Path, write: bool) -> int:
    """Checks the copy against the vectors at ``ref`` (1 when it is stale),
    or copies them and writes the record."""
    commit = commit_of(gateway, ref)
    source = committed_files(gateway, commit)
    if not write:
        problems = differences(source, files(copy) if copy.is_dir() else {})
        if problems:
            print(f"the copy of the sealed batch vectors is stale against {commit}:",
                  file=sys.stderr)
            print("\n".join(f"  {line}" for line in problems), file=sys.stderr)
            return 1
        print(f"the copy of the sealed batch vectors is current ({len(source)} files, {commit})")
        return 0
    if copy.exists():
        shutil.rmtree(copy)
    for name, data in source.items():
        target = copy / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    record_path.write_bytes(record(source, commit))
    print(f"copied {len(source)} files of the sealed batch vectors at {commit}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", type=Path, required=True,
                        help="a clone of the gateway repository")
    parser.add_argument("--ref", default="origin/main",
                        help="the gateway commit to read the vectors from (default: origin/main)")
    parser.add_argument("--write", action="store_true", help="copy instead of checking")
    args = parser.parse_args(argv)
    return sync(args.gateway, args.ref, copy=COPY, record_path=RECORD, write=args.write)


if __name__ == "__main__":
    raise SystemExit(main())
