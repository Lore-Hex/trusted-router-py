"""Copy the sealed batch test vectors from the gateway repository; stdlib only.

The gateway repository (Lore-Hex/quill-cloud-proxy) makes the vectors in
``testdata/sealed-batches/``; every SDK runs a copy of them (sealed batches,
step 4, "Test vectors"). This script keeps the copy under
``tests/fixtures/sealed-batches/`` and the record of what was copied.

    python scripts/sync_sealed_vectors.py --gateway ../quill-cloud-proxy          # check
    python scripts/sync_sealed_vectors.py --gateway ../quill-cloud-proxy --write  # copy

The check exits 1 when the copy is stale: a file that differs, one that is
missing, or one that the gateway no longer has. The record
(``tests/fixtures/sealed-batches.source.json``) names the gateway commit and
each file's SHA-256; the SDK's tests check the committed copy against it, so
a vector cannot be changed by hand unnoticed.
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
SOURCE = Path("testdata") / "sealed-batches"


def files(directory: Path) -> dict[str, bytes]:
    """Every regular file below ``directory`` by its path relative to it."""
    if not directory.is_dir():
        raise SystemExit(f"not a directory: {directory}")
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


def gateway_commit(gateway: Path) -> str:
    result = subprocess.run(  # noqa: S603 -- Fixed git argv, shell disabled.
        ["git", "-C", str(gateway), "rev-parse", "HEAD"],  # noqa: S607 -- git from PATH.
        capture_output=True, text=True, timeout=30, check=False,
    )
    commit = result.stdout.strip()
    if result.returncode != 0 or len(commit) != 40:
        raise SystemExit("cannot read the gateway checkout's commit; pass --commit")
    return commit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", type=Path, required=True,
                        help="a checkout of the gateway repository")
    parser.add_argument("--write", action="store_true", help="copy instead of checking")
    parser.add_argument("--commit", help="the gateway commit to record (default: its HEAD)")
    args = parser.parse_args(argv)
    source = files(args.gateway / SOURCE)
    if not args.write:
        problems = differences(source, files(COPY) if COPY.is_dir() else {})
        if problems:
            print("the copy of the sealed batch vectors is stale:", file=sys.stderr)
            print("\n".join(f"  {line}" for line in problems), file=sys.stderr)
            return 1
        print(f"the copy of the sealed batch vectors is current ({len(source)} files)")
        return 0
    commit = args.commit or gateway_commit(args.gateway)
    if COPY.exists():
        shutil.rmtree(COPY)
    for name, data in source.items():
        target = COPY / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    RECORD.write_bytes(record(source, commit))
    print(f"copied {len(source)} files of the sealed batch vectors at {commit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
