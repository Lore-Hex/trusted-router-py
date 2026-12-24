"""The shared sealed batch vectors (tests/fixtures/sealed-batches/), run by the SDK.

The vectors are made by the gateway repository and copied here by
scripts/sync_sealed_vectors.py. Every file and every set in it is either run
below or named with the reason (a file in NOT_RUN, a set in NOT_RUN_SETS); a
set the inventory does not know fails the build. Below the top level of a
file, every set of cases, and each case in it by its place and name, is
either taken by a test (``taken``), run by another test file from a copy
that must equal it, or named with the reason; a case or a set that none of
them covers fails the build too. Where this Python's cryptography has no
ML-KEM-768, the X-Wing steps that need it are checked as the SDK's refusal
of X-Wing by name, and every other step of those cases still runs; CI's
X-Wing job runs them all (tests/sealed_xwing.py).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

import trustedrouter.batches as batches
from trustedrouter import AsyncTrustedRouter, TrustedRouter, _transport
from trustedrouter import __main__ as cli
from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_custody as custody
from trustedrouter import _sealed_engine as engine
from trustedrouter import _sealed_formats as formats
from trustedrouter import _sealed_jobfile as jobfile
from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import (
    SealedBatchesNotTakenError,
    SealedCheckError,
    SealedCreateError,
    SealedCryptoUnavailableError,
    SealedFormatError,
    SealingKeyError,
)
from trustedrouter._sealed_trust import CheckedSealingKey, EpochKey, KeyEvidence, SealingEpoch

pytest.importorskip("cryptography")

from sealed_standin import API_KEY, ROOT, StandIn, unknown_field_seal
from sealed_xwing import XWING_REQUIRED, xwing_here

VECTORS = Path(__file__).parent / "fixtures" / "sealed-batches"
RECORD = Path(__file__).parent / "fixtures" / "sealed-batches.source.json"

# Every set of every file, and what the SDK does with it.
RUN = {
    "epochs.json": {"set", "about", "epochs"},
    "header-and-id.json": {"set", "about", "cases", "refused_inputs"},
    "sealing.json": {"set", "about", "cases", "bodies_that_are_refused"},
    "receipt-refusal-detail.json": {
        "set",
        "about",
        "cases",
        "detail_plaintexts",
        "answers_as_received",
        "replies_as_received",
    },
    # Run as the files the job file and command-line tests run, which they
    # must equal (test_the_job_file_and_verify_vectors_are_the_ones_run).
    "job-file.json": {"set", "about", "cases"},
    "tool.json": {"set", "about", "create_dry_run", "results", "verify"},
    "answers.json": {"set", "about", "cases", "run_names", "reads_as_received", "partial_read"},
    "spelling.json": {"set", "about", "objects"},
    # Two jobs that the gateway's own code made, from the create to the last read.
    "gateway/pool-job.json": {"set", "about", "cases"},
    "primitives/hpke-rfc9180.json": {"source", "accumulation", "vectors"},
    "primitives/hpke-pq.json": {"source", "randomness", "vectors"},
    "sealing-document.json": {
        "set",
        "about",
        "now",
        "policy",
        "jwks_json",
        "trusted_root_json",
        "valid",
        "cases",
    },
}
NOT_RUN = {
    "README.md": "the vectors' documentation",
    "deletion-marker.json": "a stored object only the gateway reads; a client is answered "
    '{"id":..,"deleted":true}',
    "primitives/mlkem768-accumulated.json": "checks an ML-KEM-768 implementation with given "
    "encapsulation randomness; the SDK carries none, and "
    "cryptography's ML-KEM-768 takes no given randomness",
}
# Sets of a file that is run, which the SDK's tests do not run: none.
NOT_RUN_SETS: dict[str, dict[str, str]] = {}
# Sets for commands that the command-line tool does not have yet. The library's
# own calls run each case for the files, the checks and the answers it gives,
# and that is all: what the command prints, writes and exits with is pending.
# test_the_tools_pending_commands_are_not_there fails once a command is there;
# its cases then run through the tool itself and leave this list.
COMMANDS_PENDING = {
    ("tool.json", "create_dry_run"): "batch create --dry-run",
    ("tool.json", "results.cases"): "batch results",
}
# Objects of spelling.json that only the gateway reads or writes.
STORAGE_ONLY_OBJECTS = {"stored receipt", "manifest, v 2", "stored answer", "deletion marker"}
SCHEMAS = {
    "seal block of a create": formats.SEAL_BLOCK,
    "seal object in the API's answers": formats.API_SEAL,
    "signed refusal": formats.SIGNED_REFUSAL,
    "sealed detail of a validation error": formats.SEALED_DETAIL,
    "answer as returned": formats.RETURNED_ANSWER,
    "final summary": formats.FINAL_SUMMARY,
}


def vectors(name: str) -> Any:
    return json.loads((VECTORS / name).read_bytes())


# Each set of cases below a file's top level that a test of this file runs,
# by the file and the set's dotted path in it, with the cases it takes, each
# by its place and name (``case_ids``). It is filled as the tests are
# defined, before any of them runs.
TAKEN: dict[tuple[str, str], set[str]] = {}


def case_ids(cases: object) -> list[str]:
    """Each case of a set by its place and its name (``name``, ``variant``,
    ``object`` or ``mode``, whichever it has), or, in a set that is an object
    of cases, by its member's name."""
    if isinstance(cases, dict):
        return list(cases)
    assert isinstance(cases, list)
    ids = []
    for place, case in enumerate(cases):
        named = [case[k] for k in ("name", "variant", "object", "mode") if k in case]
        ids.append(f"{place}:{named[0] if named else ''}")
    return ids


def set_at(name: str, path: str) -> Any:
    value = vectors(name)
    for part in path.split("."):
        value = value[part]
    return value


def taken(name: str, path: str, only: Callable[[Any], bool] | None = None) -> list[Any]:
    """The cases of the set at ``path`` of the file ``name`` that a test
    runs (those ``only`` keeps), recorded for the inventory."""
    cases = set_at(name, path)
    chosen = [(i, c) for i, c in zip(case_ids(cases), cases, strict=True)
              if only is None or only(c)]
    TAKEN.setdefault((name, path), set()).update(i for i, _ in chosen)
    return [c for _, c in chosen]


def taken_by_name(name: str, path: str) -> list[str]:
    """The member names of a set that is an object of cases, recorded for
    the inventory."""
    names = case_ids(set_at(name, path))
    TAKEN.setdefault((name, path), set()).update(names)
    return sorted(names)


def case_sets(value: object, path: str = "") -> Iterator[tuple[str, list[str]]]:
    """Every set of cases below the top level of a vector file, by its dotted
    path, with its cases' ids: a list of objects, or an object whose members
    are all objects. A set's own cases are not looked into."""
    if isinstance(value, list):
        if value and all(isinstance(member, dict) for member in value):
            yield path, case_ids(value)
        return
    if not isinstance(value, dict):
        return
    if path and value and all(isinstance(member, dict) for member in value.values()):
        yield path, case_ids(value)
        return
    for key, member in value.items():
        yield from case_sets(member, f"{path}.{key}" if path else key)


def run_elsewhere() -> dict[tuple[str, str], set[str]]:
    """The sets that another test file runs from its own copy, which
    test_the_job_file_and_verify_vectors_are_the_ones_run holds equal to the
    set here: the cases that file takes."""
    import test_batch_cli
    import test_batch_jobs

    jobs = {f"{place}:{case['variant']}" for place, case in enumerate(test_batch_jobs.CASES)}
    verify = {f"{place}:{case['variant']}"
              for place, case in enumerate(set_at("tool.json", "verify.cases"))
              if case["variant"] in test_batch_cli.VERIFY_VARIANTS}
    return {("job-file.json", "cases"): jobs, ("tool.json", "verify.cases"): verify}


def named_not_run() -> dict[tuple[str, str], set[str]]:
    """Cases of a set that is run, named with the reason: the objects of
    spelling.json that only the gateway reads or writes."""
    objects = set_at("spelling.json", "objects")
    return {("spelling.json", "objects"): {
        f"{place}:{obj['object']}" for place, obj in enumerate(objects)
        if obj["object"] in STORAGE_ONLY_OBJECTS}}


def b64(value: str) -> bytes:
    return base64.b64decode(value)


EPOCHS = vectors("epochs.json")["epochs"]
EPOCH_ID = EPOCHS["epoch"]["record"]["epoch_id"]
SIGNING = {name: b64(e["result_signing"]["public_b64"]) for name, e in EPOCHS.items()}


def needs_xwing(suite: str) -> bool:
    """An X-Wing step that this Python cannot take: it is checked as the
    SDK's refusal of X-Wing by name (in CI's X-Wing job, the test fails)."""
    return suite == formats.SUITE_XWING and not xwing_here()


def test_the_xwing_job_has_ml_kem() -> None:
    # Under TRUSTEDROUTER_TEST_XWING=required no X-Wing step may fall back to
    # the refusal by name; this says so even if no case reached one.
    assert crypto.xwing_supported() or not XWING_REQUIRED


def refused_by_name(call: Callable[..., object], *args: object) -> None:
    with pytest.raises(SealedCryptoUnavailableError) as caught:
        call(*args)
    assert caught.value.reason == "xwing_unavailable"
    assert "X-Wing" in str(caught.value) and "ML-KEM-768" in str(caught.value)


# --- the inventory and the copy -----------------------------------------------


def test_every_vector_set_is_run_or_named_with_its_reason() -> None:
    present = {p.relative_to(VECTORS).as_posix() for p in VECTORS.rglob("*") if p.is_file()}
    assert present == RUN.keys() | NOT_RUN.keys()
    for name, sets in RUN.items():
        named = NOT_RUN_SETS.get(name, {}).keys()
        assert set(vectors(name)) == sets | named and not sets & named, name
    assert NOT_RUN_SETS.keys() <= RUN.keys()
    objects = {o["object"] for o in vectors("spelling.json")["objects"]}
    assert objects == SCHEMAS.keys() | STORAGE_ONLY_OBJECTS


def test_every_case_below_the_top_level_is_run_or_named_with_its_reason() -> None:
    found = {(name, path): ids for name in RUN for path, ids in case_sets(vectors(name))}
    elsewhere, named = run_elsewhere(), named_not_run()
    assert TAKEN.keys() | elsewhere.keys() | named.keys() == found.keys()
    for key, ids in found.items():
        run = TAKEN.get(key, set()) | elsewhere.get(key, set())
        assert run | named.get(key, set()) == set(ids), key
        assert not run & named.get(key, set()), key
    # The tool's pending commands are run as far as the library goes.
    assert COMMANDS_PENDING.keys() <= TAKEN.keys()


def test_the_job_file_and_verify_vectors_are_the_ones_run() -> None:
    # tests/test_batch_jobs.py runs batch-jobs.json, and tests/test_batch_cli.py
    # batch-verify.json: a sync that changes the vectors fails here until they
    # are the same again.
    fixtures = Path(__file__).parent / "fixtures"
    assert vectors("job-file.json") == json.loads((fixtures / "batch-jobs.json").read_bytes())
    assert vectors("tool.json")["verify"] == json.loads(
        (fixtures / "batch-verify.json").read_bytes())


def test_the_copy_is_the_recorded_one() -> None:
    # A vector changed by hand fails here; scripts/sync_sealed_vectors.py checks
    # the copy against a commit of the gateway repository.
    record = json.loads(RECORD.read_bytes())
    present = {
        p.relative_to(VECTORS).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in VECTORS.rglob("*")
        if p.is_file()
    }
    assert present == record["files"]
    assert len(record["commit"]) == 40


def _git(cwd: Path, *args: str) -> str:
    """git in a repository the test makes, with no hooks and no signing."""
    result = subprocess.run(  # noqa: S603 -- Test-owned git argv, no shell.
        [  # noqa: S607 -- git from PATH, as the sync script runs it.
            "git",
            "-c",
            "user.name=vectors",
            "-c",
            "user.email=vectors@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "init.defaultBranch=main",
            *args,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return result.stdout.strip()


def test_the_sync_script_copies_a_commit_and_finds_a_stale_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import runpy

    for name in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(name)
    script = runpy.run_path(str(Path(__file__).parents[1] / "scripts/sync_sealed_vectors.py"))
    source = {"a.json": b"1", "primitives/b.json": b"2"}
    assert script["differences"](source, dict(source)) == []
    assert script["differences"](source, {"a.json": b"1"}) == [
        "missing from the copy: primitives/b.json"
    ]
    assert script["differences"](source, {**source, "c.json": b"3"}) == [
        "no longer in the gateway: c.json"
    ]
    assert script["differences"](source, {**source, "a.json": b"9"}) == ["differs: a.json"]

    gateway = tmp_path / "gateway"
    vectors_dir = gateway / "testdata" / "sealed-batches"
    (vectors_dir / "primitives").mkdir(parents=True)
    for name, data in source.items():
        (vectors_dir / name).write_bytes(data)
    (gateway / "other.txt").write_bytes(b"not a vector")
    _git(gateway, "init", "-q")
    _git(gateway, "add", "-A")
    _git(gateway, "commit", "-q", "-m", "vectors")
    commit = _git(gateway, "rev-parse", "HEAD")
    # What is not committed is never copied: the vectors are read from the
    # commit, not from the working tree.
    (vectors_dir / "a.json").write_bytes(b"changed, not committed")
    (vectors_dir / "c.json").write_bytes(b"added, not committed")
    copy, record = tmp_path / "copy", tmp_path / "record.json"

    def sync(*, write: bool, ref: str = "HEAD") -> int:
        status: int = script["sync"](gateway, ref, copy=copy, record_path=record, write=write)
        return status

    assert sync(write=False) == 1  # there is no copy yet
    assert sync(write=True) == 0
    assert script["files"](copy) == source
    document = json.loads(record.read_bytes())
    assert document["commit"] == commit
    assert document["files"] == {n: hashlib.sha256(d).hexdigest() for n, d in source.items()}
    assert sync(write=False) == 0
    # A directory that the gateway's vectors get later is found, and copied too.
    (vectors_dir / "gateway").mkdir()
    (vectors_dir / "gateway" / "d.json").write_bytes(b"4")
    _git(gateway, "add", "testdata/sealed-batches/gateway")
    _git(gateway, "commit", "-q", "-m", "a directory more")
    assert sync(write=False) == 1
    assert sync(write=True) == 0
    assert script["files"](copy) == {**source, "gateway/d.json": b"4"}
    assert json.loads(record.read_bytes())["files"].keys() == {*source, "gateway/d.json"}
    assert sync(write=False) == 0
    (copy / "a.json").write_bytes(b"9")
    assert sync(write=False) == 1
    with pytest.raises(SystemExit):
        sync(write=False, ref="no-such-ref")


# --- epochs: DeriveKeyPair, key ids, the result-signing key -------------------


@pytest.mark.parametrize("name", taken_by_name("epochs.json", "epochs"))
def test_epochs(name: str) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    epoch = EPOCHS[name]
    record = epoch["record"]
    canonical = formats.canonical(
        "trustedrouter-sealed-v1/epoch",
        formats.field_u64(record["version"]),
        bytes.fromhex(record["epoch_id"]),
        formats.field_u64(record["created_at"]),
        formats.field_u64(record["seal_not_after"]),
        formats.field_u64(record["open_not_after"]),
        formats.field_text(record["rule"]),
        formats.field_text(record["genesis_digest"]),
        formats.field_u64(record["genesis_list_issued_at"]),
    )
    assert canonical.hex() == epoch["record_canonical_hex"]
    salt = hashlib.sha256(canonical).digest()
    assert salt.hex() == epoch["salt_hex"]
    prk = crypto._hmac_sha256(salt, bytes.fromhex(epoch["seed_hex"]))
    for suite, key in epoch["suites"].items():
        ikm = crypto._hkdf_expand(
            prk, f"trustedrouter-sealed-v1/epoch/hpke-{suite[: suite.index('-')]}".encode(), 32
        )
        assert ikm.hex() == key["derive_ikm_hex"]
        if needs_xwing(suite):
            refused_by_name(crypto.derive_key_pair, suite, ikm)
            continue
        private, public = crypto.derive_key_pair(suite, ikm)
        assert private.hex() == key["private_hex"]
        assert public == b64(key["public_b64"])
        assert crypto.public_key_from_private(suite, private) == public
        assert formats.key_id(suite, public) == key["id"]
    sign_seed = crypto._hkdf_expand(prk, b"trustedrouter-sealed-v1/epoch/result-sign", 32)
    assert sign_seed.hex() == epoch["result_signing"]["seed_hex"]
    public = Ed25519PrivateKey.from_private_bytes(sign_seed).public_key().public_bytes_raw()
    assert public == SIGNING[name]


# --- the header and the batch id ----------------------------------------------


def _header(inputs: dict[str, Any]) -> bytes:
    pool = inputs["pool_as_sent"]
    return formats.Header(
        suite=inputs["suite"],
        key_id=inputs["key_id"],
        endpoint=inputs["endpoint"],
        model=inputs["model"],
        count=inputs["count"],
        owner=inputs["owner"],
        seal_id=bytes.fromhex(inputs["seal_id"]),
        result_suite=inputs["result_suite"],
        result_public_key=b64(inputs["result_public_b64"]),
        pool=None if pool is None else formats.PoolTerms.from_create(pool),
    ).encode()


@pytest.mark.parametrize("case", taken("header-and-id.json", "cases"), ids=lambda c: c["name"])
def test_header_and_id(case: dict[str, Any]) -> None:
    inputs = case["inputs"]
    assert formats.owner_hash(inputs["api_key_preimage"]) == inputs["owner"]
    header = _header(inputs)
    assert header.hex() == case["header_hex"]
    assert base64.b64encode(header).decode() == case["header_b64"]
    assert formats.header_hash(header).hex() == case["header_hash_hex"]
    enc = b64(case["enc_b64"])
    digest = hashlib.sha256(formats.canonical(formats.LABEL_BATCH_ID, header, enc)).hexdigest()
    assert digest == case["batch_id_input_sha256_hex"]
    assert formats.compute_batch_id(header, enc) == case["batch_id"]
    assert case["batch_id"].startswith("batch_pool_" if case["kind"] == "pool" else "batch_")
    parsed = formats.parse_header(header)
    assert parsed.encode() == header
    terms = case["pool_terms"]
    if terms is None:
        assert parsed.pool is None and case["pool_block_hex"] == ""
    else:
        assert parsed.pool == formats.PoolTerms(**terms)
        assert parsed.pool.encode().hex() == case["pool_block_hex"]


@pytest.mark.parametrize(
    "entry", taken("header-and-id.json", "refused_inputs"), ids=lambda e: e["variant"]
)
def test_header_inputs_that_are_refused(entry: dict[str, Any]) -> None:
    assert entry["expect"] == "refused"
    with pytest.raises(SealedFormatError):
        _header(entry["inputs"])


def test_header_bytes_in_another_form_are_refused() -> None:
    header = bytes.fromhex(vectors("header-and-id.json")["cases"][0]["header_hex"])
    for changed in (
        header + b"\x00",
        header[:-1],
        b"x" + header[1:],
        header.replace(b"\x00\x00\x00\x00\x00\x00\x00\x01", b"\x00" * 7 + b"\x02", 1),
    ):
        with pytest.raises(SealedFormatError) as caught:
            formats.parse_header(changed)
        assert caught.value.reason == "invalid_header"
    with pytest.raises(SealedFormatError) as caught:
        formats.compute_batch_id(header, b"\x00" * 31)
    assert caught.value.reason == "invalid_value"


# --- sealing: the create, byte for byte ---------------------------------------

SEALING = vectors("sealing.json")
RESULT_SEEDS = {c["name"]: c["result_key"] for c in vectors("answers.json")["cases"]}


def _kem_output(case: dict[str, Any]) -> crypto.KemOutput:
    """The case's encapsulation: made from ikm_e for X25519; for X-Wing,
    checked by decapsulation where ML-KEM-768 is here, and its X25519 half
    from the ephemeral key in any case."""
    recipient, randomness = case["recipient"], case["sender_randomness"]
    enc = b64(case["enc_b64"])
    shared = bytes.fromhex(case["key_schedule"]["shared_secret_hex"])
    if recipient["suite"] == formats.SUITE_X25519:
        kem = crypto._encapsulate_x25519_with(
            b64(recipient["public_b64"]), bytes.fromhex(randomness["ikm_e_hex"])
        )
        assert kem.enc == enc and kem.shared_secret == shared
        assert enc == b64(randomness["ephemeral_public_b64"])
        assert crypto.derive_key_pair(formats.SUITE_X25519, bytes.fromhex(randomness["ikm_e_hex"]))[
            0
        ] == bytes.fromhex(randomness["ephemeral_private_hex"])
        return kem
    ikm_e = bytes.fromhex(randomness["ikm_e_hex"])
    assert ikm_e == bytes.fromhex(
        randomness["mlkem_m_hex"] + randomness["ephemeral_x25519_private_hex"]
    )
    assert enc[1088:] == crypto._x25519_public(ikm_e[32:])
    private = bytes.fromhex(recipient["private_hex"])
    if xwing_here():
        assert crypto.decapsulate(formats.SUITE_XWING, private, enc) == shared
    else:
        refused_by_name(lambda: crypto.decapsulate(formats.SUITE_XWING, private, enc))
    return crypto.KemOutput(shared, enc)


@pytest.mark.parametrize("case", taken("sealing.json", "cases"), ids=lambda c: c["name"])
def test_sealing(case: dict[str, Any]) -> None:
    suite = case["recipient"]["suite"]
    info = bytes.fromhex(case["info_hex"])
    kem = _kem_output(case)
    s = formats.suite_info(suite)
    schedule = crypto.key_schedule(s.kem_id, s.kdf_id, s.aead_id, kem.shared_secret, info)
    expected = case["key_schedule"]
    assert (schedule.key.hex(), schedule.base_nonce.hex(), schedule.exporter_secret.hex()) == (
        expected["key_hex"],
        expected["base_nonce_hex"],
        expected["exporter_secret_hex"],
    )
    context = crypto._sender_from_kem_output(suite, kem, info)
    for request in case["requests"]:
        index = request["index"]
        assert formats.item_aad(index).hex() == request["aad_hex"]
        nonce = bytes(
            a ^ b for a, b in zip(schedule.base_nonce, index.to_bytes(12, "big"), strict=True)
        )
        assert nonce.hex() == request["nonce_hex"]
        ciphertext = context.seal(formats.item_aad(index), request["plaintext"].encode())
        assert base64.b64encode(ciphertext).decode() == request["ciphertext_b64"]
    assert formats.compute_batch_id(info, kem.enc) == case["batch_id"]
    assert formats.header_hash(info).hex() == case["header_hash_hex"]

    # The create body through the SDK's own sealing, with the case's randomness fixed.
    header = formats.parse_header(info)
    result = RESULT_SEEDS[case["name"]]
    if needs_xwing(result["suite"]):
        refused_by_name(
            lambda: crypto.derive_key_pair(result["suite"], bytes.fromhex(result["seed_hex"]))
        )
        return
    body = json.loads(case["create_body_json"])
    sealing = CheckedSealingKey(
        epoch=_epoch(),
        suite=suite,
        key_id=header.key_id,
        public_key=b64(case["recipient"]["public_b64"]),
    )
    out = io.BytesIO()
    sealed, record = engine._seal_create_with(
        engine._SealingRandomness(
            header.seal_id, bytes.fromhex(result["seed_hex"]), lambda _suite, _public: kem
        ),
        endpoint=header.endpoint,
        model=header.model,
        plaintexts=[r["plaintext"].encode() for r in case["requests"]],
        sealing=sealing,
        owner=case["owner"],
        result=engine.ResultKeyPlan(result["suite"]),
        pool=body.get("pool"),
        write=out.write,
    )
    created_body = out.getvalue()
    assert created_body.decode() == case["create_body_json"]
    assert sealed.header == info and sealed.enc == kem.enc and sealed.batch_id == case["batch_id"]
    assert record.public_key == b64(result["public_b64"]) and record.private_seed is not None
    assert (
        formats.encode_seal_block(
            formats.parse_seal_block(case["seal_block_json"].encode())
        ).decode()
        == case["seal_block_json"]
    )
    created = formats.parse_sealed_create(created_body)
    assert created.seal.enc == kem.enc and created.requests == tuple(
        b64(r["ciphertext_b64"]) for r in case["requests"]
    )


def _epoch() -> SealingEpoch:
    record = EPOCHS["epoch"]["record"]
    keys = tuple(
        EpochKey(k["id"], suite, b64(k["public_b64"]))
        for suite, k in EPOCHS["epoch"]["suites"].items()
    )
    return SealingEpoch(
        record["epoch_id"],
        record["created_at"],
        record["seal_not_after"],
        record["open_not_after"],
        record["rule"],
        record["genesis_digest"],
        record["genesis_list_issued_at"],
        keys,
        SIGNING["epoch"],
        True,
    )


def _open_create(body: bytes, owner: str, private: bytes) -> int | None:
    """The gateway's opening of a sealed create (a stand-in): the index of the
    first request that does not open, or None when all open."""
    created = formats.parse_sealed_create(body)
    seal = created.seal
    header = formats.Header(
        seal.suite,
        seal.key_id,
        created.endpoint,
        created.model,
        seal.count,
        owner,
        seal.seal_id,
        seal.result_suite,
        seal.result_public_key,
        created.pool,
    ).encode()
    try:
        context = crypto.recipient(seal.suite, private, seal.enc, header)
    except SealedFormatError:
        return 0
    for index, ciphertext in enumerate(created.requests):
        try:
            context.open(formats.item_aad(index), ciphertext)
        except SealedFormatError:
            return index
    return None


@pytest.mark.parametrize("case", taken("sealing.json", "cases"), ids=lambda c: c["name"])
def test_bodies_that_must_not_open(case: dict[str, Any]) -> None:
    suite = case["recipient"]["suite"]
    private = bytes.fromhex(case["recipient"]["private_hex"])
    if needs_xwing(suite):
        refused_by_name(
            lambda: _open_create(case["create_body_json"].encode(), case["owner"], private)
        )
        return
    assert _open_create(case["create_body_json"].encode(), case["owner"], private) is None
    variants = case["bodies_that_must_not_open"]
    assert {v["variant"] for v in variants} == {
        "another_owner",
        "another_endpoint",
        "another_model",
        "another_count",
        "another_result_key",
        "another_pool",
        "another_enc",
        "request_left_out_count_lowered",
        "request_left_out_count_kept_by_a_repeat",
        "requests_moved",
        "request_repeated",
        "request_changed_byte",
    }
    for variant in variants:
        assert variant["expect"]["opens"] is False
        assert (
            _open_create(variant["body_json"].encode(), variant["owner"], private)
            == variant["expect"]["first_failing_index"]
        ), variant["variant"]


@pytest.mark.parametrize("entry", taken("sealing.json", "bodies_that_are_refused"),
                         ids=lambda e: e["variant"])
def test_bodies_that_are_refused(entry: dict[str, Any]) -> None:
    body = entry["body_json"].encode()
    reason = entry["expect"]["refused"]
    if reason == "result_key_unusable":
        seal = formats.parse_sealed_create(body).seal
        if needs_xwing(seal.result_suite):
            refused_by_name(
                lambda: crypto.check_public_key(seal.result_suite, seal.result_public_key)
            )
            return
        with pytest.raises(SealedFormatError) as caught:
            crypto.check_public_key(seal.result_suite, seal.result_public_key)
        assert caught.value.reason == "public_key_unusable"
        return
    with pytest.raises(SealedFormatError) as caught:
        formats.parse_sealed_create(body)
    assert caught.value.reason == reason


# --- receipts, refusals, validation details -----------------------------------

DETAILS = vectors("receipt-refusal-detail.json")
ANSWERS = vectors("answers.json")
ANSWER_CASES = {c["name"]: c for c in ANSWERS["cases"]}


def _view(batch: dict[str, Any], key: str = "epoch") -> checks.BatchView:
    return checks.batch_view(
        header=b64(batch["header_b64"]),
        enc=b64(batch["enc_b64"]),
        epoch=EPOCH_ID,
        signing_key=SIGNING[key],
    )


def _outcome(call: Callable[..., object], *args: object) -> dict[str, Any]:
    try:
        call(*args)
    except SealedFormatError as exc:
        return {"accepted": False, "reason": exc.reason}
    return {"accepted": True}


def _refusal_in(raw: bytes, view: checks.BatchView) -> str:
    return checks.check_refusal(formats.refusal_from_answer(raw), view)


def _result_key(name: str) -> tuple[bytes, bool]:
    key = ANSWER_CASES[name]["result_key"]
    return bytes.fromhex(key["private_hex"]), not needs_xwing(key["suite"])


@pytest.mark.parametrize("case", taken("receipt-refusal-detail.json", "cases"),
                         ids=lambda c: c["name"])
def test_receipts(case: dict[str, Any]) -> None:
    this, other = _view(case["this_batch"]), _view(case["another_batch"])
    assert (this.batch_id, other.batch_id) == (
        case["this_batch"]["batch_id"],
        case["another_batch"]["batch_id"],
    )
    assert this.header_hash.hex() == case["this_batch"]["header_hash_hex"]
    receipt = b64(case["receipt"]["receipt_b64"])
    assert (
        formats.receipt_message(this.batch_id, this.header_hash).hex()
        == case["receipt"]["message_hex"]
    )
    checks.check_receipt(receipt, this)
    for entry in case["receipts_that_must_not_verify"]:
        header_of = this if entry["header_hash_hex"] == this.header_hash.hex() else other
        view = checks.BatchView(
            entry["batch_id"],
            header_of.header,
            header_of.enc,
            EPOCH_ID,
            SIGNING[entry["signing_key"]],
            header_of.parsed,
            bytes.fromhex(entry["header_hash_hex"]),
        )
        assert _outcome(checks.check_receipt, b64(entry["receipt_b64"]), view) == {
            "accepted": False,
            "reason": "receipt_signature",
        }, entry["variant"]
    assert checks.check_api_seal(case["api_seal_json"].encode(), this) == receipt
    stored = case["stored_receipt"]
    assert stored["name"] == f"accepted/{this.batch_id}.json"
    for raw in (stored["handed_on_json"], stored["handed_on_out_of_order_json"]):
        assert checks.check_create_reply(raw.encode(), this) == receipt
    assert (
        formats.handed_on_seal(stored["handed_on_json"].encode(), this.batch_id)
        == case["api_seal_json"].encode()
    )
    for entry in case["handed_on_that_must_not_be_accepted"]:
        got = _outcome(checks.check_create_reply, entry["handed_on_json"].encode(), this)
        assert got == entry["expect"], entry["variant"]


@pytest.mark.parametrize("case", taken("receipt-refusal-detail.json", "cases"),
                         ids=lambda c: c["name"])
def test_refusals(case: dict[str, Any]) -> None:
    this = _view(case["this_batch"])
    for refusal in case["refusals"]:
        raw = refusal["json"].encode()
        assert (
            formats.refusal_message(this.batch_id, this.header_hash, refusal["reason"]).hex()
            == refusal["message_hex"]
        )
        assert checks.check_refusal(raw, this) == refusal["reason"]
        assert formats.refusal_from_answer(refusal["answer_409_json"].encode()) == raw
        assert formats.refusal_from_answer(refusal["answer_409_out_of_order_json"].encode()) == raw
        assert b64(refusal["job_file_refusal_b64"]) == raw
    for entry in case["refusal_signatures_that_must_not_verify"]:
        message = formats.refusal_message(
            entry["batch_id"], bytes.fromhex(entry["header_hash_hex"]), entry["reason"]
        )
        assert not crypto.ed25519_verify(
            SIGNING[entry["signing_key"]], b64(entry["sig_b64"]), message
        )
    for entry in case["refusals_that_must_not_be_accepted"]:
        view = _view(case["this_batch"], entry["signing_key"])
        assert _outcome(checks.check_refusal, entry["json"].encode(), view) == entry["expect"]
    for entry in case["answers_with_a_member_given_twice"]:
        raw = entry["json"].encode()
        if entry["answer"] == "409":
            got = _outcome(_refusal_in, raw, this)
        else:
            got = _outcome(checks.check_create_reply, raw, this)
        assert got == entry["expect"], entry["variant"]


@pytest.mark.parametrize("case", taken("receipt-refusal-detail.json", "cases"),
                         ids=lambda c: c["name"])
def test_validation_details(case: dict[str, Any]) -> None:
    this, other = _view(case["this_batch"]), _view(case["another_batch"])
    detail = case["validation_detail"]
    raw = detail["detail_json"].encode()
    obj = json.loads(raw)
    assert formats.create_error_info(this.batch_id, this.header_hash).hex() == detail["info_hex"]
    assert (
        formats.create_error_message(
            this.batch_id, this.header_hash, b64(obj["enc"]), b64(obj["ciphertext"])
        ).hex()
        == detail["signature_message_hex"]
    )
    assert formats.detail_from_answer(detail["answer_400_json"].encode()) == raw
    assert formats.detail_from_answer(detail["answer_400_out_of_order_json"].encode()) == raw
    with pytest.raises(SealedFormatError):
        formats.detail_from_answer(
            detail["answer_400_json"]
            .encode()
            .replace(b"sealed_request_rejected", b"sealed_request_invalid")
        )
    private, can_open = _result_key(case["name"])
    _check_hpke_doc(
        ANSWER_CASES[case["name"]]["result_key"]["suite"],
        detail["hpke"],
        bytes.fromhex(detail["info_hex"]),
        b64(obj["ciphertext"]),
        detail["plaintext"].encode(),
    )
    if can_open:
        opened = checks.open_validation_detail(raw, this, private)
        assert (opened.index, opened.rule, opened.message) == (
            detail["index"],
            detail["rule"],
            detail["message"],
        )
    for entry in detail["details_that_must_not_be_shown"]:
        view = this if entry["checked_by"] == "this_batch" else other
        expected = {"accepted": False, "reason": entry["expect"]["reason"]}
        # Only what comes after the KEM step needs X-Wing: the opening and the
        # plaintext. The enc's length and the signature are checked without it.
        if not can_open and expected["reason"] in ("detail_open", "detail_plaintext"):
            refused_by_name(
                checks.open_validation_detail, entry["detail_json"].encode(), view, private
            )
            continue
        got = _outcome(checks.open_validation_detail, entry["detail_json"].encode(), view, private)
        assert got == expected, entry["variant"]


@pytest.mark.parametrize("entry", taken("receipt-refusal-detail.json", "detail_plaintexts"),
                         ids=lambda e: e["variant"])
def test_detail_plaintexts(entry: dict[str, Any]) -> None:
    try:
        opened = formats.parse_detail_plaintext(b64(entry["plaintext_b64"]), count=entry["count"])
    except SealedFormatError:
        assert entry["expect"] == {"shown": False}
        return
    assert entry["expect"] == {
        "shown": True,
        "index": opened.index,
        "rule": opened.rule,
        "message": opened.message,
    }


# Each answer's size limit, by kind (step 3).
ANSWER_LIMITS = {
    "409": formats.MAX_REFUSAL_ANSWER_BYTES,
    "handed_on": formats.MAX_HANDED_ON_BYTES,
    "400": formats.MAX_REJECTED_ANSWER_BYTES,
}


@pytest.mark.parametrize(
    "entry", taken("receipt-refusal-detail.json", "answers_as_received"),
    ids=lambda e: f"{e['case']}-{e['variant']}"
)
def test_answers_as_received(entry: dict[str, Any]) -> None:
    case = {c["name"]: c for c in DETAILS["cases"]}[entry["case"]]
    this = _view(case["this_batch"])
    raw = b64(entry["body_b64"])
    if entry["answer"] == "409":
        got = _outcome(_refusal_in, raw, this)
    elif entry["answer"] == "handed_on":
        got = _outcome(checks.check_create_reply, raw, this)
    else:
        private, can_open = _result_key(entry["case"])

        def opened() -> object:
            return checks.open_validation_detail(formats.detail_from_answer(raw), this, private)

        if not can_open and entry["expect"]["accepted"]:
            refused_by_name(opened)
            return
        got = _outcome(opened)
    assert got == entry["expect"]
    if entry["variant"].endswith("size_limit"):
        # Each body at its own limit is read; one byte over, it is refused unread.
        over = "_one_byte_over_" in entry["variant"]
        assert len(raw) == ANSWER_LIMITS[entry["answer"]] + over
        assert got == ({"accepted": False, "reason": "too_large"} if over else {"accepted": True})
    assert formats.MAX_REJECTED_ANSWER_BYTES == 16 * 1024 + 54


def test_every_answer_kind_has_a_case_at_its_size_limit_and_one_byte_over() -> None:
    at = {
        (e["answer"], "_one_byte_over_" in e["variant"])
        for e in DETAILS["answers_as_received"]
        if e["variant"].endswith("size_limit")
    }
    assert at == {(answer, over) for answer in ANSWER_LIMITS for over in (False, True)}
    assert ANSWER_LIMITS == {"409": 4096, "handed_on": 4096, "400": 16438}


# --- a create's reply and another 400's body, as received ---------------------

JOB_FILES = {c["variant"]: c for c in vectors("job-file.json")["cases"]}


def vector_job(tmp_path: Path) -> tuple[Path, jobfile.JobFile]:
    """The first case's job as its create left it (job-file.json's
    x25519_sealed), in a job file of its own."""
    raw = JOB_FILES["x25519_sealed"]["job_file_json"].encode()
    path = tmp_path / "orders.sealed.json"
    path.write_bytes(raw)
    return path, jobfile.decode_job_file(raw)


def client_answering(answer: Callable[[httpx.Request], httpx.Response]) -> TrustedRouter:
    return TrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                         client=httpx.Client(transport=httpx.MockTransport(answer)))


@pytest.mark.parametrize(
    "entry", taken("receipt-refusal-detail.json", "replies_as_received"),
    ids=lambda e: f"{e['case']}-{e['variant']}"
)
def test_replies_as_received(entry: dict[str, Any], tmp_path: Path) -> None:
    case = {c["name"]: c for c in DETAILS["cases"]}[entry["case"]]
    this = _view(case["this_batch"])
    raw, status, expect = b64(entry["body_b64"]), entry["status"], entry["expect"]
    # The reply on its own, and where step 4's table puts it.
    outcome = engine.classify_create(engine.HttpAnswer(status, httpx.Headers(), raw), this)
    if entry["answer"] == "create_reply":
        assert _outcome(checks.check_create_reply, raw, this) == expect
        assert outcome.kind == ("accepted" if expect["accepted"] else "uncertain")
    else:
        # Another 400: its code is reported, and nothing is done on it.
        assert outcome.kind == "stopped"
        assert outcome.reason == (expect["code"] if expect["accepted"] else expect["reason"])
    # Sent through the client's driver: an accepted reply is kept in the job
    # file, and any other leaves the job file as it was.
    path, job = vector_job(tmp_path)
    assert (job.batch_id, job.state) == (this.batch_id, "sealed")
    sent: list[tuple[str, str]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path))
        return httpx.Response(status, content=raw, headers={"content-type": "application/json"})

    client = client_answering(answer)
    flow = engine.send(batches._context(client), path, job, b"{}", 0.0, external=None,
                       fresh=False)
    if outcome.kind == "accepted":
        kept = batches._SyncDriver(client).run(flow)
        stored = jobfile.read_job_file(path)
        assert kept.state == stored.state == "accepted"
        assert stored.receipt == checks.check_create_reply(raw, this)
    else:
        with pytest.raises(SealedCreateError) as caught:
            batches._SyncDriver(client).run(flow)
        assert caught.value.reason == outcome.reason and caught.value.status_code == status
        assert jobfile.read_job_file(path) == job
    assert sent == [("POST", "/api/beta/batches")]


def _check_hpke_doc(
    suite: str, doc: dict[str, Any], info: bytes, ciphertext: bytes, plaintext: bytes
) -> None:
    """A single-shot message's key schedule, checked value by value, and its
    ciphertext sealed again from it."""
    s = formats.suite_info(suite)
    shared = bytes.fromhex(doc["shared_secret_hex"])
    schedule = crypto.key_schedule(s.kem_id, s.kdf_id, s.aead_id, shared, info)
    assert (schedule.key.hex(), schedule.base_nonce.hex(), schedule.exporter_secret.hex()) == (
        doc["key_hex"],
        doc["base_nonce_hex"],
        doc["exporter_secret_hex"],
    )
    kem = crypto.KemOutput(shared, b64(doc["enc_b64"]))
    assert crypto._sender_from_kem_output(suite, kem, info).seal(b"", plaintext) == ciphertext


# --- answers: checks 1 to 4 ---------------------------------------------------


@pytest.mark.parametrize("case", taken("answers.json", "cases"), ids=lambda c: c["name"])
def test_answers(case: dict[str, Any]) -> None:
    view = checks.batch_view(
        header=b64(case["header_b64"]),
        enc=b64(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=SIGNING[case["signing_key"]],
    )
    assert view.batch_id == case["batch_id"] and view.parsed.count == case["count"]
    key = case["result_key"]
    private = bytes.fromhex(key["private_hex"])
    can_open = not needs_xwing(key["suite"])
    if can_open:
        assert crypto.derive_key_pair(key["suite"], bytes.fromhex(key["seed_hex"])) == (
            private,
            b64(key["public_b64"]),
        )
    summaries = {
        "summary": case["summary"]["json"].encode(),
        **{name: raw.encode() for name, raw in case["extra_summaries"].items()},
    }
    answers = {f"answer-{a['index']}": a["returned_json"].encode() for a in case["answers"]}
    answers.update({name: raw.encode() for name, raw in case["extra_answers"].items()})
    summary = summaries["summary"]
    assert formats.summary_unsigned_bytes(summary) == case["summary"]["unsigned_json"].encode()
    assert (
        formats.summary_message(view.batch_id, summary).hex()
        == case["summary"]["signature_message_hex"]
    )
    for answer in case["answers"]:
        returned = json.loads(answer["returned_json"])
        stored = json.loads(answer["stored_json"])
        assert {k: v for k, v in stored.items() if k not in ("v", "state")} == returned
        info = formats.answer_info(
            view.batch_id, view.header_hash, answer["index"], case["count"], answer["run"]
        )
        assert info.hex() == answer["info_hex"]
        assert (
            formats.answer_message(
                view.batch_id,
                view.header_hash,
                answer["index"],
                case["count"],
                answer["run"],
                b64(returned["enc"]),
                b64(returned["ciphertext"]),
            ).hex()
            == answer["signature_message_hex"]
        )
        _check_hpke_doc(
            key["suite"],
            answer["hpke"],
            info,
            b64(returned["ciphertext"]),
            answer["plaintext"].encode(),
        )
        if key["suite"] == formats.SUITE_X25519:
            kem = crypto._encapsulate_x25519_with(
                b64(key["public_b64"]), bytes.fromhex(answer["sender_randomness"]["ikm_e_hex"])
            )
            assert kem.enc == b64(returned["enc"])
    for name, doc in case["extra_answers_hpke"].items():
        extra = json.loads(case["extra_answers"][name])
        assert doc["enc_b64"] == extra["enc"]
    for entry in case["client_checks"]:
        raw_summary = summaries[entry["summary"]]
        raw_answers = [answers[name] for name in entry["answers"]]
        expect = entry["expect"]
        if not can_open and expect.get("check") in (None, 4):
            answer_set = checks.check_answers(raw_summary, raw_answers, view)[1]
            refused_by_name(checks.open_answer, answer_set[0], view, private)
            continue
        try:
            opened = checks.check_finished(raw_summary, raw_answers, view, private)
        except SealedCheckError as exc:
            got = {"accepted": False, "check": exc.check, "reason": exc.reason}
            if exc.index is not None:
                got["index"] = exc.index
            assert got == expect, entry["variant"]
            continue
        assert expect == {"accepted": True}, entry["variant"]
        assert [o.index for o, _ in opened] == list(range(case["count"]))
        assert [p for _, p in opened] == [a["plaintext"].encode() for a in case["answers"]]


def test_a_summary_signed_for_another_header_is_refused() -> None:
    # A second case beside the vectors' summary_of_another_header: a summary of
    # this batch id that names a header hash of zeros, signed here with the test
    # epoch's key. Check 1 refuses it by name.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    case = ANSWER_CASES["managed-x25519"]
    view = checks.batch_view(
        header=b64(case["header_b64"]),
        enc=b64(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=SIGNING["epoch"],
    )
    value: dict[str, object] = json.loads(case["summary"]["json"])
    value["header_hash"] = "00" * 32
    value["sig"] = base64.b64encode(bytes(64)).decode()
    unsigned = formats.summary_unsigned_bytes(
        formats.write_one_spelling(value, formats.FINAL_SUMMARY)
    )
    seed = bytes.fromhex(EPOCHS["epoch"]["result_signing"]["seed_hex"])
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(
        formats.canonical(formats.LABEL_FINAL, view.batch_id.encode(), formats.sha256(unsigned))
    )
    value["sig"] = base64.b64encode(signature).decode()
    summary = formats.write_one_spelling(value, formats.FINAL_SUMMARY)
    with pytest.raises(SealedCheckError) as caught:
        checks.check_summary(summary, view)
    assert (caught.value.check, caught.value.reason) == (1, "summary_header_hash")


@pytest.mark.parametrize("case", taken("answers.json", "cases"), ids=lambda c: c["name"])
def test_reads_of_a_finished_job(case: dict[str, Any]) -> None:
    view = checks.batch_view(
        header=b64(case["header_b64"]),
        enc=b64(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=SIGNING[case["signing_key"]],
    )
    parts = formats.read_response_parts(case["read_response_json"].encode())
    assert parts.summary == case["summary"]["json"].encode()
    assert list(parts.answers) == [a["returned_json"].encode() for a in case["answers"]]
    moved = case["read_response_out_of_order_json"].encode()
    assert list(json.loads(moved)) != list(json.loads(case["read_response_json"]))
    assert formats.read_response_parts(moved) == parts
    for entry in case["reads_with_a_member_given_twice"]:
        twice = formats.read_response_parts(entry["json"].encode())
        try:
            checks.check_answers(twice.summary, twice.answers, view)
        except SealedCheckError as exc:
            assert {"accepted": False, "check": exc.check, "reason": exc.reason} == entry["expect"]
        else:
            assert entry["expect"] == {"accepted": True}


@pytest.mark.parametrize(
    "entry", taken("answers.json", "reads_as_received"),
    ids=lambda e: f"{e['case']}-{e['variant']}"
)
def test_reads_as_received(entry: dict[str, Any]) -> None:
    case = ANSWER_CASES[entry["case"]]
    view = checks.batch_view(
        header=b64(case["header_b64"]),
        enc=b64(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=SIGNING[case["signing_key"]],
    )
    try:
        parts = formats.read_response_parts(b64(entry["body_b64"]))
        checks.check_answers(parts.summary, parts.answers, view)
    except SealedCheckError as exc:
        got: dict[str, Any] = {"accepted": False, "check": exc.check, "reason": exc.reason}
    except SealedFormatError as exc:
        got = {"accepted": False, "reason": exc.reason}
    else:
        got = {"accepted": True}
        assert parts == formats.read_response_parts(case["read_response_json"].encode())
    assert got == entry["expect"]


# The one partial read's expectations: what opens, and what is reported.
PARTIAL_OPENED = taken("answers.json", "partial_read.expect.opened")
PARTIAL_REPORTED = taken("answers.json", "partial_read.expect.reported")


def test_a_partial_read_opens_what_verifies_and_reports_the_rest(tmp_path: Path) -> None:
    entry = ANSWERS["partial_read"]
    assert (PARTIAL_OPENED, PARTIAL_REPORTED) == (entry["expect"]["opened"],
                                                  entry["expect"]["reported"])
    case = ANSWER_CASES[entry["case"]]
    view = checks.batch_view(
        header=b64(case["header_b64"]),
        enc=b64(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=SIGNING[case["signing_key"]],
    )
    expect = entry["expect"]
    # Each answer on its own: what is reported, at its position, by its
    # index, check and reason.
    results = json.loads(entry["read_json"])["results"]
    for reported in expect["reported"]:
        raw = formats.rebuild(results[reported["position"]], formats.RETURNED_ANSWER)
        with pytest.raises(SealedCheckError) as caught:
            checks.check_partial_answer(raw, view, position=reported["position"])
        assert (caught.value.check, caught.value.reason) == (reported["check"],
                                                             reported["reason"])
        assert json.loads(raw)["index"] == reported["index"]
    # Through the client: the job file of that job, as its create left it.
    path, job = vector_job(tmp_path)
    assert (job.batch_id, job.state) == (view.batch_id, "sealed")
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}?{request.url.query.decode()}")
        return httpx.Response(entry["status"], content=entry["read_json"].encode(),
                              headers={"content-type": "application/json"})

    with pytest.warns(UserWarning) as warned:
        opened = list(client_answering(answer).batches.open(path).partial_results())
    assert [(r.index, r.run, r.plaintext.decode(), r.partial) for r in opened] == [
        (o["index"], o["run"], o["plaintext"], True) for o in expect["opened"]]
    # The answer that does not verify is reported, never dropped in silence.
    reported = ", ".join(f"{r['position']}:{r['reason']}" for r in expect["reported"])
    assert [str(w.message) for w in warned] == [
        f"partial_results rejected 1 answer (position:reason): {reported}"]
    # One answer that verifies is evidence that the batch was accepted: the
    # job file keeps it.
    assert expect["evidence_of_acceptance"] is True
    assert jobfile.read_job_file(path).state == "accepted"
    assert sent == [f"GET /api/beta/batches/{view.batch_id}?partial=1"]


@pytest.mark.parametrize("entry", taken("answers.json", "run_names"), ids=lambda e: e["variant"])
def test_run_names(entry: dict[str, Any]) -> None:
    try:
        formats.check_run(entry["run"], allow_empty=False)
    except SealedFormatError:
        assert entry["expect"] == {"accepted": False}
    else:
        assert entry["expect"] == {"accepted": True}


# --- Appendix B's one spelling ------------------------------------------------


@pytest.mark.parametrize(
    "obj",
    taken("spelling.json", "objects", only=lambda o: o["object"] in SCHEMAS),
    ids=lambda o: o["object"],
)
def test_spelling(obj: dict[str, Any]) -> None:
    schema = SCHEMAS[obj["object"]]
    assert schema.limit == obj["limit"]
    valid = obj["valid_json"].encode()
    checked = formats.read_one_spelling(valid, schema)
    assert formats.write_one_spelling(checked, schema) == valid
    assert formats.rebuild(json.loads(valid), schema) == valid
    for variant in obj["invalid"]:
        assert variant["expect"] == "refused"
        with pytest.raises(SealedFormatError):
            formats.read_one_spelling(b64(variant["json_b64"]), schema)
    with pytest.raises(SealedFormatError) as caught:
        formats.read_one_spelling(b" " * (schema.limit + 1), schema)
    assert caught.value.reason == "too_large"


# --- the published primitive vectors ------------------------------------------


class _Shake128Stream:
    """A SHAKE128 stream of empty input, read in order (the accumulated form)."""

    def __init__(self, size: int) -> None:
        self._data = hashlib.shake_128(b"").digest(size)
        self._position = 0

    def read(self, count: int) -> bytes:
        out = self._data[self._position : self._position + count]
        self._position += count
        assert len(out) == count
        return out


RFC9180_VECTORS = taken("primitives/hpke-rfc9180.json", "vectors")


def test_rfc9180_x25519_hkdf_sha256_aes_256_gcm() -> None:
    (vector,) = RFC9180_VECTORS
    assert (vector["mode"], vector["kem_id"], vector["kdf_id"], vector["aead_id"]) == (0, 32, 1, 2)
    suite = formats.SUITE_X25519
    private, public = crypto.derive_key_pair(suite, bytes.fromhex(vector["ikmR"]))
    assert (private.hex(), public.hex()) == (vector["skRm"], vector["pkRm"])
    kem = crypto._encapsulate_x25519_with(public, bytes.fromhex(vector["ikmE"]))
    assert kem.enc.hex() == vector["enc"]
    assert crypto.decapsulate(suite, private, kem.enc) == kem.shared_secret
    info = bytes.fromhex(vector["info"])
    sender = crypto._sender_from_kem_output(suite, kem, info)
    recipient = crypto.recipient(suite, private, kem.enc, info)
    source, sink = _Shake128Stream(1 << 20), hashlib.shake_128()
    for _ in range(1000):
        aad = source.read(source.read(1)[0])
        plaintext = source.read(source.read(1)[0])
        ciphertext = sender.seal(aad, plaintext)
        assert recipient.open(aad, ciphertext) == plaintext
        sink.update(ciphertext)
    assert sink.digest(16).hex() == vector["encryptions_accumulated"]
    source, sink = _Shake128Stream(1 << 20), hashlib.shake_128()
    for length in range(1000):
        sink.update(sender.export(source.read(source.read(1)[0]), length))
    assert sink.digest(16).hex() == vector["exports_accumulated"]


@pytest.mark.parametrize(
    "vector", taken("primitives/hpke-pq.json", "vectors"), ids=lambda v: hex(v["kem_id"])
)
def test_hpke_pq(vector: dict[str, Any]) -> None:
    """ML-KEM-768 alone (KEM 0x0041) and X-Wing (0x647a), from draft-ietf-hpke-pq.
    The KEM steps use cryptography's ML-KEM-768; the key schedule, the AEAD
    (AES-128-GCM and ChaCha20-Poly1305 here) and the exports are the SDK's."""
    kem_id, kdf_id, aead_id = vector["kem_id"], vector["kdf_id"], vector["aead_id"]
    assert crypto.hpke_suite_id(kem_id, kdf_id, aead_id).hex() == vector["suite_id"]
    shared = bytes.fromhex(vector["shared_secret"])
    enc = bytes.fromhex(vector["enc"])
    ikm_r = bytes.fromhex(vector["ikmR"])
    if kem_id == crypto.KEM_XWING:
        assert (
            crypto._shake256_labeled_derive(
                crypto.kem_suite_id(kem_id), ikm_r, b"DeriveKeyPair", b"", 32
            ).hex()
            == vector["skRm"]
        )
        assert enc[1088:] == crypto._x25519_public(bytes.fromhex(vector["ikmE"])[32:])
        if xwing_here():
            private = bytes.fromhex(vector["skRm"])
            assert crypto.derive_key_pair(formats.SUITE_XWING, ikm_r) == (
                private,
                bytes.fromhex(vector["pkRm"]),
            )
            assert crypto.decapsulate(formats.SUITE_XWING, private, enc) == shared
        else:
            refused_by_name(lambda: crypto.derive_key_pair(formats.SUITE_XWING, ikm_r))
    else:
        seed = crypto._shake256_labeled_derive(
            crypto.kem_suite_id(kem_id), ikm_r, b"DeriveKeyPair", b"", 64
        )
        assert seed.hex() == vector["skRm"]
        if xwing_here():
            assert crypto._mlkem_public_from_seed(seed).hex() == vector["pkRm"]
            assert crypto._mlkem_decapsulate(seed, enc) == shared
    info = bytes.fromhex(vector["info"])
    schedule = crypto.key_schedule(kem_id, kdf_id, aead_id, shared, info)
    assert (schedule.key.hex(), schedule.base_nonce.hex(), schedule.exporter_secret.hex()) == (
        vector["key"],
        vector["base_nonce"],
        vector["exporter_secret"],
    )
    sender = crypto.HpkeContext(schedule, aead_id, "sender")
    recipient = crypto.HpkeContext(schedule, aead_id, "recipient")
    for encryption in vector["encryptions"]:
        aad, plaintext = bytes.fromhex(encryption["aad"]), bytes.fromhex(encryption["pt"])
        ciphertext = sender.seal(aad, plaintext)
        assert ciphertext.hex() == encryption["ct"]
        assert recipient.open(aad, ciphertext) == plaintext
    for export in vector["exports"]:
        assert (
            sender.export(bytes.fromhex(export["exporter_context"]), export["L"]).hex()
            == export["exported_value"]
        )


def test_key_evidence_repr_shows_none_of_it() -> None:
    evidence = KeyEvidence(b"document", "token", b"list", b"bundle")
    assert "token" not in repr(evidence) and "list" not in repr(evidence)


def test_key_evidence_repr_shows_none_of_its_four_parts() -> None:
    parts = ("part-one-marker", "part-two-marker", "part-three-marker", "part-four-marker")
    evidence = KeyEvidence(parts[0].encode(), parts[1], parts[2].encode(), parts[3].encode())
    assert [part for part in parts if part in repr(evidence)] == []


# --- the key document: step 4's six checks --------------------------------------

KEY_DOCUMENT = vectors("sealing-document.json")
# The cases whose rule is the bundle's own Sigstore verification.
SIGNATURE_CASES = taken("sealing-document.json", "cases",
                        only=lambda c: c["variant"].startswith("bundle_"))
CHECK_CASES = taken("sealing-document.json", "cases",
                    only=lambda c: not c["variant"].startswith("bundle_"))


def test_the_key_documents_policy_is_the_sdks() -> None:
    rules = trust.PRODUCTION_TOKEN_RULES
    assert KEY_DOCUMENT["policy"] == {
        "audience": trust.SEALING_KEY_AUDIENCE,
        "att_kind": trust.ATTESTATION_KIND,
        "issuer": rules.issuer,
        "project_number": rules.project_number,
        "service_account": rules.service_account,
        "hwmodels": list(trust.ALLOWED_HWMODELS),
        "custody_list_schema": trust.CUSTODY_LIST_SCHEMA,
        "custody_list_plane": trust.CUSTODY_LIST_PLANE,
        "custody_signer_identity": custody.SIGNER,
        "custody_signer_issuer": custody.ISSUER,
        "bundle_media_type": custody._MEDIA,
        "seal_window_margin_seconds": trust.SEAL_WINDOW_SPARE_SECONDS,
    }


def key_case(case: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
    """The case's answer, list and bundle: what it gives, the valid ones elsewhere."""
    valid = KEY_DOCUMENT["valid"]
    return tuple(  # type: ignore[return-value]
        case.get(name, valid[name]).encode()
        for name in ("answer_json", "custody_list_json", "custody_bundle_json")
    )


def vector_root(tmp_path: Path) -> Any:
    """The vector's test Sigstore root, as the checker holds a refreshed one."""
    from sigstore.models import TrustedRoot
    from sigstore.verify import Verifier

    path = tmp_path / "trusted_root.json"
    path.write_text(KEY_DOCUMENT["trusted_root_json"])
    return custody._Root(Verifier(trusted_root=TrustedRoot.from_file(str(path))), False)


def key_checked(case: dict[str, Any], integrated: int) -> CheckedSealingKey:
    """The six checks at the vector's clock, with the list's log time from
    its verified bundle."""
    answer, listed, bundle = key_case(case)
    return trust.check_envelope(
        answer, jwks=json.loads(KEY_DOCUMENT["jwks_json"]), custody_list=listed,
        custody_bundle=bundle, integrated_time=integrated, now=KEY_DOCUMENT["now"],
        suites=(formats.SUITE_X25519,),
    )


@pytest.mark.parametrize("case", CHECK_CASES, ids=lambda c: c["variant"])
def test_the_key_document_checks(case: dict[str, Any], tmp_path: Path) -> None:
    expect = case["expect"]
    # Each case here breaks a rule other than the bundle's own, so its bundle
    # verifies under the vector's test root, by the SDK's own Sigstore
    # verification, which gives the log time; a refusal below is the case's.
    _, listed, bundle = key_case(case)
    integrated = custody._verify(vector_root(tmp_path), custody.Pair(listed, bundle))
    if expect["accepted"]:
        key = key_checked(case, integrated)
        assert (key.epoch.epoch_id, key.image_digest, key.custody_list_issued_at, integrated) == (
            expect["epoch_id"], expect["image_digest"], expect["list_issued_at"],
            expect["integrated_time"],
        )
        return
    with pytest.raises(SealingKeyError) as caught:
        key_checked(case, integrated)
    # The check is numbered as step 4 numbers it; reason words are each
    # implementation's own.
    assert caught.value.step == expect["check"], str(caught.value)


# The SDK's refusal of each bundle rule: its own reading of the bundle's
# form, and one reason for whatever the library refuses (no library text
# crosses the SDK's boundary).
SDK_REFUSES = {"bundle_form": "invalid_custody_bundle"}
# What sigstore-python 4.5.1 says as it refuses a bundle for each rule that
# reaches it. The SDK says none of it, so the test below asks the library.
LIBRARY_REFUSES = {
    "bundle_identity": "Certificate's SANs do not match",
    "bundle_issuer": "Certificate's OIDCIssuer does not match",
    "bundle_chain": "failed to build timestamp certificate chain: validation failed: "
    "candidates exhausted",
    "bundle_sct": "failed to verify SCT on signing certificate: SCT verify failed",
    "bundle_signature": "Bundle message digest mismatch",
    "bundle_log_entry": "invalid log entry: checkpoint: invalid signature",
}


def library_refusal(root: Any, listed: bytes, bundle: bytes) -> str | None:
    """Why sigstore-python refuses ``bundle`` for ``listed``, in its own
    words; None when it verifies."""
    from sigstore.models import Bundle
    from sigstore.verify.policy import Identity

    _, encoded = custody._read_bundle(bundle)
    try:
        root.verifier.verify_artifact(input_=listed, bundle=Bundle.from_json(encoded),
                                      policy=Identity(identity=custody.SIGNER,
                                                      issuer=custody.ISSUER))
    except Exception as exc:  # noqa: BLE001 -- The library's own words are what is checked.
        return str(exc)
    return None


@pytest.mark.parametrize("case", SIGNATURE_CASES, ids=lambda c: c["variant"])
def test_the_key_document_bundles_that_must_not_verify(
    case: dict[str, Any], tmp_path: Path
) -> None:
    _, listed, bundle = key_case(case)
    root = vector_root(tmp_path)
    rule = case["expect"]["rule"]
    with pytest.raises(SealingKeyError) as caught:
        custody._verify(root, custody.Pair(listed, bundle))
    assert caught.value.step == case["expect"]["check"] == 4
    assert caught.value.reason == SDK_REFUSES.get(rule, "custody_signature_invalid")
    if rule in SDK_REFUSES:
        # Refused as the SDK reads the bundle's form, before the library.
        assert "expected a v0.3 certificate bundle" in str(caught.value)
        return
    # Refused by the library for this case's own rule: the valid bundle
    # verifies (the test below), and each case breaks that rule alone.
    said = library_refusal(root, listed, bundle)
    assert said is not None and LIBRARY_REFUSES[rule] in said, said


def test_every_bundle_rule_is_refused_by_the_sdk_or_asked_of_the_library() -> None:
    assert {c["expect"]["rule"] for c in SIGNATURE_CASES} == (
        SDK_REFUSES.keys() | LIBRARY_REFUSES.keys())


def test_the_key_documents_valid_bundle_verifies(tmp_path: Path) -> None:
    _, listed, bundle = key_case(KEY_DOCUMENT["valid"])
    integrated, _ = custody._read_bundle(bundle)
    root = vector_root(tmp_path)
    assert library_refusal(root, listed, bundle) is None
    assert custody._verify(root, custody.Pair(listed, bundle)) == integrated


# --- the command-line tool's create --dry-run and results, through the library ----

TOOL = vectors("tool.json")
DRY_RUNS = taken("tool.json", "create_dry_run")
RESULTS = TOOL["results"]
RESULT_CASES = taken("tool.json", "results.cases")


class VectorChecker:
    """The key check with sealing-document.json's valid evidence and its test
    trust: the six checks at the client's clock for the case's sealing suite,
    the list's log time from its bundle, verified under the vector's root."""

    def __init__(self, root: Any, suite: str) -> None:
        self.root, self.suite = root, suite

    def ready(self) -> None:
        return None

    def check(self, envelope: bytes, *, now: int, suites: Sequence[str]) -> CheckedSealingKey:
        assert self.suite in suites
        _, listed, bundle = key_case(KEY_DOCUMENT["valid"])
        integrated = custody._verify(self.root, custody.Pair(listed, bundle))
        return trust.check_envelope(envelope, jwks=json.loads(KEY_DOCUMENT["jwks_json"]),
                                    custody_list=listed, custody_bundle=bundle,
                                    integrated_time=integrated, now=now, suites=(self.suite,))

    def deciding(self, key: CheckedSealingKey) -> contextlib.AbstractContextManager[None]:
        return contextlib.nullcontext()


def given_randomness(case: dict[str, Any]) -> Any:
    """The case's randomness, as a create draws it: its seal id, its result
    seed, and the encapsulation from ikm_e (for X-Wing, whose ML-KEM-768 takes
    no given randomness here, the case's enc, checked by decapsulation with
    the epoch's key and its X25519 half against ikm_e)."""
    given = case["randomness"]
    ikm_e = bytes.fromhex(given["ikm_e_hex"])

    def encapsulate(suite: str, public: bytes) -> crypto.KemOutput:
        assert suite == case["suite"]
        if suite == formats.SUITE_X25519:
            return crypto._encapsulate_x25519_with(public, ikm_e)
        enc = b64(json.loads(case["expect"]["job_file_json"])["enc"])
        assert enc[1088:] == crypto._x25519_public(ikm_e[32:])
        private = bytes.fromhex(EPOCHS["epoch"]["suites"][suite]["private_hex"])
        return crypto.KemOutput(crypto.decapsulate(suite, private, enc), enc)

    return engine._SealingRandomness(bytes.fromhex(given["seal_id_hex"]),
                                     bytes.fromhex(given["result_seed_hex"]), encapsulate)


@pytest.mark.parametrize("case", DRY_RUNS, ids=lambda c: c["variant"])
def test_the_library_makes_the_dry_runs_files(case: dict[str, Any], tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """The files and bytes of a dry run, made by ``batches.create``. The
    command itself is pending (``COMMANDS_PENDING``)."""
    expect = case["expect"]
    args = case["args"]
    # A request's plaintext is its line's exact bytes without the line ending.
    lines = case["requests_jsonl"].encode("utf-8").splitlines()
    assert [line.decode("utf-8") for line in lines] == expect["plaintexts"]
    requests = [json.loads(line) for line in lines]

    def as_lines(given: Any) -> tuple[list[bytes], list[str]]:
        assert [dict(item) for item in given] == requests
        return list(lines), [item["custom_id"] for item in requests]

    monkeypatch.setattr(engine, "serialize_requests", as_lines)
    monkeypatch.setattr(engine, "_fresh_randomness", lambda: given_randomness(case))
    monkeypatch.setattr(crypto, "preferred_suites",
                        lambda: tuple(dict.fromkeys((case["result_suite"], case["suite"]))))
    checker = VectorChecker(vector_root(tmp_path), case["suite"])
    monkeypatch.setattr(trust, "production_checker", lambda: checker)
    monkeypatch.setattr(batches, "_clock", lambda: float(KEY_DOCUMENT["now"]))
    sent: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        if request.url.path == trust.SEALING_KEY_PATH:
            return httpx.Response(200, content=KEY_DOCUMENT["valid"]["answer_json"].encode())
        # Today's gateway takes no sealed create: nothing is created, and the
        # two files the create wrote first are the dry run's.
        return unknown_field_seal(request)

    client = TrustedRouter(api_key=case["api_key"], base_url=f"{ROOT}/v1", telemetry=False,
                           client=httpx.Client(transport=httpx.MockTransport(answer)))
    path = tmp_path / args[args.index("--job") + 1]

    def create() -> object:
        return client.batches.create(
            endpoint=args[args.index("--endpoint") + 1], model=args[args.index("--model") + 1],
            requests=requests, job_file=path)

    if needs_xwing(case["suite"]) or needs_xwing(case["result_suite"]):
        refused_by_name(create)
        assert sent == [] and list(tmp_path.glob("*.sealed.*")) == []
        return
    with pytest.raises(SealedBatchesNotTakenError):
        create()
    body = path.parent / jobfile.body_file_name(path)
    assert path.read_bytes() == expect["job_file_json"].encode("utf-8")
    assert body.read_bytes() == expect["body_file"].encode("utf-8")
    assert [r.url.path for r in sent] == [trust.SEALING_KEY_PATH, engine.BATCHES_PATH]
    assert sent[1].content == body.read_bytes()
    # The body opens to the plaintexts under epochs.json's keys.
    created = formats.parse_sealed_create(body.read_bytes())
    job = jobfile.read_job_file(path)
    private = bytes.fromhex(EPOCHS["epoch"]["suites"][case["suite"]]["private_hex"])
    context = crypto.recipient(case["suite"], private, created.seal.enc, job.header)
    assert [context.open(formats.item_aad(i), sealed)
            for i, sealed in enumerate(created.requests)] == lines
    # What the vectors have the command print says the same of the job.
    suite, result_suite = engine.suites_of(job)
    assert json.loads(expect["stdout"]) == {
        "dry_run": True, "batch_id": job.batch_id, "count": job.count, "suite": suite,
        "result_suite": result_suite, "job_file": path.name, "body_file": body.name}


@pytest.mark.parametrize("case", RESULT_CASES, ids=lambda c: c["variant"])
def test_the_library_reads_the_results_cases(case: dict[str, Any], tmp_path: Path) -> None:
    """The checks and the answers of the ``results`` cases, by the library.
    The command itself is pending (``COMMANDS_PENDING``)."""
    expect, args = case["expect"], RESULTS["args"]
    path = tmp_path / args[2]
    path.write_bytes(RESULTS["job_file_json"].encode("utf-8"))
    reads: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        reads.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, content=case["read_response_json"].encode("utf-8"),
                              headers={"content-type": "application/json"})

    job = client_answering(answer).batches.open(path)
    if expect["exit_code"] != 0:
        with pytest.raises(SealedCheckError) as caught:
            list(job.results())
        # The library names the check that the command's line names.
        assert json.loads(expect["stdout"]) == {
            "verified": False, "check": caught.value.check}
        assert expect["answers_jsonl"] is None
        return
    status = job.refresh()
    results = list(job.results())
    assert status.summary is not None and reads == [f"GET {engine.BATCHES_PATH}/{job.id}"] * 2
    # The vectors' answers.jsonl holds one plaintext a line, in request order,
    # and the command's line says the same of the job.
    assert b"".join(result.plaintext + b"\n" for result in results) == (
        expect["answers_jsonl"].encode("utf-8"))
    assert json.loads(expect["stdout"]) == {
        "verified": True, "batch_id": job.id, "status": status.summary.status,
        "count": status.summary.count, "written": len(results)}


@pytest.mark.parametrize(("args", "there"), [
    (DRY_RUNS[0]["args"], False), (RESULTS["args"], False), (["batch", "verify"], True),
], ids=lambda value: value[1] if isinstance(value, list) else "")
def test_the_tools_pending_commands_are_not_there(
    args: list[str], there: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    # A command that the tool has prints its help, whatever else it asks for.
    # Once this fails, the tool has the command: run its cases through the tool
    # and take its set off COMMANDS_PENDING.
    with pytest.raises(SystemExit) as ended:
        cli.main([*args[:2], "--help"])
    told = capsys.readouterr()
    assert (ended.value.code == 0) is there and bool(told.out) is there
    if not there:
        assert ended.value.code == 2 and f"batch {args[1]}" not in told.err


# --- Pool jobs that the gateway's own code made, read the public way --------------

GATEWAY_JOBS = taken("gateway/pool-job.json", "cases")


def test_the_gateways_jobs_have_the_members_that_the_test_below_reads() -> None:
    assert [(case["name"], case["result_key"]["suite"]) for case in GATEWAY_JOBS] == [
        ("pool-x25519-expired", formats.SUITE_X25519), ("pool-xwing-refused", formats.SUITE_XWING)]
    for case in GATEWAY_JOBS:
        assert case.keys() == {
            "name", "kind", "batch_id", "count", "header_b64", "header_hash_hex", "enc_b64",
            "epoch", "signing_key", "result_key", "api_key_preimage", "custom_ids",
            "create_body_json", "create_response_json", "running_response_json",
            "read_response_json", "runs_in_store", "expect"}
        assert case["expect"].keys() == {
            "running", "status", "completed", "failed", "usage", "created_at", "finalized_at",
            "ended_at", "answers"}


def gateway_job(case: dict[str, Any], path: Path, *, kept_elsewhere: bool) -> None:
    """The two files that a create leaves before it sends the case's body:
    what the case's client knows, and sealing-document.json's evidence for the
    epoch's key. With ``kept_elsewhere`` the job file only names the result
    key, as for one that the caller passed in."""
    header, key, record = b64(case["header_b64"]), case["result_key"], EPOCHS["epoch"]["record"]
    parsed, valid = formats.parse_header(header), KEY_DOCUMENT["valid"]
    envelope = json.loads(valid["answer_json"])
    path.write_bytes(jobfile.job_file_bytes(jobfile.JobFile(
        batch_id=case["batch_id"], endpoint=parsed.endpoint, model=parsed.model,
        count=case["count"], header=header, enc=b64(case["enc_b64"]),
        result_key=jobfile.ResultKeyRecord(
            key["suite"], b64(key["public_b64"]),
            None if kept_elsewhere else bytes.fromhex(key["seed_hex"]),
            "kept elsewhere" if kept_elsewhere else None),
        epoch=jobfile.EpochRef(case["epoch"], SIGNING[case["signing_key"]],
                               record["seal_not_after"], record["open_not_after"]),
        key_evidence=KeyEvidence(b64(envelope["document"]), envelope["att"],
                                 valid["custody_list_json"].encode(),
                                 valid["custody_bundle_json"].encode()),
        body=jobfile.body_file_name(path), custom_ids=tuple(case["custom_ids"]))))
    (path.parent / jobfile.body_file_name(path)).write_bytes(case["create_body_json"].encode())


async def _come(given: Any) -> Any:
    """What a call of either client comes to; of its results, all of them."""
    if hasattr(given, "__aiter__"):
        return [item async for item in given]
    if hasattr(given, "__await__"):
        return await given
    return list(given) if hasattr(given, "__next__") else given


@pytest.mark.parametrize("client_type", [TrustedRouter, AsyncTrustedRouter])
@pytest.mark.parametrize("case", GATEWAY_JOBS, ids=lambda c: c["name"])
async def test_a_client_reads_the_pool_jobs_that_the_gateway_made(
    case: dict[str, Any], client_type: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expect, path, standin = case["expect"], tmp_path / "order.sealed.json", StandIn()
    pauses: list[float] = []

    async def apause(seconds: float) -> None:
        pauses.append(seconds)

    monkeypatch.setattr(_transport, "pause", pauses.append)
    monkeypatch.setattr(_transport, "apause", apause)

    def says(status: int, member: str) -> Callable[[httpx.Request], httpx.Response]:
        return lambda request: httpx.Response(status, content=case[member].encode(),
                                              headers={"content-type": "application/json"})

    def open_job() -> Any:
        """The job from its file alone, on a client of its own."""
        transport = httpx.MockTransport(standin.handler)
        http = (httpx.Client if client_type is TrustedRouter else httpx.AsyncClient)
        client = client_type(api_key=case["api_key_preimage"], base_url=f"{ROOT}/v1",
                             telemetry=False, client=http(transport=transport))
        return client.batches.open(path), client

    def reads() -> list[tuple[str, str, str]]:
        """What each read so far named: the batch in its path, and both of its
        sealed headers, by the names that the gateway knows."""
        return [(r.url.path, r.headers["tr-sealed-header"], r.headers["tr-sealed-enc"])
                for r in standin.seen if r.method == "GET"]

    named = (f"/api/beta/batches/{case['batch_id']}", case["header_b64"], case["enc_b64"])
    opens = not needs_xwing(case["result_key"]["suite"])
    gateway_job(case, path, kept_elsewhere=not opens)
    if not opens:
        # Without ML-KEM-768 the SDK takes no job file with this key's seed. With
        # the key kept elsewhere it takes every step but the opening of the answers.
        refused_by_name(lambda: gateway_job(case, path, kept_elsewhere=False))

    # The create goes as the gateway got it, for the header that the gateway
    # made of it, and its answer is one that the SDK accepts.
    job, client = open_job()
    assert (job.id, job.state) == (case["batch_id"], "sealed")
    standin.create_answers.append(says(202, "create_response_json"))
    created = await _come(client.batches.create(job_file=path))
    assert (created.id, created.state) == (case["batch_id"], "accepted")
    assert [(r.method, r.content) for r in standin.seen] == [
        ("POST", case["create_body_json"].encode())]
    kept = jobfile.read_job_file(path)
    seal = json.loads(case["create_response_json"])["seal"]
    assert kept.receipt == b64(seal["receipt"]) and seal["header_hash"] == case["header_hash_hex"]
    assert [p.name for p in tmp_path.glob("order.*")] == [path.name]

    # A read while it runs: the gateway's status and counts, no summary.
    standin.read_answers.append(says(200, "running_response_json"))
    running = await _come(open_job()[0].refresh())
    counts = expect["running"]
    assert (running.status, running.ended, running.summary) == (counts["status"], False, None)
    assert running.receipt_verified and reads() == [named]
    assert running.request_counts == {"total": case["count"], "completed": counts["completed"],
                                      "failed": counts["failed"]}

    # wait() goes on past such a read, and ends on the signed summary.
    standin.read_answers.extend([says(200, "running_response_json"),
                                 says(200, "read_response_json")])
    ended = await _come(open_job()[0].wait(timeout=3600))
    assert len(pauses) == 1 and (ended.status, ended.ended) == (expect["status"], True)
    summary = ended.summary
    said = ("status", "completed", "failed", "created_at", "finalized_at", "ended_at")
    assert {name: getattr(summary, name) for name in said} == {name: expect[name] for name in said}
    assert summary.count == case["count"]
    assert {name: summary.usage[name] for name in expect["usage"]} == expect["usage"]
    assert reads() == [named] * 3
    if not opens:
        return

    # One answer for each request, from the run that the summary names for it.
    standin.read_answers.append(says(200, "read_response_json"))
    results = await _come(open_job()[0].results())
    assert [(r.index, r.custom_id, r.run, r.plaintext.decode()) for r in results] == [
        (a["index"], a["custom_id"], a["run"], a["plaintext"]) for a in expect["answers"]]
    assert [r.custom_id for r in results] == case["custom_ids"]
    for result, runs in zip(results, case["runs_in_store"], strict=True):
        text = json.loads(result.plaintext)
        assert (result.response, result.error) == (text["response"], text["error"])
        assert (result.response is None) != (result.error is None) and result.run in runs
    assert sum(r.error is not None for r in results) == expect["failed"]
    assert reads() == [named] * 4 and standin.create_answers == standin.read_answers == []
