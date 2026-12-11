"""The sealed job file: its fields and states, its seed, and how it is written."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from sealed_xwing import xwing_here

from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_formats as formats
from trustedrouter import _sealed_jobfile as jobfile
from trustedrouter._sealed_errors import (
    SealedCryptoUnavailableError,
    SealedJobFileError,
)
from trustedrouter._sealed_trust import KeyEvidence

VECTORS = Path(__file__).parent / "fixtures" / "sealed-batches"
ANSWERS = {c["name"]: c for c in json.loads((VECTORS / "answers.json").read_bytes())["cases"]}
REFUSALS = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"]
EPOCHS = json.loads((VECTORS / "epochs.json").read_bytes())["epochs"]


def b64(value: str) -> bytes:
    return base64.b64decode(value)


def job_of(name: str, **changes: Any) -> jobfile.JobFile:
    """A job file for a vector case: the case's header, enc and result key from its seed."""
    case = ANSWERS[name]
    header = b64(case["header_b64"])
    parsed = formats.parse_header(header)
    key = case["result_key"]
    job = jobfile.JobFile(
        batch_id=case["batch_id"],
        endpoint=parsed.endpoint,
        model=parsed.model,
        count=parsed.count,
        header=header,
        enc=b64(case["enc_b64"]),
        result_key=jobfile.ResultKeyRecord(
            key["suite"], b64(key["public_b64"]), bytes.fromhex(key["seed_hex"])
        ),
        epoch=jobfile.EpochRef(
            case["epoch"],
            b64(EPOCHS["epoch"]["result_signing"]["public_b64"]),
            EPOCHS["epoch"]["record"]["seal_not_after"],
            EPOCHS["epoch"]["record"]["open_not_after"],
        ),
        key_evidence=KeyEvidence(b'{"v":1}', "a.b.c", b'{"schema":"x"}', b"{}"),
        state="sealed",
        body="orders.sealed.body",
        custom_ids=tuple(f"request-{i}" for i in range(parsed.count)),
    )
    return dataclasses.replace(job, **changes)


def raw_of(job: jobfile.JobFile) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(jobfile.encode_job_file(job))
    return document


def encoded(document: dict[str, Any]) -> bytes:
    return json.dumps(document).encode()


def refused(raw: bytes, reason: str = "job_file_invalid") -> SealedJobFileError:
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.decode_job_file(raw)
    assert caught.value.reason == reason, str(caught.value)
    return caught.value


@pytest.mark.parametrize("name", sorted(ANSWERS))
def test_a_job_file_in_each_state_reads_back(name: str) -> None:
    if ANSWERS[name]["result_key"]["suite"] == formats.SUITE_XWING and not xwing_here():
        with pytest.raises(SealedCryptoUnavailableError):
            jobfile.decode_job_file(jobfile.encode_job_file(job_of(name)))
        return
    refusal = next(c for c in REFUSALS if c["name"] == name)["refusals"][0]["json"].encode()
    receipt = b64(next(c for c in REFUSALS if c["name"] == name)["receipt"]["receipt_b64"])
    for job in (job_of(name), job_of(name).accepted(receipt), job_of(name).refused(refusal)):
        raw = jobfile.encode_job_file(job)
        assert jobfile.decode_job_file(raw) == job
        assert raw.endswith(b"\n") and list(json.loads(raw))[:3] == ["v", "batch_id", "endpoint"]
    accepted = job_of(name).accepted(receipt)
    assert (accepted.state, accepted.body, accepted.receipt) == ("accepted", None, receipt)
    assert job_of(name).refused(refusal).refusal == refusal


@pytest.mark.parametrize("name", sorted(ANSWERS))
def test_a_file_whose_seed_does_not_give_its_public_key_is_refused(name: str) -> None:
    document = raw_of(job_of(name))
    seed = bytearray(b64(document["result_key"]["private_seed"]))
    seed[0] ^= 1
    document["result_key"]["private_seed"] = base64.b64encode(bytes(seed)).decode()
    if ANSWERS[name]["result_key"]["suite"] == formats.SUITE_XWING and not xwing_here():
        with pytest.raises(SealedCryptoUnavailableError):
            jobfile.decode_job_file(encoded(document))
        return
    error = refused(encoded(document), "job_file_seed_mismatch")
    assert "does not give its public_key" in str(error)
    assert document["result_key"]["private_seed"] not in str(error)


def test_the_seed_is_the_suites_derive_key_pair_input() -> None:
    # The result key of every vector case is DeriveKeyPair(seed) of its suite.
    for case in ANSWERS.values():
        key = case["result_key"]
        if key["suite"] == formats.SUITE_XWING and not xwing_here():
            continue
        assert crypto.derive_key_pair(key["suite"], bytes.fromhex(key["seed_hex"])) == (
            bytes.fromhex(key["private_hex"]),
            b64(key["public_b64"]),
        )


def test_exactly_one_of_seed_and_external() -> None:
    document = raw_of(job_of("managed-x25519"))
    seed = document["result_key"]["private_seed"]
    document["result_key"]["external"] = "key-store/1"
    refused(encoded(document))
    del document["result_key"]["private_seed"]
    job = jobfile.decode_job_file(encoded(document))
    assert job.result_key.external == "key-store/1" and job.result_key.private_seed is None
    del document["result_key"]["external"]
    refused(encoded(document))
    document["result_key"]["private_seed"] = seed[:-4]
    refused(encoded(document))


def test_a_file_that_does_not_hold_together_is_refused() -> None:
    base = raw_of(job_of("managed-x25519"))
    other = ANSWERS["managed-xwing-result-x25519"]

    def changed(**members: Any) -> bytes:
        return encoded({**base, **members})

    refused(changed(batch_id="batch_" + "0" * 32), "job_file_mismatch")
    refused(changed(model="another/model"), "job_file_mismatch")
    refused(changed(count=4), "job_file_mismatch")
    refused(changed(enc=other["enc_b64"]))
    refused(changed(header=base64.b64encode(b"x" * 40).decode()))
    refused(changed(v=2), "job_file_version")
    refused(changed(state="done"))
    refused(changed(unknown=1))
    refused(changed(receipt=base64.b64encode(b"x" * 63).decode()))
    refused(changed(refusal=base64.b64encode(b'{"batch_id":1}').decode()))
    refused(changed(custom_ids=["only-one"]))
    refused(changed(epoch={**base["epoch"], "id": "X" * 32}))
    refused(changed(epoch={**base["epoch"], "seal_not_after": -1}))
    refused(changed(key_evidence={**base["key_evidence"], "att": ""}))
    # Another public key with the seed: the seed does not give it.
    result_key = {**base["result_key"], "public_key": other["result_key"]["public_b64"]}
    refused(changed(result_key=result_key), "job_file_seed_mismatch")
    # Another public key kept elsewhere: it is not the header's.
    result_key = {
        "suite": base["result_key"]["suite"],
        "public_key": other["result_key"]["public_b64"],
        "external": "key-store/1",
    }
    refused(changed(result_key=result_key), "job_file_mismatch")
    for name in ("../orders.body", "/var/orders.body", "..", "", "a\\b"):
        refused(changed(body=name))
    refused(encoded(base)[:-1] + b',"v":1}')
    refused(b"[]")
    refused(b"\xff")
    refused(b"x" * (jobfile.MAX_JOB_FILE_BYTES + 1))
    refused(json.dumps({**base, "count": float("nan")}).encode())


def test_replaces_names_the_job_and_holds_nothing_of_its_result_key() -> None:
    first = job_of("managed-x25519")
    replaces = jobfile.Replaces(
        first.batch_id,
        first.header,
        first.enc,
        first.epoch.id,
        first.epoch.result_signing_key,
        "orders.sealed.json",
    )
    job = job_of("pool-x25519", replaces=replaces)
    raw = jobfile.encode_job_file(job)
    assert jobfile.decode_job_file(raw).replaces == replaces
    document = json.loads(raw)
    assert set(document["replaces"]) == {"batch_id", "header", "enc", "epoch", "job_file"}
    assert set(document["replaces"]["epoch"]) == {"id", "result_signing_key"}
    assert first.result_key.private_seed is not None
    assert base64.b64encode(first.result_key.private_seed) not in raw
    document["replaces"]["batch_id"] = "batch_" + "0" * 32
    refused(encoded(document), "job_file_mismatch")
    document["replaces"]["enc"] = "AA=="
    refused(encoded(document))


def test_repr_holds_no_key_material() -> None:
    job = job_of("managed-x25519")
    assert job.result_key.private_seed is not None
    text = repr(job) + repr(job.result_key) + repr(job.key_evidence)
    for secret in (job.result_key.private_seed, job.key_evidence.custody_list):
        assert secret.hex() not in text and base64.b64encode(secret).decode() not in text
    assert "private_seed" not in text and job.batch_id in text


def test_files_are_written_for_their_owner_only_and_never_replaced(tmp_path: Path) -> None:
    path = tmp_path / "orders.sealed.json"
    jobfile.write_new_file(path, b"first")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.write_new_file(path, b"second")
    assert caught.value.reason == "job_file_exists" and path.read_bytes() == b"first"
    jobfile.write_replacing_file(path, b"third")
    assert path.read_bytes() == b"third" and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["orders.sealed.json"]
    jobfile.remove_file(path)
    jobfile.remove_file(path)
    assert not path.exists()


def test_a_link_less_filesystem_still_never_replaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_links(source: object, target: object) -> None:
        raise OSError("links are not supported here")

    monkeypatch.setattr(os, "link", no_links)
    path = tmp_path / "orders.sealed.json"
    jobfile.write_new_file(path, b"first")
    with pytest.raises(SealedJobFileError):
        jobfile.write_new_file(path, b"second")
    assert path.read_bytes() == b"first" and len(list(tmp_path.iterdir())) == 1


def test_without_links_the_name_is_taken_in_one_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without hard links the name is taken with O_EXCL. A look for the file
    # followed by a rename would replace one that appears in between; here a
    # look would say nothing is there, and the file must stay all the same.
    def no_links(source: object, target: object) -> None:
        raise OSError("links are not supported here")

    path = tmp_path / "orders.sealed.json"
    path.write_bytes(b"another process")
    monkeypatch.setattr(os, "link", no_links)
    monkeypatch.setattr(Path, "exists", lambda self: False)
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.write_new_file(path, b"second")
    monkeypatch.undo()
    assert caught.value.reason == "job_file_exists"
    assert path.read_bytes() == b"another process"
    assert [p.name for p in tmp_path.iterdir()] == ["orders.sealed.json"]


def test_without_links_a_file_that_cannot_be_put_in_place_gives_its_name_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused_os_call(source: object, target: object) -> None:
        raise OSError("not here")

    monkeypatch.setattr(os, "link", refused_os_call)
    monkeypatch.setattr(os, "replace", refused_os_call)
    with pytest.raises(OSError, match="not here"):
        jobfile.write_new_file(tmp_path / "orders.sealed.json", b"first")
    assert list(tmp_path.iterdir()) == []


def test_a_new_file_whose_writing_fails_leaves_nothing(tmp_path: Path) -> None:
    path = tmp_path / "orders.sealed.body"
    with pytest.raises(ValueError, match="stopped"), jobfile.new_file(path) as handle:
        handle.write(b"part of it")
        raise ValueError("stopped")
    assert list(tmp_path.iterdir()) == []


def test_a_job_that_would_not_reopen_is_not_encoded() -> None:
    job = job_of("managed-x25519")
    assert jobfile.decode_job_file(jobfile.job_file_bytes(job)) == job
    nameless = dataclasses.replace(
        job,
        result_key=jobfile.ResultKeyRecord(
            job.result_key.suite, job.result_key.public_key, None, ""
        ),
    )
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.job_file_bytes(nameless)
    assert caught.value.reason == "job_file_invalid" and "would not reopen" in str(caught.value)
    with pytest.raises(SealedJobFileError):
        jobfile.job_file_bytes(dataclasses.replace(job, state="Accepted"))
    # One that reads back, but as another value, is refused too.
    listed = dataclasses.replace(job, custom_ids=list(job.custom_ids or ()))  # type: ignore[arg-type]
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.job_file_bytes(listed)
    assert "as it was written" in str(caught.value)


def test_the_body_file_sits_beside_the_job_file() -> None:
    assert (
        jobfile.body_file_name(Path("/x/orders-2026-12.sealed.json"))
        == "orders-2026-12.sealed.body"
    )
    assert jobfile.body_file_name(Path("orders")) == "orders.body"


def test_reading_a_missing_job_file(tmp_path: Path) -> None:
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.read_job_file(tmp_path / "absent.json")
    assert caught.value.reason == "job_file_missing" and caught.value.path is not None
    path = tmp_path / "bad.json"
    path.write_bytes(b"{}")
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.read_job_file(path)
    assert caught.value.path == path
