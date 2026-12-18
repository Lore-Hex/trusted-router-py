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
from test_sealed_checker import carried, chain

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


def sealing_document(epoch_name: str = "epoch") -> bytes:
    raw = EPOCHS[epoch_name]
    record = raw["record"]
    document = {
        "v": 1,
        "as_of": record["created_at"] + 60,
        "custody_list": {"issued_at": record["genesis_list_issued_at"], "sha256": "00" * 32},
        "epochs": [
            {
                "epoch_id": record["epoch_id"],
                "created_at": record["created_at"],
                "seal_not_after": record["seal_not_after"],
                "open_not_after": record["open_not_after"],
                "rule": record["rule"],
                "genesis_digest": record["genesis_digest"],
                "genesis_list_issued_at": record["genesis_list_issued_at"],
                "keys": [
                    {"key_id": info["id"], "suite": suite, "public_key": info["public_b64"]}
                    for suite, info in raw["suites"].items()
                ],
                "result_signing_key": {
                    "alg": raw["result_signing"]["alg"],
                    "public_key": raw["result_signing"]["public_b64"],
                },
                "preferred": True,
            }
        ],
    }
    return json.dumps(document, separators=(",", ":")).encode("ascii")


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
        key_evidence=KeyEvidence(sealing_document(), "a.b.c", b'{"schema":"x"}', b"{}"),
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
    sealed = job_of(name)
    accepted_with_receipt = sealed.accepted(receipt)
    accepted_without_receipt = sealed.accepted(None)
    refused_job = sealed.refused(refusal)
    recovered_with_receipt = refused_job.accepted(receipt)
    recovered_without_receipt = refused_job.accepted(None)
    refreshed_accepted = accepted_with_receipt.accepted(None)
    for job in (
        sealed,
        accepted_with_receipt,
        accepted_without_receipt,
        refused_job,
        recovered_with_receipt,
        recovered_without_receipt,
        refreshed_accepted,
    ):
        raw = jobfile.encode_job_file(job)
        assert jobfile.decode_job_file(raw) == job
        assert jobfile.job_file_bytes(job) == raw
        assert not raw.endswith(b"\n") and raw.isascii()
        assert list(json.loads(raw))[:3] == ["v", "batch_id", "endpoint"]
    assert (
        accepted_with_receipt.state,
        accepted_with_receipt.body,
        accepted_with_receipt.receipt,
        accepted_with_receipt.refusal,
    ) == ("accepted", None, receipt, None)
    assert (
        recovered_with_receipt.state,
        recovered_with_receipt.body,
        recovered_with_receipt.receipt,
        recovered_with_receipt.refusal,
    ) == ("accepted", None, receipt, None)
    assert (
        recovered_without_receipt.state,
        recovered_without_receipt.body,
        recovered_without_receipt.receipt,
        recovered_without_receipt.refusal,
    ) == ("accepted", None, None, None)
    assert refreshed_accepted == accepted_with_receipt
    assert refused_job.refusal == refusal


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
    job = job_of("managed-x25519")
    base = raw_of(job)
    other = ANSWERS["managed-xwing-result-x25519"]
    case_refusals = next(c for c in REFUSALS if c["name"] == "managed-x25519")
    valid_receipt_b64 = case_refusals["receipt"]["receipt_b64"]
    valid_refusal_bytes = case_refusals["refusals"][0]["json"].encode()
    valid_refusal_b64 = base64.b64encode(valid_refusal_bytes).decode()
    other_refusal_bytes = next(
        c for c in REFUSALS if c["name"] == "pool-x25519"
    )["refusals"][0]["json"].encode()

    def changed(**members: Any) -> bytes:
        return encoded({**base, **members})

    def without(*names: str) -> dict[str, Any]:
        return {k: v for k, v in base.items() if k not in names}

    refused(changed(batch_id="batch_" + "0" * 32), "job_file_mismatch")
    refused(changed(batch_id=123))
    refused(changed(model="another/model"), "job_file_mismatch")
    refused(changed(count=4), "job_file_mismatch")
    refused(changed(count=True))
    refused(changed(count=3.0))
    refused(changed(enc=other["enc_b64"]))
    refused(changed(header=base64.b64encode(b"x" * 40).decode()))
    newer = refused(changed(v=2), "job_file_version")
    assert "newer" in str(newer)
    refused(changed(v=2, future_field=1), "job_file_version")
    refused(changed(v=0), "job_file_version")
    refused(changed(v=True), "job_file_version")
    refused(changed(state="done"))
    refused(changed(unknown=1))
    refused(changed(receipt=base64.b64encode(b"x" * 63).decode()))
    refused(changed(refusal=base64.b64encode(b'{"batch_id":1}').decode()))
    refused(changed(custom_ids=["only-one"]))
    refused(changed(epoch={**base["epoch"], "id": "X" * 32}))
    refused(changed(epoch={**base["epoch"], "seal_not_after": -1}))
    refused(changed(key_evidence={**base["key_evidence"], "att": ""}))

    # State/body/receipt/refusal consistency and cryptographic verification.
    refused(encoded(without("body")))
    refused(changed(receipt=valid_receipt_b64))
    refused(changed(refusal=valid_refusal_b64))
    accepted_base = {**without("body"), "state": "accepted"}
    refused(encoded({**accepted_base, "body": "orders.sealed.body"}))
    refused(encoded({**accepted_base, "body": None}))
    refused(encoded({**accepted_base, "refusal": valid_refusal_b64}))
    refused(encoded({**accepted_base, "receipt": base64.b64encode(b"x" * 63).decode()}))
    bad_receipt = bytearray(b64(valid_receipt_b64))
    bad_receipt[0] ^= 1
    refused(encoded({**accepted_base, "receipt": base64.b64encode(bytes(bad_receipt)).decode()}))
    refused_base = {**base, "state": "refused", "refusal": valid_refusal_b64}
    refused(encoded({k: v for k, v in refused_base.items() if k != "body"}))
    refused(encoded({k: v for k, v in refused_base.items() if k != "refusal"}))
    refused(encoded({**refused_base, "receipt": valid_receipt_b64}))
    refused(encoded({**refused_base, "refusal": base64.b64encode(b'{"batch_id":1}').decode()}))
    refused(encoded({**refused_base, "refusal": base64.b64encode(other_refusal_bytes).decode()}))
    wrong_epoch_refusal = json.loads(valid_refusal_bytes)
    wrong_epoch_refusal["epoch"] = EPOCHS["other-epoch"]["record"]["epoch_id"]
    refused(
        encoded({
            **refused_base,
            "refusal": base64.b64encode(
                json.dumps(wrong_epoch_refusal, separators=(",", ":")).encode()
            ).decode(),
        }),
        "job_file_mismatch",
    )
    bad_sig_refusal = json.loads(valid_refusal_bytes)
    bad_sig = bytearray(b64(bad_sig_refusal["sig"]))
    bad_sig[0] ^= 1
    bad_sig_refusal["sig"] = base64.b64encode(bytes(bad_sig)).decode()
    refused(
        encoded({
            **refused_base,
            "refusal": base64.b64encode(
                json.dumps(bad_sig_refusal, separators=(",", ":")).encode()
            ).decode(),
        })
    )

    # Epoch / document / result_signing_key / times / header sealing key consistency.
    refused(changed(key_evidence={
        **base["key_evidence"],
        "document": base64.b64encode(b'{"v":1}').decode(),
    }))
    refused(
        changed(epoch={**base["epoch"], "id": EPOCHS["other-epoch"]["record"]["epoch_id"]}),
        "job_file_mismatch",
    )
    refused(
        changed(epoch={
            **base["epoch"],
            "result_signing_key": EPOCHS["other-epoch"]["result_signing"]["public_b64"],
        }),
        "job_file_mismatch",
    )
    refused(
        changed(epoch={**base["epoch"], "seal_not_after": base["epoch"]["seal_not_after"] + 1}),
        "job_file_mismatch",
    )
    refused(
        changed(epoch={**base["epoch"], "open_not_after": base["epoch"]["open_not_after"] + 1}),
        "job_file_mismatch",
    )
    doc_without_x25519 = json.loads(sealing_document())
    doc_without_x25519["epochs"][0]["keys"] = [
        k for k in doc_without_x25519["epochs"][0]["keys"] if k["suite"] != formats.SUITE_X25519
    ]
    refused(
        changed(key_evidence={
            **base["key_evidence"],
            "document": base64.b64encode(json.dumps(doc_without_x25519).encode()).decode(),
        }),
        "job_file_mismatch",
    )
    doc_bad_key = json.loads(sealing_document())
    for key_entry in doc_bad_key["epochs"][0]["keys"]:
        if key_entry["suite"] == formats.SUITE_X25519:
            tampered_pub = bytearray(b64(key_entry["public_key"]))
            tampered_pub[0] ^= 1
            key_entry["public_key"] = base64.b64encode(bytes(tampered_pub)).decode()
    refused(
        changed(key_evidence={
            **base["key_evidence"],
            "document": base64.b64encode(json.dumps(doc_bad_key).encode()).decode(),
        }),
        "job_file_mismatch",
    )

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

    # Step 4: repeated JSON names follow last-wins, and the last value is validated.
    assert jobfile.decode_job_file(encoded(base)[:-1] + b',"v":1}') == job
    assert jobfile.decode_job_file(b'{"model":"another/model",' + encoded(base)[1:]) == job
    refused(encoded(base)[:-1] + b',"v":2}', "job_file_version")
    refused(encoded(base)[:-1] + b',"model":"another/model"}', "job_file_mismatch")
    refused(encoded(base)[:-1] + b',"count":true}')

    # Flexible input whitespace is accepted; a UTF-8 BOM is not valid JSON input.
    pretty = ("\n  " + json.dumps(base, indent=2) + "\n").encode("utf-8")
    assert jobfile.decode_job_file(pretty) == job
    refused(b"\xef\xbb\xbf" + encoded(base))
    refused(b"[]")
    refused(b"\xff")
    refused(b"x" * (jobfile.MAX_JOB_FILE_BYTES + 1))
    refused(json.dumps({**base, "count": float("nan")}).encode())


def test_strict_integer_count_refuses_bool_for_single_request() -> None:
    epoch_data = EPOCHS["epoch"]
    record = epoch_data["record"]
    x25519 = epoch_data["suites"][formats.SUITE_X25519]
    result_pub = b64(ANSWERS["managed-x25519"]["result_key"]["public_b64"])
    header = formats.Header(
        suite=formats.SUITE_X25519,
        key_id=x25519["id"],
        endpoint="/v1/chat/completions",
        model="meta-llama/llama-3.3-70b-instruct",
        count=1,
        owner="00" * 32,
        seal_id=b"\x01" * 16,
        result_suite=formats.SUITE_X25519,
        result_public_key=result_pub,
    ).encode()
    enc = b"\x02" * 32
    batch_id = formats.compute_batch_id(header, enc)
    job = jobfile.JobFile(
        batch_id=batch_id,
        endpoint="/v1/chat/completions",
        model="meta-llama/llama-3.3-70b-instruct",
        count=1,
        header=header,
        enc=enc,
        result_key=jobfile.ResultKeyRecord(formats.SUITE_X25519, result_pub, None, "key-1"),
        epoch=jobfile.EpochRef(
            record["epoch_id"],
            b64(epoch_data["result_signing"]["public_b64"]),
            record["seal_not_after"],
            record["open_not_after"],
        ),
        key_evidence=KeyEvidence(sealing_document(), "a.b.c", b'{"schema":"x"}', b"{}"),
        state="sealed",
        body="orders.sealed.body",
    )
    base = raw_of(job)
    assert jobfile.decode_job_file(encoded(base)) == job
    refused(encoded({**base, "count": True}))
    refused(encoded({**base, "count": 1.0}))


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
    # Replacing itself is refused.
    self_replacing = job_of("managed-x25519", replaces=replaces)
    refused(jobfile.encode_job_file(self_replacing), "job_file_mismatch")
    with pytest.raises(SealedJobFileError) as caught:
        jobfile.job_file_bytes(self_replacing)
    assert caught.value.reason == "job_file_mismatch"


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


@pytest.mark.parametrize("damage", ["cut-short", "not-utf8"])
def test_a_job_file_that_does_not_parse_carries_nothing_of_itself(damage: str) -> None:
    raw = jobfile.encode_job_file(job_of("managed-x25519"))
    seed: str = json.loads(raw)["result_key"]["private_seed"]
    assert seed.encode() in raw
    damaged = raw[:-1] if damage == "cut-short" else raw.replace(b'"model"', b'"model\xff"', 1)
    error = refused(damaged)
    assert "not JSON" in str(error)
    # Nothing that parsed the file, and so nothing of its seed, rides along.
    assert chain(error) == [error] and seed not in carried(error)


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
