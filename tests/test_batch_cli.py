"""Offline tests for ``trustedrouter batch verify`` and ``trustedrouter batch inspect``.

``tests/fixtures/batch-verify.json`` is the ``verify`` section of
``Lore-Hex/quill-cloud-proxy`` ``testdata/sealed-batches/tool.json`` at commit
``3e9a68bc6caa221559c4658563a9b5fb7738326d``; tests/test_sealed_vectors.py
checks that it equals that section of the synced copy.
"""

from __future__ import annotations

import base64
import builtins
import hashlib
import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from trustedrouter import __main__ as cli
from trustedrouter import (
    _batch_cli,
    _sealed_checks,
    _sealed_crypto,
    _sealed_engine,
    _sealed_formats,
    _sealed_jobfile,
)
from trustedrouter._sealed_errors import (
    SealedCheckError,
    SealedCryptoUnavailableError,
    SealedJobFileError,
)

VERIFY_VECTOR = Path(__file__).parent / "fixtures" / "batch-verify.json"
VERIFY_VECTOR_SHA256 = "34d005c8a95b61bcb4b09b1276e379c15376e87fa9f20949640344519e401114"
VERIFY_VARIANTS = (
    "valid",
    "summary_changed_after_signing",
    "answer_with_a_changed_byte",
    "shortened_set",
)


def _verify_section() -> dict[str, Any]:
    section: dict[str, Any] = json.loads(VERIFY_VECTOR.read_bytes())
    return section


def _verify_case(variant: str) -> dict[str, Any]:
    for case in _verify_section()["cases"]:
        if case["variant"] == variant:
            result: dict[str, Any] = case
            return result
    raise AssertionError(f"missing batch-verify.json variant: {variant}")


def _write_verify_pair(
    tmp_path: Path,
    *,
    variant: str = "valid",
    job_name: str = "orders.sealed.json",
    response_name: str = "saved-response.json",
) -> tuple[Path, Path, dict[str, Any]]:
    section = _verify_section()
    case = _verify_case(variant)
    job_path = tmp_path / job_name
    response_path = tmp_path / response_name
    job_path.write_text(section["job_file_json"], encoding="utf-8")
    response_path.write_text(case["saved_response_json"], encoding="utf-8")
    return job_path, response_path, case


def _guard_offline_invariants(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(message: str) -> Any:
        def _raise(*_args: object, **_kwargs: object) -> Any:
            raise AssertionError(message)

        return _raise

    no_client = fail("offline batch commands must not create a client or use network")
    no_open = fail("offline batch commands must not open sealed answers")
    no_write = fail("offline batch commands must not write or remove files")

    for target, attr in (
        (cli, "_client"),
        (cli, "_bearer"),
        (cli, "TrustedRouter"),
        (httpx, "Client"),
    ):
        monkeypatch.setattr(target, attr, no_client)
    for target, attr in (
        (_sealed_checks, "open_answer"),
        (_sealed_crypto, "open_single"),
        (_sealed_crypto, "decapsulate"),
        (_sealed_crypto, "recipient"),
        (_sealed_engine, "result_key_of"),
    ):
        monkeypatch.setattr(target, attr, no_open)
    for target, attr in (
        (_sealed_jobfile, "write_new_file"),
        (_sealed_jobfile, "write_replacing_file"),
        (_sealed_jobfile, "remove_file"),
        (_sealed_jobfile, "remove_checked_file"),
        (_sealed_engine, "save"),
    ):
        monkeypatch.setattr(target, attr, no_write)


def _snapshot_tree(directory: Path) -> dict[str, tuple[bytes, int]]:
    return {
        entry.name: (entry.read_bytes(), entry.stat().st_mtime_ns)
        for entry in sorted(directory.iterdir())
        if entry.is_file()
    }


def _seed_markers(job_doc: dict[str, Any]) -> list[str]:
    markers: list[str] = ["private_seed"]
    seed_b64 = job_doc["result_key"].get("private_seed")
    if isinstance(seed_b64, str):
        markers.append(seed_b64)
        markers.append(base64.b64decode(seed_b64).hex())
    return markers


def _assert_verify_refusal(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    *,
    expected_check: int | None,
    forbidden: Sequence[str] = (),
    stderr_contains: str = "",
) -> str:
    assert cli.main(argv) == 1
    captured = capsys.readouterr()
    check_json = "null" if expected_check is None else str(expected_check)
    assert captured.out == f'{{"verified":false,"check":{check_json}}}\n'
    assert captured.err.strip()
    if stderr_contains:
        assert stderr_contains in captured.err
    for item in forbidden:
        assert item not in captured.out
        assert item not in captured.err
    return captured.err


def test_batch_verify_fixture_checksum_and_four_cases() -> None:
    raw = VERIFY_VECTOR.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == VERIFY_VECTOR_SHA256
    section = _verify_section()
    assert set(section) == {"args", "job_file_json", "cases"}
    # Each name once: the tests below take a case by its name.
    assert [case["variant"] for case in section["cases"]] == list(VERIFY_VARIANTS)


@pytest.mark.parametrize("global_json", [False, True], ids=["plain", "global-json"])
@pytest.mark.parametrize("variant", VERIFY_VARIANTS)
def test_verify_matches_all_four_vector_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    variant: str,
    global_json: bool,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, case = _write_verify_pair(tmp_path, variant=variant)
    before = _snapshot_tree(tmp_path)
    job_doc = json.loads(job_path.read_text(encoding="utf-8"))

    argv = ["batch", "verify", str(job_path), str(response_path)]
    if global_json:
        argv = ["--json", *argv]

    rc = cli.main(argv)
    captured = capsys.readouterr()

    assert rc == case["expect"]["exit_code"]
    assert captured.out == case["expect"]["stdout"]
    assert captured.out.isascii()
    assert len(captured.out.splitlines()) == 1
    if rc == 0:
        assert captured.err == ""
    else:
        assert captured.err.strip()
        for item in (str(job_path), str(response_path), job_doc["batch_id"]):
            assert item not in captured.err
    for marker in _seed_markers(job_doc):
        assert marker not in captured.out + captured.err
    assert _snapshot_tree(tmp_path) == before


@pytest.mark.parametrize(
    ("case_id", "expected_check", "stderr_hint"),
    [
        ("check1-batch-id", 1, "check 1"),
        ("check2-repeated", 2, "check 2"),
        ("check3-bad-run", 3, "run, encapsulation length, or signature"),
        ("check3-bad-enc-length", 3, "run, encapsulation length, or signature"),
    ],
)
def test_verify_explicitly_covers_checks_one_two_and_three(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case_id: str,
    expected_check: int,
    stderr_hint: str,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, _ = _write_verify_pair(tmp_path, variant="valid")
    doc = json.loads(response_path.read_text(encoding="utf-8"))
    if case_id == "check1-batch-id":
        doc["final"]["batch_id"] = "batch_" + "0" * 32
    elif case_id == "check2-repeated":
        doc["results"] = [doc["results"][0], doc["results"][0], doc["results"][2]]
    elif case_id == "check3-bad-run":
        doc["results"][2]["run"] = "9-1"
    else:
        doc["results"][1]["enc"] = base64.b64encode(bytes(1120)).decode("ascii")
    candidate = tmp_path / f"{case_id}.json"
    candidate.write_text(json.dumps(doc), encoding="utf-8")

    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(candidate)],
        expected_check=expected_check,
        forbidden=(str(candidate),),
        stderr_contains=stderr_hint,
    )


def test_verify_outputs_only_verified_fields_and_supports_external_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, valid_case = _write_verify_pair(tmp_path, variant="valid")
    response_doc = json.loads(response_path.read_text(encoding="utf-8"))
    response_doc["id"] = "batch_" + "f" * 32
    response_doc["status"] = "failed"
    response_doc["untrusted_extra"] = "canary-top-level-value"
    response_doc["results"] = list(reversed(response_doc["results"]))
    response_path.write_text(json.dumps(response_doc, indent=2), encoding="utf-8")

    job_doc = json.loads(job_path.read_text(encoding="utf-8"))
    job_doc["result_key"] = {
        "suite": job_doc["result_key"]["suite"],
        "public_key": job_doc["result_key"]["public_key"],
        "external": "canary-external-label",
    }
    job_path.write_text(json.dumps(job_doc), encoding="utf-8")

    rc = cli.main(["--json", "batch", "verify", str(job_path), str(response_path)])
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.out == valid_case["expect"]["stdout"]
    assert captured.err == ""
    assert "canary-top-level-value" not in captured.out
    assert "canary-external-label" not in captured.out
    assert list(json.loads(captured.out)) == ["verified", "batch_id", "status", "count"]


@pytest.mark.parametrize(
    ("name", "old", "last_right", "last_wrong", "wrong_check"),
    [
        (
            "summary-created-at",
            '"created_at":1801100000',
            '"created_at":1801100001,"created_at":1801100000',
            '"created_at":1801100000,"created_at":1801100001',
            1,
        ),
        (
            "answer-index",
            '"index":0',
            '"index":9,"index":0',
            '"index":0,"index":9',
            2,
        ),
        (
            "top-sealed",
            '"sealed":true',
            '"sealed":false,"sealed":true',
            '"sealed":true,"sealed":false',
            None,
        ),
    ],
)
def test_verify_duplicate_api_members_follow_last_value(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    old: str,
    last_right: str,
    last_wrong: str,
    wrong_check: int | None,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, valid_case = _write_verify_pair(tmp_path, variant="valid")
    valid_text = response_path.read_text(encoding="utf-8")

    # API read contract (step 3 Appendix C): last decoded member counts.
    right_path = tmp_path / f"{name}-last-right.json"
    right_path.write_text(valid_text.replace(old, last_right, 1), encoding="utf-8")
    assert right_path.read_text(encoding="utf-8") != valid_text
    assert cli.main(["batch", "verify", str(job_path), str(right_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out == valid_case["expect"]["stdout"]
    assert captured.err == ""

    wrong_path = tmp_path / f"{name}-last-wrong.json"
    wrong_path.write_text(valid_text.replace(old, last_wrong, 1), encoding="utf-8")
    assert wrong_path.read_text(encoding="utf-8") != valid_text
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(wrong_path)],
        expected_check=wrong_check,
        forbidden=(str(wrong_path),),
    )


def test_job_file_duplicate_members_follow_last_value_for_verify_and_inspect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, valid_case = _write_verify_pair(tmp_path, variant="valid")
    valid_text = job_path.read_text(encoding="utf-8")
    job_doc = json.loads(valid_text)

    # Step 4: repeated JSON names in job files follow last-wins and validate the last value.
    dup_valid_cases = (
        ("dup-v-valid", valid_text[:-1] + ',"v":1}'),
        ("dup-model-valid", '{"model":"another/model",' + valid_text[1:]),
    )
    for stem, content in dup_valid_cases:
        dup_job = tmp_path / f"canary-{stem}.sealed.json"
        dup_job.write_text(content, encoding="utf-8")

        assert cli.main(["batch", "verify", str(dup_job), str(response_path)]) == 0
        captured = capsys.readouterr()
        assert captured.out == valid_case["expect"]["stdout"]
        assert captured.err == ""
        for marker in (*_seed_markers(job_doc), "canary"):
            assert marker not in captured.out + captured.err

        assert cli.main(["batch", "inspect", str(dup_job)]) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        assert json.loads(captured.out) == {
            "batch_id": job_doc["batch_id"],
            "state": "accepted",
            "count": 3,
            "suite": "x25519-hkdf-sha256-aes-256-gcm",
            "result_suite": "x25519-hkdf-sha256-aes-256-gcm",
        }
        for marker in (*_seed_markers(job_doc), "canary"):
            assert marker not in captured.out + captured.err

    # When the last value of a repeated member is invalid, both verify and inspect refuse it.
    dup_invalid_cases = (
        ("dup-v-newer", valid_text[:-1] + ',"v":2}', "unsupported job file version"),
        (
            "dup-model-wrong",
            valid_text[:-1] + ',"model":"another/model"}',
            "job file metadata does not match header",
        ),
    )
    for stem, content, expected_err in dup_invalid_cases:
        dup_job = tmp_path / f"canary-{stem}.sealed.json"
        dup_job.write_text(content, encoding="utf-8")

        _assert_verify_refusal(
            capsys,
            ["batch", "verify", str(dup_job), str(response_path)],
            expected_check=None,
            forbidden=(str(dup_job), "canary", *_seed_markers(job_doc)),
            stderr_contains=expected_err,
        )

        assert cli.main(["batch", "inspect", str(dup_job)]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert expected_err in captured.err
        for marker in (*_seed_markers(job_doc), "canary"):
            assert marker not in captured.err


@pytest.mark.parametrize(
    ("case_name", "payload"),
    [
        ("not-json", b"{not valid json"),
        ("invalid-utf8", b"\xff\xfe"),
        ("non-object", b"[]"),
        ("nan-constant", b'{"sealed":true,"final":NaN,"results":[]}'),
        ("sealed-false", b'{"sealed":false,"final":{},"results":[]}'),
        ("missing-final", b'{"sealed":true,"results":[]}'),
        ("missing-results", b'{"sealed":true,"final":{}}'),
    ],
)
def test_verify_malformed_responses_emit_null_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    payload: bytes,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, _, _ = _write_verify_pair(tmp_path, variant="valid")
    bad_path = tmp_path / f"canary-{case_name}.json"
    bad_path.write_bytes(payload)

    _assert_verify_refusal(
        capsys,
        ["--json", "batch", "verify", str(job_path), str(bad_path)],
        expected_check=None,
        forbidden=(str(bad_path), case_name),
    )


def test_verify_rejects_bom_and_extra_fields_inside_signed_objects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, _ = _write_verify_pair(tmp_path, variant="valid")
    valid_bytes = response_path.read_bytes()

    bom_path = tmp_path / "bom.json"
    bom_path.write_bytes(b"\xef\xbb\xbf" + valid_bytes)
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(bom_path)],
        expected_check=None,
        stderr_contains="byte order mark",
    )

    extra_doc = json.loads(valid_bytes)
    extra_doc["final"]["extra_field"] = "canary-extra-field"
    extra_path = tmp_path / "extra.json"
    extra_path.write_text(json.dumps(extra_doc), encoding="utf-8")
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(extra_path)],
        expected_check=None,
        forbidden=("canary-extra-field",),
    )


def test_verify_file_bounds_nonregular_and_crypto_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, response_path, _ = _write_verify_pair(tmp_path, variant="valid")

    # Separate envelope + summary + per-answer bound scales with the signed answer count.
    expected_bound = (
        _sealed_formats.MAX_CREATE_REPLY_BYTES
        + _sealed_formats.MAX_SUMMARY_BYTES
        + 3 * _sealed_formats.MAX_RETURNED_ANSWER_BYTES
    )
    assert _batch_cli._saved_response_limit(3) == expected_bound
    assert _batch_cli._saved_response_limit(3) > _sealed_formats.MAX_RETURNED_ANSWER_BYTES

    dir_path = tmp_path / "canary-dir"
    dir_path.mkdir()
    link_path = tmp_path / "canary-link.json"
    link_path.symlink_to(response_path)

    bad_pairs = (
        (str(tmp_path / "canary-missing-job.json"), str(response_path)),
        (str(job_path), str(tmp_path / "canary-missing-resp.json")),
        ("", str(response_path)),
        ("a\x00canary", str(response_path)),
        (str(job_path), "r\x00canary"),
        (str(job_path), str(dir_path)),
        (str(job_path), str(link_path)),
    )
    for bad_job, bad_resp in bad_pairs:
        _assert_verify_refusal(
            capsys,
            ["batch", "verify", bad_job, bad_resp],
            expected_check=None,
            forbidden=("canary",),
        )

    # Bounded regular file read refuses responses exceeding the computed limit.
    response_size = len(response_path.read_bytes())
    monkeypatch.setattr(_batch_cli, "_saved_response_limit", lambda _count: response_size - 1)
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(response_path)],
        expected_check=None,
        stderr_contains="size limit",
    )
    monkeypatch.undo()
    _guard_offline_invariants(monkeypatch)

    # Unexpected check number and unavailable crypto errors emit safe fixed text.
    def fail_with(exc: Exception) -> Any:
        def _raise(*_args: object, **_kwargs: object) -> Any:
            raise exc

        return _raise

    monkeypatch.setattr(
        _sealed_checks,
        "check_answers",
        fail_with(SealedCheckError(4, "answer_open", "canary-detail")),
    )
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(response_path)],
        expected_check=None,
        forbidden=("canary-detail",),
    )

    monkeypatch.setattr(
        _sealed_checks,
        "check_answers",
        fail_with(SealedCryptoUnavailableError("canary-crypto", reason="cryptography_missing")),
    )
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(response_path)],
        expected_check=None,
        forbidden=("canary-crypto",),
    )

    monkeypatch.setattr(
        _sealed_jobfile,
        "read_job_file",
        fail_with(SealedCryptoUnavailableError("canary-xwing", reason="xwing_unavailable")),
    )
    _assert_verify_refusal(
        capsys,
        ["batch", "verify", str(job_path), str(response_path)],
        expected_check=None,
        forbidden=("canary-xwing",),
    )


@pytest.mark.parametrize("global_json", [False, True], ids=["plain", "global-json"])
def test_inspect_emits_only_allowlisted_public_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    global_json: bool,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, _, _ = _write_verify_pair(tmp_path, variant="valid")
    before = _snapshot_tree(tmp_path)
    job_doc = json.loads(job_path.read_text(encoding="utf-8"))

    argv = ["batch", "inspect", str(job_path)]
    if global_json:
        argv = ["--json", *argv]

    rc = cli.main(argv)
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    assert captured.out.isascii()
    assert len(captured.out.splitlines()) == 1
    parsed = json.loads(captured.out)
    assert list(parsed) == ["batch_id", "state", "count", "suite", "result_suite"]
    assert parsed == {
        "batch_id": job_doc["batch_id"],
        "state": "accepted",
        "count": 3,
        "suite": "x25519-hkdf-sha256-aes-256-gcm",
        "result_suite": "x25519-hkdf-sha256-aes-256-gcm",
    }
    assert _snapshot_tree(tmp_path) == before


def test_inspect_never_discloses_secrets_or_untrusted_free_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_doc = json.loads(_verify_section()["job_file_json"])
    header_bytes = base64.b64decode(job_doc["header"])
    other_enc = bytearray(base64.b64decode(job_doc["enc"]))
    other_enc[0] ^= 1
    other_enc_bytes = bytes(other_enc)
    other_batch_id = _sealed_formats.compute_batch_id(header_bytes, other_enc_bytes)

    job_doc["state"] = "sealed"
    job_doc["body"] = "canary-job-name.sealed.body"
    job_doc.pop("receipt", None)
    job_doc["custom_ids"] = ["canary-cid-0", "canary-cid-1", "canary-cid-2"]
    job_doc["replaces"] = {
        "batch_id": other_batch_id,
        "header": job_doc["header"],
        "enc": base64.b64encode(other_enc_bytes).decode("ascii"),
        "epoch": {
            "id": job_doc["epoch"]["id"],
            "result_signing_key": job_doc["epoch"]["result_signing_key"],
        },
        "job_file": "canary-replaced-path.sealed.json",
    }
    job_path = tmp_path / "canary-job-name.sealed.json"
    job_path.write_text(json.dumps(job_doc), encoding="utf-8")

    # Companion .body does not exist; inspect must not read it.
    assert cli.main(["batch", "inspect", str(job_path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    combined = captured.out + captured.err
    parsed = json.loads(captured.out)
    assert list(parsed) == ["batch_id", "state", "count", "suite", "result_suite"]
    assert parsed["state"] == "sealed"

    forbidden = [
        *_seed_markers(job_doc),
        job_doc["endpoint"],
        job_doc["model"],
        job_doc["header"],
        job_doc["enc"],
        job_doc["result_key"]["public_key"],
        job_doc["key_evidence"]["att"],
        job_doc["key_evidence"]["document"],
        job_doc["key_evidence"]["custody_list"],
        job_doc["key_evidence"]["custody_bundle"],
        "canary-cid-0",
        "canary-cid-1",
        "canary-cid-2",
        "canary-job-name",
        "canary-replaced-path",
        str(tmp_path),
    ]
    for item in forbidden:
        assert item not in combined

    job_doc["result_key"] = {
        "suite": job_doc["result_key"]["suite"],
        "public_key": job_doc["result_key"]["public_key"],
        "external": "canary-external-key-label",
    }
    job_path.write_text(json.dumps(job_doc), encoding="utf-8")
    assert cli.main(["batch", "inspect", str(job_path)]) == 0
    captured = capsys.readouterr()
    assert "canary-external-key-label" not in captured.out + captured.err


def test_inspect_failures_emit_fixed_safe_text_and_empty_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, _, _ = _write_verify_pair(tmp_path, variant="valid")
    base_doc = json.loads(job_path.read_text(encoding="utf-8"))

    wrong_version = tmp_path / "canary-v2.json"
    wrong_version.write_text(json.dumps({**base_doc, "v": 2}), encoding="utf-8")

    bad_seed_bytes = bytearray(base64.b64decode(base_doc["result_key"]["private_seed"]))
    bad_seed_bytes[0] ^= 1
    bad_seed_doc = json.loads(json.dumps(base_doc))
    bad_seed_doc["result_key"]["private_seed"] = base64.b64encode(bytes(bad_seed_bytes)).decode()
    bad_seed = tmp_path / "canary-seed.json"
    bad_seed.write_text(json.dumps(bad_seed_doc), encoding="utf-8")

    mismatch = tmp_path / "canary-mismatch.json"
    mismatch.write_text(json.dumps({**base_doc, "count": 4}), encoding="utf-8")

    link_job = tmp_path / "canary-link.json"
    link_job.symlink_to(job_path)

    dir_job = tmp_path / "canary-dir"
    dir_job.mkdir()

    bad_targets = (
        str(tmp_path / "canary-absent.json"),
        "",
        "canary\x00null",
        str(wrong_version),
        str(bad_seed),
        str(mismatch),
        str(link_job),
        str(dir_job),
    )
    for target in bad_targets:
        assert cli.main(["--json", "batch", "inspect", target]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.strip()
        assert "canary" not in captured.err
        for marker in _seed_markers(base_doc):
            assert marker not in captured.err

    for exc in (
        SealedJobFileError("canary-exception-message", reason="job_file_invalid"),
        SealedCryptoUnavailableError("canary-crypto-message", reason="cryptography_missing"),
    ):
        def _raise(*_args: object, _exc: Exception = exc, **_kwargs: object) -> Any:
            raise _exc

        monkeypatch.setattr(_sealed_jobfile, "read_job_file", _raise)
        assert cli.main(["batch", "inspect", str(job_path)]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "canary" not in captured.err


def test_sealed_job_remains_unchanged_and_companion_body_is_never_opened(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    for var in (
        "TRUSTEDROUTER_API_KEY",
        "TR_API_KEY",
        "TRUSTEDROUTER_BASE_URL",
        "TR_BASE_URL",
        "TRUSTEDROUTER_CONTROL_BASE_URL",
        "TRUSTEDROUTER_WORKSPACE_ID",
    ):
        monkeypatch.delenv(var, raising=False)

    job_path, response_path, valid_case = _write_verify_pair(tmp_path, variant="valid")
    job_doc = json.loads(job_path.read_text(encoding="utf-8"))
    job_doc["state"] = "sealed"
    job_doc["body"] = "orders.sealed.body"
    job_doc.pop("receipt", None)
    job_path.write_text(json.dumps(job_doc), encoding="utf-8")

    body_file = tmp_path / "orders.sealed.body"
    body_file.write_bytes(b"companion-body-sentinel-bytes")
    before = _snapshot_tree(tmp_path)

    real_open = os.open

    def guarded_open(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        assert Path(os.fsdecode(path)) != body_file, "must not open companion body file"
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", guarded_open)

    assert cli.main(["batch", "inspect", str(job_path)]) == 0
    inspect_out = capsys.readouterr()
    assert json.loads(inspect_out.out)["state"] == "sealed"
    assert inspect_out.err == ""

    assert cli.main(["batch", "verify", str(job_path), str(response_path)]) == 0
    verify_out = capsys.readouterr()
    assert verify_out.out == valid_case["expect"]["stdout"]
    assert verify_out.err == ""

    assert json.loads(job_path.read_text(encoding="utf-8"))["state"] == "sealed"
    assert _snapshot_tree(tmp_path) == before

    # Unrelated environment variables have no effect on offline commands.
    monkeypatch.setenv("TRUSTEDROUTER_API_KEY", "canary-env-value")
    monkeypatch.setenv("TRUSTEDROUTER_BASE_URL", "https://invalid.example")
    assert cli.main(["batch", "inspect", str(job_path)]) == 0
    env_inspect = capsys.readouterr()
    assert "canary-env-value" not in env_inspect.out + env_inspect.err
    assert cli.main(["batch", "verify", str(job_path), str(response_path)]) == 0
    env_verify = capsys.readouterr()
    assert env_verify.out == valid_case["expect"]["stdout"]
    assert env_verify.err == ""
    assert _snapshot_tree(tmp_path) == before


@pytest.mark.parametrize(
    ("argv", "expected_words"),
    [
        (["--help"], ("batch",)),
        (["batch", "--help"], ("verify", "inspect")),
        (["batch", "verify", "--help"], ("JOB", "SAVED_RESPONSE")),
        (["batch", "inspect", "--help"], ("JOB",)),
    ],
)
def test_batch_help_output(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_words: tuple[str, ...],
) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    assert raised.value.code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    for word in expected_words:
        assert word in captured.out


@pytest.mark.parametrize(
    "argv",
    [
        ["batch"],
        ["batch", "canary-subcommand"],
        ["batch", "verify"],
        ["batch", "verify", "canary-only-one"],
        ["batch", "verify", "job.json", "resp.json", "canary-extra"],
        ["--json", "batch", "verify", "job.json", "resp.json", "--canary-flag"],
        ["batch", "inspect"],
        ["batch", "inspect", "job.json", "canary-extra"],
        ["--json", "batch", "inspect", "--canary-flag", "job.json"],
    ],
)
def test_batch_usage_errors_exit_two_without_echoing_arguments(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    assert raised.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage:" in captured.err
    assert "canary" not in captured.err


def test_optional_dependencies_stay_lazy_for_help_and_external_inspect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_doc = json.loads(_verify_section()["job_file_json"])
    base_doc["result_key"] = {
        "suite": base_doc["result_key"]["suite"],
        "public_key": base_doc["result_key"]["public_key"],
        "external": "external-key-ref",
    }
    accepted_with_receipt = tmp_path / "external-with-receipt.sealed.json"
    accepted_with_receipt.write_text(json.dumps(base_doc), encoding="utf-8")

    accepted_no_receipt_doc = {k: v for k, v in base_doc.items() if k != "receipt"}
    accepted_no_receipt = tmp_path / "external-accepted.sealed.json"
    accepted_no_receipt.write_text(json.dumps(accepted_no_receipt_doc), encoding="utf-8")

    sealed_doc = {
        **accepted_no_receipt_doc,
        "state": "sealed",
        "body": "external-sealed.sealed.body",
    }
    sealed_path = tmp_path / "external-sealed.sealed.json"
    sealed_path.write_text(json.dumps(sealed_doc), encoding="utf-8")

    real_import = builtins.__import__

    def guarded_import(
        name: str,
        globals_: Mapping[str, object] | None = None,
        locals_: Mapping[str, object] | None = None,
        fromlist: Sequence[str] = (),
        level: int = 0,
    ) -> object:
        root = name.split(".", 1)[0]
        if root in {"cryptography", "sigstore"}:
            raise AssertionError(f"unexpected eager import of {root}")
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.delitem(sys.modules, "trustedrouter._batch_cli", raising=False)
    monkeypatch.setattr(builtins, "__import__", guarded_import)

    help_invocations = (
        ["batch", "--help"],
        ["batch", "verify", "--help"],
        ["batch", "inspect", "--help"],
    )
    for help_argv in help_invocations:
        with pytest.raises(SystemExit) as raised:
            cli.main(help_argv)
        assert raised.value.code == 0
        capsys.readouterr()

    for path, expected_state in (
        (sealed_path, "sealed"),
        (accepted_no_receipt, "accepted"),
    ):
        assert cli.main(["batch", "inspect", str(path)]) == 0
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert parsed["batch_id"] == base_doc["batch_id"]
        assert parsed["state"] == expected_state

    # A file with a receipt must verify its Ed25519 signature and therefore refuses
    # cleanly when optional cryptography is unavailable rather than skipping the check.
    def missing_crypto(
        name: str,
        globals_: Mapping[str, object] | None = None,
        locals_: Mapping[str, object] | None = None,
        fromlist: Sequence[str] = (),
        level: int = 0,
    ) -> object:
        root = name.split(".", 1)[0]
        if root == "cryptography":
            raise ModuleNotFoundError("No module named 'cryptography'")
        if root == "sigstore":
            raise AssertionError("unexpected eager import of sigstore")
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", missing_crypto)
    assert cli.main(["batch", "inspect", str(accepted_with_receipt)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "required cryptography package is not installed" in captured.err


@pytest.mark.parametrize(
    "placement",
    [
        "before-batch",
        "between-batch-and-verify",
        "after-verify",
        "between-paths",
        "trailing-paths",
    ],
)
def test_batch_verify_accepts_json_in_all_flag_positions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    placement: str,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, valid_resp, valid_case = _write_verify_pair(
        tmp_path,
        variant="valid",
        job_name="canary-job.sealed.json",
        response_name="canary-valid.json",
    )
    _, bad_resp, _ = _write_verify_pair(
        tmp_path,
        variant="summary_changed_after_signing",
        job_name="canary-job.sealed.json",
        response_name="canary-bad.json",
    )

    def build_argv(job: str, resp: str) -> list[str]:
        if placement == "before-batch":
            return ["--json", "batch", "verify", job, resp]
        if placement == "between-batch-and-verify":
            return ["batch", "--json", "verify", job, resp]
        if placement == "after-verify":
            return ["batch", "verify", "--json", job, resp]
        if placement == "between-paths":
            return ["batch", "verify", job, "--json", resp]
        return ["batch", "verify", job, resp, "--json"]

    assert cli.main(build_argv(str(job_path), str(valid_resp))) == 0
    captured = capsys.readouterr()
    assert captured.out == valid_case["expect"]["stdout"]
    assert captured.err == ""

    _assert_verify_refusal(
        capsys,
        build_argv(str(job_path), str(bad_resp)),
        expected_check=1,
        forbidden=("canary-job", "canary-bad"),
    )


@pytest.mark.parametrize(
    "placement",
    [
        "before-batch",
        "between-batch-and-inspect",
        "after-inspect",
        "trailing-path",
    ],
)
def test_batch_inspect_accepts_json_in_all_flag_positions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    placement: str,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, _, _ = _write_verify_pair(tmp_path, variant="valid")
    job_doc = json.loads(job_path.read_text(encoding="utf-8"))
    missing_path = tmp_path / "canary-missing-job.sealed.json"

    def build_argv(job: str) -> list[str]:
        if placement == "before-batch":
            return ["--json", "batch", "inspect", job]
        if placement == "between-batch-and-inspect":
            return ["batch", "--json", "inspect", job]
        if placement == "after-inspect":
            return ["batch", "inspect", "--json", job]
        return ["batch", "inspect", job, "--json"]

    assert cli.main(build_argv(str(job_path))) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "batch_id": job_doc["batch_id"],
        "state": "accepted",
        "count": 3,
        "suite": "x25519-hkdf-sha256-aes-256-gcm",
        "result_suite": "x25519-hkdf-sha256-aes-256-gcm",
    }

    assert cli.main(build_argv(str(missing_path))) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip()
    assert "canary-missing-job" not in captured.err


@pytest.mark.parametrize(
    ("argv", "kind"),
    [
        (["batch", "verify", "--", "--json", "-saved-response.json"], "verify"),
        (["batch", "--json", "verify", "--", "--json", "-saved-response.json"], "verify"),
        (["batch", "verify", "--json", "--", "--json", "-saved-response.json"], "verify"),
        (["batch", "inspect", "--", "--json"], "inspect"),
        (["batch", "--json", "inspect", "--", "--json"], "inspect"),
        (["batch", "inspect", "--json", "--", "--json"], "inspect"),
    ],
)
def test_batch_double_dash_terminates_options_for_dash_prefixed_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    kind: str,
) -> None:
    _guard_offline_invariants(monkeypatch)
    job_path, _, valid_case = _write_verify_pair(
        tmp_path,
        variant="valid",
        job_name="--json",
        response_name="-saved-response.json",
    )
    job_doc = json.loads(job_path.read_text(encoding="utf-8"))
    monkeypatch.chdir(tmp_path)

    assert cli.main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if kind == "verify":
        assert captured.out == valid_case["expect"]["stdout"]
    else:
        assert json.loads(captured.out)["batch_id"] == job_doc["batch_id"]


@pytest.mark.parametrize(
    "argv",
    [
        ["batch", "--json"],
        ["batch", "--json", "verify", "canary-only-one"],
        ["batch", "verify", "--json", "job.json", "resp.json", "canary-extra"],
        ["batch", "inspect", "--json", "job.json", "canary-extra"],
        ["batch", "verify", "--", "--json", "-saved-response.json", "--json"],
        ["batch", "verify", "--", "--json", "-saved-response.json", "--canary-trailing"],
        ["batch", "inspect", "--", "--json", "--json"],
        ["batch", "inspect", "--", "--json", "--canary-trailing"],
    ],
)
def test_batch_json_and_double_dash_usage_errors_stay_sanitized(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    assert raised.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage:" in captured.err
    assert "canary" not in captured.err


def test_batch_double_dash_treats_trailing_flag_like_path_as_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _guard_offline_invariants(monkeypatch)
    _write_verify_pair(tmp_path, variant="valid", job_name="--json")
    monkeypatch.chdir(tmp_path)

    _assert_verify_refusal(
        capsys,
        ["batch", "verify", "--", "--json", "--canary-missing"],
        expected_check=None,
        forbidden=("canary",),
    )
