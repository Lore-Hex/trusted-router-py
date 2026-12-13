"""Shared synthetic fixture tests for sealed job files (tests/fixtures/batch-jobs.json)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from sealed_xwing import xwing_here

from trustedrouter import __main__ as cli
from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_engine as engine
from trustedrouter import _sealed_formats as formats
from trustedrouter import _sealed_jobfile as jobfile
from trustedrouter._sealed_errors import (
    SealedCryptoUnavailableError,
    SealedJobFileError,
)

BATCH_JOBS_FIXTURE = Path(__file__).parent / "fixtures" / "batch-jobs.json"
FIXTURE = json.loads(BATCH_JOBS_FIXTURE.read_bytes())
CASES: list[dict[str, Any]] = FIXTURE["cases"]

_REFUSED_RULE_TO_SDK_REASON: dict[str, str] = {
    "seed": "job_file_seed_mismatch",
    "version": "job_file_version",
    "batch_id": "job_file_mismatch",
    "header_fields": "job_file_mismatch",
    "result_key": "job_file_mismatch",
    "epoch": "job_file_mismatch",
    "replaces": "job_file_mismatch",
    "json": "job_file_invalid",
    "members": "job_file_invalid",
    "forms": "job_file_invalid",
    "state": "job_file_invalid",
    "receipt": "job_file_invalid",
    "refusal": "job_file_invalid",
    "custom_ids": "job_file_invalid",
}

_SDK_REASON_TO_CLI_STDERR: dict[str, str] = {
    "job_file_version": "error: unsupported job file version\n",
    "job_file_seed_mismatch": "error: job file result key does not match seed\n",
    "job_file_mismatch": "error: job file metadata does not match header\n",
    "job_file_invalid": "error: invalid or unreadable job file\n",
}


def _needs_xwing_for_decode(case: dict[str, Any]) -> bool:
    try:
        doc = json.loads(case["job_file_json"])
    except ValueError:
        return False
    if not isinstance(doc, dict):
        return False
    rk = doc.get("result_key")
    return (
        isinstance(rk, dict)
        and rk.get("suite") == formats.SUITE_XWING
        and "private_seed" in rk
        and "external" not in rk
    )


def _secret_markers(case: dict[str, Any]) -> list[str]:
    markers: list[str] = ["private_seed"]
    try:
        doc = json.loads(case["job_file_json"])
    except ValueError:
        return markers
    if not isinstance(doc, dict):
        return markers
    rk = doc.get("result_key")
    if isinstance(rk, dict):
        seed_b64 = rk.get("private_seed")
        if isinstance(seed_b64, str):
            markers.append(seed_b64)
            try:
                markers.append(base64.b64decode(seed_b64).hex())
            except ValueError:
                pass
        external = rk.get("external")
        if isinstance(external, str) and external:
            markers.append(external)
    return markers


def test_batch_jobs_fixture_has_all_41_cases() -> None:
    assert FIXTURE["set"] == "job file"
    assert len(CASES) == 41
    assert len({case["variant"] for case in CASES}) == 41
    accepted = [case for case in CASES if case["expect"]["accepted"]]
    refused = [case for case in CASES if not case["expect"]["accepted"]]
    assert len(accepted) == 13
    assert len(refused) == 28
    for case in accepted:
        expect = case["expect"]
        assert isinstance(expect["written_as_read"], bool)
        if not expect["written_as_read"]:
            assert isinstance(expect["writer_json"], str)
    for case in refused:
        rule = case["expect"]["rule"]
        assert rule in _REFUSED_RULE_TO_SDK_REASON, f"unmapped rule: {rule}"


@pytest.mark.parametrize("case", CASES, ids=[case["variant"] for case in CASES])
def test_batch_job_file_reader_and_writer(case: dict[str, Any]) -> None:
    raw = case["job_file_json"].encode("utf-8")
    expect = case["expect"]

    if _needs_xwing_for_decode(case) and not xwing_here():
        with pytest.raises(SealedCryptoUnavailableError) as unavailable:
            jobfile.decode_job_file(raw)
        assert unavailable.value.reason == "xwing_unavailable"
        return

    if not expect["accepted"]:
        expected_reason = _REFUSED_RULE_TO_SDK_REASON[expect["rule"]]
        with pytest.raises(SealedJobFileError) as caught:
            jobfile.decode_job_file(raw)
        assert caught.value.reason == expected_reason, (
            f"{case['variant']}: got {caught.value.reason!r} ({caught.value})"
        )
        if expect["reason"] == "job_file_newer":
            assert "newer" in str(caught.value)
        elif expect["rule"] == "version":
            assert "newer" not in str(caught.value)
        for marker in _secret_markers(case):
            if marker != "private_seed":
                assert marker not in str(caught.value)
        return

    job = jobfile.decode_job_file(raw)
    expected_bytes = (
        raw if expect["written_as_read"] else expect["writer_json"].encode("ascii")
    )
    written = jobfile.encode_job_file(job)
    assert written == expected_bytes
    assert jobfile.job_file_bytes(job) == expected_bytes
    assert written.isascii()
    assert not written.endswith(b"\n")
    assert jobfile.decode_job_file(written) == job

    if "result_key" in case:
        rk_vector = case["result_key"]
        if "seed_hex" in rk_vector:
            seed = bytes.fromhex(rk_vector["seed_hex"])
            assert job.result_key.private_seed == seed
            derived_priv, derived_pub = crypto.derive_key_pair(job.result_key.suite, seed)
            assert derived_priv == bytes.fromhex(rk_vector["private_hex"])
            assert derived_pub == base64.b64decode(rk_vector["public_b64"])
            assert job.result_key.public_key == derived_pub

    if "answer" in case:
        view = engine.view_of(job)
        returned = case["answer"]["returned_json"].encode("utf-8")
        checked = checks.check_partial_answers([returned], view)
        assert len(checked) == 1
        assert checked[0].index == 0
        if job.result_key.private_seed is not None:
            private_key = engine.result_key_of(job, None)
        else:
            private_key = bytes.fromhex(case["result_key"]["private_hex"])
        if job.result_key.suite == formats.SUITE_XWING and not xwing_here():
            with pytest.raises(SealedCryptoUnavailableError) as unavailable:
                checks.open_answer(checked[0], view, private_key)
            assert unavailable.value.reason == "xwing_unavailable"
        else:
            opened = checks.open_answer(checked[0], view, private_key)
            assert opened == case["answer"]["plaintext"].encode("utf-8")


@pytest.mark.parametrize("case", CASES, ids=[case["variant"] for case in CASES])
def test_batch_job_file_cli_inspect(
    case: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = case["job_file_json"].encode("utf-8")
    expect = case["expect"]
    job_path = tmp_path / "orders.sealed.json"
    job_path.write_bytes(raw)

    rc = cli.main(["batch", "inspect", str(job_path)])
    captured = capsys.readouterr()

    assert job_path.read_bytes() == raw
    combined = captured.out + captured.err
    assert str(tmp_path) not in combined
    for marker in _secret_markers(case):
        assert marker not in combined

    if _needs_xwing_for_decode(case) and not xwing_here():
        assert rc == 1
        assert captured.out == ""
        assert captured.err == "error: required X-Wing cryptographic support is unavailable\n"
        return

    if not expect["accepted"]:
        expected_reason = _REFUSED_RULE_TO_SDK_REASON[expect["rule"]]
        assert rc == 1
        assert captured.out == ""
        assert captured.err == _SDK_REASON_TO_CLI_STDERR[expected_reason]
        return

    doc = json.loads(case["job_file_json"])
    parsed_header = formats.parse_header(base64.b64decode(doc["header"]))
    expected_payload = {
        "batch_id": doc["batch_id"],
        "state": doc["state"],
        "count": doc["count"],
        "suite": parsed_header.suite,
        "result_suite": parsed_header.result_suite,
    }
    expected_line = (
        json.dumps(expected_payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    )
    assert rc == 0
    assert captured.err == ""
    assert captured.out == expected_line
    assert list(json.loads(captured.out)) == [
        "batch_id",
        "state",
        "count",
        "suite",
        "result_suite",
    ]
    for custom_id in doc.get("custom_ids", ()):
        assert custom_id not in combined
