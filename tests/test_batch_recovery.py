"""Recovery, replacement, partial-result, epoch-label, and 10 MiB limit tests."""

from __future__ import annotations

import base64
import functools
import json
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("cryptography")

from sealed_standin import (
    API_KEY,
    NOW,
    ROOT,
    Checker,
    Job,
    StandIn,
    error,
    json_response,
)
from sealed_xwing import xwing_here

import trustedrouter.batches as batches_module
from trustedrouter import (
    AsyncTrustedRouter,
    TrustedRouter,
    _sealed_engine,
    _sealed_formats,
    _sealed_trust,
    _transport,
)
from trustedrouter._sealed_formats import (
    CREATE_BODY_SUFFIX,
    MAX_CREATE_BODY_BYTES,
    SUITE_X25519,
    SUITE_XWING,
    SealBlock,
    create_body_prefix,
    encode_seal_block,
    parse_sealed_create,
    suite_info,
)
from trustedrouter._sealed_jobfile import read_job_file
from trustedrouter.batches import (
    ReplacedBatch,
    SealedBatchReadError,
    SealedBatchResult,
    SealedCheckError,
    SealedCreateRefusedError,
    SealedCreateUncertainError,
    SealedFormatError,
    SealedJobFileError,
)

REQUESTS = [
    {
        "custom_id": f"item-{i}",
        "body": {"messages": [{"role": "user", "content": f"prompt {i}"}], "max_tokens": 8},
    }
    for i in range(3)
]
ENDPOINT = "/v1/chat/completions"
MODEL = "meta-llama/llama-3.3-70b-instruct"
POOL_MODEL = "trustedrouter/professional"
POOL_TERMS = {"max_price": "150%", "finish_within": "2d"}


@dataclass
class World:
    standin: StandIn
    checker: Checker
    clock: dict[str, float]
    pauses: list[float] = field(default_factory=list)

    def client(self, api_key: str = API_KEY) -> TrustedRouter:
        return TrustedRouter(
            api_key=api_key,
            base_url=f"{ROOT}/v1",
            telemetry=False,
            client=httpx.Client(transport=httpx.MockTransport(self.standin.handler)),
        )

    def async_client(self, api_key: str = API_KEY) -> AsyncTrustedRouter:
        return AsyncTrustedRouter(
            api_key=api_key,
            base_url=f"{ROOT}/v1",
            telemetry=False,
            client=httpx.AsyncClient(transport=httpx.MockTransport(self.standin.handler)),
        )

    def posts(self) -> list[bytes]:
        return [r.content for r in self.standin.seen if r.method == "POST"]


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    standin = StandIn()
    checker = Checker(standin)
    state = World(standin, checker, {"now": float(NOW)})
    monkeypatch.setattr(_sealed_trust, "production_checker", lambda: checker)
    # The time of day, which a test can set by hand ("set"), and the clock that
    # a call's time is counted on, which starts anywhere and only runs.
    monkeypatch.setattr(batches_module, "_clock",
                        lambda: state.clock["now"] + state.clock.get("set", 0.0))
    monkeypatch.setattr(batches_module, "_elapsed", lambda: state.clock["now"] - NOW)

    def pause(seconds: float) -> None:
        state.pauses.append(seconds)
        state.clock["now"] += seconds

    async def apause(seconds: float) -> None:
        pause(seconds)

    monkeypatch.setattr(_transport, "pause", pause)
    monkeypatch.setattr(_transport, "apause", apause)
    return state


def body_path(path: Path) -> Path:
    return path.parent / (path.name[:-5] + ".body")


def _create(world: World, path: Path, **kwargs: Any) -> batches_module.SealedBatchJob:
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT,
        "model": MODEL,
        "requests": REQUESTS,
        "job_file": path,
    }
    arguments.update(kwargs)
    return world.client().batches.create(**arguments)


def _uncertain(world: World, path: Path, **kwargs: Any) -> None:
    def drop(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer", request=request)

    world.standin.create_answers.extend([drop] * 20)
    with pytest.raises(SealedCreateUncertainError):
        _create(world, path, timeout=5, **kwargs)
    world.standin.create_answers.clear()


def _stored(world: World, index: int = 0) -> Job:
    return world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[index],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )


def _ok(document: object, request: httpx.Request) -> httpx.Response:
    return json_response(200, document)


# --- replaces on accepted files and idempotent resend -------------------------


def test_replaces_rejects_accepted_job_file_before_network_or_writes(
    world: World, tmp_path: Path
) -> None:
    accepted = tmp_path / "accepted.sealed.json"
    _create(world, accepted)
    assert read_job_file(accepted).state == "accepted"

    seen_before = len(world.standin.seen)
    replacement = tmp_path / "replacement.sealed.json"
    with pytest.raises(SealedJobFileError) as caught:
        _create(world, replacement, replaces=accepted)
    assert caught.value.reason == "already_accepted" and caught.value.path == accepted
    assert len(world.standin.seen) == seen_before
    assert not replacement.exists() and not body_path(replacement).exists()

    # Accepted resend remains idempotent with zero network and zero file writes.
    before_bytes = accepted.read_bytes()
    resent = world.client().batches.create(job_file=accepted)
    assert resent.state == "accepted"
    assert len(world.standin.seen) == seen_before
    assert accepted.read_bytes() == before_bytes

    # Both sides of the rule: a refused job file IS allowed as replaces=.
    refused = tmp_path / "refused.sealed.json"

    def refuse(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        del world.standin.jobs[job.batch_id]
        return json_response(
            409,
            {"error": {"code": "sealing_key_expired", "refusal": world.standin.refusal(job)}},
        )

    world.standin.create_answers.append(refuse)
    with pytest.raises(SealedCreateRefusedError):
        _create(world, refused)
    assert read_job_file(refused).state == "refused"
    replaced = _create(world, replacement, replaces=refused)
    assert replaced.state == "accepted"
    replaces_info = read_job_file(replacement).replaces
    assert replaces_info is not None
    assert replaces_info.batch_id == read_job_file(refused).batch_id


async def test_async_replaces_rejects_accepted_job_file_and_keeps_resend_idempotent(
    world: World, tmp_path: Path
) -> None:
    client = world.async_client()
    accepted = tmp_path / "accepted.sealed.json"
    await client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=accepted
    )
    seen_before = len(world.standin.seen)
    replacement = tmp_path / "replacement.sealed.json"
    with pytest.raises(SealedJobFileError) as caught:
        await client.batches.create(
            endpoint=ENDPOINT,
            model=MODEL,
            requests=REQUESTS,
            job_file=replacement,
            replaces=accepted,
        )
    assert caught.value.reason == "already_accepted" and caught.value.path == accepted
    assert len(world.standin.seen) == seen_before
    assert not replacement.exists() and not body_path(replacement).exists()

    resent = await client.batches.create(job_file=accepted)
    assert resent.state == "accepted" and len(world.standin.seen) == seen_before


# --- retaining replacement acceptance across refresh and wait -----------------


def test_replacement_acceptance_retained_across_refresh_empty_reads_and_errors(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    job = _create(world, second, replaces=first)
    old = _stored(world, 0)
    current = world.standin.jobs[job.id]
    other = world.standin.epochs["other-epoch"]

    # First refresh verifies the replaced batch's receipt.
    status = job.refresh()
    assert status.replaced is not None
    assert (status.replaced.accepted, status.replaced.evidence, status.replaced.job_file_found) == (
        True,
        "receipt",
        True,
    )

    # Later empty (404) read for the replaced batch retains earlier acceptance.
    running_second = {
        "id": job.id,
        "status": "in_progress",
        "sealed": True,
        "seal": world.standin.seal_object(current),
    }
    world.standin.read_answers.extend(
        [functools.partial(_ok, running_second), lambda r: error(404, "not_found")]
    )
    status = job.refresh()
    assert status.replaced is not None
    assert (status.replaced.accepted, status.replaced.evidence, status.replaced.job_file_found) == (
        True,
        "receipt",
        True,
    )

    # Removing the replaced job file updates job_file_found while keeping acceptance.
    first.unlink()
    world.standin.read_answers.extend(
        [
            functools.partial(_ok, running_second),
            lambda r: json_response(
                200,
                {
                    "id": old.batch_id,
                    "status": "in_progress",
                    "sealed": True,
                    "seal": world.standin.seal_object(old, sign_with=other),
                },
            ),
        ]
    )
    status = job.refresh()
    assert status.replaced is not None
    assert (status.replaced.accepted, status.replaced.evidence, status.replaced.job_file_found) == (
        True,
        "receipt",
        False,
    )

    # Later 404 error on the new job retains replacement acceptance on the error.
    world.standin.read_answers.extend(
        [lambda r: error(404, "not_found"), lambda r: error(404, "not_found")]
    )
    with pytest.raises(SealedBatchReadError) as caught:
        job.refresh()
    assert isinstance(caught.value.replaced, ReplacedBatch)
    assert caught.value.replaced.accepted and caught.value.replaced.evidence == "receipt"
    assert not caught.value.replaced.job_file_found
    assert "was accepted after all" in str(caught.value)

    # Later bad final summary still raises SealedCheckError and retains replacement acceptance.
    world.standin.read_answers.extend(
        [
            lambda r: world.standin.finished_read(
                current, summary=world.standin.summary(current, sign_with=other)
            ),
            lambda r: error(404, "not_found"),
        ]
    )
    with pytest.raises(SealedCheckError) as check_err:
        job.refresh()
    assert (check_err.value.check, check_err.value.reason) == (1, "summary_signature")
    assert isinstance(check_err.value.replaced, ReplacedBatch)
    assert check_err.value.replaced.accepted and check_err.value.replaced.evidence == "receipt"


def test_replacement_acceptance_retained_across_wait_empty_reads_errors_and_timeout(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    job = _create(world, second, replaces=first)
    old = _stored(world, 0)
    current = world.standin.jobs[job.id]

    running_second = {
        "id": job.id,
        "status": "in_progress",
        "sealed": True,
        "seal": world.standin.seal_object(current),
    }
    running_first = {
        "id": old.batch_id,
        "status": "in_progress",
        "sealed": True,
        "seal": world.standin.seal_object(old),
    }

    # Poll 1 finds replaced accepted; poll 2 gets 404 for replaced and completes.
    world.standin.read_answers.extend(
        [
            functools.partial(_ok, running_second),
            functools.partial(_ok, running_first),
            lambda r: world.standin.finished_read(current),
            lambda r: error(404, "not_found"),
        ]
    )
    completed = world.client().batches.open(second).wait(timeout=30)
    assert completed.ended and completed.replaced is not None
    assert (completed.replaced.accepted, completed.replaced.evidence) == (True, "receipt")

    # Poll 1 finds replaced accepted; poll 2 gets 404 for replaced and wait times out.
    world.standin.read_answers.extend(
        [
            functools.partial(_ok, running_second),
            functools.partial(_ok, running_first),
            functools.partial(_ok, running_second),
            lambda r: error(404, "not_found"),
        ]
    )
    with pytest.raises(SealedBatchReadError) as timed_out:
        world.client().batches.open(second).wait(timeout=4)
    assert world.standin.read_answers == []
    assert timed_out.value.outcome == "timeout"
    assert isinstance(timed_out.value.replaced, ReplacedBatch)
    assert timed_out.value.replaced.accepted and timed_out.value.replaced.evidence == "receipt"
    assert "was accepted after all" in str(timed_out.value)

    # Poll 1 finds replaced accepted; poll 2 errors on new job with 410 and 404 on replaced.
    world.standin.read_answers.extend(
        [
            functools.partial(_ok, running_second),
            functools.partial(_ok, running_first),
            lambda r: error(410, "batch_deleted"),
            lambda r: error(404, "not_found"),
        ]
    )
    with pytest.raises(SealedBatchReadError) as deleted:
        world.client().batches.open(second).wait(timeout=30)
    assert deleted.value.outcome == "deleted"
    assert isinstance(deleted.value.replaced, ReplacedBatch)
    assert deleted.value.replaced.accepted and deleted.value.replaced.evidence == "receipt"


async def test_async_replacement_acceptance_retained_across_refresh_and_wait(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    client = world.async_client()
    job = await client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=second, replaces=first
    )
    _stored(world, 0)
    current = world.standin.jobs[job.id]

    status = await job.refresh()
    assert status.replaced is not None and status.replaced.accepted

    running_second = {
        "id": job.id,
        "status": "in_progress",
        "sealed": True,
        "seal": world.standin.seal_object(current),
    }
    world.standin.read_answers.extend(
        [functools.partial(_ok, running_second), lambda r: error(404, "not_found")]
    )
    with pytest.raises(SealedBatchReadError) as timed_out:
        await job.wait(timeout=1)
    assert timed_out.value.outcome == "timeout"
    assert isinstance(timed_out.value.replaced, ReplacedBatch)
    assert timed_out.value.replaced.accepted and timed_out.value.replaced.evidence == "receipt"


# --- bad final summary with independent verified receipt or answer ------------


@pytest.mark.parametrize("mode", ["receipt", "answer", "malformed_final_with_answer"])
def test_bad_final_summary_reported_while_independent_evidence_proves_acceptance(
    world: World, tmp_path: Path, mode: str
) -> None:
    path = tmp_path / f"{mode}.sealed.json"
    _uncertain(world, path)
    stored = _stored(world)
    other = world.standin.epochs["other-epoch"]
    bad_summary = json.loads(world.standin.summary(stored, sign_with=other))
    seal = world.standin.seal_object(stored)

    if mode == "receipt":
        document: dict[str, Any] = {
            "id": stored.batch_id,
            "status": "completed",
            "sealed": True,
            "seal": seal,
            "final": bad_summary,
            "results": [],
        }
        expected_exc: type[Exception] = SealedCheckError
    elif mode == "answer":
        document = {
            "id": stored.batch_id,
            "status": "completed",
            "sealed": True,
            "final": bad_summary,
            "results": [{"bad": "entry"}, world.standin.answer(stored, 0)],
        }
        expected_exc = SealedCheckError
    else:
        document = {
            "id": stored.batch_id,
            "status": "completed",
            "sealed": True,
            "final": "not-an-object",
            "results": [{"bad": "entry"}, world.standin.answer(stored, 1)],
        }
        expected_exc = SealedFormatError

    world.standin.read_answers.append(functools.partial(_ok, document))
    job = world.client().batches.open(path)
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        with pytest.raises(expected_exc):
            job.refresh()
    # Internal evidence-only scans must never emit warnings.
    assert recorded == []
    saved = read_job_file(path)
    assert saved.state == "accepted" and not body_path(path).exists()
    if mode == "receipt":
        assert saved.receipt == base64.b64decode(seal["receipt"])
    else:
        assert saved.receipt is None


async def test_async_bad_final_summary_reported_while_independent_evidence_accepts(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "async-bad-final.sealed.json"
    _uncertain(world, path)
    stored = _stored(world)
    other = world.standin.epochs["other-epoch"]
    bad_summary = json.loads(world.standin.summary(stored, sign_with=other))

    # Refresh with bad summary + valid answer accepts while still reporting check 1 failure.
    document = {
        "id": stored.batch_id,
        "status": "completed",
        "sealed": True,
        "final": bad_summary,
        "results": [world.standin.answer(stored, 2)],
    }
    world.standin.read_answers.append(functools.partial(_ok, document))
    job = world.async_client().batches.open(path)
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        with pytest.raises(SealedCheckError) as caught:
            await job.refresh()
    assert (caught.value.check, caught.value.reason) == (1, "summary_signature")
    assert recorded == []
    assert read_job_file(path).state == "accepted" and not body_path(path).exists()

    # results() on a sealed job with bad final summary + valid receipt accepts while yielding none.
    second = tmp_path / "async-results-bad-final.sealed.json"
    _uncertain(world, second)
    stored2 = _stored(world, -1)
    assert stored2.batch_id == read_job_file(second).batch_id
    seal2 = world.standin.seal_object(stored2)
    bad_summary2 = json.loads(world.standin.summary(stored2, sign_with=other))
    doc2 = {
        "id": stored2.batch_id,
        "status": "completed",
        "sealed": True,
        "seal": seal2,
        "final": bad_summary2,
        "results": [world.standin.answer(stored2, i) for i in range(3)],
    }
    world.standin.read_answers.append(functools.partial(_ok, doc2))
    job2 = world.async_client().batches.open(second)
    with warnings.catch_warnings(record=True) as recorded2:
        warnings.simplefilter("always")
        with pytest.raises(SealedCheckError) as caught2:
            _ = [r async for r in job2.results()]
    assert (caught2.value.check, caught2.value.reason) == (1, "summary_signature")
    assert recorded2 == []
    assert read_job_file(second).state == "accepted"
    assert read_job_file(second).receipt == base64.b64decode(seal2["receipt"])


# --- partial_results validation, diagnostics, duplicates, opening failures ----


async def test_partial_results_reports_every_rejection_in_one_structured_warning(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "partial.sealed.json"
    job = _create(world, path)
    async_job = world.async_client().batches.open(path)
    standin = world.standin
    stored = standin.jobs[job.id]
    other = standin.epochs["other-epoch"]
    wrong_enc = bytes(1120 if job.result_suite == SUITE_X25519 else 32)
    other_pub = standin.epochs["epoch"].keys[job.result_suite][1]

    # Answer 1 is validly signed by the job's epoch but sealed to the wrong key -> answer_open.
    standin.seal_answer_to[1] = other_pub
    unopenable = standin.answer(stored, 1)
    standin.seal_answer_to.clear()

    entries: list[Any] = [
        standin.answer(stored, 2),  # pos 0: good (index 2)
        "not-an-object",  # pos 1: answer_spelling
        standin.answer(stored, 5, plaintext=b'{"custom_id":"item-5"}'),  # pos 2: answer_index
        standin.answer(stored, 0, run="9-1"),  # pos 3: answer_run
        standin.answer(stored, 0, enc_in_place=wrong_enc),  # pos 4: answer_enc_length
        standin.answer(stored, 0, sign_with=other),  # pos 5: answer_signature
        unopenable,  # pos 6: answer_open
        standin.answer(stored, 0),  # pos 7: good (index 0)
    ]
    payload = {"id": job.id, "sealed": True, "partial": True, "results": entries}

    # Sync
    standin.read_answers.append(functools.partial(_ok, payload))
    with pytest.warns(UserWarning) as sync_warnings:
        sync_results = list(job.partial_results())
    assert len(sync_warnings) == 1
    assert all(isinstance(r, SealedBatchResult) and r.partial for r in sync_results)
    assert [r.index for r in sync_results] == [0, 2]
    message = str(sync_warnings[0].message)
    assert (
        "1:answer_spelling, 2:answer_index, 3:answer_run, "
        "4:answer_enc_length, 5:answer_signature, 6:answer_open"
    ) in message
    # No secrets or request content in warning.
    seed = read_job_file(path).result_key.private_seed
    assert seed is not None and base64.b64encode(seed).decode() not in message
    assert "item-0" not in message and "prompt 0" not in message

    # Async
    standin.read_answers.append(functools.partial(_ok, payload))
    with pytest.warns(UserWarning) as async_warnings:
        async_results = [r async for r in async_job.partial_results()]
    assert len(async_warnings) == 1
    assert [r.index for r in async_results] == [0, 2]
    assert str(async_warnings[0].message) == message


async def test_partial_results_pool_duplicates_and_opening_fallback(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "pool.sealed.json"
    job = _create(world, path, model=POOL_MODEL, pool=POOL_TERMS)
    async_job = world.async_client().batches.open(path)
    standin = world.standin
    stored = standin.jobs[job.id]
    other = standin.epochs["other-epoch"]
    wrong_enc = bytes(1120 if job.result_suite == SUITE_X25519 else 32)

    # 1. Invalid duplicates following a valid Pool run MUST each be reported at original position.
    invalid_dups: list[Any] = [
        standin.answer(stored, 0, run="9-1"),  # pos 0: valid
        standin.answer(stored, 0, run="9-2", sign_with=other),  # pos 1: answer_signature
        standin.answer(stored, 0, run=""),  # pos 2: answer_run
        standin.answer(stored, 0, run="9-3", enc_in_place=wrong_enc),  # pos 3: answer_enc_length
        {"index": 0, "run": "01-1"},  # pos 4: answer_spelling
    ]
    payload = {"id": job.id, "sealed": True, "partial": True, "results": invalid_dups}
    standin.read_answers.append(functools.partial(_ok, payload))
    with pytest.warns(UserWarning) as recorded:
        got = list(job.partial_results())
    assert len(recorded) == 1
    assert [(r.index, r.run, r.partial) for r in got] == [(0, "9-1", True)]
    assert (
        "1:answer_signature, 2:answer_run, 3:answer_enc_length, 4:answer_spelling"
        in str(recorded[0].message)
    )

    # 2. Multiple valid Pool runs for an index deduplicate cleanly with NO warning.
    valid_dups = [standin.answer(stored, 0, run="9-1"), standin.answer(stored, 0, run="9-2")]
    valid_payload = {"id": job.id, "sealed": True, "partial": True, "results": valid_dups}
    standin.read_answers.append(functools.partial(_ok, valid_payload))
    with warnings.catch_warnings(record=True) as clean:
        warnings.simplefilter("always")
        got_clean = [r async for r in async_job.partial_results()]
    assert clean == []
    assert [(r.index, r.run) for r in got_clean] == [(0, "9-1")]

    # 3. Valid-signature Pool run failing to open falls back to next valid run and reports pos 0.
    other_pub = standin.epochs["epoch"].keys[job.result_suite][1]
    standin.seal_answer_to[0] = other_pub
    bad_open = standin.answer(stored, 0, run="9-1")
    standin.seal_answer_to.clear()
    good_fallback = standin.answer(stored, 0, run="9-2")
    fallback_payload = {
        "id": job.id,
        "sealed": True,
        "partial": True,
        "results": [bad_open, good_fallback],
    }
    standin.read_answers.append(functools.partial(_ok, fallback_payload))
    with pytest.warns(UserWarning, match=r"0:answer_open") as fb_warn:
        got_fb = [r async for r in async_job.partial_results()]
    assert len(fb_warn) == 1
    assert [(r.index, r.run, r.partial) for r in got_fb] == [(0, "9-2", True)]

    # 4. Sealed job: verified unopenable answer still proves acceptance; all-forged does not.
    uncertain_open = tmp_path / "uncertain-open.sealed.json"
    _uncertain(world, uncertain_open, model=POOL_MODEL, pool=POOL_TERMS)
    stored_open = _stored(world, len(world.posts()) - 1)
    standin.seal_answer_to[0] = standin.epochs["epoch"].keys[stored_open.parsed.result_suite][1]
    signed_unopenable = standin.answer(stored_open, 0, run="9-1")
    standin.seal_answer_to.clear()
    standin.read_answers.append(
        functools.partial(
            _ok,
            {
                "id": stored_open.batch_id,
                "sealed": True,
                "partial": True,
                "results": [signed_unopenable],
            },
        )
    )
    with pytest.warns(UserWarning, match=r"0:answer_open") as open_warn:
        assert list(world.client().batches.open(uncertain_open).partial_results()) == []
    assert len(open_warn) == 1
    assert read_job_file(uncertain_open).state == "accepted"

    uncertain_forged = tmp_path / "uncertain-forged.sealed.json"
    _uncertain(world, uncertain_forged, model=POOL_MODEL, pool=POOL_TERMS)
    stored_forged = _stored(world, len(world.posts()) - 1)
    standin.read_answers.append(
        functools.partial(
            _ok,
            {
                "id": stored_forged.batch_id,
                "sealed": True,
                "partial": True,
                "results": [standin.answer(stored_forged, 0, run="9-1", sign_with=other)],
            },
        )
    )
    with pytest.warns(UserWarning, match=r"0:answer_signature"):
        assert list(world.client().batches.open(uncertain_forged).partial_results()) == []
    assert read_job_file(uncertain_forged).state == "sealed"


# --- receipt and refusal epoch label validation in flows ----------------------


async def test_wrong_epoch_receipt_and_refusal_rejected_while_signatures_stay_required(
    world: World, tmp_path: Path
) -> None:
    standin = world.standin
    other_epoch = standin.epochs["other-epoch"]

    # 1. Create reply with valid signature but mismatched seal.epoch is not accepted.
    def wrong_epoch_receipt(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        seal = {**standin.seal_object(job), "epoch": other_epoch.id}
        return json_response(
            202,
            {"id": job.batch_id, "status": "validating", "sealed": True, "seal": seal},
        )

    standin.create_answers.extend([wrong_epoch_receipt] * 5)
    p1 = tmp_path / "wrong-epoch-receipt.sealed.json"
    with pytest.raises(SealedCreateUncertainError) as caught:
        _create(world, p1, timeout=5)
    assert "(receipt_epoch)" in str(caught.value)
    assert read_job_file(p1).state == "sealed"
    standin.create_answers.clear()

    # 2. Refusal with valid signature but mismatched refusal.epoch is not trusted as refused.
    def wrong_epoch_refusal(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        del standin.jobs[job.batch_id]
        refusal = {**standin.refusal(job), "epoch": other_epoch.id}
        return json_response(409, {"error": {"code": "sealing_key_expired", "refusal": refusal}})

    standin.create_answers.extend([wrong_epoch_refusal] * 5)
    p2_timeout = tmp_path / "wrong-epoch-refusal-timeout.sealed.json"
    with pytest.raises(SealedCreateUncertainError) as refusal_err:
        _create(world, p2_timeout, timeout=5)
    assert "(refusal_epoch)" in str(refusal_err.value)
    assert read_job_file(p2_timeout).state == "sealed"
    standin.create_answers.clear()

    standin.create_answers.append(wrong_epoch_refusal)
    p2 = tmp_path / "wrong-epoch-refusal.sealed.json"
    job2 = await world.async_client().batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=p2
    )
    assert job2.state == "accepted" and len(world.posts()) >= 2

    # 3. Running refresh with valid signature but wrong seal.epoch does not accept.
    p3 = tmp_path / "running-wrong-epoch.sealed.json"
    _uncertain(world, p3)
    stored3 = _stored(world, len(world.posts()) - 1)
    bad_seal = {**standin.seal_object(stored3), "epoch": other_epoch.id}
    standin.read_answers.append(
        functools.partial(
            _ok,
            {"id": stored3.batch_id, "status": "in_progress", "sealed": True, "seal": bad_seal},
        )
    )
    status = await world.async_client().batches.open(p3).refresh()
    assert (status.receipt_verified, status.state) == (False, "sealed")


# --- 10 MiB create body limit: exact limit and one-over wire overhead ---------


def _exact_limit_inputs(world: World) -> tuple[str, list[dict[str, Any]]]:
    """Return (model, [request]) whose actual sealed wire body is exactly 10 MiB."""
    suite = SUITE_XWING if xwing_here() else SUITE_X25519
    info = suite_info(suite)
    key_id = world.standin.current.keys[suite][2]
    seal_block = encode_seal_block(
        SealBlock(
            suite,
            key_id,
            bytes(info.enc_bytes),
            bytes(16),
            suite,
            bytes(info.public_bytes),
            1,
        )
    )
    base_prefix = create_body_prefix(
        endpoint=ENDPOINT, model="m", seal_block=seal_block, pool=None
    )
    base_overhead = len(base_prefix) + len(CREATE_BODY_SUFFIX) + 2
    pad = (-base_overhead) % 4
    exact_model = "m" * (1 + pad)
    exact_prefix_len = len(base_prefix) + pad
    b64_budget = MAX_CREATE_BODY_BYTES - exact_prefix_len - len(CREATE_BODY_SUFFIX) - 2
    assert b64_budget % 4 == 0
    ciphertext_len = (b64_budget // 4) * 3
    plaintext_len = ciphertext_len - 16
    shell = {"custom_id": "r0", "body": {"d": ""}}
    shell_len = len(json.dumps(shell, separators=(",", ":")).encode("utf-8"))
    req: dict[str, Any] = {"custom_id": "r0", "body": {"d": "a" * (plaintext_len - shell_len)}}
    assert len(json.dumps(req, separators=(",", ":")).encode("utf-8")) == plaintext_len
    return exact_model, [req]


async def test_create_body_exact_10_mib_and_one_byte_over_with_wire_overhead(
    world: World, tmp_path: Path
) -> None:
    assert _sealed_formats.MAX_CREATE_BODY_BYTES == 10 * 1024 * 1024
    assert vars(_sealed_engine)["MAX_CREATE_BODY_BYTES"] == 10 * 1024 * 1024

    exact_model, exact_requests = _exact_limit_inputs(world)

    # 1. Exact 10 MiB sealed wire body succeeds on create and parses cleanly.
    exact_path = tmp_path / "exact.sealed.json"
    job = _create(world, exact_path, model=exact_model, requests=exact_requests)
    assert job.state == "accepted"
    wire_body = world.posts()[-1]
    assert len(wire_body) == 10 * 1024 * 1024
    parsed = parse_sealed_create(wire_body)
    assert parsed.model == exact_model and len(parsed.requests) == 1

    # 2. One byte over 10 MiB on create (sync & async) is refused before writes or POST.
    one_over_model = exact_model + "m"
    posts_before = len(world.posts())
    over_sync = tmp_path / "over-sync.sealed.json"
    with pytest.raises(SealedFormatError) as caught:
        _create(world, over_sync, model=one_over_model, requests=exact_requests)
    assert caught.value.reason == "create_too_large"
    assert "10 MiB" in str(caught.value) and "first 0 of the 1 requests fit" in str(caught.value)
    assert len(world.posts()) == posts_before
    assert not over_sync.exists() and not body_path(over_sync).exists()

    over_async = tmp_path / "over-async.sealed.json"
    with pytest.raises(SealedFormatError) as async_caught:
        await world.async_client().batches.create(
            endpoint=ENDPOINT, model=one_over_model, requests=exact_requests, job_file=over_async
        )
    assert async_caught.value.reason == "create_too_large" and "10 MiB" in str(async_caught.value)
    assert len(world.posts()) == posts_before
    assert not over_async.exists() and not body_path(over_async).exists()

    # 3. Reader refuses 10 MiB + 1 byte.
    with pytest.raises(SealedFormatError) as parse_err:
        parse_sealed_create(wire_body + b" ")
    assert parse_err.value.reason == "create_too_large"

    # 4. Exact 10 MiB stored body resends cleanly; 10 MiB + 1 stored body is refused before send.
    resend_path = tmp_path / "resend-exact.sealed.json"
    _uncertain(world, resend_path, model=exact_model, requests=exact_requests)
    stored_body = body_path(resend_path)
    assert stored_body.stat().st_size == 10 * 1024 * 1024

    # Oversize by 1 byte -> refused by resend without any POST.
    saved_bytes = stored_body.read_bytes()
    stored_body.write_bytes(saved_bytes + b" ")
    posts_before_resend = len(world.posts())
    with pytest.raises(SealedJobFileError) as resend_err:
        world.client().batches.create(job_file=resend_path)
    assert resend_err.value.reason == "body_invalid"
    assert len(world.posts()) == posts_before_resend

    # Restoring exact 10 MiB body allows resend to succeed.
    stored_body.write_bytes(saved_bytes)
    resent = await world.async_client().batches.create(job_file=resend_path)
    assert resent.state == "accepted" and not stored_body.exists()
