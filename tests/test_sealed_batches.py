"""The sealed batch client against a stand-in gateway (tests/sealed_standin.py).

Each test plays one of step 4's answers to a create, a read or a delete, and
checks what the client then does: what it sends (the same bytes, never a
second sealing by itself), what the job file says, and what it reports.
"""

from __future__ import annotations

import base64
import dataclasses
import functools
import inspect
import json
import logging
import os
import stat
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
    StandIn,
    error,
    json_response,
    unknown_field_seal,
)

import trustedrouter
import trustedrouter.batches as batches_module
from trustedrouter import (
    AsyncTrustedRouter,
    TrustedRouter,
    _sealed_crypto,
    _sealed_engine,
    _sealed_trust,
    _transport,
)
from trustedrouter._sealed_formats import SUITE_X25519, SUITE_XWING
from trustedrouter._sealed_jobfile import read_job_file
from trustedrouter.batches import (
    Batches,
    SealedBatchesNotTakenError,
    SealedBatchReadError,
    SealedCheckError,
    SealedCreateError,
    SealedCreateRefusedError,
    SealedCreateUncertainError,
    SealedCryptoUnavailableError,
    SealedFormatError,
    SealedJobFileError,
    SealedRequestRejectedError,
    SealingKeyError,
)

REQUESTS = [
    {
        "custom_id": f"request-{i}",
        "body": {"messages": [{"role": "user", "content": f"hello {i}"}], "max_tokens": 8},
    }
    for i in range(3)
]
ENDPOINT = "/v1/chat/completions"
MODEL = "meta-llama/llama-3.3-70b-instruct"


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

    def key_fetches(self) -> int:
        return sum(1 for r in self.standin.seen if r.url.path == "/sealing-key")


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    standin = StandIn()
    checker = Checker(standin)
    state = World(standin, checker, {"now": float(NOW)})
    monkeypatch.setattr(_sealed_trust, "production_checker", lambda: checker)
    monkeypatch.setattr(batches_module, "_clock", lambda: state.clock["now"])

    def pause(seconds: float) -> None:
        state.pauses.append(seconds)
        state.clock["now"] += seconds

    async def apause(seconds: float) -> None:
        pause(seconds)

    monkeypatch.setattr(_transport, "pause", pause)
    monkeypatch.setattr(_transport, "apause", apause)
    return state


def create(world: World, path: Path, **kwargs: Any) -> trustedrouter.batches.SealedBatchJob:
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT,
        "model": MODEL,
        "requests": REQUESTS,
        "job_file": path,
    }
    arguments.update(kwargs)
    return world.client().batches.create(**arguments)


def body_path(path: Path) -> Path:
    return path.parent / (path.name[:-5] + ".body")


# --- create, accepted ---------------------------------------------------------


def test_create_writes_the_job_and_its_body_before_it_sends(world: World, tmp_path: Path) -> None:
    path = tmp_path / "orders.sealed.json"
    seen_at_send: list[tuple[str, bytes]] = []

    def on_create(request: httpx.Request) -> None:
        job = read_job_file(path)
        seen_at_send.append((job.state, body_path(path).read_bytes()))
        assert request.content == body_path(path).read_bytes()

    world.standin.on_create = on_create
    job = create(world, path)
    assert seen_at_send and seen_at_send[0][0] == "sealed"
    stored = read_job_file(path)
    assert job.id == stored.batch_id and job.id in world.standin.jobs
    assert job.state == "accepted" and stored.receipt is not None
    assert not body_path(path).exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stored.custom_ids == tuple(r["custom_id"] for r in REQUESTS)
    opened = world.standin.jobs[job.id].requests
    assert [json.loads(r) for r in opened] == REQUESTS
    assert world.key_fetches() == 1 and len(world.posts()) == 1
    expected_suite = SUITE_XWING if _sealed_crypto.xwing_supported() else SUITE_X25519
    assert (job.suite, job.result_suite) == (expected_suite, expected_suite)


def test_results_are_checked_then_opened_in_request_order(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    running = job.refresh()
    assert (running.status, running.ended, running.receipt_verified) == ("in_progress", False, True)
    assert running.request_counts == {"total": 3, "completed": 0, "failed": 0}
    world.standin.jobs[job.id].ended = True
    status = job.wait(timeout=60)
    assert status.ended and status.status == "completed" and status.summary is not None
    assert status.summary.count == 3 and status.state == "accepted"
    results = list(job.results())
    assert [r.index for r in results] == [0, 1, 2]
    assert [r.custom_id for r in results] == [r["custom_id"] for r in REQUESTS]
    assert [r.response for r in results] == [
        {"status_code": 200, "body": {"echo": r["body"]}} for r in REQUESTS
    ]
    assert all(r.error is None and not r.partial for r in results)
    assert "hello" not in repr(results[0])


def test_a_pool_batch_binds_its_terms_and_reads_its_kept_runs(world: World, tmp_path: Path) -> None:
    job = create(
        world,
        tmp_path / "pool.sealed.json",
        model="trustedrouter/professional",
        pool={"max_price": "150%", "finish_within": "2d"},
    )
    assert job.id.startswith("batch_pool_")
    parsed = world.standin.jobs[job.id].parsed
    assert parsed.pool is not None and parsed.pool.on_deadline == "spot"
    assert b'"pool":{"max_price":"150%","finish_within":"2d"}' in world.posts()[0]
    world.standin.jobs[job.id].ended = True
    assert [r.run for r in job.results()] == ["9-1"] * 3


def test_open_loads_a_job_file_without_the_network(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    created = create(world, path)
    count = len(world.standin.seen)
    job = world.client().batches.open(path)
    assert (job.id, job.state) == (created.id, "accepted")
    assert len(world.standin.seen) == count
    assert str(path) in repr(job)


# --- the gateway says no ------------------------------------------------------


def test_today_the_gateway_does_not_take_sealed_batches(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.append(unknown_field_seal)
    with pytest.raises(SealedBatchesNotTakenError) as caught:
        create(world, path)
    assert "does not take sealed batches yet" in str(caught.value)
    assert caught.value.outcome == "not_taken" and caught.value.job_file == path
    assert read_job_file(path).state == "sealed" and body_path(path).exists()
    assert len(world.posts()) == 1


@pytest.mark.parametrize(
    "answer",
    [
        lambda r: error(503, "sealing_key_unavailable", headers={"retry-after": "5"}),
        lambda r: error(409, "sealing_key_unknown"),
        lambda r: error(500, "internal_error"),
        lambda r: error(409, "sealing_key_expired"),
    ],
    ids=["unavailable", "unknown-key", "5xx", "unsigned-expired"],
)
def test_an_uncertain_create_is_sent_again_byte_for_byte(
    world: World, tmp_path: Path, answer: Any
) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.extend([answer, answer, answer])
    job = create(world, path)
    posts = world.posts()
    assert len(posts) == 4 and len(set(posts)) == 1
    assert world.key_fetches() == 1 and world.checker.checks == 1
    assert job.state == "accepted" and len(world.pauses) == 3
    if answer(None).status_code == 503:
        assert world.pauses == [5.0, 5.0, 5.0]


def test_a_create_that_stays_uncertain_says_the_batch_may_exist(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"

    def drop(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection reset", request=request)

    world.standin.create_answers.extend([drop] * 50)
    with pytest.raises(SealedCreateUncertainError) as caught:
        create(world, path, timeout=60)
    message = str(caught.value)
    assert "may exist" in message and "no answer" in message
    assert read_job_file(path).state == "sealed" and body_path(path).exists()
    posts = world.posts()
    assert len(set(posts)) == 1 and len(posts) >= 2
    assert sum(world.pauses) <= 60 and world.key_fetches() == 1


def test_a_receipt_that_does_not_verify_is_not_an_acceptance(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    other = world.standin.epochs["other-epoch"]

    def forged(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            202,
            {
                "id": job.batch_id,
                "status": "validating",
                "sealed": True,
                "seal": world.standin.seal_object(job, sign_with=other),
            },
        )

    def handed_on_forged(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            200,
            {
                "id": job.batch_id,
                "sealed": True,
                "seal": world.standin.seal_object(job, sign_with=other),
            },
        )

    world.standin.create_answers.extend([forged, handed_on_forged] * 10)
    with pytest.raises(SealedCreateUncertainError) as caught:
        create(world, path, timeout=20)
    assert "receipt that verifies" in str(caught.value)
    assert read_job_file(path).state == "sealed"
    assert len(set(world.posts())) == 1


def test_a_handed_on_receipt_that_verifies_is_an_acceptance(world: World, tmp_path: Path) -> None:
    def handed_on(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            200, {"id": job.batch_id, "sealed": True, "seal": world.standin.seal_object(job)}
        )

    world.standin.create_answers.append(handed_on)
    assert create(world, tmp_path / "a.sealed.json").state == "accepted"


def test_a_signed_refusal_stops_and_the_job_is_refused(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"

    def refuse(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        del world.standin.jobs[job.batch_id]  # this instance stores nothing
        return json_response(
            409, {"error": {"code": "sealing_key_expired", "refusal": world.standin.refusal(job)}}
        )

    world.standin.create_answers.append(refuse)
    with pytest.raises(SealedCreateRefusedError) as caught:
        create(world, path)
    assert caught.value.refusal_reason == "seal_window_closed"
    assert "may exist all the same" in str(caught.value)
    stored = read_job_file(path)
    assert stored.state == "refused" and stored.refusal is not None
    assert json.loads(stored.refusal)["reason"] == "seal_window_closed"
    assert body_path(path).exists() and len(world.posts()) == 1 and world.key_fetches() == 1
    reads = [
        r for r in world.standin.seen if r.method == "GET" and "/api/beta/batches/" in r.url.path
    ]
    assert len(reads) == 1 and "tr-sealed-header" in reads[0].headers


def test_one_instance_accepts_another_refuses_the_client_ends_with_one_batch(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"

    def refuse_but_stored(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)  # an earlier instance accepted it
        return json_response(
            409, {"error": {"code": "sealing_key_expired", "refusal": world.standin.refusal(job)}}
        )

    world.standin.create_answers.append(refuse_but_stored)
    job = create(world, path)
    assert job.state == "accepted" and len(world.standin.jobs) == 1
    assert len(world.posts()) == 1 and world.key_fetches() == 1 and not body_path(path).exists()


def test_a_refusal_signed_by_another_key_says_nothing(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    other = world.standin.epochs["other-epoch"]

    def refuse(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            409,
            {
                "error": {
                    "code": "sealing_key_expired",
                    "refusal": world.standin.refusal(job, sign_with=other),
                }
            },
        )

    world.standin.create_answers.append(refuse)
    job = create(world, path)
    assert job.state == "accepted" and len(world.posts()) == 2 and len(set(world.posts())) == 1


def test_a_validation_error_is_shown_only_when_it_verifies_and_opens(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    plaintext = (
        b'{"index":1,"rule":"duplicate_custom_id","message":"custom_id \\"request-0\\" twice"}'
    )

    def reject(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            400,
            {
                "error": {
                    "code": "sealed_request_rejected",
                    "detail": world.standin.detail(job, plaintext),
                }
            },
        )

    world.standin.create_answers.append(reject)
    with pytest.raises(SealedRequestRejectedError) as caught:
        create(world, path)
    assert (caught.value.index, caught.value.rule) == (1, "duplicate_custom_id")
    assert caught.value.detail_message == 'custom_id "request-0" twice'
    assert read_job_file(path).state == "sealed" and len(world.posts()) == 1


@pytest.mark.parametrize(
    "kind", ["another_batch", "changed_byte", "without_a_member", "bad_plaintext"]
)
def test_a_validation_error_that_does_not_verify_is_reported_as_unchecked(
    world: World, tmp_path: Path, kind: str
) -> None:
    path = tmp_path / "a.sealed.json"
    good = b'{"index":0,"rule":"x","message":"m"}'

    def reject(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        if kind == "another_batch":
            other_job = dataclasses.replace(job, batch_id="batch_" + "0" * 32)
            detail = world.standin.detail(job, good, for_batch=other_job)
        else:
            detail = world.standin.detail(
                job, good if kind != "bad_plaintext" else b'{"index":"0"}'
            )
        if kind == "changed_byte":
            raw = bytearray(base64.b64decode(detail["ciphertext"]))
            raw[0] ^= 1
            detail["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        if kind == "without_a_member":
            del detail["sig"]
        return json_response(400, {"error": {"code": "sealed_request_rejected", "detail": detail}})

    world.standin.create_answers.append(reject)
    with pytest.raises(SealedCreateError) as caught:
        create(world, path)
    assert not isinstance(caught.value, SealedRequestRejectedError)
    assert caught.value.outcome == "unchecked"
    assert "could not be checked" in str(caught.value)


@pytest.mark.parametrize(
    "answer,outcome",
    [
        (lambda r: error(400, "sealed_request_invalid"), "stopped"),
        (lambda r: error(400, "bad_request", param="model"), "stopped"),
        (lambda r: error(401, "invalid_api_key"), "stopped"),
        (lambda r: error(410, "sealing_key_lost"), "gone"),
        (lambda r: error(410, "batch_deleted"), "gone"),
        (lambda r: error(409, "batch_id_conflict"), "stopped"),
    ],
    ids=["invalid", "other-400", "401", "key-lost", "deleted", "conflict"],
)
def test_answers_after_which_sending_again_would_not_help(
    world: World, tmp_path: Path, answer: Any, outcome: str
) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.append(answer)
    with pytest.raises(SealedCreateError) as caught:
        create(world, path)
    assert caught.value.outcome == outcome and len(world.posts()) == 1
    assert "does not seal again" in str(caught.value)
    if "sealing_key_lost" in str(caught.value):
        assert "partial_results()" in str(caught.value)
    assert read_job_file(path).state == "sealed"


# --- sending again in a later process -----------------------------------------


def _uncertain(world: World, path: Path) -> None:
    def drop(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer", request=request)

    world.standin.create_answers.extend([drop] * 20)
    with pytest.raises(SealedCreateUncertainError):
        create(world, path, timeout=5)
    world.standin.create_answers.clear()


def test_a_later_process_sends_the_stored_body_again(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    stored = body_path(path).read_bytes()
    job = world.client().batches.create(job_file=path)
    posts = world.posts()
    assert posts[-1] == stored and len(set(posts)) == 1
    assert world.key_fetches() == 1 and world.checker.checks == 1
    assert job.state == "accepted" and not body_path(path).exists()
    # An accepted job file sends nothing.
    count = len(world.standin.seen)
    assert world.client().batches.create(job_file=path).state == "accepted"
    assert len(world.standin.seen) == count


def test_with_the_body_gone_the_client_reads_the_id_and_does_not_seal(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    body_path(path).unlink()
    with pytest.raises(SealedCreateUncertainError) as caught:
        world.client().batches.create(job_file=path)
    assert caught.value.reason == "body_missing" and "may exist" in str(caught.value)
    assert world.key_fetches() == 1
    # The batch turns out to exist: a read of its id finds its receipt.
    world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[0],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )
    assert world.client().batches.create(job_file=path).state == "accepted"
    assert world.key_fetches() == 1


def test_a_stored_body_of_another_batch_is_not_sent(world: World, tmp_path: Path) -> None:
    first, second = tmp_path / "a.sealed.json", tmp_path / "b.sealed.json"
    _uncertain(world, first)
    _uncertain(world, second)
    body_path(first).write_bytes(body_path(second).read_bytes())
    posts = len(world.posts())
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=first)
    assert caught.value.reason == "body_mismatch" and len(world.posts()) == posts
    body_path(first).write_bytes(b"{}")
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=first)
    assert caught.value.reason == "body_invalid"


def test_a_stored_body_is_sent_only_with_its_owner_s_key(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    posts = len(world.posts())
    with pytest.raises(SealedCreateError) as caught:
        world.client(api_key="tr-another-key").batches.create(job_file=path)
    assert caught.value.reason == "owner_mismatch" and len(world.posts()) == posts


def test_a_job_file_is_never_replaced(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    path.write_text("{}")
    with pytest.raises(SealedJobFileError) as caught:
        create(world, path)
    assert caught.value.reason == "job_file_exists" and world.standin.seen == []
    with pytest.raises(ValueError, match="job_file alone"):
        world.client().batches.create(job_file=tmp_path / "b.sealed.json", endpoint=ENDPOINT)


# --- sealing again on the caller's word ---------------------------------------


def test_sealing_again_names_the_job_it_replaces_and_keeps_looking(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    world.standin.current = world.standin.epochs["other-epoch"]
    _uncertain(world, first)
    first_job = read_job_file(first)
    world.standin.current = world.standin.epochs["epoch"]
    job = create(world, second, replaces=first)
    replaces = read_job_file(second).replaces
    assert replaces is not None and replaces.batch_id == first_job.batch_id
    assert (
        replaces.epoch_id
        == world.standin.epochs["other-epoch"].id
        != read_job_file(second).epoch.id
    )
    assert replaces.job_file == str(first)
    assert world.key_fetches() == 2 and job.id != first_job.batch_id

    # Nothing of the first batch: the report says so.
    status = world.client().batches.open(second).refresh()
    assert status.replaced is not None and status.replaced.accepted is False

    # The first batch turns out to exist; a later process given the new job file
    # alone finds it, checked with the first job's own key.
    world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[0],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )
    status = world.client().batches.open(second).refresh()
    assert status.replaced is not None
    assert (status.replaced.accepted, status.replaced.evidence, status.replaced.job_file_found) == (
        True,
        "receipt",
        True,
    )
    assert read_job_file(first).state == "sealed"  # the first job's file stays as it is

    # An answer that says the first batch exists and holds nothing that verifies
    # under its key is not believed.
    old = world.standin.jobs[first_job.batch_id]
    world.standin.read_answers.extend(
        [
            lambda r: json_response(
                200,
                {
                    "id": job.id,
                    "status": "in_progress",
                    "sealed": True,
                    "seal": world.standin.seal_object(world.standin.jobs[job.id]),
                },
            ),
            lambda r: json_response(
                200,
                {
                    "id": old.batch_id,
                    "status": "in_progress",
                    "sealed": True,
                    "seal": world.standin.seal_object(old, sign_with=world.standin.epochs["epoch"]),
                },
            ),
        ]
    )
    status = world.client().batches.open(second).refresh()
    assert status.replaced is not None and status.replaced.accepted is False
    first.rename(tmp_path / "moved.json")
    status = world.client().batches.open(second).refresh()
    assert (
        status.replaced is not None
        and status.replaced.accepted
        and not status.replaced.job_file_found
    )


def test_the_first_found_and_the_new_one_uncertain(world: World, tmp_path: Path) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    _uncertain_with(world, second, replaces=first)
    world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[0],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )
    job = world.client().batches.open(second)
    with pytest.raises(SealedBatchReadError) as caught:
        job.refresh()
    assert caught.value.outcome == "not_found" and not caught.value.proof_of_acceptance
    report = caught.value.replaced
    assert isinstance(report, trustedrouter.batches.ReplacedBatch) and report.accepted
    message = str(caught.value)
    assert "was accepted after all" in message and "still sealed" in message
    assert str(first) in message
    assert read_job_file(second).state == "sealed"
    # Without the first job's file, the report says so.
    first.unlink()
    with pytest.raises(SealedBatchReadError) as caught:
        job.refresh()
    assert "cannot be found" in str(caught.value)


def _uncertain_with(world: World, path: Path, **kwargs: Any) -> None:
    def drop(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer", request=request)

    world.standin.create_answers.extend([drop] * 20)
    with pytest.raises(SealedCreateUncertainError):
        create(world, path, timeout=5, **kwargs)
    world.standin.create_answers.clear()


# --- reads, waits, results, deletes -------------------------------------------


def test_reads_that_the_gateway_answers_no(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    job = create(world, path)
    for code, outcome in (
        ("batch_deleted", "deleted"),
        ("batch_expired", "expired"),
        ("sealing_key_lost", "key_lost"),
    ):
        world.standin.read_answers.append(functools.partial(_gone_with, code))
        with pytest.raises(SealedBatchReadError) as caught:
            job.refresh()
        assert caught.value.outcome == outcome
    world.standin.read_answers.append(lambda r: error(404, "not_found"))
    with pytest.raises(SealedBatchReadError) as caught:
        job.refresh()
    assert caught.value.proof_of_acceptance and "proof" in str(caught.value)
    world.standin.read_answers.extend(
        [lambda r: error(503, "batch_format_newer", headers={"retry-after": "2"})] * 2
    )
    assert job.refresh().status == "in_progress" and world.pauses[-2:] == [2.0, 2.0]
    world.standin.read_answers.extend([lambda r: error(503, "sealing_key_unavailable")] * 100)
    with pytest.raises(SealedBatchReadError) as caught:
        job.refresh(timeout=10)
    assert caught.value.outcome == "unavailable"


def _gone_with(code: str, request: httpx.Request) -> httpx.Response:
    return error(410, code)


def test_a_404_for_a_job_not_known_accepted_proves_nothing(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    with pytest.raises(SealedBatchReadError) as caught:
        world.client().batches.open(path).refresh()
    assert not caught.value.proof_of_acceptance and "proves nothing" in str(caught.value)


def test_a_read_of_a_running_job_accepts_an_uncertain_create(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[0],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )
    status = world.client().batches.open(path).refresh()
    assert status.state == "accepted" and status.receipt_verified
    assert read_job_file(path).receipt is not None and not body_path(path).exists()


def test_wait_polls_until_the_job_ends_and_gives_up_in_time(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    with pytest.raises(SealedBatchReadError) as caught:
        job.wait(timeout=30)
    assert caught.value.outcome == "timeout" and "in_progress" in str(caught.value)
    assert sum(world.pauses) <= 30
    # The server suggests the pause; the job has ended at the next read.
    world.standin.read_answers.append(
        lambda r: json_response(
            200,
            {"id": job.id, "status": "in_progress", "sealed": True},
            headers={"retry-after": "7"},
        )
    )
    world.standin.jobs[job.id].ended = True
    world.pauses.clear()
    status = world.client().batches.open(job.job_file).wait(timeout=600)
    assert status.ended and world.pauses == [7.0]


def test_results_yield_nothing_from_a_set_that_fails_a_check(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    stored.ended = True
    other = standin.epochs["other-epoch"]
    cases = [
        (
            lambda r: standin.finished_read(
                stored, summary=standin.summary(stored, sign_with=other)
            ),
            1,
            "summary_signature",
        ),
        (
            lambda r: standin.finished_read(
                stored, answers=[standin.answer(stored, 0), standin.answer(stored, 1)]
            ),
            2,
            "answer_set",
        ),
        (
            lambda r: standin.finished_read(
                stored,
                answers=[
                    standin.answer(stored, 0),
                    standin.answer(stored, 1, sign_with=other),
                    standin.answer(stored, 2),
                ],
            ),
            3,
            "answer_signature",
        ),
    ]
    for answer, check, reason in cases:
        standin.read_answers.append(answer)
        iterator = job.results()
        with pytest.raises(SealedCheckError) as caught:
            next(iterator)
        assert (caught.value.check, caught.value.reason) == (check, reason)
    # An answer sealed to another key ends the iteration once it is reached.
    standin.seal_answer_to[1] = standin.epochs["epoch"].keys[job.result_suite][1]
    opened: list[trustedrouter.batches.SealedBatchResult] = []
    with pytest.raises(SealedCheckError) as caught:
        opened.extend(job.results())
    assert (caught.value.check, caught.value.index) == (4, 1) and [r.index for r in opened] == [0]


def test_results_of_a_job_that_has_not_ended(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    with pytest.raises(SealedBatchReadError) as caught:
        list(job.results())
    assert caught.value.outcome == "not_finished"


def test_partial_results_are_verified_and_never_the_whole(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    other = standin.epochs["other-epoch"]

    def partial(request: httpx.Request) -> httpx.Response:
        assert request.url.params.get("partial") == "1"
        return json_response(
            200,
            {
                "id": job.id,
                "status": "expired",
                "sealed": True,
                "partial": True,
                "results": [
                    standin.answer(stored, 2),
                    standin.answer(stored, 0, sign_with=other),
                    standin.answer(stored, 0),
                ],
            },
        )

    standin.read_answers.append(partial)
    results = list(job.partial_results())
    assert [(r.index, r.partial) for r in results] == [(0, True), (2, True)]
    stored.ended = True
    with pytest.raises(SealedBatchReadError) as caught:
        list(job.partial_results())
    assert caught.value.reason == "not_partial"


def test_delete(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    job = create(world, path)
    job.delete()
    assert path.exists() and world.standin.jobs[job.id].deleted
    deletes = [r for r in world.standin.seen if r.method == "DELETE"]
    assert "tr-sealed-header" in deletes[0].headers and "tr-sealed-enc" in deletes[0].headers
    for answer, outcome in (
        (lambda r: error(404, "not_found"), "not_deleted"),
        (lambda r: error(409, "batch_format_old"), "format_old"),
        (lambda r: error(409, "batch_not_finished"), "not_finished"),
        (lambda r: error(403, "forbidden"), "stopped"),
    ):
        world.standin.delete_answers.append(answer)
        with pytest.raises(SealedBatchReadError) as caught:
            job.delete()
        assert caught.value.outcome == outcome
    world.standin.delete_answers.extend([lambda r: error(503, "x")] * 100)
    with pytest.raises(SealedBatchReadError) as caught:
        job.delete(timeout=5)
    assert caught.value.outcome == "unavailable"


# --- what nothing can turn off ------------------------------------------------


def test_without_a_checkable_key_nothing_is_sealed_or_sent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    standin = StandIn()
    for name in ("TRUSTEDROUTER_SEALED_INSECURE", "TRUSTEDROUTER_SKIP_CHECKS", "TR_SEALED_CHECKS"):
        monkeypatch.setenv(name, "1")
    for base in (f"{ROOT}/v1", "https://gateway.example.com/v1"):
        client = TrustedRouter(
            api_key=API_KEY,
            base_url=base,
            telemetry=False,
            client=httpx.Client(transport=httpx.MockTransport(standin.handler)),
        )
        with pytest.raises(SealingKeyError) as caught:
            client.batches.create(
                endpoint=ENDPOINT,
                model=MODEL,
                requests=REQUESTS,
                job_file=tmp_path / "a.sealed.json",
            )
        assert (caught.value.step, caught.value.reason) == (4, "custody_list_unverifiable")
    assert standin.seen == [] and list(tmp_path.iterdir()) == []
    parameters = set(inspect.signature(Batches.create).parameters)
    assert parameters == {
        "self",
        "job_file",
        "endpoint",
        "model",
        "requests",
        "pool",
        "keep_custom_ids",
        "timeout",
        "result_key",
        "replaces",
    }


def test_without_cryptography_nothing_is_sealed(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(key: bytes, data: bytes) -> bytes:
        raise _sealed_crypto._missing(ImportError("cryptography"))

    monkeypatch.setattr(_sealed_crypto, "_hmac_sha256", missing)
    with pytest.raises(SealedCryptoUnavailableError) as caught:
        create(world, tmp_path / "a.sealed.json")
    assert caught.value.reason == "cryptography_missing" and "cryptography" in str(caught.value)
    assert world.standin.seen == []


def test_without_ml_kem_both_suites_are_x25519(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_sealed_crypto, "xwing_supported", lambda: False)
    job = create(world, tmp_path / "a.sealed.json")
    assert (job.suite, job.result_suite) == (SUITE_X25519,) * 2


def test_the_private_half_is_in_the_job_file_and_nowhere_else(
    world: World, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.extend([lambda r: error(503, "x")] * 2)
    plaintext = b'{"index":0,"rule":"x","message":"m"}'

    def reject(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        return json_response(
            400,
            {
                "error": {
                    "code": "sealed_request_rejected",
                    "detail": world.standin.detail(job, plaintext),
                }
            },
        )

    world.standin.create_answers.append(reject)
    texts: list[str] = []
    with pytest.raises(SealedRequestRejectedError) as caught:
        create(world, path)
    texts += [str(caught.value), repr(caught.value)]
    stored = read_job_file(path)
    assert stored.result_key.private_seed is not None
    seed = stored.result_key.private_seed
    private, _ = _sealed_crypto.derive_key_pair(stored.result_key.suite, seed)
    world.standin.create_answers.clear()
    job = world.client().batches.create(job_file=path)
    world.standin.jobs[job.id].ended = True
    results = list(job.results())
    texts += [repr(job), repr(stored), repr(results), repr(job.refresh())]
    forms = [
        seed,
        private,
        base64.b64encode(seed),
        base64.b64encode(private),
        seed.hex().encode(),
        private.hex().encode(),
    ]
    sent = [
        r.content + str(r.url).encode() + str(dict(r.headers)).encode() for r in world.standin.seen
    ]
    logged = [record.getMessage().encode() for record in caplog.records]
    for form in forms:
        assert all(form not in item for item in sent + logged)
        assert all(form.decode("latin-1") not in text for text in texts)
    assert base64.b64encode(seed) in path.read_bytes()


def test_the_seal_with_given_randomness_entry_is_not_released() -> None:
    import trusted_router

    private = {
        "_SealingRandomness",
        "_seal_create_with",
        "_fresh_randomness",
        "_encapsulate_x25519_with",
        "_sender_from_kem_output",
    }
    for module in (trustedrouter, batches_module):
        assert private.isdisjoint(getattr(module, "__all__", ())), module.__name__
        assert private.isdisjoint(dir(module)), module.__name__
    assert private.isdisjoint(dir(trusted_router))
    stub = (Path(trustedrouter.__file__).parents[1] / "trusted_router" / "batches.pyi").read_text()
    assert all(name not in stub for name in private)
    # The public path draws its randomness fresh and takes none from a caller.
    assert set(inspect.signature(_sealed_engine.create).parameters).isdisjoint(
        {"randomness", "seal_id", "seed", "ikm_e", "kem"}
    )
    source = inspect.getsource(_sealed_engine.create)
    assert "_fresh_randomness()" in source and "_SealingRandomness(" not in source
    a, b = _sealed_engine._fresh_randomness(), _sealed_engine._fresh_randomness()
    assert a.seal_id != b.seal_id and a.result_seed != b.result_seed


def test_a_body_too_large_says_how_many_requests_fit(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_sealed_engine, "MAX_CREATE_BODY_BYTES", 1700)
    with pytest.raises(SealedFormatError) as caught:
        create(world, tmp_path / "a.sealed.json", requests=REQUESTS * 3)
    assert caught.value.reason == "create_too_large" and "requests fit" in str(caught.value)
    assert world.posts() == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "requests",
    [
        [],
        [{"body": {}}],
        [{"custom_id": 1, "body": {}}],
        ["x"],
        [{"custom_id": "a", "body": {"x": float("nan")}}],
    ],
)
def test_requests_that_cannot_be_sealed(world: World, tmp_path: Path, requests: Any) -> None:
    with pytest.raises(SealedFormatError) as caught:
        create(world, tmp_path / "a.sealed.json", requests=requests)
    assert caught.value.reason == "invalid_request"


@pytest.mark.parametrize("api_key", ["", " tr-key", "tr key", "tr-k\u00e9"])
def test_an_api_key_that_cannot_own_a_batch(world: World, tmp_path: Path, api_key: str) -> None:
    client = TrustedRouter(
        api_key=api_key or None,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.Client(transport=httpx.MockTransport(world.standin.handler)),
    )
    with pytest.raises(SealedFormatError):
        client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
        )
    assert world.standin.seen == []


# --- a result key kept elsewhere ----------------------------------------------


class _HeldKey:
    def __init__(self) -> None:
        self.suite = SUITE_X25519
        self._private, self.public_key = _sealed_crypto.derive_key_pair(self.suite, os.urandom(32))
        self.name = "test-key-store/result-key-1"
        self.calls = 0

    def decapsulate(self, enc: bytes) -> bytes:
        self.calls += 1
        return _sealed_crypto.decapsulate(self.suite, self._private, enc)


def test_a_result_key_kept_elsewhere(world: World, tmp_path: Path) -> None:
    held = _HeldKey()
    path = tmp_path / "a.sealed.json"
    job = create(world, path, result_key=held)
    stored = read_job_file(path)
    assert stored.result_key.external == held.name and stored.result_key.private_seed is None
    world.standin.jobs[job.id].ended = True
    assert len(list(job.results())) == 3 and held.calls == 3
    with pytest.raises(SealedJobFileError) as caught:
        list(world.client().batches.open(path).results())
    assert caught.value.reason == "result_key_missing"
    assert len(list(world.client().batches.open(path, result_key=held).results())) == 3


# --- unsealed, on request -----------------------------------------------------


def test_unsealed_batches_never_write_a_job_file_or_send_a_seal_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "POST":
            return json_response(
                202, {"id": "batch_" + "1" * 32, "status": "validating", "sealed": False}
            )
        return json_response(
            200,
            {
                "id": "batch_" + "1" * 32,
                "status": "completed",
                "sealed": False,
                "deleted": request.method == "DELETE",
            },
        )

    client = TrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    created = client.batches.create_unsealed(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS)
    assert created["sealed"] is False
    body = seen[0].content
    assert json.loads(body) == {"endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS}
    assert list(json.loads(body)) == ["endpoint", "model", "requests"] and b"seal" not in body
    assert str(seen[0].url) == f"{ROOT}/api/beta/batches"
    pool = {"max_price": "50%", "finish_within": "1h"}
    client.batches.create_unsealed(
        endpoint=ENDPOINT, model="trustedrouter/efficient", requests=REQUESTS, pool=pool
    )
    assert list(json.loads(seen[1].content)) == ["endpoint", "model", "pool", "requests"]
    assert client.batches.retrieve_unsealed("batch_" + "1" * 32)["status"] == "completed"
    assert client.batches.delete_unsealed("batch_" + "1" * 32)["deleted"] is True
    assert [r.method for r in seen] == ["POST", "POST", "GET", "DELETE"]
    assert all("tr-sealed-header" not in r.headers for r in seen)
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(SealedFormatError):
        client.batches.retrieve_unsealed("../../etc")


# --- async --------------------------------------------------------------------


async def test_async_create_wait_results_and_delete(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    client = world.async_client()
    world.standin.create_answers.append(lambda r: error(503, "sealing_key_unavailable"))
    job = await client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path
    )
    assert job.state == "accepted" and len(set(world.posts())) == 1 and len(world.posts()) == 2
    assert (await job.refresh()).status == "in_progress"
    world.standin.jobs[job.id].ended = True
    assert (await job.wait(timeout=60)).ended
    results = [r async for r in job.results()]
    assert [r.custom_id for r in results] == [r["custom_id"] for r in REQUESTS]
    await job.delete()
    assert world.standin.jobs[job.id].deleted
    opened = client.batches.open(path)
    assert opened.id == job.id and "AsyncSealedBatchJob" in repr(opened)
    standin = world.standin
    standin.jobs[job.id].deleted = False
    standin.jobs[job.id].ended = False
    standin.read_answers.append(
        lambda r: json_response(
            200,
            {
                "id": job.id,
                "status": "expired",
                "sealed": True,
                "results": [standin.answer(standin.jobs[job.id], 1)],
            },
        )
    )
    assert [r.index async for r in opened.partial_results()] == [1]


async def test_async_create_again_and_the_gateway_saying_no(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    client = world.async_client()
    world.standin.create_answers.append(unknown_field_seal)
    with pytest.raises(SealedBatchesNotTakenError):
        await client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path
        )

    def drop(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no answer", request=request)

    world.standin.create_answers.append(drop)
    job = await client.batches.create(job_file=path)
    assert job.state == "accepted" and len(set(world.posts())) == 1 and world.key_fetches() == 1


async def test_async_unsealed(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return json_response(200, {"id": "batch_" + "2" * 32, "sealed": False})

    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await client.batches.create_unsealed(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS)
    await client.batches.retrieve_unsealed("batch_" + "2" * 32)
    await client.batches.delete_unsealed("batch_" + "2" * 32)
    assert [r.method for r in seen] == ["POST", "GET", "DELETE"] and b"seal" not in seen[0].content


async def test_async_without_a_checkable_key(tmp_path: Path) -> None:
    standin = StandIn()
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(standin.handler)),
    )
    with pytest.raises(SealingKeyError):
        await client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
        )
    assert standin.seen == []


# --- the less common answers ------------------------------------------------------


def test_a_sealing_key_that_cannot_be_fetched(world: World, tmp_path: Path) -> None:
    world.standin.envelope = b""
    original = world.standin.handler

    def unavailable(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/sealing-key":
            world.standin.seen.append(request)
            return httpx.Response(503, headers={"x-tr-sealing-key-state": "no_epoch"})
        return original(request)

    world.standin.handler = unavailable  # type: ignore[method-assign]
    with pytest.raises(SealingKeyError) as caught:
        create(world, tmp_path / "a.sealed.json")
    assert (caught.value.step, caught.value.reason) == (1, "sealing_key_unavailable")
    assert list(tmp_path.iterdir()) == [] and world.posts() == []


def test_acceptance_proven_by_an_answer_alone(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    body_path(path).unlink()
    standin = world.standin
    request = httpx.Request(
        "POST",
        f"{ROOT}/api/beta/batches",
        content=world.posts()[0],
        headers={"authorization": f"Bearer {API_KEY}"},
    )
    job = standin.open_create(request)
    other = standin.epochs["other-epoch"]
    standin.read_answers.append(
        lambda r: standin.finished_read(job, summary=standin.summary(job, sign_with=other))
    )
    assert world.client().batches.create(job_file=path).state == "accepted"


def test_answers_that_cannot_be_read(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.extend(
        [
            lambda r: httpx.Response(409, content=b"not json"),
            lambda r: httpx.Response(400, content=b"\xff"),
        ]
    )
    with pytest.raises(SealedCreateError) as caught:
        create(world, path)
    assert caught.value.outcome == "stopped" and len(world.posts()) == 2
    job = world.client().batches.open(path)
    world.standin.read_answers.append(lambda r: error(400, "sealed_header_required"))
    with pytest.raises(SealedBatchReadError) as read:
        job.refresh()
    assert read.value.outcome == "stopped" and read.value.reason == "sealed_header_required"


def test_a_running_read_whose_receipt_does_not_verify(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    standin = world.standin
    job = standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[0],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )
    other = standin.epochs["other-epoch"]
    standin.read_answers.append(
        lambda r: json_response(
            200,
            {
                "id": job.batch_id,
                "status": "in_progress",
                "sealed": True,
                "seal": standin.seal_object(job, sign_with=other),
            },
        )
    )
    status = world.client().batches.open(path).refresh()
    assert (status.receipt_verified, status.state) == (False, "sealed")
    assert body_path(path).exists()


def _ok_with(document: dict[str, object], request: httpx.Request) -> httpx.Response:
    return json_response(200, document)


def test_partial_reads_that_are_not_sealed_reads(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    for document in ({"id": job.id, "sealed": False}, {"id": job.id, "sealed": True}):
        standin.read_answers.append(functools.partial(_ok_with, document))
        with pytest.raises(SealedFormatError) as caught:
            list(job.partial_results())
        assert caught.value.reason == "read_answer"
    broken = {**standin.answer(stored, 1), "run": "01-1"}
    standin.read_answers.append(
        lambda r: json_response(
            200, {"id": job.id, "sealed": True, "results": [broken, standin.answer(stored, 2)]}
        )
    )
    assert [r.index for r in job.partial_results()] == [2]


def test_nothing_found_of_the_replaced_batch(world: World, tmp_path: Path) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    _uncertain_with(world, second, replaces=first)
    with pytest.raises(SealedBatchReadError) as caught:
        world.client().batches.open(second).refresh()
    assert "Nothing that its epoch signed was found" in str(caught.value)


def test_an_opened_answer_that_is_not_a_result_object() -> None:
    assert _sealed_engine.answer_plaintext(b"\xff") == (None, None, None)
    assert _sealed_engine.answer_plaintext(b"[1]") == (None, None, None)
    assert _sealed_engine.answer_plaintext(b'{"custom_id":1,"response":2}') == (None, 2, None)


def test_the_workspace_rides_every_batch_request(world: World, tmp_path: Path) -> None:
    client = TrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        workspace_id="ws-test",
        client=httpx.Client(transport=httpx.MockTransport(world.standin.handler)),
    )
    client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
    )
    batch_requests = [r for r in world.standin.seen if r.url.path != "/sealing-key"]
    assert batch_requests and all(
        r.headers["x-trustedrouter-workspace"] == "ws-test" for r in batch_requests
    )


def test_the_client_reads_the_wall_clock() -> None:
    import time

    before = time.time()
    assert before <= batches_module._clock() <= time.time()


def test_an_answer_lost_after_the_gateway_stored_the_batch(world: World, tmp_path: Path) -> None:
    # The gateway took the batch and the answer never came back; a later
    # process sends the stored body again and the gateway answers with the
    # receipt of the batch it has. One batch, one sealing.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def stored_then_lost(request: httpx.Request) -> httpx.Response:
        standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    standin.create_answers.extend([stored_then_lost] * 20)
    with pytest.raises(SealedCreateUncertainError):
        create(world, path, timeout=5)
    standin.create_answers.clear()
    job = world.client().batches.create(job_file=path)
    assert job.state == "accepted" and len(standin.jobs) == 1
    assert len(set(world.posts())) == 1 and world.key_fetches() == 1


def test_an_unsealed_batch_for_a_private_model_needs_the_verified_transport() -> None:
    # The SDK's check of a private-inference body applies to an unsealed batch,
    # whose requests travel in the clear to the gateway.
    from trustedrouter.attestation import AttestationVerificationError

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return json_response(202, {"id": "batch_" + "3" * 32, "sealed": False})

    client = TrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(AttestationVerificationError):
        client.batches.create_unsealed(
            endpoint=ENDPOINT, model="trustedrouter/confidential", requests=REQUESTS
        )
    assert seen == []
