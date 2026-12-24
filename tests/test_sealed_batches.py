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
import re
import runpy
import stat
from collections import Counter
from collections.abc import AsyncIterator, Callable, Generator, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

pytest.importorskip("cryptography")

from sealed_standin import (
    API_KEY,
    NOW,
    POOL_REFUSALS,
    ROOT,
    Answer,
    Checker,
    Job,
    StandIn,
    error,
    json_response,
    pool_refused,
    unknown_field_seal,
)
from sealed_trust_hosts import TrustHosts, forbid_network, without_sigstore
from sealed_xwing import xwing_here
from test_sealed_checker import carried, chain
from test_sealed_trust import envelope

import trustedrouter
import trustedrouter.batches as batches_module
from trustedrouter import (
    AsyncTrustedRouter,
    TrustedRouter,
    _sealed_crypto,
    _sealed_engine,
    _sealed_jobfile,
    _sealed_trust,
    _transport,
)
from trustedrouter._sealed_formats import (
    MAX_CREATE_REPLY_BYTES,
    MAX_REJECTED_ANSWER_BYTES,
    SUITE_X25519,
    SUITE_XWING,
    PoolTerms,
)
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
    expected_suite = SUITE_XWING if xwing_here() else SUITE_X25519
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


def test_the_gateway_does_not_take_sealed_batches_from_this_account(
        world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.append(unknown_field_seal)
    with pytest.raises(SealedBatchesNotTakenError) as caught:
        create(world, path)
    assert "does not take sealed batches from this account" in str(caught.value)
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


def _check_read_window_or_loss(code: str, message: str) -> None:
    assert "Keep the job file" in message
    assert "partial" not in message.lower() and "delet" not in message.lower()
    if code == "batch_expired":
        assert "28-day read window from ended_at" in message
        assert "no longer serves" in message and "7 days" not in message
    else:
        assert code == "sealing_key_lost"
        assert "owner" in message and "contact support with the batch ID" in message
        assert "refund of all charges" in message and "new job file" in message
        assert "will not resubmit automatically" in message


@pytest.mark.parametrize(
    "status,code,param,outcome",
    [
        (400, "sealed_request_invalid", None, "stopped"),
        (400, "bad_request", "model", "stopped"),
        (401, "invalid_api_key", None, "stopped"),
        (410, "sealing_key_lost", None, "gone"),
        (410, "batch_expired", None, "gone"),
        (410, "batch_deleted", None, "gone"),
        (409, "batch_id_conflict", None, "stopped"),
    ],
    ids=["invalid", "other-400", "401", "key-lost", "expired", "deleted", "conflict"],
)
def test_answers_after_which_sending_again_would_not_help(
    world: World, tmp_path: Path, status: int, code: str, param: str | None, outcome: str
) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.append(lambda r: error(status, code, param=param))
    with pytest.raises(SealedCreateError) as caught:
        create(world, path)
    assert caught.value.outcome == outcome and len(world.posts()) == 1
    assert caught.value.status_code == status and caught.value.reason == code
    assert "does not seal again" in str(caught.value)
    if outcome == "gone":
        assert caught.value.job_file == path
        assert code in str(caught.value) and "not signed" in str(caught.value)
        assert body_path(path).read_bytes() == world.posts()[0]
        if code != "batch_deleted":
            _check_read_window_or_loss(code, str(caught.value))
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


@pytest.mark.parametrize("change", ["accepted", "another-job"])
def test_a_replaced_job_that_changes_while_its_replacement_is_prepared_is_not_replaced(
    world: World, tmp_path: Path, change: str
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    sent_by_the_caller: list[int] = []

    def requests() -> Iterator[dict[str, Any]]:
        # The caller's own code, run as the requests are read: it sends the
        # first job again, which is accepted, or puts another job in its place.
        if change == "accepted":
            assert world.client().batches.create(job_file=first).state == "accepted"
        else:
            other = tmp_path / "elsewhere" / first.name
            other.parent.mkdir()
            _uncertain(world, other)
            other.replace(first)
            body_path(other).replace(body_path(first))
        sent_by_the_caller.append(len(world.posts()))
        yield from REQUESTS

    with pytest.raises(SealedJobFileError) as caught:
        create(world, second, requests=requests(), replaces=first)
    reason = "already_accepted" if change == "accepted" else "job_file_changed"
    assert caught.value.reason == reason and caught.value.path == first
    # Nothing of the second job is written or sent.
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("second")) == []
    assert len(world.posts()) == sent_by_the_caller[0]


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
    saved = path.read_bytes()
    for code, outcome in (
        ("batch_deleted", "deleted"),
        ("batch_expired", "expired"),
        ("sealing_key_lost", "key_lost"),
    ):
        world.standin.read_answers.append(functools.partial(_gone_with, code))
        with pytest.raises(SealedBatchReadError) as caught:
            job.refresh()
        assert caught.value.outcome == outcome
        assert caught.value.status_code == 410 and caught.value.reason == code
        assert path.read_bytes() == saved and len(world.posts()) == 1
        if code != "batch_deleted":
            _check_read_window_or_loss(code, str(caught.value))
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


def _refused_with(status: int, code: str, request: httpx.Request) -> httpx.Response:
    return error(status, code)


def _gone_with(code: str, request: httpx.Request) -> httpx.Response:
    return error(410, code)


@pytest.mark.parametrize("status", [400, 404])
@pytest.mark.parametrize("code", ["batch_expired", "sealing_key_lost", "batch_deleted"])
def test_gone_codes_require_http_410(world: World, tmp_path: Path, status: int, code: str) -> None:
    def mismatched(request: httpx.Request) -> httpx.Response:
        return error(status, code)

    def check_message(message: str) -> None:
        for text in ("410", "read window", "was deleted", "refund", "contact support",
                     "new batch", "create(job_file=", "partial_results"):
            assert text not in message

    path = tmp_path / "unconfirmed.sealed.json"
    world.standin.create_answers.append(mismatched)
    with pytest.raises(SealedCreateError) as create_error:
        create(world, path)
    failure = create_error.value
    assert (failure.status_code, failure.reason, failure.outcome) == (status, code, "stopped")
    check_message(str(failure))
    assert len(world.posts()) == 1 and read_job_file(path).state == "sealed"
    assert body_path(path).read_bytes() == world.posts()[0]

    unconfirmed = world.client().batches.open(path)
    accepted = create(world, tmp_path / "accepted.sealed.json")
    for job in (unconfirmed, accepted):
        saved = job.job_file.read_bytes()
        world.standin.read_answers.append(mismatched)
        with pytest.raises(SealedBatchReadError) as read_error:
            job.refresh()
        exc = read_error.value
        assert exc.status_code == status
        if status == 404:
            assert exc.outcome == exc.reason == "not_found"
            assert exc.proof_of_acceptance is (job is accepted)
        else:
            assert exc.outcome == "stopped" and exc.reason == code
        check_message(str(exc))
        assert job.job_file.read_bytes() == saved and len(world.posts()) == 2
    assert body_path(path).read_bytes() == world.posts()[0]
@pytest.mark.parametrize("accepted", [True, False])
def test_what_a_lost_key_report_advises_can_be_done_as_it_says(
    world: World, tmp_path: Path, accepted: bool
) -> None:
    path, again = tmp_path / "a.sealed.json", tmp_path / "again.sealed.json"
    if accepted:
        create(world, path)
    else:
        _uncertain(world, path)
    kept = path.read_bytes()
    world.standin.read_answers.append(functools.partial(_gone_with, "sealing_key_lost"))
    with pytest.raises(SealedBatchReadError) as caught:
        world.client().batches.open(path).refresh()
    said = str(caught.value)
    assert caught.value.outcome == "key_lost"
    _check_read_window_or_loss("sealing_key_lost", said)
    # It says to submit a new batch with a new job file, whatever this job's
    # file records, and that works as it says; the old file stays as it was.
    sent = len(world.posts())
    job = create(world, again)
    assert read_job_file(again).replaces is None and path.read_bytes() == kept
    assert job.state == "accepted" and len(world.posts()) == sent + 1
    # The README gives the same advice.
    readme = " ".join((Path(__file__).parents[1] / "README.md").read_text().split())
    lost = readme[readme.index("**If you receive `410 sealing_key_lost`**"):][:600]
    assert "contact support with the batch ID" in lost
    assert "refund of all charges" in lost and "submit a new batch with a new job file" in lost


def test_each_read_checks_what_it_says_it_checks(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    batch = standin.jobs[job.id]
    # refresh() of a running job: its status and counts are the gateway's
    # word, as given, unchecked; no summary comes with them.
    standin.read_answers.append(lambda r: json_response(200, {
        "id": job.id, "status": "in_progress", "sealed": True,
        "request_counts": {"total": 3, "completed": 7, "failed": 0}}))
    running = job.refresh()
    assert (running.status, running.request_counts, running.summary, running.ended) == (
        "in_progress", {"total": 3, "completed": 7, "failed": 0}, None, False)
    # wait() ends on a summary that verifies, whatever answers come with it;
    # results() checks the whole set and yields nothing from a short one.
    batch.ended = True
    standin.read_answers.append(lambda r: standin.finished_read(batch, answers=[]))
    ended = job.wait(timeout=60)
    assert ended.ended and ended.summary is not None and ended.summary.completed == 3
    standin.read_answers.append(lambda r: standin.finished_read(batch, answers=[]))
    with pytest.raises(SealedCheckError) as caught:
        list(job.results())
    assert caught.value.check == 2
    # partial_results() reads nothing until it is iterated.
    reads = len(standin.seen)
    later = job.partial_results()
    assert len(standin.seen) == reads
    with pytest.raises(SealedBatchReadError):
        next(later)
    assert len(standin.seen) == reads + 1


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
    with pytest.warns(UserWarning, match=r"1:answer_signature") as recorded:
        results = list(job.partial_results())
    assert len(recorded) == 1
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
    # An answer in its form (check 1 reads it before anything is fetched).
    standin.envelope = envelope()
    attempts = forbid_network(monkeypatch)
    # The production checker, with trust hosts that serve nothing.
    hosts = TrustHosts()
    monkeypatch.setattr(_sealed_trust, "_SHARED_CHECKER", hosts.checker())
    for name in ("TRUSTEDROUTER_SEALED_INSECURE", "TRUSTEDROUTER_SKIP_CHECKS", "TR_SEALED_CHECKS"):
        monkeypatch.setenv(name, "1")
    for base in (f"{ROOT}/v1", "https://gateway.example.com/v1"):
        client = TrustedRouter(
            api_key=API_KEY,
            base_url=base,
            telemetry=False,
            client=httpx.Client(transport=httpx.MockTransport(standin.handler)),
        )
        # Without the Sigstore verifier: refused before anything is fetched.
        with without_sigstore(), pytest.raises(SealingKeyError) as caught:
            client.batches.create(
                endpoint=ENDPOINT,
                model=MODEL,
                requests=REQUESTS,
                job_file=tmp_path / "a.sealed.json",
            )
        assert (caught.value.step, caught.value.reason) == (4, "sigstore_missing")
        assert standin.seen == [] and hosts.seen == []
        # With it, but without evidence to check: refused once the key alone was fetched.
        with pytest.raises(SealingKeyError) as caught:
            client.batches.create(
                endpoint=ENDPOINT,
                model=MODEL,
                requests=REQUESTS,
                job_file=tmp_path / "a.sealed.json",
            )
        assert (caught.value.step, caught.value.reason) == (2, "attestation_keys_unavailable")
        assert [(r.method, r.url.path) for r in standin.seen] == [("GET", "/sealing-key")]
        standin.seen.clear()
        hosts.seen.clear()
    assert list(tmp_path.iterdir()) == [] and attempts == []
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


@pytest.mark.parametrize(
    ("before_close", "goes_on"),
    [
        pytest.param(30, False, id="past-the-spare"),
        pytest.param(60, False, id="at-the-limit"),
        pytest.param(61, True, id="a-second-before-the-limit"),
    ],
)
def test_the_seal_window_is_checked_again_once_the_checker_returns(
    world: World, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, before_close: int,
    goes_on: bool,
) -> None:
    # A check that takes time: when it returns, the clock is ``before_close``
    # seconds before the epoch's seal window closes, and a minute is the spare.
    closes = world.standin.current.seal_not_after
    checked = world.checker.check

    def slow_check(envelope: bytes, *, now: int, suites: Any) -> _sealed_trust.CheckedSealingKey:
        answer = checked(envelope, now=now, suites=suites)
        world.clock["now"] = float(closes - before_close)
        return answer

    sealed: list[int] = []
    seal = _sealed_engine._seal_body

    def counted_seal(*args: Any, **kwargs: Any) -> Any:
        sealed.append(1)
        return seal(*args, **kwargs)

    monkeypatch.setattr(world.checker, "check", slow_check)
    monkeypatch.setattr(_sealed_engine, "_seal_body", counted_seal)
    path = tmp_path / "a.sealed.json"
    if goes_on:
        assert create(world, path).state == "accepted"
        assert sealed == [1] and len(world.posts()) == 1
        return
    with pytest.raises(SealingKeyError) as caught:
        create(world, path)
    assert (caught.value.step, caught.value.reason) == (6, "seal_window")
    assert sealed == [] and list(tmp_path.iterdir()) == []
    # The final decision failed, so the key step ran once more, and only once.
    assert [(r.method, r.url.path) for r in world.standin.seen] == [("GET", "/sealing-key")] * 2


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
    assert "10 MiB" in str(caught.value)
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
    with pytest.raises(SealedFormatError) as caught:
        _ = [r async for r in opened.partial_results()]
    assert caught.value.reason == "read_answer"
    standin.read_answers.append(
        lambda r: json_response(
            200,
            {
                "id": job.id,
                "status": "expired",
                "sealed": True,
                "partial": True,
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


async def test_async_without_a_checkable_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    standin = StandIn()
    standin.envelope = envelope()
    attempts = forbid_network(monkeypatch)
    hosts = TrustHosts()
    monkeypatch.setattr(_sealed_trust, "_SHARED_CHECKER", hosts.checker())
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(standin.handler)),
    )
    with without_sigstore(), pytest.raises(SealingKeyError) as caught:
        await client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
        )
    assert (caught.value.step, caught.value.reason) == (4, "sigstore_missing")
    assert standin.seen == [] and hosts.seen == []
    with pytest.raises(SealingKeyError) as caught:
        await client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
        )
    assert (caught.value.step, caught.value.reason) == (2, "attestation_keys_unavailable")
    assert [r.url.path for r in standin.seen] == ["/sealing-key"]
    assert list(tmp_path.iterdir()) == [] and attempts == []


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


def _ok_with(document: object, request: httpx.Request) -> httpx.Response:
    return json_response(200, document)


def test_partial_reads_that_are_not_sealed_reads(world: World, tmp_path: Path) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    for document, reason in (
        ({"id": job.id, "sealed": False, "partial": True, "results": []}, "not_sealed"),
        ({"id": job.id, "partial": True, "results": []}, "not_sealed"),
        ({"id": "batch_" + "0" * 32, "sealed": True, "partial": True, "results": []},
         "read_batch_id"),
        ({"sealed": True, "partial": True, "results": []}, "read_batch_id"),
        ({"id": job.id, "sealed": True}, "read_answer"),
        ({"id": job.id, "sealed": True, "results": []}, "read_answer"),
        ({"id": job.id, "sealed": True, "partial": False, "results": []}, "read_answer"),
        ({"id": job.id, "sealed": True, "partial": "true", "results": []}, "read_answer"),
        ({"id": job.id, "sealed": True, "partial": True}, "read_answer"),
        ([job.id], "read_answer"),
    ):
        standin.read_answers.append(functools.partial(_ok_with, document))
        with pytest.raises(SealedFormatError) as caught:
            list(job.partial_results())
        assert caught.value.reason == reason
    broken = {**standin.answer(stored, 1), "run": "01-1"}
    standin.read_answers.append(
        lambda r: json_response(
            200,
            {
                "id": job.id,
                "sealed": True,
                "partial": True,
                "results": [broken, standin.answer(stored, 2)],
            },
        )
    )
    with pytest.warns(UserWarning, match=r"0:answer_spelling") as recorded:
        assert [r.index for r in job.partial_results()] == [2]
    assert len(recorded) == 1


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


def test_the_client_reads_the_wall_clock_and_a_clock_that_nobody_sets() -> None:
    import time

    before, began = time.time(), time.monotonic()
    assert before <= batches_module._clock() <= time.time()
    assert began <= batches_module._elapsed() <= time.monotonic()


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


@pytest.mark.parametrize(
    "model", ["trustedrouter/confidential", "nyte/e2e:fast", "trustedrouter/trusted"]
)
def test_private_sealed_create_and_resend_require_verified_transport(
    world: World, tmp_path: Path, model: str
) -> None:
    from trustedrouter._verified_transport import VerifiedClient
    from trustedrouter.attestation import AttestationVerificationError

    path = tmp_path / "private.sealed.json"
    with pytest.raises(AttestationVerificationError):
        create(world, path, model=model)
    stored = body_path(path).read_bytes()
    assert read_job_file(path).state == "sealed"
    with pytest.raises(AttestationVerificationError):
        world.client().batches.create(job_file=path)
    assert world.posts() == [] and world.pauses == [] and world.key_fetches() == 1
    assert body_path(path).read_bytes() == stored
    with VerifiedClient(transport=httpx.MockTransport(world.standin.handler)) as verified:
        client = world.client()
        client._verified = verified
        assert client.batches.create(job_file=path).state == "accepted"
    assert world.posts() == [stored]


async def test_private_sealed_create_and_resend_async(world: World, tmp_path: Path) -> None:
    from trustedrouter._verified_transport import AsyncVerifiedClient
    from trustedrouter.attestation import AttestationVerificationError

    path = tmp_path / "private.sealed.json"
    client = world.async_client()
    with pytest.raises(AttestationVerificationError):
        await client.batches.create(endpoint=ENDPOINT, model="trustedrouter/e2e",
                                    requests=REQUESTS, job_file=path)
    stored = body_path(path).read_bytes()
    with pytest.raises(AttestationVerificationError):
        await client.batches.create(job_file=path)
    assert world.posts() == [] and world.pauses == [] and world.key_fetches() == 1
    assert read_job_file(path).state == "sealed"
    transport = httpx.MockTransport(world.standin.handler)
    async with AsyncVerifiedClient(transport=transport) as verified:
        client._verified = verified
        assert (await client.batches.create(job_file=path)).state == "accepted"
    assert world.posts() == [stored]


def test_sealed_body_without_a_model_cannot_be_sent(world: World) -> None:
    request = _sealed_engine.HttpRequest("POST", "/api/beta/batches", content=b"{}")
    with pytest.raises(ValueError, match="missing its model"):
        batches_module._request_kwargs(world.client(), request)
    assert world.posts() == []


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


# --- what alone decides "accepted after all" ------------------------------------


def _stored(world: World, index: int = 0) -> Job:
    """The batch of a create that was sent, as a gateway that took it holds it."""
    return world.standin.open_create(
        httpx.Request(
            "POST",
            f"{ROOT}/api/beta/batches",
            content=world.posts()[index],
            headers={"authorization": f"Bearer {API_KEY}"},
        )
    )


def _read_signed_by_another_epoch(world: World, job: Job) -> Answer:
    """A finished read of ``job`` whose summary and every answer another epoch
    signed: nothing in it verifies under the job's own result-signing key."""
    standin = world.standin
    other = standin.epochs["other-epoch"]

    def read(request: httpx.Request) -> httpx.Response:
        return standin.finished_read(
            job,
            summary=standin.summary(job, sign_with=other),
            answers=[standin.answer(job, i, sign_with=other) for i in range(job.parsed.count)],
        )

    return read


def _partial_read(batch_id: str, results: list[Any], request: httpx.Request) -> httpx.Response:
    return json_response(
        200,
        {"id": batch_id, "status": "expired", "sealed": True, "partial": True, "results": results},
    )


def test_after_a_refusal_a_read_signed_by_another_epoch_proves_nothing(
    world: World, tmp_path: Path
) -> None:
    # The read by id after a verified refusal decides "accepted after all", and
    # accepting removes the stored body: a summary and answers that verify only
    # under another epoch's key leave the job refused, with its body.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def refuse(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        standin.read_answers.append(_read_signed_by_another_epoch(world, job))
        return json_response(
            409, {"error": {"code": "sealing_key_expired", "refusal": standin.refusal(job)}}
        )

    standin.create_answers.append(refuse)
    with pytest.raises(SealedCreateRefusedError):
        create(world, path)
    stored = read_job_file(path)
    assert (stored.state, stored.receipt) == ("refused", None) and body_path(path).exists()
    assert standin.read_answers == []  # the read was made, and not believed


def test_after_a_refusal_a_signed_summary_accepts_the_job_after_all(
    world: World, tmp_path: Path
) -> None:
    # The other side of the check above: a summary that the job's own epoch
    # signed proves that the batch exists, whatever one instance refused.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def refuse(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        standin.read_answers.append(lambda r: standin.finished_read(job, answers=[]))
        return json_response(
            409, {"error": {"code": "sealing_key_expired", "refusal": standin.refusal(job)}}
        )

    standin.create_answers.append(refuse)
    job = create(world, path)
    assert job.state == "accepted" and not body_path(path).exists()
    assert read_job_file(path).refusal is None and standin.read_answers == []


def test_reads_by_id_that_are_not_a_sealed_read_prove_nothing(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    body_path(path).unlink()
    stored = _stored(world)
    not_sealed = json.loads(world.standin.finished_read(stored).content)
    not_sealed["sealed"] = False
    for answer in (
        lambda r: httpx.Response(200, content=b"\xff"),
        functools.partial(_ok_with, not_sealed),
        lambda r: error(503, "sealing_key_unavailable"),
    ):
        world.standin.read_answers.append(answer)
        with pytest.raises(SealedCreateUncertainError) as caught:
            world.client().batches.create(job_file=path)
        assert caught.value.reason == "body_missing"
    assert read_job_file(path).state == "sealed"


def test_a_job_file_that_appears_meanwhile_is_not_replaced(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.sealed.json"
    write_new_file = _sealed_jobfile.write_new_file

    def another_process_first(target: Path, data: bytes) -> None:
        target.write_bytes(b"another process")
        write_new_file(target, data)

    monkeypatch.setattr(_sealed_engine, "write_new_file", another_process_first)
    with pytest.raises(SealedJobFileError) as caught:
        create(world, path)
    assert caught.value.reason == "job_file_exists"
    assert path.read_bytes() == b"another process" and not body_path(path).exists()
    assert world.posts() == []


def test_a_job_file_that_cannot_be_written_takes_its_body_with_it(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_space(target: Path, data: bytes) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_sealed_engine, "write_new_file", no_space)
    with pytest.raises(OSError, match="No space left"):
        create(world, tmp_path / "a.sealed.json")
    assert list(tmp_path.iterdir()) == [] and world.posts() == []


def test_an_interrupt_after_the_job_file_is_named_keeps_its_body(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The job file has its name when the interrupt comes (while the directory
    # is synced, say): the job file and the body it names stay, and the job
    # is sent from them later, the same bytes.
    path = tmp_path / "a.sealed.json"
    write_new_file = _sealed_jobfile.write_new_file

    def named_then_interrupted(target: Path, data: bytes) -> None:
        write_new_file(target, data)
        raise KeyboardInterrupt

    monkeypatch.setattr(_sealed_engine, "write_new_file", named_then_interrupted)
    with pytest.raises(KeyboardInterrupt):
        create(world, path)
    assert read_job_file(path).state == "sealed" and body_path(path).exists()
    assert world.posts() == []
    stored = body_path(path).read_bytes()
    job = world.client().batches.create(job_file=path)
    assert job.state == "accepted" and world.posts() == [stored]


def test_a_replaced_batch_read_signed_by_another_epoch_is_not_accepted(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "first.sealed.json", tmp_path / "second.sealed.json"
    _uncertain(world, first)
    job = create(world, second, replaces=first)
    standin = world.standin
    old = _stored(world)
    running = {
        "id": job.id,
        "status": "in_progress",
        "sealed": True,
        "seal": standin.seal_object(standin.jobs[job.id]),
    }
    standin.read_answers.extend(
        [functools.partial(_ok_with, running), _read_signed_by_another_epoch(world, old)]
    )
    status = job.refresh()
    assert status.replaced is not None and standin.read_answers == []
    assert (status.replaced.accepted, status.replaced.evidence) == (False, None)
    assert read_job_file(first).state == "sealed" and body_path(first).exists()


def test_with_the_body_gone_a_read_signed_by_another_epoch_proves_nothing(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    body_path(path).unlink()
    world.standin.read_answers.append(_read_signed_by_another_epoch(world, _stored(world)))
    with pytest.raises(SealedCreateUncertainError) as caught:
        world.client().batches.create(job_file=path)
    assert caught.value.reason == "body_missing"
    assert read_job_file(path).state == "sealed" and world.standin.read_answers == []


def test_a_forged_partial_answer_alone_for_its_index_is_not_yielded(
    world: World, tmp_path: Path
) -> None:
    # Answer 1 is sealed to the job's result key with its own plaintext, so it
    # would open; only its signature, by another epoch, tells it apart.
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    other = standin.epochs["other-epoch"]
    results = [standin.answer(stored, 0), standin.answer(stored, 1, sign_with=other)]
    standin.read_answers.append(functools.partial(_partial_read, job.id, results))
    with pytest.warns(UserWarning, match=r"1:answer_signature") as recorded:
        assert [r.index for r in job.partial_results()] == [0]
    assert len(recorded) == 1


def test_partial_answers_beyond_the_count_or_of_another_kind_are_left_out(
    world: World, tmp_path: Path
) -> None:
    # Each answer here is signed by the job's own epoch over what it says, so
    # only the index and run filters leave it out.
    standin = world.standin
    managed = create(world, tmp_path / "a.sealed.json")
    stored = standin.jobs[managed.id]
    beyond = standin.answer(stored, 3, plaintext=b'{"custom_id":"request-3"}')
    with_a_run = standin.answer(stored, 1, run="9-1")
    results = [standin.answer(stored, 0), beyond, with_a_run]
    standin.read_answers.append(functools.partial(_partial_read, managed.id, results))
    with pytest.warns(UserWarning, match=r"1:answer_index, 2:answer_run") as recorded:
        assert [r.index for r in managed.partial_results()] == [0]
    assert len(recorded) == 1
    pool = create(
        world,
        tmp_path / "pool.sealed.json",
        model="trustedrouter/professional",
        pool={"max_price": "150%", "finish_within": "2d"},
    )
    pool_stored = standin.jobs[pool.id]
    without_a_run = standin.answer(pool_stored, 2, run="")
    standin.read_answers.append(
        functools.partial(_partial_read, pool.id, [standin.answer(pool_stored, 0), without_a_run])
    )
    with pytest.warns(UserWarning, match=r"1:answer_run") as recorded:
        assert [r.index for r in pool.partial_results()] == [0]
    assert len(recorded) == 1


def _enc_of_the_other_length(result_suite: str) -> bytes:
    """An enc of the length of the suite that is not the result suite."""
    return bytes(1120 if result_suite == SUITE_X25519 else 32)


def test_an_answer_whose_enc_has_another_length_fails_check_3(
    world: World, tmp_path: Path
) -> None:
    # Signed over that enc, it would pass check 3 without the length check and
    # fail only at check 4; it is refused by name at check 3, and a partial
    # read leaves it out.
    job = create(world, tmp_path / "a.sealed.json")
    standin = world.standin
    stored = standin.jobs[job.id]
    wrong = _enc_of_the_other_length(job.result_suite)
    answers = [
        standin.answer(stored, 0),
        standin.answer(stored, 1, enc_in_place=wrong),
        standin.answer(stored, 2),
    ]
    standin.read_answers.append(lambda r: standin.finished_read(stored, answers=answers))
    with pytest.raises(SealedCheckError) as caught:
        list(job.results())
    assert (caught.value.check, caught.value.reason, caught.value.index) == (
        3,
        "answer_enc_length",
        1,
    )
    standin.read_answers.append(functools.partial(_partial_read, job.id, answers))
    with pytest.warns(UserWarning, match=r"1:answer_enc_length") as recorded:
        assert [r.index for r in job.partial_results()] == [0, 2]
    assert len(recorded) == 1


def test_a_detail_whose_enc_has_another_length_is_not_shown(world: World, tmp_path: Path) -> None:
    standin = world.standin

    def reject(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        wrong = _enc_of_the_other_length(job.parsed.result_suite)
        detail = standin.detail(job, b'{"index":0,"rule":"x","message":"m"}', enc_in_place=wrong)
        return json_response(400, {"error": {"code": "sealed_request_rejected", "detail": detail}})

    standin.create_answers.append(reject)
    with pytest.raises(SealedCreateError) as caught:
        create(world, tmp_path / "a.sealed.json")
    assert not isinstance(caught.value, SealedRequestRejectedError)
    assert caught.value.outcome == "unchecked" and "(detail_enc_length)" in str(caught.value)


def test_a_429_to_a_create_is_sent_again(world: World, tmp_path: Path) -> None:
    def rate_limited(request: httpx.Request) -> httpx.Response:
        return error(429, "rate_limited", headers={"retry-after": "3"})

    world.standin.create_answers.append(rate_limited)
    job = create(world, tmp_path / "a.sealed.json")
    assert job.state == "accepted" and len(world.posts()) == 2 and len(set(world.posts())) == 1
    assert world.pauses == [3.0]


# --- after a lost answer, "not taken" says only that one instance said so ------


def test_after_a_lost_answer_an_unknown_field_answer_says_the_batch_may_exist(
    world: World, tmp_path: Path
) -> None:
    # During the rollout of sealed creates, an instance still at `off` answers
    # the seal block as an unknown field. The attempt before it may have reached
    # one that took the batch: nothing says that none was created.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def stored_then_lost(request: httpx.Request) -> httpx.Response:
        standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    standin.create_answers.extend([stored_then_lost, unknown_field_seal])
    with pytest.raises(SealedCreateUncertainError) as caught:
        create(world, path)
    message = str(caught.value)
    assert caught.value.reason == "sealed_batches_not_taken"
    assert "may exist" in message and "can be removed" not in message
    assert read_job_file(path).state == "sealed" and body_path(path).exists()
    assert len(world.posts()) == 2 and len(set(world.posts())) == 1
    # A later process sending the stored body is told the same: an earlier
    # process sent it, and its answer did not settle it.
    standin.create_answers.append(unknown_field_seal)
    with pytest.raises(SealedCreateUncertainError) as caught:
        world.client().batches.create(job_file=path)
    assert "may exist" in str(caught.value) and body_path(path).exists()


@pytest.mark.parametrize(
    "status,later", [(401, True), (403, True), (404, True), (413, True), (400, False)]
)
def test_answers_after_which_the_same_bytes_may_go_later(
    world: World, tmp_path: Path, status: int, later: bool
) -> None:
    path = tmp_path / "a.sealed.json"

    def no(request: httpx.Request) -> httpx.Response:
        return error(status, "no")

    world.standin.create_answers.append(no)
    with pytest.raises(SealedCreateError) as caught:
        create(world, path)
    message = str(caught.value)
    assert caught.value.outcome == "stopped" and "does not seal again" in message
    assert ("create(job_file=...) sends the same bytes again" in message) is later
    assert read_job_file(path).state == "sealed" and body_path(path).exists()


# --- pauses, sizes, the job file's writes ---------------------------------------


def _unavailable_with(headers: dict[str, str], request: httpx.Request) -> httpx.Response:
    return error(503, "sealing_key_unavailable", headers=headers)


def _unavailable_with_code(code: str, headers: dict[str, str], request: httpx.Request
                           ) -> httpx.Response:
    return error(503, code, headers=headers)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_no_attempt_starts_after_a_pause_that_ended_late(
    world: World, tmp_path: Path, driver: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An event loop that was busy, or a machine that slept: every pause ends
    # three seconds late.
    late = 3.0

    def pause(seconds: float) -> None:
        world.pauses.append(seconds)
        world.clock["now"] += seconds + late

    async def apause(seconds: float) -> None:
        pause(seconds)

    monkeypatch.setattr(_transport, "pause", pause)
    monkeypatch.setattr(_transport, "apause", apause)
    standin = world.standin
    unavailable = functools.partial(_unavailable_with, {})
    # A create: the pause of a second ends at second four. Within two seconds
    # that is too late for another attempt, and within four it is not.
    path = tmp_path / "a.sealed.json"
    standin.create_answers.append(unavailable)
    with pytest.raises(SealedCreateUncertainError) as uncertain:
        await created_with(world, driver, path, timeout=2)
    assert uncertain.value.status_code == 503
    assert "no further attempt fits in the time allowed" in str(uncertain.value)
    assert len(world.posts()) == 1 and world.pauses == [1.0] and standin.create_answers == []
    standin.create_answers.append(unavailable)
    assert (await created_with(world, driver, tmp_path / "b.sealed.json", timeout=4)).state == (
        "accepted")
    assert len(world.posts()) == 3
    # A read, a wait and a delete keep to the same rule.
    path = tmp_path / "b.sealed.json"

    def reads() -> int:
        return sum(1 for r in standin.seen if r.method == "GET" and r.url.path != "/sealing-key")

    before = reads()
    standin.read_answers.append(unavailable)
    with pytest.raises(SealedBatchReadError) as unread:
        await refreshed(world, driver, path, timeout=2)
    assert unread.value.outcome == "unavailable" and reads() == before + 1
    before = reads()
    with pytest.raises(SealedBatchReadError) as waiting:
        await waited(world, driver, path, timeout=3)
    assert waiting.value.outcome == "timeout" and reads() == before + 1
    standin.delete_answers.append(unavailable)
    with pytest.raises(SealedBatchReadError) as undeleted:
        await deleted(world, driver, path, timeout=2)
    assert undeleted.value.outcome == "unavailable"
    assert sum(1 for r in standin.seen if r.method == "DELETE") == 1


def opened_late(world: World, monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    """Each opening of a job file by a read takes as long as the returned
    dictionary's "seconds" say, once: a slow disk, say."""
    slow = {"seconds": 0.0}

    def read(path: Path, *, expected_id: str | None = None) -> _sealed_jobfile.JobFile:
        world.clock["now"] += slow.pop("seconds", 0.0)
        return read_job_file(path, expected_id=expected_id)

    monkeypatch.setattr(_sealed_engine, "read_job_file", read)
    return slow


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_one_deadline_holds_for_a_call_whatever_its_time_went_to(
    world: World, tmp_path: Path, driver: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    standin, path = world.standin, tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    slow = opened_late(world, monkeypatch)
    unavailable = functools.partial(_unavailable_with, {})

    def reads() -> int:
        return sum(1 for r in standin.seen if r.method == "GET" and r.url.path != "/sealing-key")

    # A wait of three seconds: the job runs, and the pause ends at second two.
    # The file is then opened until second four, so nothing more is read.
    pause = _transport.pause

    def then_slow(seconds: float) -> None:
        pause(seconds)
        slow["seconds"] = 2.0

    async def athen_slow(seconds: float) -> None:
        then_slow(seconds)

    before = reads()
    with monkeypatch.context() as patched:
        patched.setattr(_transport, "pause", then_slow)
        patched.setattr(_transport, "apause", athen_slow)
        with pytest.raises(SealedBatchReadError) as late:
            await waited(world, driver, path, timeout=3)
    assert (late.value.outcome, late.value.reason) == ("timeout", "timeout")
    assert "no further read fits in the time allowed" in str(late.value)
    assert reads() == before + 1 and world.pauses == [2.0] and chain(late.value) == [late.value]
    # Half a second of a call goes to opening the file. The read it then makes
    # is answered 503, and the next would start at second 1.5 of 1.25: the
    # same for each call that reads, and for a delete.
    calls: list[Callable[[], Any]] = [
        lambda: waited(world, driver, path, timeout=1.25),
        lambda: refreshed(world, driver, path, timeout=1.25),
        lambda: all_results(world, driver, path, timeout=1.25),
        lambda: partial_results(world, driver, path, timeout=1.25),
    ]
    world.pauses.clear()
    for call in calls:
        before, slow["seconds"] = reads(), 0.5
        standin.read_answers.append(unavailable)
        with pytest.raises(SealedBatchReadError) as unread:
            await call()
        assert unread.value.outcome == "unavailable" and reads() == before + 1
        assert "no further one fits in the time allowed" in str(unread.value)
    slow["seconds"] = 0.5
    standin.delete_answers.append(unavailable)
    with pytest.raises(SealedBatchReadError) as undeleted:
        await deleted(world, driver, path, timeout=1.25)
    assert undeleted.value.outcome == "unavailable" and world.pauses == []
    assert "no further one fits in the time allowed" in str(undeleted.value)
    # With the quarter of a second that was missing, each goes on.
    slow["seconds"] = 0.5
    standin.read_answers.append(unavailable)
    assert (await refreshed(world, driver, path, timeout=1.5)).status == "in_progress"


@pytest.mark.parametrize("step", [-6.0, 6.0])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_setting_the_time_of_day_moves_no_deadline(
    world: World, tmp_path: Path, driver: str, step: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    late = {"seconds": 0.0}

    def pause(seconds: float) -> None:
        world.pauses.append(seconds)
        world.clock["now"] += seconds + late["seconds"]
        world.clock["set"] = world.clock.get("set", 0.0) + step

    async def apause(seconds: float) -> None:
        pause(seconds)

    monkeypatch.setattr(_transport, "pause", pause)
    monkeypatch.setattr(_transport, "apause", apause)
    standin, unavailable = world.standin, functools.partial(_unavailable_with, {})
    path = tmp_path / "a.sealed.json"

    def sent(method: str) -> int:
        return sum(1 for r in standin.seen if r.method == method and r.url.path != "/sealing-key")

    # A pause of a second that ends on time: the next attempt fits in two.
    standin.create_answers.append(unavailable)
    assert (await created_with(world, driver, path, timeout=2)).state == "accepted"
    standin.read_answers.append(unavailable)
    assert (await refreshed(world, driver, path, timeout=2)).status == "in_progress"
    assert (sent("POST"), sent("GET")) == (2, 2)
    # One that ends at second four: it does not, whatever the time of day.
    late["seconds"] = 3.0
    standin.create_answers.append(unavailable)
    with pytest.raises(SealedCreateUncertainError):
        await created_with(world, driver, tmp_path / "b.sealed.json", timeout=2)
    standin.read_answers.append(unavailable)
    with pytest.raises(SealedBatchReadError):
        await refreshed(world, driver, path, timeout=2)
    assert (sent("POST"), sent("GET")) == (3, 3)
    with pytest.raises(SealedBatchReadError):
        await waited(world, driver, path, timeout=3)
    standin.delete_answers.append(unavailable)
    with pytest.raises(SealedBatchReadError):
        await deleted(world, driver, path, timeout=2)
    assert (sent("GET"), sent("DELETE")) == (4, 1)


def test_the_clients_max_retries_does_not_count_a_sealed_calls_attempts(
    world: World, tmp_path: Path
) -> None:
    client = TrustedRouter(
        api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False, max_retries=0,
        client=httpx.Client(transport=httpx.MockTransport(world.standin.handler)))
    world.standin.create_answers.extend(
        [functools.partial(_unavailable_with, {"retry-after": "7"})] * 9)
    with pytest.raises(SealedCreateUncertainError):
        client.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                              job_file=tmp_path / "a.sealed.json", timeout=21)
    assert len(world.posts()) == 4 and world.pauses == [7.0] * 3
    # The hint of an answer that is no 429 and no 5xx is not used.
    world.standin.create_answers[:] = [
        lambda r: error(409, "sealing_key_unknown", headers={"retry-after": "15"})]
    world.pauses.clear()
    assert create(world, tmp_path / "b.sealed.json").state == "accepted"
    assert world.pauses == [1.0]


def test_retry_after_is_a_floor_and_never_takes_the_pause_away(
    world: World, tmp_path: Path
) -> None:
    standin = world.standin
    zero = functools.partial(_unavailable_with, {"retry-after": "0"})
    tiny = functools.partial(_unavailable_with, {"retry-after-ms": "1"})
    standin.create_answers.extend([zero] * 3)
    job = create(world, tmp_path / "a.sealed.json")
    assert world.pauses == [1.0, 2.0, 4.0]
    world.pauses.clear()
    running = {"id": job.id, "status": "in_progress", "sealed": True}
    standin.read_answers.append(
        lambda r: json_response(200, running, headers={"retry-after": "0"})
    )
    standin.jobs[job.id].ended = True
    assert job.wait(timeout=600).ended and world.pauses == [2.0]
    world.pauses.clear()
    standin.read_answers.extend([tiny] * 2)
    assert job.refresh().ended and world.pauses == [1.0, 2.0]
    world.pauses.clear()
    standin.delete_answers.append(tiny)
    job.delete()
    assert world.pauses == [1.0]


def _padded(status: int, document: dict[str, Any], size: int) -> httpx.Response:
    """The answer as JSON with white space after its first brace, to ``size`` bytes."""
    raw = json.dumps(document, separators=(",", ":")).encode()
    assert size >= len(raw)
    return httpx.Response(
        status,
        content=raw[:1] + b" " * (size - len(raw)) + raw[1:],
        headers={"content-type": "application/json"},
    )


def test_a_400_over_its_size_limit_is_refused_unread(world: World, tmp_path: Path) -> None:
    standin = world.standin
    plaintext = b'{"index":0,"rule":"x","message":"m"}'

    def rejected(size: int, request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        detail = standin.detail(job, plaintext)
        return _padded(400, {"error": {"code": "sealed_request_rejected", "detail": detail}}, size)

    standin.create_answers.append(functools.partial(rejected, MAX_REJECTED_ANSWER_BYTES + 1))
    with pytest.raises(SealedCreateError) as caught:
        create(world, tmp_path / "a.sealed.json")
    assert (caught.value.outcome, caught.value.reason) == ("stopped", "too_large")
    standin.create_answers.append(functools.partial(rejected, MAX_REJECTED_ANSWER_BYTES))
    with pytest.raises(SealedRequestRejectedError):
        create(world, tmp_path / "b.sealed.json")


def test_a_create_reply_over_its_size_limit_is_refused_unread(
    world: World, tmp_path: Path
) -> None:
    standin = world.standin

    def accepted(size: int, request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        document = {
            "id": job.batch_id,
            "object": "batch",
            "status": "validating",
            "sealed": True,
            "seal": standin.seal_object(job),
        }
        return _padded(202, document, size)

    standin.create_answers.extend([functools.partial(accepted, MAX_CREATE_REPLY_BYTES + 1)] * 5)
    with pytest.raises(SealedCreateUncertainError) as caught:
        create(world, tmp_path / "a.sealed.json", timeout=5)
    assert "(too_large)" in str(caught.value)
    standin.create_answers.clear()
    standin.create_answers.append(functools.partial(accepted, MAX_CREATE_REPLY_BYTES))
    assert create(world, tmp_path / "b.sealed.json").state == "accepted"


def test_a_receipt_another_process_wrote_is_never_moved_back(
    world: World, tmp_path: Path
) -> None:
    # While this process reads the batch after a refusal, another one that
    # sent the same body gets the receipt and writes it: the job stays accepted.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def another_process_accepts(job: Job, request: httpx.Request) -> httpx.Response:
        receipt = base64.b64decode(standin.seal_object(job)["receipt"])
        _sealed_engine._accept(path, read_job_file(path), receipt)
        return error(404, "not_found")

    def refuse(request: httpx.Request) -> httpx.Response:
        job = standin.open_create(request)
        standin.read_answers.append(functools.partial(another_process_accepts, job))
        return json_response(
            409, {"error": {"code": "sealing_key_expired", "refusal": standin.refusal(job)}}
        )

    standin.create_answers.append(refuse)
    job = create(world, path)
    stored = read_job_file(path)
    assert job.state == "accepted" and stored.receipt is not None and stored.refusal is None
    assert not body_path(path).exists()


def test_acceptance_keeps_a_receipt_another_process_wrote(world: World, tmp_path: Path) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    standin = world.standin
    stored = _stored(world)
    stored.ended = True
    receipt = base64.b64decode(standin.seal_object(stored)["receipt"])
    job = world.client().batches.open(path)

    def finished_after_another_process_accepted(request: httpx.Request) -> httpx.Response:
        _sealed_engine._accept(path, read_job_file(path), receipt)
        return standin.finished_read(stored)

    standin.read_answers.append(finished_after_another_process_accepted)
    status = job.refresh()
    assert (status.ended, status.state) == (True, "accepted")
    assert read_job_file(path).receipt == receipt


def test_a_receipt_verified_later_is_added_to_a_job_accepted_without_one(
    world: World, tmp_path: Path
) -> None:
    # Accepted by its summary, the job file holds no receipt; a later read
    # whose receipt verifies adds it, and the job stays accepted.
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    standin = world.standin
    stored = _stored(world)
    stored.ended = True
    job = world.client().batches.open(path)
    assert job.refresh().state == "accepted" and read_job_file(path).receipt is None
    seal = standin.seal_object(stored)
    running = {"id": job.id, "status": "in_progress", "sealed": True, "seal": seal}
    standin.read_answers.append(functools.partial(_ok_with, running))
    status = job.refresh()
    assert (status.receipt_verified, status.state) == (True, "accepted")
    assert read_job_file(path).receipt == base64.b64decode(seal["receipt"])


def test_a_job_file_that_now_holds_another_batch_is_not_written(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "a.sealed.json", tmp_path / "b.sealed.json"
    _uncertain(world, first)
    stored = _stored(world)
    stored.ended = True
    _uncertain(world, second)
    another = second.read_bytes()
    job = world.client().batches.open(first)

    def replaced_meanwhile(request: httpx.Request) -> httpx.Response:
        first.write_bytes(another)
        return world.standin.finished_read(stored)

    world.standin.read_answers.append(replaced_meanwhile)
    with pytest.raises(SealedJobFileError) as caught:
        job.refresh()
    assert caught.value.reason == "job_file_changed" and first.read_bytes() == another


def test_a_job_that_would_not_reopen_is_neither_written_nor_sent(
    world: World, tmp_path: Path
) -> None:
    held = _HeldKey()
    held.name = ""  # written, a key kept elsewhere under no name never reopens
    with pytest.raises(SealedJobFileError) as caught:
        create(world, tmp_path / "a.sealed.json", result_key=held)
    assert "would not reopen" in str(caught.value)
    assert world.posts() == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"replaces": "first.sealed.json"},
        {"pool": {"max_price": "150%", "finish_within": "2d"}},
        {"keep_custom_ids": False},
        {"keep_custom_ids": True},
    ],
    ids=["replaces", "pool", "keep-false", "keep-true"],
)
def test_sending_a_stored_body_again_takes_no_new_batch_arguments(
    world: World, tmp_path: Path, extra: dict[str, Any]
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    posts = len(world.posts())
    with pytest.raises(ValueError, match="only go with a new batch"):
        world.client().batches.create(job_file=path, **extra)
    assert len(world.posts()) == posts and read_job_file(path).state == "sealed"


async def test_async_sending_a_stored_body_again_takes_no_new_batch_arguments(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    posts = len(world.posts())
    with pytest.raises(ValueError, match="only go with a new batch"):
        await world.async_client().batches.create(job_file=path, keep_custom_ids=False)
    assert len(world.posts()) == posts


def test_keep_custom_ids_keeps_them_unless_false(world: World, tmp_path: Path) -> None:
    create(world, tmp_path / "a.sealed.json", keep_custom_ids=True)
    create(world, tmp_path / "b.sealed.json", keep_custom_ids=False)
    assert read_job_file(tmp_path / "a.sealed.json").custom_ids is not None
    assert read_job_file(tmp_path / "b.sealed.json").custom_ids is None


def test_a_context_leaves_the_api_key_out_of_its_repr() -> None:
    context = _sealed_engine.Context(
        api_key=API_KEY, checker=Checker(StandIn()), clock=lambda: float(NOW),
        elapsed=lambda: 0.0,
    )
    assert API_KEY not in repr(context) and "Context(" in repr(context)


def test_create_never_holds_the_requests_and_the_body_whole_together(
    world: World, tmp_path: Path
) -> None:
    # Step 4: create seals the requests one after another, and each goes to the
    # body file as it is sealed, so the body is not in memory while they are.
    # The serialized requests are held until all are sealed, then let go before
    # the body is read back to be sent: about one copy at a time, never the
    # requests and the body together, and never three copies.
    import tracemalloc

    requests = [{"custom_id": f"r-{i}", "body": {"input": "x" * (256 * 1024)}} for i in range(8)]
    client = world.client()
    # A first, small create makes the imports and caches that a first create
    # makes, so that the measure is of the sealing alone.
    client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS[:1], job_file=tmp_path / "w.sealed.json"
    )
    seen: list[tuple[int, int]] = []

    def on_create(request: httpx.Request) -> None:
        seen.append((tracemalloc.get_traced_memory()[1], len(request.content)))

    world.standin.on_create = on_create
    tracemalloc.start()
    try:
        client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=requests, job_file=tmp_path / "a.sealed.json"
        )
    finally:
        tracemalloc.stop()
    peak, body = seen[0]
    assert peak < 1.5 * body, (peak, body)


# --- job identity and companion ownership -------------------------------------


@pytest.mark.parametrize("target", ["orders.json", "notes.txt", "other.body"])
def test_the_body_must_name_this_jobs_companion(
    world: World, tmp_path: Path, target: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    neighbor = tmp_path / target
    forged = dataclasses.replace(read_job_file(path), body=target)
    path.write_bytes(_sealed_jobfile.encode_job_file(forged))
    if neighbor != path:
        neighbor.write_bytes(b"keep this file")
    before = {file: file.read_bytes() for file in tmp_path.iterdir()}
    seen = len(world.standin.seen)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.open(path)
    assert caught.value.reason == "job_file_invalid" and caught.value.path == path
    with pytest.raises(SealedJobFileError):
        world.client().batches.create(job_file=path)
    assert len(world.standin.seen) == seen
    assert before == {file: file.read_bytes() for file in tmp_path.iterdir()}


@pytest.mark.parametrize("kind", ["link", "directory", "oversize"])
def test_resend_and_cleanup_require_a_regular_bounded_body(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    _stored(world)
    body = body_path(path)
    if kind == "oversize":
        monkeypatch.setattr(_sealed_engine, "MAX_CREATE_BODY_BYTES", body.stat().st_size - 1)
    else:
        original = body.rename(tmp_path / "original")
        if kind == "link":
            body.symlink_to(original)
        else:
            body.mkdir()
    before = body.lstat()
    opened: list[Path] = []
    original_open = os.open

    def record_open(target: Path, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append(target)
        return original_open(target, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", record_open)
    seen = len(world.standin.seen)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=path)
    assert caught.value.reason == "body_invalid" and len(world.standin.seen) == seen
    assert world.client().batches.open(path).refresh().state == "accepted"
    assert os.path.samestat(before, body.lstat()) and body not in opened


@pytest.mark.parametrize("part", ["header", "enc"])
def test_resend_and_cleanup_both_check_the_header_and_enc(
    world: World, tmp_path: Path, part: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    _stored(world)
    body = body_path(path)
    saved = body.read_bytes()
    if part == "header":
        changed = saved.replace(MODEL.encode(), b"different-model")
    else:
        enc = read_job_file(path).enc
        changed = saved.replace(base64.b64encode(enc), base64.b64encode(enc[::-1]))
    assert saved != changed
    body.write_bytes(changed)
    seen = len(world.standin.seen)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=path)
    assert caught.value.reason == "body_mismatch" and len(world.standin.seen) == seen
    assert world.client().batches.open(path).refresh().state == "accepted"
    assert body.read_bytes() == changed


def test_a_second_job_with_the_same_body_name_keeps_its_create(
    world: World, tmp_path: Path
) -> None:
    first, second = tmp_path / "orders.json", tmp_path / "orders"
    _uncertain(world, first)
    _stored(world)
    body_path(first).unlink()
    _uncertain(world, second)
    saved = body_path(first).read_bytes()
    assert world.client().batches.open(first).refresh().state == "accepted"
    assert body_path(first).read_bytes() == saved
    assert world.client().batches.create(job_file=second).state == "accepted"
    assert world.posts()[-1] == saved


@pytest.mark.parametrize(("change", "reason"), [
    ("bytes", "body_mismatch"), ("copy", "body_changed"), ("missing", "body_missing"),
    ("job", "job_file_changed"),
])
def test_first_post_uses_the_two_files_just_written(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, reason: str
) -> None:
    path = tmp_path / "orders.json"
    body = body_path(path)

    def publish(target: Path, data: bytes) -> None:
        _sealed_jobfile.write_new_file(target, data)
        if change == "job":
            target.write_bytes(b"different job")
        elif change == "missing":
            body.unlink()
        elif change == "copy":
            copy = tmp_path / "copy"
            copy.write_bytes(body.read_bytes())
            copy.replace(body)
        else:
            body.write_bytes(body.read_bytes() + b" ")

    monkeypatch.setattr(_sealed_engine, "write_new_file", publish)
    with pytest.raises(SealedJobFileError) as caught:
        create(world, path)
    assert caught.value.reason == reason and world.posts() == []
    assert path.exists() and body.exists() == (change != "missing")


def test_failed_publication_keeps_a_different_companion(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "orders.json"

    def no_space(target: Path, data: bytes) -> None:
        body_path(target).write_bytes(b"another file")
        raise OSError("no space")

    monkeypatch.setattr(_sealed_engine, "write_new_file", no_space)
    with pytest.raises(OSError, match="no space"):
        create(world, path)
    assert body_path(path).read_bytes() == b"another file" and world.posts() == []


@pytest.mark.parametrize("when", ["save", "cleanup"])
def test_a_replacement_during_acceptance_is_never_removed(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    _stored(world)
    body = body_path(path)
    other = tmp_path / "other"
    other.write_bytes(body.read_bytes() if when == "save" else b"another file")
    before = other.stat()
    replace = os.replace

    def swap(source: Path, dest: Path) -> None:
        if (when == "save" and dest == path) or (when == "cleanup" and source == body):
            other.rename(body)
        replace(source, dest)

    monkeypatch.setattr(os, "replace", swap)
    assert world.client().batches.open(path).refresh().state == "accepted"
    assert os.path.samestat(before, body.stat())
    assert set(tmp_path.iterdir()) == {path, body}


async def test_opened_handles_never_follow_a_different_job(world: World, tmp_path: Path) -> None:
    path = tmp_path / "first.json"
    create(world, path)
    other = create(world, tmp_path / "second.json")
    job = world.client().batches.open(path)
    async_job = world.async_client().batches.open(path)
    results, partial = job.results(), job.partial_results()
    async_results, async_partial = async_job.results(), async_job.partial_results()
    seen = len(world.standin.seen)
    path.write_bytes(other.job_file.read_bytes())
    for call in (
        lambda: job.state, lambda: async_job.state, job.refresh, lambda: job.wait(timeout=10),
        lambda: next(results), lambda: next(partial), job.delete,
    ):
        with pytest.raises(SealedJobFileError) as caught:
            call()
        assert caught.value.reason == "job_file_changed"
    for action in (
        async_job.refresh, lambda: async_job.wait(timeout=10), lambda: anext(async_results),
        lambda: anext(async_partial), async_job.delete,
    ):
        with pytest.raises(SealedJobFileError) as caught:
            await action()
        assert caught.value.reason == "job_file_changed"
    assert len(world.standin.seen) == seen and path.read_bytes() == other.job_file.read_bytes()


def test_each_wait_poll_checks_the_opened_id(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = create(world, tmp_path / "first.json")
    other = create(world, tmp_path / "second.json")
    seen = len(world.standin.seen)

    def switch(seconds: float) -> None:
        world.clock["now"] += seconds
        job.job_file.write_bytes(other.job_file.read_bytes())

    monkeypatch.setattr(_transport, "pause", switch)
    with pytest.raises(SealedJobFileError) as caught:
        job.wait(timeout=10)
    assert caught.value.reason == "job_file_changed" and len(world.standin.seen) == seen + 1


def test_the_replaced_job_must_still_be_at_its_name(world: World, tmp_path: Path) -> None:
    first = tmp_path / "first.json"
    _uncertain(world, first)
    stored = _stored(world)
    job = create(world, tmp_path / "second.json", replaces=first)
    first.write_bytes(job.job_file.read_bytes())
    report = job.refresh().replaced
    assert report is not None and report.accepted and report.batch_id == stored.batch_id
    assert not report.job_file_found and first.read_bytes() == job.job_file.read_bytes()


@pytest.mark.parametrize("when", ["open", "read"])
def test_a_body_swapped_while_it_is_being_read_is_never_sent(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    body = body_path(path)
    other = tmp_path / "copy"
    other.write_bytes(body.read_bytes())
    before = other.stat()
    seen = len(world.standin.seen)
    lookup = Path.lstat
    calls = 0

    def swap(target: Path) -> os.stat_result:
        nonlocal calls
        if target == body:
            calls += 1
            if when == "open" and calls == 1:
                named = lookup(target)
                other.replace(body)
                return named
            if when == "read" and calls == 2:
                other.replace(body)
        return lookup(target)

    monkeypatch.setattr(Path, "lstat", swap)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=path)
    assert caught.value.reason == "body_invalid" and len(world.standin.seen) == seen
    assert os.path.samestat(before, body.stat())


@pytest.mark.parametrize("when", ["before", "after"])
def test_if_the_job_changes_while_saving_the_new_file_and_body_stay(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    original = body_path(path).read_bytes()
    _stored(world)
    other = create(world, tmp_path / "other.json").job_file.read_bytes()
    write = _sealed_jobfile._write_temporary
    save = _sealed_engine.save

    def before(directory: Path, name: str, data: bytes) -> Path:
        result = write(directory, name, data)
        if when == "before" and name == path.name:
            path.write_bytes(other)
        return result

    def after(target: Path, job: _sealed_jobfile.JobFile) -> None:
        save(target, job)
        if when == "after":
            path.write_bytes(other)

    monkeypatch.setattr(_sealed_jobfile, "_write_temporary", before)
    monkeypatch.setattr(_sealed_engine, "save", after)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.open(path).refresh()
    assert caught.value.reason == "job_file_changed"
    assert path.read_bytes() == other and body_path(path).read_bytes() == original


@pytest.mark.parametrize("partial", [False, True])
async def test_opening_results_rechecks_the_job_after_the_read(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, partial: bool
) -> None:
    path = tmp_path / "orders.json"
    job = create(world, path)
    original = path.read_bytes()
    stored = world.standin.jobs[job.id]
    stored.ended = True
    other = create(world, tmp_path / "other.json").job_file.read_bytes()
    async_job = world.async_client().batches.open(path)
    if partial:
        answer = {"id": job.id, "sealed": True, "partial": True,
                  "results": [world.standin.answer(stored, 0)]}
        world.standin.read_answers.extend([functools.partial(_ok_with, answer)] * 2)
    run, arun = batches_module._SyncDriver.run, batches_module._AsyncDriver.run

    def swap(driver: Any, flow: Any) -> Any:
        result = run(driver, flow)
        path.write_bytes(other)
        return result

    async def aswap(driver: Any, flow: Any) -> Any:
        result = await arun(driver, flow)
        path.write_bytes(other)
        return result

    monkeypatch.setattr(batches_module._SyncDriver, "run", swap)
    monkeypatch.setattr(batches_module._AsyncDriver, "run", aswap)
    with pytest.raises(SealedJobFileError) as caught:
        next(job.partial_results() if partial else job.results())
    assert caught.value.reason == "job_file_changed"
    path.write_bytes(original)
    with pytest.raises(SealedJobFileError) as caught:
        await anext(async_job.partial_results() if partial else async_job.results())
    assert caught.value.reason == "job_file_changed" and path.read_bytes() == other


async def test_a_create_cannot_return_a_handle_for_another_job(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = create(world, tmp_path / "other.json").job_file.read_bytes()
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    _uncertain(world, first)
    _uncertain(world, second)
    run, arun = batches_module._SyncDriver.run, batches_module._AsyncDriver.run

    def swap(driver: Any, flow: Any) -> Any:
        result = run(driver, flow)
        first.write_bytes(other)
        return result

    async def aswap(driver: Any, flow: Any) -> Any:
        result = await arun(driver, flow)
        second.write_bytes(other)
        return result

    monkeypatch.setattr(batches_module._SyncDriver, "run", swap)
    monkeypatch.setattr(batches_module._AsyncDriver, "run", aswap)
    with pytest.raises(SealedJobFileError) as caught:
        world.client().batches.create(job_file=first)
    assert caught.value.reason == "job_file_changed"
    with pytest.raises(SealedJobFileError) as caught:
        await world.async_client().batches.create(job_file=second)
    assert caught.value.reason == "job_file_changed" and first.read_bytes() == other
    assert second.read_bytes() == other


@pytest.mark.parametrize("kind", ["link", "directory", "pipe", "oversize"])
def test_recovery_refuses_nonregular_job_paths_before_opening(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    job = world.client().batches.open(path)
    saved = path.read_bytes()
    original = path.rename(tmp_path / "original")
    if kind == "link":
        path.symlink_to(original)
    elif kind == "directory":
        path.mkdir()
    elif kind == "pipe":
        os.mkfifo(path, 0o600)
    else:
        path.write_bytes(saved)
        monkeypatch.setattr(_sealed_jobfile, "MAX_JOB_FILE_BYTES", len(saved) - 1)
    seen = len(world.standin.seen)
    original_open = os.open

    def stop(target: Path, flags: int, *args: Any, **kwargs: Any) -> int:
        assert target != path, "this entry must be refused before opening"
        return original_open(target, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", stop)
    for call in (job.refresh, lambda: world.client().batches.create(job_file=path)):
        with pytest.raises(SealedJobFileError) as caught:
            call()
        assert caught.value.reason == "job_file_invalid" and caught.value.path == path
        if kind == "oversize":
            assert "too large" in str(caught.value)
    assert len(world.standin.seen) == seen and original.read_bytes() == saved
    assert body_path(path).exists()


@pytest.mark.parametrize("collision", [False, True])
def test_a_link_arriving_during_cleanup_is_preserved(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collision: bool
) -> None:
    path = tmp_path / "orders.json"
    _uncertain(world, path)
    _stored(world)
    body = body_path(path)
    target = tmp_path / "keep"
    target.write_bytes(b"keep this file")
    replace = os.replace

    def arrive(source: Path, dest: Path) -> None:
        if source == body:
            body.unlink()
            body.symlink_to(target.name)
        replace(source, dest)
        if source == body and collision:
            body.write_bytes(b"later arrival")

    monkeypatch.setattr(os, "replace", arrive)
    job = world.client().batches.open(path)
    if collision:
        with pytest.raises(SealedJobFileError) as caught:
            job.refresh()
        assert caught.value.reason == "body_changed"
        kept = caught.value.path
        assert kept is not None and body.read_bytes() == b"later arrival"
    else:
        assert job.refresh().state == "accepted"
        kept = body
    assert kept.is_symlink() and kept.readlink() == Path(target.name)
    assert target.read_bytes() == b"keep this file" and job.state == "accepted"


# --- what an answer can carry into an error, and the key a create goes with ------

UNNAMED = "unnamed-marker"
ROTATED = "tr-test-rotated-key"


async def created_with(world: World, driver: str, path: Path, **kwargs: Any) -> Any:
    """``create`` through the sync or the async client."""
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS, "job_file": path, **kwargs}
    if driver == "sync":
        return world.client().batches.create(**arguments)
    return await world.async_client().batches.create(**arguments)


async def resent(world: World, driver: str, path: Path, **kwargs: Any) -> Any:
    """``create`` from the job file alone, on a client of the stand-in's own."""
    if driver == "sync":
        return world.client().batches.create(job_file=path, **kwargs)
    return await world.async_client().batches.create(job_file=path, **kwargs)


async def refreshed(world: World, driver: str, path: Path, **kwargs: Any) -> Any:
    if driver == "sync":
        return world.client().batches.open(path).refresh(**kwargs)
    return await world.async_client().batches.open(path).refresh(**kwargs)


async def waited(world: World, driver: str, path: Path, **kwargs: Any) -> Any:
    if driver == "sync":
        return world.client().batches.open(path).wait(**kwargs)
    return await world.async_client().batches.open(path).wait(**kwargs)


async def deleted(world: World, driver: str, path: Path, **kwargs: Any) -> None:
    if driver == "sync":
        world.client().batches.open(path).delete(**kwargs)
    else:
        await world.async_client().batches.open(path).delete(**kwargs)


async def partial_results(world: World, driver: str, path: Path, **kwargs: Any) -> list[Any]:
    if driver == "sync":
        return list(world.client().batches.open(path).partial_results(**kwargs))
    job = world.async_client().batches.open(path)
    return [r async for r in job.partial_results(**kwargs)]


async def all_results(world: World, driver: str, path: Path, **kwargs: Any) -> list[Any]:
    if driver == "sync":
        return list(world.client().batches.open(path).results(**kwargs))
    return [r async for r in world.async_client().batches.open(path).results(**kwargs)]


def undecodable(request: httpx.Request) -> httpx.Response:
    """A 200 whose body does not decode by the content coding it names."""
    return httpx.Response(200, content=b"not gzip at all",
                          headers={"content-encoding": "gzip", "content-type": "application/json"})


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_an_answer_that_does_not_decode_is_no_answer_and_carries_nothing(
    world: World, tmp_path: Path, driver: str
) -> None:
    path = tmp_path / "a.sealed.json"
    # A create: it is no answer, and the same bytes go again.
    world.standin.create_answers.append(undecodable)
    job = await created_with(world, driver, path)
    assert job.state == "accepted" and len(world.posts()) == 2 and len(set(world.posts())) == 1
    # With no answer that decodes, the outcome stays not known; the error
    # holds nothing of the request, the response or the exception.
    world.standin.create_answers.extend([undecodable] * 20)
    with pytest.raises(SealedCreateUncertainError) as uncertain:
        await created_with(world, driver, tmp_path / "b.sealed.json", timeout=5)
    world.standin.create_answers.clear()
    assert "no answer (DecodingError)" in str(uncertain.value)
    assert chain(uncertain.value) == [uncertain.value] and API_KEY not in carried(uncertain.value)
    # A read: the same, until its time is over.
    world.standin.read_answers.extend([undecodable] * 20)
    with pytest.raises(SealedBatchReadError) as unread:
        await refreshed(world, driver, path, timeout=10)
    world.standin.read_answers.clear()
    assert unread.value.outcome == "unavailable"
    assert "no answer (DecodingError)" in str(unread.value)
    assert chain(unread.value) == [unread.value] and API_KEY not in carried(unread.value)


class UnreadBody(httpx.SyncByteStream, httpx.AsyncByteStream):
    """A body that is still on the connection when a response hook runs."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def __iter__(self) -> Iterator[bytes]:
        yield self.data

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self.data


def with_a_raising_hook(world: World, driver: str, body: str) -> Any:
    """A client whose own response hook raises for a status, over the
    stand-in. ``body`` says whether a hook finds the answer's body read
    already ("read") or not ("unread"), as from a real connection."""

    def handler(request: httpx.Request) -> httpx.Response:
        response = world.standin.handler(request)
        if body == "read":
            return response
        return httpx.Response(response.status_code, headers=response.headers,
                              stream=UnreadBody(response.content))

    def raising(response: httpx.Response) -> None:
        response.raise_for_status()

    async def araising(response: httpx.Response) -> None:
        response.raise_for_status()

    given: dict[str, Any] = {"api_key": API_KEY, "base_url": f"{ROOT}/v1", "telemetry": False}
    transport = httpx.MockTransport(handler)
    if driver == "sync":
        return TrustedRouter(client=httpx.Client(
            transport=transport, event_hooks={"response": [raising]}), **given)
    return AsyncTrustedRouter(client=httpx.AsyncClient(
        transport=transport, event_hooks={"response": [araising]}), **given)


@pytest.mark.parametrize("body", ["read", "unread"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_response_hook_that_raises_for_a_status_leaves_the_answer_an_answer(
    world: World, tmp_path: Path, driver: str, body: str
) -> None:
    client = with_a_raising_hook(world, driver, body)
    unread = "a response hook of the HTTP client raised for the status first"

    async def created(name: str) -> Any:
        made = client.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                     job_file=tmp_path / name, timeout=30)
        return await made if driver == "async" else made

    async def read(name: str) -> Any:
        status = client.batches.open(tmp_path / name).refresh(timeout=30)
        return await status if driver == "async" else status

    # The rollout's 400, a refused pool, and a key that is not valid: each is
    # an answer, given once, and never "no answer" and a second send. What the
    # body says is known when it was read, and otherwise the error says why not.
    answers: list[tuple[Callable[[httpx.Request], httpx.Response], int, str]] = [
        (unknown_field_seal, 400, "sealed_batches_not_taken"),
        (functools.partial(_refused_with, 400, "sealed_pool_unavailable"), 400,
         "sealed_pool_unavailable"),
        (functools.partial(_refused_with, 401, "invalid_api_key"), 401, "invalid_api_key"),
    ]
    for place, (answer, status, reason) in enumerate(answers):
        before = len(world.posts())
        world.standin.create_answers.append(answer)
        with pytest.raises(SealedCreateError) as caught:
            await created(f"{place}.sealed.json")
        error_ = caught.value
        assert len(world.posts()) == before + 1 and world.pauses == []
        assert error_.status_code == status and error_.outcome != "uncertain"
        assert chain(error_) == [error_] and API_KEY not in carried(error_)
        if body == "read":
            assert error_.reason == reason and unread not in str(error_)
        else:
            assert error_.outcome == "stopped" and unread in str(error_)
            assert error_.reason == ("bad_request" if status == 400 else "401")
            assert "why is not known" in str(error_) and "would not help" not in str(error_)
            # What the message names works: a client without the hook sends
            # the same bytes from the job file.
            sent = world.posts()[-1]
            again = await resent(world, driver, tmp_path / f"{place}.sealed.json")
            assert again.state == "accepted" and world.posts()[-1] == sent
    # A 409 whose body is not known settles nothing either way: it is sent
    # again until the time is over, and the error says what is known.
    if body == "unread":
        before = len(world.posts())
        world.standin.create_answers.extend(
            [functools.partial(_refused_with, 409, "batch_id_conflict")] * 9)
        with pytest.raises(SealedCreateUncertainError) as conflict:
            await created("conflict.sealed.json")
        world.standin.create_answers.clear()
        assert conflict.value.status_code == 409 and unread in str(conflict.value)
        assert len(world.posts()) - before == len(world.pauses) + 1 > 1
        world.pauses.clear()
    # A 503 is sent again, with the pause its header asks for.
    world.standin.create_answers.append(
        functools.partial(_unavailable_with, {"retry-after": "7"}))
    assert (await created("a.sealed.json")).state == "accepted" and world.pauses == [7.0]
    # A read of a job whose key was lost.
    world.standin.read_answers.append(functools.partial(_refused_with, 410, "sealing_key_lost"))
    with pytest.raises(SealedBatchReadError) as lost:
        await read("a.sealed.json")
    assert lost.value.status_code == 410 and chain(lost.value) == [lost.value]
    if body == "read":
        assert lost.value.outcome == "key_lost" and "refund" in str(lost.value)
    else:
        assert lost.value.outcome == "stopped" and unread in str(lost.value)
    # The sealing key's GET says the status, as it does without the hook.
    world.standin.envelope_status = 503
    with pytest.raises(SealingKeyError, match="status 503; nothing was sealed") as unavailable:
        await created("k.sealed.json")
    assert (unavailable.value.step, unavailable.value.reason) == (1, "sealing_key_unavailable")
    assert chain(unavailable.value) == [unavailable.value]


def with_hooks(world: World, driver: str, **hooks: Callable[[Any], None]) -> Any:
    """A client over the stand-in whose own hooks run ``request`` on each
    request and ``response`` on each answer."""

    def awaited(run: Callable[[Any], None]) -> Callable[[Any], Any]:
        async def hook(given: Any) -> None:
            run(given)
        return hook

    given: dict[str, Any] = {"api_key": API_KEY, "base_url": f"{ROOT}/v1", "telemetry": False}
    transport = httpx.MockTransport(world.standin.handler)
    if driver == "sync":
        return TrustedRouter(client=httpx.Client(transport=transport, event_hooks={
            name: [run] for name, run in hooks.items()}), **given)
    return AsyncTrustedRouter(client=httpx.AsyncClient(transport=transport, event_hooks={
        name: [awaited(run)] for name, run in hooks.items()}), **given)


def of_another_request(answer: httpx.Response, like: httpx.Request | None = None) -> None:
    """What ``raise_for_status`` raises for the answer to a request that is
    not the SDK's, though it can be ``like`` it in everything."""
    answer.request = httpx.Request("GET", "https://elsewhere.example/") if like is None else \
        httpx.Request(like.method, like.url, headers=like.headers, extensions=like.extensions)
    answer.raise_for_status()


async def on(client: Any, driver: str, call: str, path: Path, **kwargs: Any) -> Any:
    """One batch call on a client of either kind."""
    if call == "create":
        made = client.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                     job_file=path, **kwargs)
    else:
        made = getattr(client.batches.open(path), call)(**kwargs)
    return await made if driver == "async" else made


@pytest.mark.parametrize("which", ["elsewhere", "the same again"])
@pytest.mark.parametrize("when", ["request", "response"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_status_of_another_request_is_no_answer(
    world: World, tmp_path: Path, driver: str, when: str, which: str
) -> None:
    # A hook that makes a request of its own raises for that one's status.
    # Each status would settle the batch's call, were it the call's answer.
    raised: dict[str, Any] = {"for": "", "answer": None}

    def hook(given: httpx.Request | httpx.Response) -> None:
        request = given if isinstance(given, httpx.Request) else given.request
        if raised["for"] == f"{request.method} {request.url.path.split('/batch_')[0]}":
            of_another_request(raised["answer"](), request if which != "elsewhere" else None)

    client = with_hooks(world, driver, **{when: hook})
    path = tmp_path / "a.sealed.json"
    nothing_known = "no answer (HTTPStatusError)"
    for place, answer in enumerate((
            lambda: unknown_field_seal(httpx.Request("POST", ROOT)),
            lambda: error(401, "invalid_api_key"), lambda: error(410, "sealing_key_lost"),
            lambda: error(503, "batch_creates_closed", headers={"retry-after": "60"}))):
        raised.update({"for": "POST /api/beta/batches", "answer": answer})
        before = len(world.posts())
        with pytest.raises(SealedCreateUncertainError) as uncertain:
            await on(client, driver, "create", tmp_path / f"{place}.sealed.json", timeout=5)
        assert (uncertain.value.reason, uncertain.value.status_code) == ("no_answer", None)
        assert nothing_known in str(uncertain.value) and "The batch may exist" in (
            str(uncertain.value))
        assert chain(uncertain.value) == [uncertain.value]
        # The gateway has the batch, when the hook ran on its answer.
        assert len(world.posts()) - before == (3 if when == "response" else 0)
        assert len(world.standin.jobs) == (place + 1 if when == "response" else 0)
        assert world.pauses == [1.0, 2.0]
        world.pauses.clear()
    raised["for"] = ""
    await on(client, driver, "create", path)
    for answer in (lambda: error(410, "sealing_key_lost"), lambda: error(404, "not_found"),
                   lambda: error(410, "batch_expired")):
        raised.update({"for": "GET /api/beta/batches", "answer": answer})
        with pytest.raises(SealedBatchReadError) as unread:
            await on(client, driver, "refresh", path, timeout=2)
        assert (unread.value.outcome, unread.value.status_code) == ("unavailable", None)
        assert nothing_known in str(unread.value) and not unread.value.proof_of_acceptance
        assert "refund" not in str(unread.value)
    raised.update({"for": "GET /sealing-key", "answer": lambda: error(401, "invalid_api_key")})
    with pytest.raises(SealingKeyError) as unavailable:
        await on(client, driver, "create", tmp_path / "k.sealed.json")
    assert nothing_known in str(unavailable.value) and "401" not in str(unavailable.value)
    assert chain(unavailable.value) == [unavailable.value]


@pytest.mark.parametrize("what", ["none", "another", "answer"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_an_error_that_is_not_all_about_this_request_is_no_answer(
    world: World, tmp_path: Path, driver: str, what: str
) -> None:
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)

    def hook(response: httpx.Response) -> None:
        # The answer is the call's own, and the error names no request or
        # another one; or the error names the call's, and the answer is another's.
        asked = response.request
        again = httpx.Request(asked.method, asked.url, extensions=asked.extensions)
        named: Any = {"none": None, "another": again, "answer": asked}[what]
        if what == "answer":
            response = httpx.Response(response.status_code, content=response.content,
                                      request=again)
        raise httpx.HTTPStatusError("no", request=named, response=response)

    world.standin.read_answers.append(functools.partial(_refused_with, 410, "sealing_key_lost"))
    with pytest.raises(SealedBatchReadError) as unread:
        await on(with_hooks(world, driver, response=hook), driver, "refresh", path, timeout=0.5)
    assert unread.value.outcome == "unavailable" and unread.value.status_code is None


class Signing(httpx.Auth):
    """Authentication of the caller's, which makes requests of its own.
    ``token``: one for a token first, which is refused. ``login``: one to
    where the batch request was redirected. ``turned``: the batch request
    itself, sent on to there. ``anew``: another object in place of the batch
    request, and ``marked``: one that keeps its extensions. ``raises`` for the
    last status, or leaves it."""

    def __init__(self, what: str, raises: bool) -> None:
        self.what, self.raises = what, raises

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if self.what == "token":
            answer = yield httpx.Request("POST", f"{ROOT}/token", extensions=request.extensions)
        elif self.what == "login":
            first = yield request
            assert first.next_request is not None
            answer = yield first.next_request
        elif self.what == "turned":
            first = yield request
            assert first.next_request is not None
            request.url = first.next_request.url
            answer = yield request
        else:
            answer = yield httpx.Request(
                request.method, request.url.copy_merge_params({"s": "1"}), headers=request.headers,
                extensions=request.extensions if self.what == "marked" else None)
        if self.raises:
            answer.raise_for_status()


@pytest.mark.parametrize("raises", [True, False])
@pytest.mark.parametrize("what", ["token", "login", "turned"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_what_authentication_was_answered_is_no_answer_about_the_batch(
    world: World, tmp_path: Path, driver: str, what: str, raises: bool
) -> None:
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    standin = world.standin
    client = with_hooks(world, driver)
    client._client.auth = Signing(what, raises)
    if what != "token":
        standin.read_answers.append(
            lambda r: httpx.Response(302, headers={"location": f"{ROOT}/login"}))
    before = len(standin.seen)
    # The stand-in answers 404 to what it does not know: no word on the batch.
    with pytest.raises(SealedBatchReadError) as unread:
        await on(client, driver, "refresh", path, timeout=0.5)
    assert (unread.value.outcome, unread.value.status_code) == ("unavailable", None)
    assert not unread.value.proof_of_acceptance
    assert ("no answer (HTTPStatusError)" if raises else
            "no answer (a response to another request)") in str(unread.value)
    read = f"/api/beta/batches/{read_job_file(path).batch_id}"
    assert [r.url.path for r in standin.seen[before:]] == {
        "token": ["/token"], "login": [read, "/login"],
        "turned": ["/login", "/login"],  # one object, seen twice: the stand-in keeps it
    }[what]
    # None of it runs on a create, which carries the call's one key.
    assert (await on(client, driver, "create", tmp_path / "b.sealed.json")).state == "accepted"


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_read_that_authentication_built_anew_is_still_a_read(
    world: World, tmp_path: Path, driver: str
) -> None:
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    client = with_hooks(world, driver)
    client._client.headers["x-tr-client"] = "stale"
    answers, seen = world.standin.read_answers, world.standin.seen
    for what in ("anew", "marked"):
        client._client.auth = Signing(what, False)
        assert (await on(client, driver, "refresh", path)).status == "in_progress"
        # The SDK finds the request by its extensions to put its own headers right.
        assert ("x-tr-client" in seen[-1].headers) is (what == "anew")
        answers.append(functools.partial(_refused_with, 410, "batch_expired"))
        with pytest.raises(SealedBatchReadError) as expired:
            await on(client, driver, "refresh", path)
        assert (expired.value.outcome, expired.value.status_code) == ("expired", 410)
        # Its hint for a pause is used: a minute, which does not fit in.
        before = len(seen)
        answers.append(lambda r: error(429, "rate_limited", headers={"retry-after": "60"}))
        with pytest.raises(SealedBatchReadError) as later:
            await on(client, driver, "refresh", path, timeout=10)
        assert (later.value.status_code, len(seen) - before) == (429, 1)
        # Raised by a hook or by the authentication, no status counts for it.
        client._client.auth = Signing(what, True)
        answers.append(functools.partial(_refused_with, 410, "batch_expired"))
        with pytest.raises(SealedBatchReadError) as unread:
            await on(client, driver, "refresh", path, timeout=0.5)
        assert (unread.value.outcome, unread.value.status_code) == ("unavailable", None)
    assert world.pauses == []


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_client_that_sends_again_by_itself_is_promised_nothing(
    world: World, tmp_path: Path, driver: str
) -> None:
    # A hook sends the create's own request a second time, and raises for that
    # answer, which an instance without sealed batches gave. The SDK sees one
    # attempt. The first sending made the batch.
    transport = httpx.MockTransport(world.standin.handler)

    def taken(request: httpx.Request) -> httpx.Response:
        world.standin.open_create(request)
        return error(503, "batch_creates_closed")

    def hook(response: httpx.Response) -> None:
        if response.status_code == 503:
            with httpx.Client(transport=transport) as other:
                other.send(response.request).raise_for_status()

    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.extend([taken, unknown_field_seal])
    with pytest.raises(SealedBatchesNotTakenError) as caught:
        await on(with_hooks(world, driver, response=hook), driver, "create", path, timeout=1.5)
    assert len(set(world.posts())) == 1 and len(world.posts()) == 2
    assert len(world.standin.jobs) == 1 and body_path(path).exists()
    assert "This sending of the body created nothing. If anything else sent" in str(caught.value)
    assert "a hook or a transport of your HTTP client that sends a request again" in (
        str(caught.value))
    assert "that batch may exist" in str(caught.value) and "remove" not in str(caught.value)


@pytest.mark.parametrize("answered", [False, True], ids=["lost", "accepted"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_batch_that_another_call_made_meanwhile_is_not_denied(
    world: World, tmp_path: Path, driver: str, answered: bool
) -> None:
    # While a create's one POST is under way, another call sends the same body
    # from the job file, and an instance that takes sealed batches has it. The
    # first call is then answered by an instance that does not.
    path = tmp_path / "a.sealed.json"
    standin = world.standin

    def taken_then_lost(request: httpx.Request) -> httpx.Response:
        standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    def meanwhile(request: httpx.Request) -> httpx.Response:
        if answered:
            assert world.client().batches.create(job_file=path).state == "accepted"
        else:
            standin.create_answers.append(taken_then_lost)
            with pytest.raises(SealedCreateUncertainError):
                world.client().batches.create(job_file=path, timeout=0.5)
        return unknown_field_seal(request)

    client = with_hooks(world, driver)
    standin.create_answers.append(meanwhile)
    if answered:
        assert (await on(client, driver, "create", path)).state == "accepted"
        assert read_job_file(path).receipt is not None
    else:
        with pytest.raises(SealedBatchesNotTakenError) as caught:
            await on(client, driver, "create", path)
        assert "another call with this job file" in str(caught.value)
        assert "that batch may exist" in str(caught.value) and "remove" not in str(caught.value)
        assert read_job_file(path).state == "sealed" and body_path(path).exists()
    assert len(world.posts()) == 2 and len(set(world.posts())) == 1 and len(standin.jobs) == 1
    assert (await on(client, driver, "refresh", path)).status == "in_progress"


@pytest.mark.parametrize("raises", [False, True], ids=["returned", "raised"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_fragment_that_a_hook_puts_on_a_request_changes_no_answer(
    world: World, tmp_path: Path, driver: str, raises: bool
) -> None:
    def hook(response: httpx.Response) -> None:
        response.request.url = response.request.url.copy_with(fragment="seen")
        if raises:
            response.raise_for_status()

    client, path = with_hooks(world, driver, response=hook), tmp_path / "a.sealed.json"
    assert (await on(client, driver, "create", path, timeout=0.5)).state == "accepted"
    world.standin.read_answers.append(functools.partial(_refused_with, 410, "batch_expired"))
    with pytest.raises(SealedBatchReadError) as expired:
        await on(client, driver, "refresh", path, timeout=0.5)
    assert (expired.value.outcome, expired.value.status_code) == ("expired", 410)
    world.standin.envelope_status = 503
    with pytest.raises(SealingKeyError, match="status 503; nothing was sealed"):
        await on(client, driver, "create", tmp_path / "b.sealed.json")


@pytest.mark.parametrize("host", ["trusted.example", "api.confidential.example"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_private_host_is_asked_on_a_verified_connection_alone(
    world: World, tmp_path: Path, driver: str, host: str
) -> None:
    from trustedrouter._verified_transport import AsyncVerifiedClient, VerifiedClient
    from trustedrouter.attestation import AttestationVerificationError

    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    seen = world.standin.seen
    before = len(seen)
    client = with_hooks(world, driver)
    client.base_url = f"https://{host}/v1"
    for call in ("refresh", "wait", "delete"):
        with pytest.raises(AttestationVerificationError):
            await on(client, driver, call, path, timeout=5)
    assert len(seen) == before and world.pauses == []
    with pytest.raises(AttestationVerificationError):
        await on(client, driver, "create", tmp_path / "b.sealed.json")
    assert [r.url.path for r in seen[before:]] == ["/sealing-key"]
    verified: list[httpx.Request] = []

    def over_it(request: httpx.Request) -> httpx.Response:
        verified.append(request)
        return world.standin.handler(request)

    client._verified = (VerifiedClient if driver == "sync" else AsyncVerifiedClient)(
        transport=httpx.MockTransport(over_it))
    assert (await on(client, driver, "refresh", path)).status == "in_progress"
    world.standin.read_answers.append(functools.partial(_refused_with, 404, "not_found"))
    with pytest.raises(SealedBatchReadError) as unknown:
        await on(client, driver, "refresh", path)
    assert (unknown.value.outcome, unknown.value.status_code) == ("not_found", 404)
    assert [r.method for r in verified] == ["GET", "GET"] and seen[before + 1:] == verified
    assert {r.url.host for r in seen[before:]} == {host}


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_no_redirect_is_followed(world: World, tmp_path: Path, driver: str) -> None:
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    client = with_hooks(world, driver)
    client._client.follow_redirects = True
    away = {"location": "https://elsewhere.example/"}
    world.standin.read_answers.append(lambda r: httpx.Response(307, headers=away))
    world.standin.create_answers.append(lambda r: httpx.Response(307, headers=away))
    with pytest.raises(SealedBatchReadError) as unread:
        await on(client, driver, "refresh", path, timeout=0.5)
    with pytest.raises(SealedCreateError) as unsent:
        await on(client, driver, "create", tmp_path / "b.sealed.json", timeout=0.5)
    assert (unread.value.status_code, unsent.value.status_code) == (307, 307)
    assert {request.url.host for request in world.standin.seen} == {"api.trustedrouter.com"}


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_status_met_before_a_verified_request_is_no_answer(
    world: World, tmp_path: Path, driver: str
) -> None:
    # A verified connection gets Google's key set first, and raises for its
    # status. The batch request was not sent.
    from trustedrouter._verified_transport import AsyncVerifiedClient, VerifiedClient

    class Setup(httpx.BaseTransport, httpx.AsyncBaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            of_another_request(error(404, "not_found"))
            raise AssertionError("not reached")

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return self.handle_request(request)

    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    seen = len(world.standin.seen)
    client: Any = world.client() if driver == "sync" else world.async_client()
    client._verified = (VerifiedClient if driver == "sync" else AsyncVerifiedClient)(
        transport=Setup())
    with pytest.raises(SealedBatchReadError) as unread:
        await on(client, driver, "refresh", path, timeout=2)
    assert (unread.value.outcome, unread.value.status_code) == ("unavailable", None)
    assert not unread.value.proof_of_acceptance and len(world.standin.seen) == seen


@pytest.mark.parametrize("body", ["read", "unread"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_an_error_raised_for_a_success_is_no_answer(
    world: World, tmp_path: Path, driver: str, body: str
) -> None:
    # httpx raises for no success; a hook of the caller's own can. What the
    # body would have said is not made up from its absence.
    armed = {"for": ""}

    def handler(request: httpx.Request) -> httpx.Response:
        response = world.standin.handler(request)
        if body == "read":
            return response
        return httpx.Response(response.status_code, headers=response.headers,
                              stream=UnreadBody(response.content))

    def hook(response: httpx.Response) -> None:
        if response.request.method + response.request.url.path[:5] == armed["for"]:
            raise httpx.HTTPStatusError("odd", request=response.request, response=response)

    client = with_hooks(world, driver, response=hook)
    client._client._transport = httpx.MockTransport(handler)
    path = tmp_path / "a.sealed.json"
    armed["for"] = "GET/seal"
    with pytest.raises(SealingKeyError, match=r"no answer \(HTTPStatusError\)"):
        await on(client, driver, "create", path)
    armed["for"] = "POST/api/"
    with pytest.raises(SealedCreateUncertainError) as uncertain:
        await on(client, driver, "create", path, timeout=2)
    assert uncertain.value.reason == "no_answer" and len(world.standin.jobs) == 1
    armed["for"] = "GET/api/"
    with pytest.raises(SealedBatchReadError) as unread:
        await on(client, driver, "refresh", path, timeout=2)
    assert unread.value.outcome == "unavailable"
    armed["for"] = "DELETE/api/"
    world.standin.delete_answers.extend([lambda r: json_response(200, {"deleted": True})] * 3)
    with pytest.raises(SealedBatchReadError) as undeleted:
        await on(client, driver, "delete", path, timeout=2)
    assert undeleted.value.outcome == "unavailable"


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_verified_connection_takes_nothing_of_the_callers_http_client(driver: str) -> None:
    from trustedrouter.attestation import AttestationPolicy

    def hook(response: httpx.Response) -> None:
        raise AssertionError("the caller's hook ran")

    policy = AttestationPolicy(expected_image_digest="sha256:" + "a" * 64)
    given: dict[str, Any] = {"params": {"locale": "en"}, "headers": {"x-mine": "1"},
                             "event_hooks": {"response": [hook], "request": [hook]}}
    client: Any = (
        TrustedRouter(api_key=API_KEY, telemetry=False, gateway_policy=policy,
                      client=httpx.Client(**given)) if driver == "sync" else
        AsyncTrustedRouter(api_key=API_KEY, telemetry=False, gateway_policy=policy,
                           client=httpx.AsyncClient(**given)))
    verified = client._verified
    assert dict(verified.params) == {} and "x-mine" not in verified.headers
    assert hook not in verified.event_hooks["request"] + verified.event_hooks["response"]
    assert dict(client._client.params) == {"locale": "en"}


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_what_partial_results_raises_for_each_state_of_a_job(
    world: World, tmp_path: Path, driver: str
) -> None:
    # The preview's gateway takes a read with partial=1 as any other read.
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path)
    with pytest.raises(SealedFormatError) as running:
        await partial_results(world, driver, path)
    assert running.value.reason == "read_answer"
    for code, outcome in (("batch_expired", "expired"), ("sealing_key_lost", "key_lost")):
        world.standin.read_answers.append(functools.partial(_refused_with, 410, code))
        with pytest.raises(SealedBatchReadError) as gone:
            await partial_results(world, driver, path)
        assert (gone.value.reason, gone.value.outcome) == (code, outcome)
    world.standin.jobs[next(iter(world.standin.jobs))].ended = True
    with pytest.raises(SealedBatchReadError) as ended:
        await partial_results(world, driver, path)
    assert (ended.value.reason, ended.value.outcome) == ("not_partial", "stopped")
    assert len(await all_results(world, driver, path)) == len(REQUESTS)
    assert all(dict(r.url.params) == {"partial": "1"} for r in world.standin.seen
               if r.method == "GET" and r.url.path != "/sealing-key" and r.url.query)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_code_or_status_the_sdk_does_not_name_reaches_no_error(
    world: World, tmp_path: Path, driver: str
) -> None:
    world.standin.create_answers.append(lambda r: error(400, UNNAMED))
    with pytest.raises(SealedCreateError) as stopped:
        await created_with(world, driver, tmp_path / "a.sealed.json")
    assert stopped.value.reason == "unknown_code" and UNNAMED not in carried(stopped.value)
    assert "400 with a code that the SDK does not name" in str(stopped.value)
    path = tmp_path / "b.sealed.json"
    job = await created_with(world, driver, path)
    running = {"id": job.id, "status": UNNAMED, "sealed": True}
    world.standin.read_answers.append(lambda r: json_response(200, running))
    with pytest.raises(SealedBatchReadError) as unfinished:
        await all_results(world, driver, path)
    assert unfinished.value.outcome == "not_finished" and UNNAMED not in carried(unfinished.value)
    assert "its status is unknown" in str(unfinished.value)
    world.standin.read_answers.extend([lambda r: json_response(200, running)] * 50)
    with pytest.raises(SealedBatchReadError) as late:
        await waited(world, driver, path, timeout=30)
    world.standin.read_answers.clear()
    assert late.value.outcome == "timeout" and UNNAMED not in carried(late.value)
    assert "its status was unknown" in str(late.value)
    # A read that is not JSON: nothing of the parser's error rides along.
    world.standin.read_answers.append(
        lambda r: httpx.Response(200, content=b'{"id":"' + UNNAMED.encode()))
    with pytest.raises(SealedFormatError) as unread:
        await refreshed(world, driver, path)
    assert unread.value.reason == "not_json" and chain(unread.value) == [unread.value]
    assert UNNAMED not in carried(unread.value)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_codes_a_create_meets_during_the_rollout_are_named(
    world: World, tmp_path: Path, driver: str
) -> None:
    # A sealed create with a pool, where the gateway takes none; one for a
    # model that calls several others; one for an endpoint without batches;
    # and one over the input's limit.
    for status, code in ((400, "sealed_pool_unavailable"), (400, "sealed_model_unavailable"),
                         (400, "unsupported_endpoint"), (413, "batch_too_large")):
        world.standin.create_answers.append(functools.partial(_refused_with, status, code))
        with pytest.raises(SealedCreateError) as refused:
            await created_with(world, driver, tmp_path / f"{code}.sealed.json")
        assert refused.value.reason == code and refused.value.outcome == "stopped"
        assert f"{status} {code}" in str(refused.value)
    # Creates closed for an hour, longer than the call's time. The SDK takes
    # 60 seconds of the hint at most: a call with less time than that makes
    # one attempt, and one with more asks again each minute until its time is
    # over.
    closed_for_an_hour = functools.partial(_unavailable_with_code, "batch_creates_closed",
                                           {"retry-after": "3600"})
    for name, given, attempts in (("b", {"timeout": 59}, 1), ("c", {"timeout": 60}, 2),
                                  ("d", {}, 6)):
        world.pauses.clear()
        before = len(world.posts())
        world.standin.create_answers.extend([closed_for_an_hour] * 20)
        with pytest.raises(SealedCreateUncertainError) as closed:
            await created_with(world, driver, tmp_path / f"{name}.sealed.json", **given)
        world.standin.create_answers.clear()
        assert closed.value.reason == "batch_creates_closed"
        assert "503 batch_creates_closed, and no further attempt fits in the time allowed" in (
            str(closed.value))
        assert len(world.posts()) - before == attempts
        assert world.pauses == [60.0] * (attempts - 1)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_create_whose_key_changes_before_its_first_send_sends_nothing(
    world: World, tmp_path: Path, driver: str
) -> None:
    path = tmp_path / "a.sealed.json"
    sync_client, async_client = world.client(), world.async_client()

    def requests() -> Iterator[dict[str, Any]]:
        # The caller's own code changes the client's key as the requests are read.
        for request in REQUESTS:
            sync_client.api_key = async_client.api_key = ROTATED
            yield request

    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": requests(), "job_file": path}
    with pytest.raises(SealedCreateError) as caught:
        if driver == "sync":
            sync_client.batches.create(**arguments)
        else:
            await async_client.batches.create(**arguments)
    assert (caught.value.reason, caught.value.outcome) == ("api_key_changed", "stopped")
    assert world.posts() == [] and ROTATED not in carried(caught.value)
    # Both files stay; a client with the key they were sealed for sends them.
    assert world.client().batches.create(job_file=path).state == "accepted"
    assert [r.headers["authorization"] for r in world.standin.seen if r.method == "POST"] == [
        f"Bearer {API_KEY}"]


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_stored_body_that_an_instance_does_not_take_may_have_been_sent(
    world: World, tmp_path: Path, driver: str
) -> None:
    # The call that sealed the body stopped before it sent it. The next one
    # cannot know that: the two files say only that nothing settled it.
    path = tmp_path / "a.sealed.json"
    sealing = with_hooks(world, "sync")

    def requests() -> Iterator[dict[str, Any]]:
        sealing.api_key = ROTATED
        yield from REQUESTS

    with pytest.raises(SealedCreateError) as stopped:
        sealing.batches.create(endpoint=ENDPOINT, model=MODEL, requests=requests(), job_file=path)
    assert stopped.value.reason == "api_key_changed" and world.posts() == []
    files = path.read_bytes(), body_path(path).read_bytes()
    world.standin.create_answers.append(unknown_field_seal)
    with pytest.raises(SealedCreateUncertainError) as caught:
        made = with_hooks(world, driver).batches.create(job_file=path)
        await made if driver == "async" else made
    assert (caught.value.reason, caught.value.outcome, caught.value.status_code) == (
        "sealed_batches_not_taken", "uncertain", 400)
    message = str(caught.value)
    assert "This body may have been sent before" in message and "may exist" in message
    assert "nothing" not in message and "can be removed" not in message
    assert world.posts() == [files[1]]
    assert (path.read_bytes(), body_path(path).read_bytes()) == files


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_create_whose_key_changes_between_attempts_sends_no_more(
    world: World, tmp_path: Path, driver: str
) -> None:
    sync_client, async_client = world.client(), world.async_client()

    def lost_then_changed(request: httpx.Request) -> httpx.Response:
        sync_client.api_key = async_client.api_key = ROTATED
        raise httpx.ReadTimeout("no answer", request=request)

    world.standin.create_answers.append(lost_then_changed)
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS,
        "job_file": tmp_path / "a.sealed.json"}
    with pytest.raises(SealedCreateUncertainError) as caught:
        if driver == "sync":
            sync_client.batches.create(**arguments)
        else:
            await async_client.batches.create(**arguments)
    assert (caught.value.reason, caught.value.outcome) == ("api_key_changed", "uncertain")
    assert [r.headers["authorization"] for r in world.standin.seen if r.method == "POST"] == [
        f"Bearer {API_KEY}"]


def test_a_step_that_carries_its_key_is_sent_with_it(world: World) -> None:
    client = world.client(api_key=ROTATED)
    step = _sealed_engine.HttpRequest("POST", _sealed_engine.BATCHES_PATH, api_key=API_KEY)
    sent = batches_module._request_kwargs(client, step)["headers"]["authorization"]
    plain = _sealed_engine.HttpRequest("GET", _sealed_engine.BATCHES_PATH)
    assert sent == f"Bearer {API_KEY}"
    assert batches_module._request_kwargs(client, plain)["headers"]["authorization"] == (
        f"Bearer {ROTATED}")
    assert API_KEY not in repr(step)


def test_the_pool_terms_are_read_from_the_callers_mapping_once(
    world: World, tmp_path: Path
) -> None:
    class Looked(Mapping[str, object]):
        """Pool terms that answer each lookup after the first differently."""

        def __init__(self) -> None:
            self.terms = {"max_price": "150%", "finish_within": "2d"}
            self.lookups: Counter[str] = Counter()

        def __getitem__(self, name: str) -> object:
            self.lookups[name] += 1
            return self.terms[name] if self.lookups[name] == 1 else "7d"

        def __iter__(self) -> Iterator[str]:
            return iter(self.terms)

        def __len__(self) -> int:
            return len(self.terms)

    pool = Looked()
    job = create(world, tmp_path / "pool.sealed.json", model="trustedrouter/professional",
                 pool=pool)
    assert pool.lookups == {"max_price": 1, "finish_within": 1}
    parsed = world.standin.jobs[job.id].parsed
    assert parsed.pool is not None and parsed.pool.finish_within == "2d"
    assert b'"pool":{"max_price":"150%","finish_within":"2d"}' in world.posts()[0]


@pytest.mark.parametrize("driver", ["sync", "async"])
@pytest.mark.parametrize("source", ["refusal", "missing"])
async def test_create_evidence_stays_with_the_original_owner(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, driver: str, source: str
) -> None:
    path = tmp_path / "a.sealed.json"
    sync_client, async_client = world.client(), world.async_client()
    if source == "refusal":
        def changed(request: httpx.Request) -> httpx.Response:
            job = world.standin.open_create(request)
            del world.standin.jobs[job.batch_id]
            sync_client.api_key = async_client.api_key = ROTATED
            return json_response(409, {"error": {
                "code": "sealing_key_expired", "refusal": world.standin.refusal(job)}})

        world.standin.create_answers.append(changed)
        arguments: dict[str, Any] = {
            "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS, "job_file": path}
    else:
        _uncertain(world, path)
        body_path(path).unlink()
        original = _sealed_engine._owned_body

        def changed_during_read(*args: Any, **kwargs: Any) -> Any:
            sync_client.api_key = async_client.api_key = ROTATED
            return original(*args, **kwargs)

        monkeypatch.setattr(_sealed_engine, "_owned_body", changed_during_read)
        arguments = {"job_file": path}
    with pytest.raises(SealedCreateUncertainError) as caught:
        if driver == "sync":
            sync_client.batches.create(**arguments)
        else:
            await async_client.batches.create(**arguments)
    assert (caught.value.reason, caught.value.outcome) == ("api_key_changed", "uncertain")
    if source == "missing":
        advice = str(caught.value)
        assert "body is gone" in advice and "refresh" in advice
        assert "with the stored body" not in advice and "same bytes" not in advice
    else:
        assert "with the stored body" in str(caught.value)
    assert not any(r.method == "GET" and r.url.path != "/sealing-key" for r in world.standin.seen)
    assert read_job_file(path).state == "sealed"


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_create_owns_its_auth_through_the_evidence_read(
    world: World, tmp_path: Path, driver: str
) -> None:
    auth = httpx.BasicAuth("example", "dummy")
    transport = httpx.MockTransport(world.standin.handler)
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS,
        "job_file": tmp_path / "a.sealed.json"}

    def refuse(request: httpx.Request) -> httpx.Response:
        job = world.standin.open_create(request)
        del world.standin.jobs[job.batch_id]
        return json_response(409, {"error": {
            "code": "sealing_key_expired", "refusal": world.standin.refusal(job)}})

    world.standin.create_answers.append(refuse)
    with pytest.raises(SealedCreateRefusedError):
        if driver == "sync":
            with httpx.Client(transport=transport, auth=auth) as plain:
                TrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                              client=plain).batches.create(**arguments)
        else:
            async with httpx.AsyncClient(transport=transport, auth=auth) as other:
                await AsyncTrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                                         client=other).batches.create(**arguments)
    assert (plain.auth if driver == "sync" else other.auth) is auth
    assert [r.headers.get("authorization") for r in world.standin.seen] == [
        None, f"Bearer {API_KEY}", f"Bearer {API_KEY}"]


@pytest.mark.parametrize("code", ["sealing_key_lost", "batch_deleted", "batch_expired"])
def test_read_keeps_the_actual_http_status(world: World, tmp_path: Path, code: str) -> None:
    job = create(world, tmp_path / "a.sealed.json")
    for status in (400, 404):
        def respond(request: httpx.Request, actual: int = status) -> httpx.Response:
            return error(actual, code)

        world.standin.read_answers.append(respond)
        with pytest.raises(SealedBatchReadError) as caught:
            job.refresh()
        assert caught.value.status_code == status
        assert caught.value.outcome == ("not_found" if status == 404 else "stopped")


def test_acceptance_by_summary_keeps_the_state_without_a_receipt(
    world: World, tmp_path: Path
) -> None:
    path = tmp_path / "a.sealed.json"
    _uncertain(world, path)
    _stored(world).ended = True
    job = world.client().batches.open(path)
    assert job.refresh().state == "accepted" and read_job_file(path).receipt is None
    world.standin.read_answers.append(lambda r: error(404, "not_found"))
    with pytest.raises(SealedBatchReadError) as missing:
        job.refresh()
    assert not missing.value.proof_of_acceptance and "accepted" in str(missing.value)
    world.standin.read_answers.append(functools.partial(_gone_with, "sealing_key_lost"))
    with pytest.raises(SealedBatchReadError) as lost:
        job.refresh()
    assert "holds proof" not in str(lost.value)
    _check_read_window_or_loss("sealing_key_lost", str(lost.value))
    with pytest.raises(SealedJobFileError) as refused:
        create(world, tmp_path / "b.sealed.json", replaces=path)
    assert refused.value.reason == "already_accepted"


@pytest.mark.parametrize("driver", ["sync", "async"])
@pytest.mark.parametrize("failure", [httpcore.RemoteProtocolError, httpcore.ReadTimeout,
                                     httpcore.ReadError])
async def test_buffered_core_errors_carry_no_request(
    world: World, tmp_path: Path, driver: str, failure: type[Exception]
) -> None:
    def failed(request: httpx.Request) -> httpx.Response:
        raise failure(UNNAMED, request)

    world.standin.create_answers.extend([failed] * 20)
    path = tmp_path / "a.sealed.json"
    with pytest.raises(SealedCreateUncertainError) as caught:
        await created_with(world, driver, path, timeout=5)
    assert chain(caught.value) == [caught.value] and UNNAMED not in carried(caught.value)
    assert caught.value.outcome == "uncertain" and read_job_file(path).state == "sealed"
    assert len(world.posts()) > 1 and len(set(world.posts())) == 1
    world.standin.create_answers.clear()
    world.standin.read_answers.extend([failed] * 20)
    with pytest.raises(SealedBatchReadError) as read:
        await refreshed(world, driver, path, timeout=5)
    assert read.value.outcome == "unavailable"
    assert chain(read.value) == [read.value] and UNNAMED not in carried(read.value)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_preinstalled_hook_cannot_change_the_sealed_owner(
    world: World, tmp_path: Path, driver: str
) -> None:
    def change(request: httpx.Request) -> None:
        request.headers["authorization"] = "Bearer " + ROTATED

    async def achange(request: httpx.Request) -> None:
        change(request)

    transport = httpx.MockTransport(world.standin.handler)
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS,
        "timeout": 5, "job_file": tmp_path / "hook.sealed.json"}
    with pytest.raises(SealedCreateUncertainError):
        if driver == "sync":
            with httpx.Client(transport=transport, event_hooks={"request": [change]}) as client:
                TrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                              client=client).batches.create(**arguments)
        else:
            async with httpx.AsyncClient(transport=transport,
                                         event_hooks={"request": [achange]}) as other:
                await AsyncTrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                                         client=other).batches.create(**arguments)
    assert world.posts() == [] and world.key_fetches() == 1


@pytest.mark.parametrize("driver", ["sync", "async"])
@pytest.mark.parametrize("kind", ["protocol", "eof", "tls"])
async def test_verified_body_interruption_is_an_uncertain_create(
    world: World, tmp_path: Path, driver: str, kind: str
) -> None:
    from trustedrouter._verified_transport import AsyncVerifiedClient, VerifiedClient
    from trustedrouter.session import _load_pyopenssl

    if kind == "tls":
        ssl, _ = _load_pyopenssl()
        failure: Exception = ssl.SysCallError(-1, UNNAMED)
    elif kind == "protocol":
        failure = httpcore.RemoteProtocolError(UNNAMED)
    else:
        failure = EOFError(UNNAMED)

    class Interrupted(httpx.SyncByteStream, httpx.AsyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"{"
            raise failure

        async def __aiter__(self) -> Any:
            yield b"{"
            raise failure

    def interrupted(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=Interrupted())

    world.standin.create_answers.extend([interrupted] * 20)
    path = tmp_path / "interrupted.sealed.json"
    transport = httpx.MockTransport(world.standin.handler)
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS,
        "timeout": 5, "job_file": path}
    with pytest.raises(SealedCreateUncertainError) as caught:
        if driver == "sync":
            with VerifiedClient(transport=transport) as verified:
                client = world.client()
                client._verified = verified
                client.batches.create(**arguments)
        else:
            async with AsyncVerifiedClient(transport=transport) as a_verified:
                other = world.async_client()
                other._verified = a_verified
                await other.batches.create(**arguments)
    assert chain(caught.value) == [caught.value] and UNNAMED not in carried(caught.value)
    assert read_job_file(path).state == "sealed"
    assert len(world.posts()) > 1 and len(set(world.posts())) == 1


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_create_rejects_url_user_information_before_fetch(
    world: World, tmp_path: Path, driver: str
) -> None:
    arguments: dict[str, Any] = {
        "endpoint": ENDPOINT, "model": MODEL, "requests": REQUESTS,
        "job_file": tmp_path / "userinfo.sealed.json"}
    base = "https://example@unit.invalid/v1"
    with pytest.raises(SealingKeyError) as caught:
        if driver == "sync":
            client = world.client()
            client.base_url = base
            client.batches.create(**arguments)
        else:
            other = world.async_client()
            other.base_url = base
            await other.batches.create(**arguments)
    assert caught.value.reason == "sealing_key_unavailable"
    assert world.standin.seen == []


# --- Pool orders -----------------------------------------------------------------

GRADE = "professional"
# Terms that the gateway takes for a sealed order.
POOL = {"max_price": "85%", "finish_within": "4h", "on_deadline": "cancel"}


SEALED_TERMS = ("The model and the terms are part of what was sealed: to change one, create a new "
                "batch with a new job file.")
FINISH_WITHIN = ('A sealed Pool order takes a finish_within from 60 seconds to three days, as a '
                 'whole number with s, m, h or d ("4h", say), and not "instant". ')


@pytest.mark.parametrize("driver", ["sync", "async"])
@pytest.mark.parametrize(("given", "answer", "code", "param", "says"), [
    ({"finish_within": "4d"}, pool_refused("pool.finish_within"), "sealed_pool_unavailable",
     "pool.finish_within", FINISH_WITHIN),
    ({"finish_within": "30s"}, lambda r: error(400, "bad_request", param="pool.finish_within"),
     "bad_request", "pool.finish_within", FINISH_WITHIN),
    ({"on_deadline": None}, pool_refused("pool.on_deadline"), "sealed_pool_unavailable",
     "pool.on_deadline", 'A sealed Pool order needs "on_deadline": "cancel". Left out, it means '
                         '"spot", which a sealed order cannot have. '),
    ({"min_privacy": "open"}, pool_refused("pool.min_privacy"), "sealed_pool_unavailable",
     "pool.min_privacy", 'A sealed Pool order takes "confidential" as min_privacy, or none. '),
    ({"max_price": "85"}, lambda r: error(400, "bad_request", param="pool.max_price"),
     "bad_request", "pool.max_price",
     'A Pool order takes as max_price a percentage in quotes from "0.01%" to "10000%", with at '
     'most two decimal places ("85%", say). '),
], ids=["too-long", "too-short", "no-on-deadline", "open", "max-price"])
async def test_a_pool_term_that_the_gateway_does_not_take_is_named(
    world: World, tmp_path: Path, driver: str, given: dict[str, str | None], answer: Answer,
    code: str, param: str, says: str
) -> None:
    path = tmp_path / "a.sealed.json"
    pool = {name: value for name, value in {**POOL, **given}.items() if value is not None}
    world.standin.create_answers.append(answer)
    with pytest.raises(SealedCreateError) as caught:
        await created_with(world, driver, path, model=GRADE, pool=pool)
    refused, message = caught.value, str(caught.value)
    assert (refused.reason, refused.outcome, refused.status_code, refused.param) == (
        code, "stopped", 400, param)
    # Which term it was, what a sealed order may say there, and what to do. The
    # gateway's own words are not signed, and are not in it.
    assert f"the gateway said no (400 {code}, param {param}); sending the same body" in message
    assert f"by itself. {says}{SEALED_TERMS} " in message
    assert not any(words in message for words in POOL_REFUSALS.values())
    # The terms went as they were given: the SDK adds none. Both files stay.
    assert [json.loads(post)["pool"] for post in world.posts()] == [pool]
    assert read_job_file(path).state == "sealed" and world.pauses == []
    assert body_path(path).read_bytes() == world.posts()[0]
    # A new batch with a new job file, as the message says, is taken.
    again = await created_with(world, driver, tmp_path / "b.sealed.json", model=GRADE, pool=POOL)
    assert again.state == "accepted" and len(world.posts()) == 2
    assert world.standin.jobs[again.id].parsed.pool == PoolTerms(
        "85%", "4h", "cancel", "confidential")


def test_whatever_an_error_names_has_its_rule() -> None:
    # The model and each term. "pool" is the block, or the switch.
    assert _sealed_engine._POOL_TAKES.keys() == _sealed_engine.NAMED_PARAMS - {"pool"}


@pytest.mark.parametrize(("pool", "reason"), [
    ({**POOL, "max_price": ""}, "invalid_value"),
    ({**POOL, "max_price": 85}, "invalid_value"),
    ({"finish_within": "4h", "on_deadline": "cancel"}, "invalid_fields"),
    ({**POOL, "price": "85%"}, "invalid_fields"),
], ids=["empty", "no-string", "left-out", "unknown"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_pool_without_its_form_is_refused_before_anything_is_sealed_or_sent(
    world: World, tmp_path: Path, driver: str, pool: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SealedFormatError) as caught:
        await created_with(world, driver, tmp_path / "a.sealed.json", model=GRADE, pool=pool)
    assert caught.value.reason == reason and "pool" in str(caught.value)
    assert world.standin.seen == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_an_answer_is_said_to_be_about_what_the_caller_gave_alone(
    world: World, tmp_path: Path, driver: str
) -> None:
    async def refused(name: str, code: str, param: object, **order: Any) -> SealedCreateError:
        world.standin.create_answers.append(lambda r: json_response(400, {
            "error": {"code": code, "message": UNNAMED, "param": param}}))
        with pytest.raises(SealedCreateError) as caught:
            await created_with(world, driver, tmp_path / name,
                               **{"model": GRADE, "pool": POOL, **order})
        assert (caught.value.reason, caught.value.outcome) == (code, "stopped")
        assert UNNAMED not in carried(caught.value)
        return caught.value

    # A model that is no grade, as a managed batch has: it says what a Pool order takes.
    model = await refused("model.sealed.json", "bad_request", "model", model=MODEL)
    assert model.param == "model" and "(400 bad_request, param model);" in str(model)
    assert ('A Pool order takes a grade as its model: "advanced", "professional" or "efficient". '
            + SEALED_TERMS) in str(model)
    # The same answer about a managed batch says nothing of grades or terms.
    managed = await refused("managed.sealed.json", "bad_request", "model", pool=None)
    assert managed.param == "model" and "(400 bad_request, param model);" in str(managed)
    assert "grade" not in str(managed) and "terms" not in str(managed)
    # The form of the pool: whether such orders are taken is another matter.
    form = await refused("form.sealed.json", "bad_request", "pool")
    assert form.param == "pool" and "(400 bad_request, param pool);" in str(form)
    assert "Pool orders" not in str(form) and "terms" not in str(form)
    # Nothing else that an answer names is repeated.
    others: list[object] = [UNNAMED, f"pool.{UNNAMED}", "pool.", "seal.suite", "", None, 7,
                            ["pool"], {"pool": "pool"}]
    for place, param in enumerate(others):
        other = await refused(f"{place}.sealed.json", "sealed_pool_unavailable", param)
        assert other.param is None and "(400 sealed_pool_unavailable);" in str(other)
        assert "param" not in str(other) and "terms" not in str(other)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_pool_order_that_is_not_taken_now_can_be_sent_later(
    world: World, tmp_path: Path, driver: str
) -> None:
    path = tmp_path / "a.sealed.json"
    world.standin.create_answers.append(pool_refused("pool"))
    with pytest.raises(SealedCreateError) as caught:
        await created_with(world, driver, path, model=GRADE, pool=POOL)
    refused, message = caught.value, str(caught.value)
    assert not isinstance(refused, SealedCreateUncertainError)
    assert (refused.reason, refused.outcome, refused.status_code, refused.param) == (
        "sealed_pool_unavailable", "stopped", 400, "pool")
    assert "takes no sealed Pool orders from this account now (400 sealed_pool" in message
    assert "proves nothing about the batch" in message and refused.job_file == path
    # It speaks of this call alone, which cannot see what else sent the body.
    assert "It did not take this sending of the body" in message
    assert ("(another call with this job file, or a hook or a transport of your HTTP client that "
            "sends a request again), an order may exist: refresh() the job first, once no other "
            "call is working on its job file. ") in message
    assert read_job_file(path).state == "sealed" and len(world.posts()) == 1
    # Once the gateway takes them, the same bytes go again, as the message says.
    assert ("As long as no acceptance is known, create(job_file=...) can send the same bytes "
            "again once the gateway takes sealed Pool orders. ") in message
    assert (await resent(world, driver, path)).state == "accepted"
    assert len(world.posts()) == 2 and len(set(world.posts())) == 1
    assert not body_path(path).exists()


@pytest.mark.parametrize("found", ["running", "expired"])
@pytest.mark.parametrize("sent_by", ["this call", "another call"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_pool_order_that_may_have_been_taken_before_is_not_denied(
    world: World, tmp_path: Path, driver: str, sent_by: str, found: str
) -> None:
    # A gateway that stops taking sealed Pool orders goes on with those it has,
    # and refuses a repeated create of one of them like a new one.
    path = tmp_path / "a.sealed.json"

    def taken_then_lost(request: httpx.Request) -> httpx.Response:
        world.standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    world.standin.create_answers.append(taken_then_lost)
    if sent_by == "another call":
        with pytest.raises(SealedCreateUncertainError):
            await created_with(world, driver, path, model=GRADE, pool=POOL, timeout=0.5)
    world.standin.create_answers.append(pool_refused("pool"))
    with pytest.raises(SealedCreateUncertainError) as caught:
        if sent_by == "another call":
            await resent(world, driver, path)
        else:
            await created_with(world, driver, path, model=GRADE, pool=POOL)
    unsure, message = caught.value, str(caught.value)
    assert (unsure.reason, unsure.outcome, unsure.status_code, unsure.param) == (
        "sealed_pool_unavailable", "uncertain", 400, "pool")
    assert "This body may have been sent before" in message and "may exist" in message
    assert "would not help" not in message and unsure.job_file == path
    assert len(world.posts()) == 2 and len(set(world.posts())) == 1
    assert read_job_file(path).state == "sealed"
    assert body_path(path).read_bytes() == world.posts()[0]
    # What became of that sending is for a read, which is let in all the same.
    # The message promises nothing: the order may have ended long ago.
    assert ("an earlier sending may have been accepted: refresh() the job first, once no other "
            "call is working on its job file. The batch may exist") in message
    assert "goes on" not in message and "can be read" not in message
    assert "then a second batch may run and be charged beside the first" in message
    if found == "expired":
        # The time for reading is over. Nothing that the epoch signed came
        # back, so both files stay as they are.
        world.standin.read_answers.append(functools.partial(_gone_with, "batch_expired"))
        with pytest.raises(SealedBatchReadError) as closed:
            await refreshed(world, driver, path)
        assert (closed.value.outcome, closed.value.status_code) == ("expired", 410)
        assert read_job_file(path).state == "sealed"
        assert body_path(path).read_bytes() == world.posts()[0]
    else:
        status = await refreshed(world, driver, path)
        assert (status.status, status.state, status.receipt_verified) == (
            "in_progress", "accepted", True)
        assert read_job_file(path).receipt is not None and not body_path(path).exists()


@pytest.mark.parametrize("recorded", ["accepted", "refused", "nothing"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_pool_order_that_another_call_may_have_made_meanwhile_is_not_denied(
    world: World, tmp_path: Path, driver: str, recorded: str
) -> None:
    # While a create's one POST is under way, another call sends the same body
    # from the job file, and the order is taken. The first call then meets an
    # instance that takes no such orders. What it can know is what the other
    # one recorded in the job file.
    path, standin = tmp_path / "a.sealed.json", world.standin

    def taken_then_lost(request: httpx.Request) -> httpx.Response:
        standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    def refused(request: httpx.Request) -> httpx.Response:
        # Another instance refuses the order that the lost sending made, and the
        # read after that refusal shows nothing signed.
        [order] = standin.jobs.values()
        standin.read_answers.append(lambda r: error(503, "sealing_key_unavailable"))
        return json_response(409, {"error": {
            "code": "sealing_key_expired", "refusal": standin.refusal(order)}})

    def meanwhile(request: httpx.Request) -> httpx.Response:
        other = world.client().batches
        if recorded == "accepted":
            assert other.create(job_file=path).state == "accepted"
        elif recorded == "refused":
            standin.create_answers.extend([taken_then_lost, refused])
            with pytest.raises(SealedCreateRefusedError):
                other.create(job_file=path)
        else:
            standin.create_answers.append(taken_then_lost)
            with pytest.raises(SealedCreateUncertainError):
                other.create(job_file=path, timeout=0.5)
        return pool_refused("pool")(request)

    standin.create_answers.append(meanwhile)
    if recorded == "accepted":
        job = await created_with(world, driver, path, model=GRADE, pool=POOL)
        assert job.state == "accepted" and read_job_file(path).receipt is not None
    else:
        with pytest.raises(SealedCreateError) as caught:
            await created_with(world, driver, path, model=GRADE, pool=POOL)
        # A recorded refusal shows that the body was sent before. A file that
        # nothing was recorded in shows nothing, and the message says so.
        unsure, message = recorded == "refused", str(caught.value)
        assert isinstance(caught.value, SealedCreateUncertainError) is unsure
        assert (caught.value.outcome, caught.value.reason, caught.value.param) == (
            "uncertain" if unsure else "stopped", "sealed_pool_unavailable", "pool")
        assert ("This body may have been sent before" in message) is unsure
        assert "refresh() the job first" in message and "may exist" in message
        assert read_job_file(path).state == ("refused" if unsure else "sealed")
        assert body_path(path).read_bytes() == world.posts()[0]
    assert len(world.posts()) == (3 if recorded == "refused" else 2)
    assert len(set(world.posts())) == 1 and len(standin.jobs) == 1
    status = await refreshed(world, driver, path)
    assert (status.status, status.state, status.receipt_verified) == (
        "in_progress", "accepted", True)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_request_that_a_pool_order_may_not_contain_is_named_with_the_result_key(
    world: World, tmp_path: Path, driver: str
) -> None:
    held, path = _HeldKey(), tmp_path / "a.sealed.json"

    def rejected(request: httpx.Request) -> httpx.Response:
        detail = world.standin.detail(world.standin.open_create(request),
                                      b'{"index":1,"rule":"pool_request","message":"why"}')
        return json_response(400, {"error": {"code": "sealed_request_rejected", "detail": detail}})

    order: dict[str, Any] = {"model": GRADE, "pool": POOL, "result_key": held, "timeout": 0.5}
    world.standin.create_answers.append(lambda r: error(503, "sealing_key_unavailable"))
    with pytest.raises(SealedCreateUncertainError):
        await created_with(world, driver, path, **order)
    # The stored body, sent again: the detail opens only for a caller that
    # passes the key that the job file does not hold.
    world.standin.create_answers.extend([rejected, rejected])
    with pytest.raises(SealedCreateError) as unread:
        await resent(world, driver, path)
    assert unread.value.outcome == "unchecked" and "(result_key_missing)" in str(unread.value)
    assert not isinstance(unread.value, SealedRequestRejectedError)
    with pytest.raises(SealedRequestRejectedError) as named:
        await resent(world, driver, path, result_key=held)
    assert (named.value.index, named.value.outcome) == (1, "rejected")


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_with_the_body_gone_a_refresh_says_what_the_gateway_answers(
    world: World, tmp_path: Path, driver: str
) -> None:
    # Without the stored body a create reads the batch, and takes only what the
    # epoch signed. That the time for reading is over is no such thing.
    path = tmp_path / "a.sealed.json"

    def taken_then_lost(request: httpx.Request) -> httpx.Response:
        world.standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    world.standin.create_answers.append(taken_then_lost)
    with pytest.raises(SealedCreateUncertainError):
        await created_with(world, driver, path, model=GRADE, pool=POOL, timeout=0.5)
    body_path(path).unlink()
    world.standin.read_answers.extend([functools.partial(_gone_with, "batch_expired")] * 2)
    with pytest.raises(SealedCreateUncertainError) as caught:
        await resent(world, driver, path)
    assert (caught.value.reason, caught.value.outcome) == ("body_missing", "uncertain")
    assert "may exist all the same: refresh() the job" in str(caught.value)
    assert len(world.standin.read_answers) == 1  # the create has read once
    with pytest.raises(SealedBatchReadError) as closed:
        await refreshed(world, driver, path)
    assert closed.value.outcome == "expired" and "The 25-day read window" in str(closed.value)
    assert world.standin.read_answers == []
    assert len(world.posts()) == 1 and read_job_file(path).state == "sealed"


@pytest.mark.parametrize(("order", "days"), [({}, 28), ({"model": GRADE, "pool": POOL}, 25)],
                         ids=["managed", "pool"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_closed_read_window_is_told_by_the_kind_of_batch(
    world: World, tmp_path: Path, driver: str, order: dict[str, Any], days: int
) -> None:
    path = tmp_path / "a.sealed.json"
    await created_with(world, driver, path, **order)
    told = []
    for read in (refreshed, waited, all_results):
        world.standin.read_answers.append(functools.partial(_gone_with, "batch_expired"))
        with pytest.raises(SealedBatchReadError) as closed:
            await read(world, driver, path, timeout=60)
        assert (closed.value.outcome, closed.value.status_code) == ("expired", 410)
        told.append(str(closed.value))
    world.standin.create_answers.append(functools.partial(_gone_with, "batch_expired"))
    with pytest.raises(SealedCreateError) as gone:
        await created_with(world, driver, tmp_path / "b.sealed.json", **order)
    assert (gone.value.outcome, gone.value.reason) == ("gone", "batch_expired")
    for message in (*told, str(gone.value)):
        assert f"The {days}-day read window from ended_at has closed" in message
        assert message.count("-day") == 1


def _order(world: World, job: Job, status: str) -> httpx.Response:
    """What the gateway answers about a Pool order that has not ended."""
    pool = job.parsed.pool
    assert pool is not None
    return json_response(200, {
        "id": job.batch_id, "object": "batch", "endpoint": job.parsed.endpoint,
        "model": job.parsed.model, "completion_window": pool.finish_within, "status": status,
        "created_at": NOW, "finalized_at": None,
        "request_counts": {"total": job.parsed.count, "completed": 0, "failed": 0},
        "usage": None, "results": None, "error": None,
        "pool": {**dataclasses.asdict(pool), "order_id": f"order_{'0' * 32}"},
        "sealed": True, "seal": world.standin.seal_object(job)})


@pytest.mark.parametrize("status", ["validating", "in_progress", "failed"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_repeated_create_of_a_pool_order_is_answered_with_the_order_as_it_is(
    world: World, tmp_path: Path, driver: str, status: str
) -> None:
    # A new order is answered 202, and one that is there 200, however far it is.
    path = tmp_path / "a.sealed.json"

    def taken_then_lost(request: httpx.Request) -> httpx.Response:
        world.standin.open_create(request)
        raise httpx.ReadTimeout("the answer was lost", request=request)

    def there(request: httpx.Request) -> httpx.Response:
        [order] = world.standin.jobs.values()
        return _order(world, order, status)

    world.standin.create_answers.extend([taken_then_lost, there])
    job = await created_with(world, driver, path, model=GRADE, pool=POOL)
    assert job.state == "accepted" and list(world.standin.jobs) == [job.id]
    assert len(world.posts()) == 2 and len(set(world.posts())) == 1
    kept = read_job_file(path)
    assert kept.state == "accepted" and kept.receipt is not None and not body_path(path).exists()


@pytest.mark.parametrize(("end", "kept", "errors", "cost"), [
    # Two portions; one more portion, and a request that none of them had; and
    # an order that was refused, when nothing runs.
    ("completed", {"8-1": "0,2", "9-1": "1"}, {}, 120),
    ("expired", {"8-1": "0", "9-1": "1", "11-2": "2"}, {2: "batch_item_not_run"}, 80),
    ("failed", {"8-1": "0-2"}, dict.fromkeys(range(3), "pool_insufficient_balance"), 0),
], ids=["completed", "expired", "failed"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_pool_order_is_followed_to_each_of_its_ends(
    world: World, tmp_path: Path, driver: str, end: str, kept: dict[str, str],
    errors: dict[int, str], cost: int
) -> None:
    standin, path = world.standin, tmp_path / "a.sealed.json"
    created = await created_with(world, driver, path, model=GRADE, pool=POOL)
    assert created.state == "accepted" and created.id.startswith("batch_pool_")
    job = standin.jobs[created.id]
    runs = {int(index): run for run, items in kept.items()
            for index in items.replace("0-2", "0,1,2").split(",")}

    def plaintext(job: Job, index: int) -> bytes:
        if index not in errors:
            return standin.plaintext(job, index)
        return json.dumps({"custom_id": REQUESTS[index]["custom_id"], "response": None,
                           "error": {"code": errors[index], "message": "why"}}).encode()

    def ended(request: httpx.Request) -> httpx.Response:
        usage = {"prompt_tokens": cost // 4, "completion_tokens": cost // 8,
                 "cost_microdollars": cost, "is_byok": False}
        return standin.finished_read(
            job, answers=[standin.answer(job, i, run=runs[i], plaintext=plaintext(job, i))
                          for i in range(3)],
            summary=standin.summary(
                job, status=end, completed=3 - len(errors), failed=len(errors), usage=usage,
                kept=[{"run": run, "items": items} for run, items in kept.items()]))

    def says(status: str) -> Answer:
        return lambda request: _order(world, job, status)

    # Its order is being placed, it runs, and it is being finished: each is a
    # status of a job that goes on.
    running = ["validating", "in_progress", "finalizing"]
    for status in running:
        standin.read_answers.append(says(status))
        now = await refreshed(world, driver, path)
        assert (now.status, now.ended, now.summary, now.receipt_verified) == (
            status, False, None, True)
        standin.read_answers.append(says(status))
        with pytest.raises(SealedBatchReadError) as early:
            await all_results(world, driver, path)
        assert early.value.outcome == "not_finished" and status in str(early.value)
    # wait() goes on past all three, and returns whichever end the summary says.
    standin.read_answers.extend([*map(says, running), ended])
    done = await waited(world, driver, path, timeout=30 * 3600)
    assert (done.status, done.ended, done.state, len(world.pauses)) == (end, True, "accepted", 3)
    summary = done.summary
    assert (summary.status, summary.count, summary.completed, summary.failed) == (
        end, 3, 3 - len(errors), len(errors))
    assert summary.usage["cost_microdollars"] == cost
    # What became of each request is in its answer, whichever run gave it.
    standin.read_answers.append(ended)
    results = await all_results(world, driver, path)
    assert [(r.index, r.custom_id, r.run) for r in results] == [
        (i, REQUESTS[i]["custom_id"], runs[i]) for i in range(3)]
    for result in results:
        if result.index in errors:
            assert result.response is None
            assert result.error == {"code": errors[result.index], "message": "why"}
        else:
            assert result.error is None and result.response["status_code"] == 200


def test_the_readmes_pool_order_can_be_run_as_it_stands(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    [example] = [block for block in re.findall(r"^```python\n(.*?)^```", readme, re.M | re.S)
                 if "def run_a_sealed_pool_order(" in block]
    script = tmp_path / "example.py"
    script.write_text(example, encoding="utf-8")
    names = runpy.run_path(str(script), {"TrustedRouter": TrustedRouter})
    standin = world.standin

    def late(request: httpx.Request) -> httpx.Response:
        # As late as such an order can still run: 25 hours after its 4 hours.
        world.clock["now"] += 29 * 3600
        [job] = standin.jobs.values()
        return _order(world, job, "finalizing")

    def ended(request: httpx.Request) -> httpx.Response:
        return standin.finished_read(*standin.jobs.values())

    standin.read_answers.extend([late, ended, ended])
    monkeypatch.chdir(tmp_path)
    names["run_a_sealed_pool_order"](world.client())
    # The stand-in took the create as it was sent, with the README's terms.
    [job] = standin.jobs.values()
    assert (job.parsed.model, job.parsed.endpoint) == (GRADE, ENDPOINT)
    assert job.parsed.pool == PoolTerms("85%", "4h", "cancel", "confidential")
    assert json.loads(world.posts()[0])["pool"] == POOL
    assert read_job_file(tmp_path / "summary.sealed.json").state == "accepted"
    assert len(world.pauses) == 1 and standin.read_answers == []
    first, answer = capsys.readouterr().out.splitlines()
    assert first == "completed 30" and answer.startswith("a {") and answer.endswith("} None")
