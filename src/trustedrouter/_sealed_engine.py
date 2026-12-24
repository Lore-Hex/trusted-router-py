"""The sealed batch client's flows, written once for the sync and async clients.

Each flow is a generator: it yields what it needs done (an HTTP request to
the batch API, or a pause) and receives what came of it. The sync and the
async client (``trustedrouter.batches``) run the same flows over their own
transport, so what the client decides on each answer is written once.

The rules followed are step 4's "Rules for a client" and "What the client
does when the gateway says no":

- A create is sealed once. Whatever its outcome, the SDK never seals the
  same requests again by itself; it sends the stored body again, byte for
  byte, while the outcome is not known, and only the caller's explicit word
  (``replaces=``) seals them again, as a new batch.
- An answer over TLS is not evidence. A job is accepted only once something
  the epoch signed for it has verified: the receipt, a final summary or an
  answer. A signed refusal says only that one instance refused the body.
- Everything that comes back is checked before it is shown.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import os
from collections.abc import Callable, Generator, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol, TypeVar

import httpx

from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_crypto as crypto
from trustedrouter._retry import _retry_after_seconds
from trustedrouter._sealed_errors import (
    SealedBatchesNotTakenError,
    SealedBatchReadError,
    SealedCreateError,
    SealedCreateRefusedError,
    SealedCreateUncertainError,
    SealedCryptoUnavailableError,
    SealedFormatError,
    SealedJobFileError,
    SealedRequestRejectedError,
    SealingKeyError,
)
from trustedrouter._sealed_formats import (
    CREATE_BODY_SUFFIX,
    MAX_CREATE_BODY_BYTES,
    MAX_ENDPOINT_BYTES,
    MAX_MODEL_BYTES,
    MAX_REFUSAL_ANSWER_BYTES,
    MAX_REJECTED_ANSWER_BYTES,
    MAX_REQUESTS,
    POOL_FIELDS,
    RETURNED_ANSWER,
    FinishedRead,
    Header,
    PoolTerms,
    SealBlock,
    b64encode,
    check_text,
    compute_batch_id,
    create_body_prefix,
    detail_from_answer,
    encode_seal_block,
    error_code,
    error_param,
    finished_read_parts,
    is_pool_batch,
    item_aad,
    owner_hash,
    parse_sealed_create,
    plain_numbers,
    pool_as_sent,
    read_api_answer,
    rebuild,
    refusal_from_answer,
    sealed_request_bytes,
    sealed_request_size,
    suite_info,
    summary_from_read,
)
from trustedrouter._sealed_jobfile import (
    EpochRef,
    JobFile,
    Replaces,
    ResultKeyRecord,
    body_file_name,
    job_file_bytes,
    new_file,
    read_job_file,
    read_regular_file,
    remove_checked_file,
    write_new_file,
    write_replacing_file,
)
from trustedrouter._sealed_trust import (
    SEALING_KEY_PATH,
    CheckedSealingKey,
    SealDecision,
    SealingKeyChecker,
    decide_then,
)

BATCHES_PATH: Final = "/api/beta/batches"
HEADER_NAME: Final = "TR-Sealed-Header"
ENC_NAME: Final = "TR-Sealed-Enc"
DEFAULT_CREATE_SECONDS: Final = 300.0
DEFAULT_READ_SECONDS: Final = 60.0
_FIRST_PAUSE: Final = 1.0
_LAST_PAUSE: Final = 30.0
_WAIT_FIRST_PAUSE: Final = 2.0
_WAIT_LAST_PAUSE: Final = 60.0

T = TypeVar("T")


# --- what a flow asks for, and what it gets -----------------------------------------------------


@dataclass(frozen=True)
class HttpRequest:
    """A request of a flow. ``api_key``, when set, is the key it is sent
    with (a create's: the key its owner was hashed from); otherwise the
    client's key at the time it is sent."""

    method: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    content: bytes | None = field(default=None, repr=False)
    params: tuple[tuple[str, str], ...] = ()
    sealed_model: str | None = field(default=None, repr=False)
    api_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class HttpAnswer:
    """The gateway's answer. ``body_read`` is false when only its status and
    headers are known: a response hook of the caller's HTTP client raised for
    the status before the body was read."""

    status: int
    headers: httpx.Headers
    body: bytes = field(repr=False)
    body_read: bool = True


@dataclass(frozen=True)
class NoAnswer:
    """The request got no answer: a connection that failed or broke, say.
    ``detail`` is an exception's class name, or words of the SDK's own."""

    detail: str


@dataclass(frozen=True)
class Pause:
    seconds: float


@dataclass(frozen=True)
class Sealing:
    """The final decision to seal with a key and the start of the seal to it:
    the header for that key and the KEM's output to its public key, made
    under the one hold of the checker's list history lock in which the
    decision passed (``_decided_seal``)."""

    decision: SealDecision
    header: bytes = field(repr=False)
    kem: crypto.KemOutput = field(repr=False)


Reply = HttpAnswer | NoAnswer | CheckedSealingKey | Sealing | None


@dataclass(frozen=True)
class Blocking:
    """Work that can wait (an import, the network, a lock): the readiness
    check, the sealing-key check and the final decision. The sync client
    runs it in place; the async client runs it on a worker thread, so that
    its event loop goes on meanwhile, and when its call is cancelled tells
    the work to stop (``trust.stopping_on``) and waits for it to end. The
    reply is what ``run`` returns; what it raises is raised in the flow, at
    the step."""

    run: Callable[[], Reply] = field(repr=False)


Step = HttpRequest | Pause | Blocking
Flow = Generator[Step, Reply, T]


@dataclass
class Context:
    """What every flow needs beside its arguments. ``api_key`` is the
    client's API key as the call found it when it began, taken once: a
    create hashes it into the owner and sends with it, every attempt.
    ``api_key_now`` reads the client's key as it is now, for a create to see
    that it is still the same before each send. ``repr`` leaves both out.
    ``clock`` is the time of day, for the dates of the evidence; ``elapsed``
    is the clock that a call's time is counted on, which setting the time of
    day does not move."""

    api_key: str | None = field(repr=False)
    checker: SealingKeyChecker
    clock: Callable[[], float]
    elapsed: Callable[[], float]
    api_key_now: Callable[[], str | None] | None = field(default=None, repr=False)


def _answer(reply: Reply) -> HttpAnswer | NoAnswer:
    if not isinstance(reply, HttpAnswer | NoAnswer):  # pragma: no cover - a driver always answers
        raise TypeError("a request got no reply from the driver")
    return reply


def _checked(reply: Reply) -> CheckedSealingKey:
    if not isinstance(reply, CheckedSealingKey):  # pragma: no cover - a driver always answers
        raise TypeError("a key check got no key from the driver")
    return reply


def _sealing(reply: Reply) -> Sealing:
    if not isinstance(reply, Sealing):  # pragma: no cover - a driver always answers
        raise TypeError("a final decision got no seal from the driver")
    return reply


# The codes of the gateway's answers that the SDK names: those of the batch
# routes in step 3's and step 4's tables, those that the gateway's rollout of
# sealed batches answers a create with (creates closed for a while, a sealed
# create with a pool that it does not take, one for a model that calls several
# others), those of today's create that a sealed one keeps (a body or an input
# over its limit, an endpoint without batches), and those of any route the SDK's
# sealed calls can meet (a 400, a 401, a 404). What an answer says goes into an
# error, its reason or its message, only as one of these, or as UNKNOWN_CODE
# for any other code: never as the answer's own text, which nothing signs.
NAMED_CODES: Final = frozenset({
    "bad_request", "batch_creates_closed", "batch_deleted", "batch_expired",
    "batch_format_newer", "batch_format_old", "batch_id_conflict", "batch_not_finished",
    "batch_state_invalid", "batch_too_large", "invalid_api_key", "not_found",
    "pool_rule_refused", "pool_unavailable", "result_key_unusable", "sealed_header_required",
    "sealed_model_unavailable",
    "sealed_pool_unavailable", "sealed_request_invalid", "sealed_request_rejected",
    "sealing_key_expired", "sealing_key_lost", "sealing_key_unavailable", "sealing_key_unknown",
    "unsupported_endpoint",
})
UNKNOWN_CODE: Final = "unknown_code"
# What the caller gave a create that an answer's ``error.param`` can be about:
# the model, the pool, or one of its terms. The SDK names no other.
NAMED_PARAMS: Final = frozenset({"model", "pool", *(f"pool.{name}" for name in POOL_FIELDS)})
# The statuses of a batch that the SDK names, as the gateway's batch object
# says them; any other is reported as "unknown".
NAMED_STATUSES: Final = frozenset({
    "validating", "in_progress", "finalizing", "completed", "failed", "expired", "cancelling",
    "cancelled",
})


def named_status(value: object) -> str:
    """A batch status from an answer as the SDK reports it in an error: one
    of ``NAMED_STATUSES``, or "unknown"."""
    return value if isinstance(value, str) and value in NAMED_STATUSES else "unknown"


def _describe(reply: HttpAnswer | NoAnswer) -> str:
    if isinstance(reply, NoAnswer):
        return f"no answer ({reply.detail})"
    if not reply.body_read:
        return (f"{reply.status}, whose body the SDK could not read because a response hook of "
                "the HTTP client raised for the status first")
    code = _code(reply)
    if code == UNKNOWN_CODE:
        return f"{reply.status} with a code that the SDK does not name"
    return f"{reply.status} {code}" if code else str(reply.status)


def _code(reply: HttpAnswer, limit: int | None = 64 * 1024) -> str | None:
    """The answer's ``error.code`` as the SDK reports it: one of
    ``NAMED_CODES``, ``UNKNOWN_CODE`` for any other, or None when the answer
    has none (or is not JSON)."""
    try:
        code = error_code(read_api_answer(reply.body, limit=limit, what="answer"))
    except SealedFormatError:
        return None
    if code is None:
        return None
    return code if code in NAMED_CODES else UNKNOWN_CODE


def _param(reply: HttpAnswer) -> str | None:
    """The answer's ``error.param``, when it is one of ``NAMED_PARAMS``."""
    try:
        param = error_param(read_api_answer(reply.body, limit=64 * 1024, what="answer"))
    except SealedFormatError:
        return None
    return param if param in NAMED_PARAMS else None


def _retry_after(reply: HttpAnswer | NoAnswer) -> float | None:
    return _retry_after_seconds(reply.headers) if isinstance(reply, HttpAnswer) else None


def _pause_for(hint: float | None, pause: float) -> float:
    """How long to wait before asking again: the server's ``Retry-After``,
    of which the SDK takes at most 60 seconds (``MAX_RETRY_AFTER_SECONDS``),
    is a floor under the client's own pause, as in the SDK's other retries,
    and never takes the pause away (``Retry-After: 0``)."""
    return pause if hint is None else max(pause, hint)


def _paused_within(ctx: Context, deadline: float, seconds: float) -> Flow[bool]:
    """Pauses before another request, and says whether that request may still
    be made. It makes no pause that would end after ``deadline`` (on
    ``ctx.elapsed``), and it looks at the clock again after the pause: one can
    end late (an event loop that was busy, say), and no request starts after
    the deadline."""
    if ctx.elapsed() + seconds > deadline:
        return False
    yield Pause(seconds)
    return ctx.elapsed() <= deadline


# --- the job as the client holds it ---------------------------------------------------------------


def view_of(job: JobFile) -> checks.BatchView:
    return checks.batch_view(header=job.header, enc=job.enc, epoch=job.epoch.id,
                             signing_key=job.epoch.result_signing_key)


def replaced_view(replaces: Replaces) -> checks.BatchView:
    return checks.batch_view(header=replaces.header, enc=replaces.enc, epoch=replaces.epoch_id,
                             signing_key=replaces.result_signing_key)


def read_headers(view: checks.BatchView) -> tuple[tuple[str, str], ...]:
    return ((HEADER_NAME, b64encode(view.header)), (ENC_NAME, b64encode(view.enc)))


def result_key_of(job: JobFile, external: crypto.Decapsulator | None) -> checks.ResultKey:
    """The result key's private half, from the seed, or the caller's key."""
    if job.result_key.private_seed is not None:
        private, _ = crypto.derive_key_pair(job.result_key.suite, job.result_key.private_seed)
        return private
    if external is None:
        raise SealedJobFileError(
            f"the job's result key is kept elsewhere ({job.result_key.external}); "
            "pass it as result_key to open its answers", reason="result_key_missing")
    return external


def save(path: Path, job: JobFile) -> None:
    write_replacing_file(path, job_file_bytes(job), expected_id=job.batch_id)


def _current(path: Path, job: JobFile) -> JobFile:
    """The job file as it is now. It is read again before its state is
    written, since another process may have written it meanwhile (a receipt
    that it got, say); it must still be this job's."""
    return read_job_file(path, expected_id=job.batch_id)


def _owned_body(path: Path, job: JobFile, digest: bytes | None = None
                ) -> tuple[bytes, os.stat_result]:
    """Check the stored header and encapsulation. For a new create we can
    compare every byte to the stream just sealed, without parsing a second
    copy of the whole body into memory before the first POST."""
    try:
        body, info = read_regular_file(path, MAX_CREATE_BODY_BYTES)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise SealedJobFileError("the stored body cannot be read", reason="body_invalid",
                                 path=path) from exc
    if digest is None:
        _check_stored_body(body, job)
    elif hashlib.sha256(body).digest() != digest:
        raise SealedJobFileError("the stored body differs from the bytes just sealed",
                                 reason="body_mismatch", path=path)
    return body, info


def _remove_body(path: Path, job: JobFile, original: os.stat_result) -> None:
    """Leave a missing, changed or unrelated companion alone."""
    try:
        _, checked = _owned_body(path, job)
    except (FileNotFoundError, SealedJobFileError):
        return
    if os.path.samestat(original, checked):
        with contextlib.suppress(FileNotFoundError):
            remove_checked_file(path, checked)


def _accept(path: Path, job: JobFile, receipt: bytes | None) -> JobFile:
    """The job is accepted: the job file says so and the stored body goes. A
    receipt that the file holds already stays."""
    current = _current(path, job)
    if current.state == "accepted" and (receipt is None or current.receipt is not None):
        return current
    body = path.parent / body_file_name(path)
    original = None
    if current.body is not None:
        with contextlib.suppress(OSError):
            original = body.lstat()
    updated = current.accepted(receipt)
    save(path, updated)
    if original is not None and _current(path, job).state == "accepted":
        _remove_body(body, job, original)
    return updated


# --- the requests, sealed -----------------------------------------------------------


@dataclass(frozen=True)
class SealedCreate:
    header: bytes = field(repr=False)
    enc: bytes = field(repr=False)
    batch_id: str = ""


@dataclass(frozen=True)
class _SealingRandomness:
    """What sealing a create draws at random. The public path takes it fresh
    from the operating system; the shared test vectors fix it, through
    ``_seal_create_with`` only."""

    seal_id: bytes = field(repr=False)
    result_seed: bytes = field(repr=False)
    encapsulate: Callable[[str, bytes], crypto.KemOutput] = field(repr=False)


def _fresh_randomness() -> _SealingRandomness:
    return _SealingRandomness(os.urandom(16), os.urandom(32), crypto.encapsulate)


def _request_json(item: Mapping[str, object]) -> bytes | None:
    try:
        return json.dumps(dict(item), separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        return None


def serialize_requests(requests: Iterable[Mapping[str, object]]
                       ) -> tuple[list[bytes], list[str]]:
    """Each request as the item of today's create, ``{"custom_id":..,
    "body":{..}}``, in compact JSON (UTF-8), and its ``custom_id``."""
    plaintexts: list[bytes] = []
    custom_ids: list[str] = []
    for position, item in enumerate(requests):
        if not isinstance(item, Mapping):
            raise SealedFormatError("invalid_request", "a request must be a mapping",
                                    index=position)
        custom_id, body = item.get("custom_id"), item.get("body")
        if not isinstance(custom_id, str) or not isinstance(body, Mapping):
            raise SealedFormatError("invalid_request",
                                    "a request needs a string custom_id and a body object",
                                    index=position)
        plaintext = _request_json(item)
        if plaintext is None:
            # Raised once the encoder's handler has ended: the refusal carries
            # neither its exception nor the request's text that it holds.
            raise SealedFormatError("invalid_request", "a request that is not JSON",
                                    index=position)
        plaintexts.append(plaintext)
        custom_ids.append(custom_id)
        if len(plaintexts) > MAX_REQUESTS:
            raise SealedFormatError("invalid_request", f"more than {MAX_REQUESTS} requests")
    if not plaintexts:
        raise SealedFormatError("invalid_request", "a batch needs at least one request")
    return plaintexts, custom_ids


class ExternalKey(Protocol):
    """A result key whose private half is kept elsewhere (a hardware key
    store, say): its suite, its public key, the name the job file keeps for
    it, and the KEM's shared secret for an ``enc``."""

    @property
    def suite(self) -> str: ...

    @property
    def public_key(self) -> bytes: ...

    @property
    def name(self) -> str: ...

    def decapsulate(self, enc: bytes) -> bytes: ...


@dataclass(frozen=True)
class ResultKeyPlan:
    """The result key a create seals to: made from a fresh seed of ``suite``,
    or the caller's own key (of its own suite), whose private half is kept
    elsewhere."""

    suite: str
    external: ExternalKey | None = None


def _result_key(randomness: _SealingRandomness, result: ResultKeyPlan) -> ResultKeyRecord:
    """The result key's record: its public half derived from the
    randomness's seed (the private seed is kept in the job file), or a key of
    the caller's, whose suite, public key and name are read here, once."""
    external = result.external
    if external is not None:
        record = ResultKeyRecord(external.suite, external.public_key, None, external.name)
        crypto.require_suite(record.suite)
        crypto.check_public_key(record.suite, record.public_key)
        return record
    _, public = crypto.derive_key_pair(result.suite, randomness.result_seed)
    return ResultKeyRecord(result.suite, public, randomness.result_seed, None)


@dataclass(frozen=True)
class _Pool:
    """The create's pool, read from the caller's mapping once: its fields as
    sent in the body, and the terms the header binds."""

    sent: tuple[tuple[str, str], ...]
    terms: PoolTerms


def _pool(pool: Mapping[str, object] | None) -> _Pool | None:
    sent = pool_as_sent(pool)
    return None if sent is None else _Pool(sent, PoolTerms.from_create(dict(sent)))


def _header(sealing: CheckedSealingKey, *, endpoint: str, model: str, count: int, owner: str,
            seal_id: bytes, record: ResultKeyRecord, pool: _Pool | None) -> bytes:
    """The create's header for the sealing key ``sealing``: all of it is
    known before the final decision."""
    return Header(suite=sealing.suite, key_id=sealing.key_id, endpoint=endpoint, model=model,
                  count=count, owner=owner, seal_id=seal_id, result_suite=record.suite,
                  result_public_key=record.public_key,
                  pool=None if pool is None else pool.terms).encode()


def _seal_body(sealing: CheckedSealingKey, header: bytes, kem: crypto.KemOutput, *,
               endpoint: str, model: str, plaintexts: list[bytes], seal_id: bytes,
               record: ResultKeyRecord, pool: _Pool | None,
               write: Callable[[bytes], object]) -> SealedCreate:
    """The requests sealed with the encapsulation ``kem``: one HPKE sender
    context to the sealing key with the header as ``info``, request i its
    i-th message with canonical(batch-item, i) as additional data. The body
    goes out through ``write`` as it is sealed, request by request, so it is
    never whole in memory beside the requests."""
    prefix = create_body_prefix(
        endpoint=endpoint, model=model, pool=None if pool is None else pool.sent,
        seal_block=encode_seal_block(SealBlock(
            sealing.suite, sealing.key_id, kem.enc, seal_id, record.suite,
            record.public_key, len(plaintexts))))
    _check_body_size(len(prefix), plaintexts)
    context = crypto._sender_from_kem_output(sealing.suite, kem, header)
    write(prefix)
    for index, plaintext in enumerate(plaintexts):
        if index:
            write(b",")
        write(sealed_request_bytes(context.seal(item_aad(index), plaintext)))
    write(CREATE_BODY_SUFFIX)
    return SealedCreate(header, kem.enc, compute_batch_id(header, kem.enc))


def _seal_create_with(randomness: _SealingRandomness, *, endpoint: str, model: str,
                      plaintexts: list[bytes], sealing: CheckedSealingKey, owner: str,
                      result: ResultKeyPlan, pool: Mapping[str, object] | None,
                      write: Callable[[bytes], object]
                      ) -> tuple[SealedCreate, ResultKeyRecord]:
    """The create sealed with the given randomness, in one go: the result key,
    the header, the encapsulation and the body. Fixing the randomness is for
    the shared test vectors only. A create takes the same parts in turn
    (``create``): the randomness (``_fresh_randomness()``), the result key
    and the request bytes before the key's GET, the header once the key is
    checked, and the final decision and the encapsulation in one hold of the
    checker's lock (``decide_then``)."""
    record = _result_key(randomness, result)
    terms = _pool(pool)
    header = _header(sealing, endpoint=endpoint, model=model, count=len(plaintexts), owner=owner,
                     seal_id=randomness.seal_id, record=record, pool=terms)
    kem = randomness.encapsulate(sealing.suite, sealing.public_key)
    return _seal_body(sealing, header, kem, endpoint=endpoint, model=model,
                      plaintexts=plaintexts, seal_id=randomness.seal_id, record=record,
                      pool=terms, write=write), record


def _check_body_size(prefix: int, plaintexts: list[bytes]) -> None:
    """The create's body stays within 10 MiB; when it would not, say how many
    of the requests fit, before anything is sent."""
    size = prefix + len(CREATE_BODY_SUFFIX)
    for index, plaintext in enumerate(plaintexts):
        size += sealed_request_size(len(plaintext)) + (1 if index else 0)
        if size > MAX_CREATE_BODY_BYTES:
            raise SealedFormatError(
                "create_too_large",
                f"the sealed body would exceed the create's 10 MiB; the first {index} of the "
                f"{len(plaintexts)} requests fit")


# --- create ------------------------------------------------------------------------


def _check_key(ctx: Context, envelope: bytes, suites: tuple[str, ...]) -> CheckedSealingKey:
    return ctx.checker.check(envelope, now=int(ctx.clock()), suites=suites)


def _checked_key(ctx: Context, suites: tuple[str, ...]) -> Flow[CheckedSealingKey]:
    """``GET /sealing-key`` and the checker's checks on the answer. A status
    other than 200 is refused with the status alone: nothing of its body."""
    reply = _answer((yield HttpRequest("GET", SEALING_KEY_PATH)))
    if not isinstance(reply, HttpAnswer) or reply.status != 200:
        got = (f"status {reply.status}" if isinstance(reply, HttpAnswer)
               else f"no answer ({reply.detail})")
        raise SealingKeyError(f"the sealing key could not be fetched: {got}; nothing was sealed",
                              reason="sealing_key_unavailable", step=1)
    return _checked((yield Blocking(functools.partial(_check_key, ctx, reply.body, suites))))


def _decided_seal(ctx: Context, key: CheckedSealingKey, header: bytes,
                  encapsulate: Callable[[str, bytes], crypto.KemOutput]) -> Sealing:
    """The final decision to seal with ``key`` and the encapsulation to its
    public key, the start of the seal, under one hold of the checker's list
    history lock (``decide_then``): nothing that can wait comes between the
    last look at the evidence and the seal."""
    return decide_then(ctx.checker, key, clock=ctx.clock, then=lambda decision: Sealing(
        decision, header, encapsulate(key.suite, key.public_key)))


def _sealed_to_a_decided_key(ctx: Context, suites: tuple[str, ...],
                             header_for: Callable[[CheckedSealingKey], bytes],
                             encapsulate: Callable[[str, bytes], crypto.KemOutput]
                             ) -> Flow[Sealing]:
    """The key step, then the final decision to seal with its key and the
    start of the seal (``_decided_seal``), for the header ``header_for``
    makes for that key. When the decision fails, because the evidence
    expired or was superseded since it was checked, the key step runs once
    more from the GET, and only once: a second failure refuses with the rule
    that failed. Conflicting lists at the same time end this call immediately.
    Any retry precedes sealing the body and writing the files."""
    checked = yield from _checked_key(ctx, suites)
    decision = Blocking(functools.partial(_decided_seal, ctx, checked, header_for(checked),
                                          encapsulate))
    try:
        return _sealing((yield decision))
    except SealingKeyError as exc:
        # A fresh fetch may see just one side of a known disagreement.
        if exc.reason == "custody_list_conflict":
            raise
    checked = yield from _checked_key(ctx, suites)
    return _sealing((yield Blocking(functools.partial(_decided_seal, ctx, checked,
                                                      header_for(checked), encapsulate))))


def _owner(ctx: Context) -> str:
    key = ctx.api_key
    if not key:
        raise SealedFormatError("api_key_missing", "a sealed batch needs the API key it belongs to")
    if key != key.strip() or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in key):
        raise SealedFormatError(
            "api_key_invalid",
            "the API key holds white space or a character a header cannot carry")
    return owner_hash(key)


def create(ctx: Context, *, endpoint: str, model: str,
           requests: Iterable[Mapping[str, object]], job_file: Path,
           pool: Mapping[str, object] | None, keep_custom_ids: bool, seconds: float,
           external: ExternalKey | None, replaces: Path | None) -> Flow[JobFile]:
    """Gets and checks the sealing key, makes the result key, seals, writes the
    body file and the job file, sends the create and settles its outcome.

    What can wait comes first: the readiness check, the randomness, the
    result key and the pool (each read from the caller once), the requests
    in their form and the body's file, opened under a temporary name. Then
    the key step and the header for its key, and the final decision with the
    encapsulation to that key under one hold of the checker's list history
    lock (``_sealed_to_a_decided_key``). Only once that lock is released are
    the requests sealed into the body's file and the job file written; then
    the create is sent."""
    owner = _owner(ctx)
    check_text(endpoint, "endpoint", MAX_ENDPOINT_BYTES)
    check_text(model, "model", MAX_MODEL_BYTES)
    terms = _pool(pool)
    body_path = job_file.parent / body_file_name(job_file)
    for path in (job_file, body_path):
        if path.exists():
            raise SealedJobFileError(
                f"{path.name} exists already; a new batch needs new files (to send a stored "
                "body again, pass the job file alone)", reason="job_file_exists", path=path)
    replaced = _replaces_record(replaces) if replaces is not None else None
    # Whether this build can check a key at all (an import), before the first GET.
    yield Blocking(ctx.checker.ready)
    suites = crypto.preferred_suites()
    for suite in suites:
        crypto.require_suite(suite)
    randomness = _fresh_randomness()
    record = _result_key(randomness, ResultKeyPlan(suites[0], external))
    plaintexts, custom_ids = serialize_requests(requests)
    header_for = functools.partial(_header, endpoint=endpoint, model=model,
                                   count=len(plaintexts), owner=owner,
                                   seal_id=randomness.seal_id, record=record, pool=terms)
    # The body goes to its file as it is sealed, and the job file's bytes are
    # read back before either file has its name: a job that would not reopen
    # as itself leaves nothing behind and sends nothing.
    digest = hashlib.sha256()
    with new_file(body_path) as body_out:
        # Nothing is sealed, written or sent before the final decision passes.
        sealing = yield from _sealed_to_a_decided_key(ctx, suites, header_for,
                                                      randomness.encapsulate)
        key = sealing.decision.key
        evidence = key.evidence
        if evidence is None:  # pragma: no cover - every checker keeps its evidence
            raise SealingKeyError("the sealing key was checked without evidence",
                                  reason="no_evidence", step=4)

        def write_chunk(chunk: bytes) -> None:
            digest.update(chunk)
            body_out.write(chunk)

        sealed = _seal_body(key, sealing.header, sealing.kem, endpoint=endpoint, model=model,
                            plaintexts=plaintexts, seal_id=randomness.seal_id, record=record,
                            pool=terms, write=write_chunk)
        original = os.fstat(body_out.fileno())
        job = JobFile(
            batch_id=sealed.batch_id, endpoint=endpoint, model=model, count=len(custom_ids),
            header=sealed.header, enc=sealed.enc, result_key=record,
            epoch=EpochRef(key.epoch.epoch_id, key.epoch.result_signing_key,
                           key.epoch.seal_not_after, key.epoch.open_not_after),
            key_evidence=evidence, state="sealed", body=body_path.name,
            replaces=replaced, custom_ids=tuple(custom_ids) if keep_custom_ids else None)
        encoded = job_file_bytes(job)
        if replaces is not None:
            _still_replaceable(replaces, replaced)
    del plaintexts  # sealed: the requests are not held beside the body read back below
    try:
        write_new_file(job_file, encoded)
    except BaseException:
        # The body goes only when its job file did not get its name (another
        # file took it, say). After an interrupt once the job file has its name,
        # the two stay: they are a job that create(job_file=...) sends later.
        if not _holds(job_file, encoded):
            _remove_body(body_path, job, original)
        raise
    try:
        body, info = _owned_body(body_path, job, digest.digest())
    except FileNotFoundError:
        raise SealedJobFileError("the body just sealed is gone", reason="body_missing",
                                 path=body_path) from None
    if not os.path.samestat(original, info):
        raise SealedJobFileError("the body just sealed was replaced", reason="body_changed",
                                 path=body_path)
    if not _holds(job_file, encoded):
        raise SealedJobFileError("the job file changed before the first send",
                                 reason="job_file_changed", path=job_file)
    return (yield from send(ctx, job_file, job, body, ctx.elapsed() + seconds,
                            external=external, fresh=True))


def _holds(path: Path, data: bytes) -> bool:
    """The file at ``path`` holds exactly ``data``."""
    try:
        return read_regular_file(path, len(data))[0] == data
    except OSError:
        return False


def _replaces_record(path: Path) -> Replaces:
    old = read_job_file(path)
    if old.state == "accepted":
        raise SealedJobFileError(
            "the job to replace was accepted already, so that batch exists: replaces= names "
            "only a job whose acceptance is not known. To run its requests again all the "
            "same, create a new job without replaces= (both batches may then be charged)",
            reason="already_accepted",
            path=path,
        )
    return Replaces(old.batch_id, old.header, old.enc, old.epoch.id,
                    old.epoch.result_signing_key, str(path))


def _still_replaceable(path: Path, replaced: Replaces | None) -> None:
    """The job that ``replaces`` names, read once more once everything is
    prepared, including the temporary body, and before publishing either
    new file or sending the body. It must still be the same job and have
    no recorded acceptance. The caller's code (reading the requests) runs
    between the first reading and this one, and can have sent that job in
    the meantime. This narrows the window; it is no promise across
    processes: another process can still send the job it names between this
    reading and the send."""
    if _replaces_record(path) != replaced:
        raise SealedJobFileError("the job to replace changed while this one was prepared; "
                                 "the new job was never published or sent",
                                 reason="job_file_changed",
                                 path=path)


def resend(ctx: Context, *, job_file: Path, seconds: float,
           external: ExternalKey | None) -> Flow[JobFile]:
    """A create whose outcome is not known, sent again from the stored body,
    byte for byte. Without the body the SDK cannot send again; it reads the
    batch by its id instead."""
    job = read_job_file(job_file)
    if job.state == "accepted":
        return job
    if _owner(ctx) != view_of(job).parsed.owner:
        raise SealedCreateError(
            "this job was sealed for another API key; the gateway takes it from that key only",
            reason="owner_mismatch", outcome="stopped", job_file=job_file)
    if job.body is not None:
        try:
            body, _ = _owned_body(job_file.parent / job.body, job)
        except FileNotFoundError:
            pass
        else:
            return (yield from send(ctx, job_file, job, body, ctx.elapsed() + seconds,
                                    external=external, fresh=False))
    found = yield from _create_evidence(ctx, job_file, view_of(job), body_missing=True)
    if found is not None:
        return _accept(job_file, job, found.receipt)
    raise SealedCreateUncertainError(
        "the stored body is gone, so the create cannot be sent again; a read of the batch "
        "by its id found nothing that the epoch signed. The batch may exist all the same: "
        "refresh() the job to see what the gateway says of it",
        reason="body_missing", outcome="uncertain", job_file=job_file)


def _check_stored_body(body: bytes, job: JobFile) -> None:
    """The stored body is this job's create: its header, rebuilt from the body
    and the owner, is the job's, and so is its ``enc``."""
    view = view_of(job)
    try:
        create_body = parse_sealed_create(body)
        seal = create_body.seal
        header = Header(suite=seal.suite, key_id=seal.key_id, endpoint=create_body.endpoint,
                        model=create_body.model, count=seal.count, owner=view.parsed.owner,
                        seal_id=seal.seal_id, result_suite=seal.result_suite,
                        result_public_key=seal.result_public_key, pool=create_body.pool).encode()
    except SealedFormatError as exc:
        raise SealedJobFileError(f"the stored body is not a sealed create ({exc.reason}); it is "
                                 "not sent", reason="body_invalid") from None
    if header != job.header or seal.enc != job.enc:
        raise SealedJobFileError("the stored body is another batch's create; it is not sent",
                                 reason="body_mismatch")


@dataclass(frozen=True)
class _Outcome:
    kind: str
    reason: str = ""
    detail: str = ""
    receipt: bytes | None = field(default=None, repr=False)
    refusal: bytes | None = field(default=None, repr=False)
    retry_after: float | None = None
    param: str | None = None


def _unknown_field_seal(reply: HttpAnswer) -> bool:
    """Today's answer to a field the gateway does not know, for ``seal``."""
    try:
        document = read_api_answer(reply.body, limit=64 * 1024, what="answer")
    except SealedFormatError:
        return False
    error = document.get("error") if isinstance(document, dict) else None
    return (isinstance(error, dict) and error.get("param") == "seal"
            and error.get("code") == "bad_request")


def classify_create(reply: HttpAnswer | NoAnswer, view: checks.BatchView) -> _Outcome:
    """What one answer to a create says, by step 4's table."""
    if isinstance(reply, NoAnswer):
        return _Outcome("uncertain", "no_answer", _describe(reply))
    status = reply.status
    if status in (200, 202):
        try:
            receipt = checks.check_create_reply(reply.body, view)
        except SealedFormatError as exc:
            return _Outcome("uncertain", "receipt_unverified",
                            f"a {status} without a receipt that verifies ({exc.reason})")
        return _Outcome("accepted", receipt=receipt)
    if status == 409:
        code = _code(reply, MAX_REFUSAL_ANSWER_BYTES)
        if code == "sealing_key_expired":
            try:
                refusal = refusal_from_answer(reply.body)
                reason = checks.check_refusal(refusal, view)
            except SealedFormatError as exc:
                return _Outcome("uncertain", "refusal_unverified",
                                f"409 sealing_key_expired without a refusal that verifies "
                                f"({exc.reason})")
            return _Outcome("refused", reason, refusal=refusal)
        if code == "sealing_key_unknown" or code is None:
            return _Outcome("uncertain", code or "conflict", _describe(reply))
        return _Outcome("stopped", code, _describe(reply))
    if status == 400:
        if len(reply.body) > MAX_REJECTED_ANSWER_BYTES:
            return _Outcome("stopped", "too_large",
                            f"400 with an answer over {MAX_REJECTED_ANSWER_BYTES} bytes")
        code = _code(reply, MAX_REJECTED_ANSWER_BYTES)
        if code == "sealed_request_rejected":
            return _Outcome("rejected", code)
        if code != "sealed_request_invalid" and _unknown_field_seal(reply):
            return _Outcome("not_taken", "sealed_batches_not_taken")
        param = _param(reply)
        said = _describe(reply) + ("" if param is None else f", param {param}")
        kind = ("pool_not_taken" if code == "sealed_pool_unavailable" and param == "pool"
                else "stopped")
        return _Outcome(kind, code or "bad_request", said, param=param)
    if status == 410:
        return _Outcome("gone", _code(reply) or "gone", _describe(reply))
    if status == 429 or status >= 500:
        return _Outcome("uncertain", _code(reply) or str(status), _describe(reply),
                        retry_after=_retry_after(reply))
    return _Outcome("stopped", _code(reply) or str(status), _describe(reply))


_MAY_EXIST: Final = ("The batch may exist and may be running. The job file is kept as it is "
                     "with the stored body: create it again from the job file (the same bytes), "
                     "refresh it, or seal the requests again with replaces= (then a second batch "
                     "may run and be charged beside the first).")


def _same_key(ctx: Context, path: Path, *, first_sending: bool,
              body_missing: bool = False) -> None:
    """The client's API key is still the one the call began with, the key
    the batch's owner was hashed from, which every attempt is sent with.
    When it is not (the caller's code changed it meanwhile), nothing more is
    sent: on the body's first sending nothing was sent at all; after an
    earlier attempt the batch may exist."""
    if ctx.api_key_now is None or ctx.api_key_now() == ctx.api_key:
        return
    if first_sending:
        raise SealedCreateError(
            "the client's API key changed during the create, before the body was first sent: "
            "nothing was sent. The job file and the stored body are kept: create(job_file=...) "
            "on a client that holds the key they were sealed for sends the same bytes",
            reason="api_key_changed", outcome="stopped", job_file=path)
    if body_missing:
        raise SealedCreateUncertainError(
            "the client's API key changed before the batch could be read. The stored body is gone "
            "and the batch may exist. Keep the job file and refresh it with the original API key "
            "to look for signed evidence of acceptance",
            reason="api_key_changed", outcome="uncertain", job_file=path)
    raise SealedCreateUncertainError(
        "the client's API key changed during the create; the SDK sends a create only with the "
        f"key that its owner was hashed from, so it stops sending. {_MAY_EXIST}",
        reason="api_key_changed", outcome="uncertain", job_file=path)


def send(ctx: Context, path: Path, job: JobFile, body: bytes, deadline: float, *,
         external: ExternalKey | None, fresh: bool) -> Flow[JobFile]:
    """Sends the stored body until the create is accepted, refused, rejected,
    or the caller's time is up. Never seals anything. ``fresh`` says that
    this call sealed the body, so that its first attempt is the first time
    the body is sent at all. Every attempt is sent with the API key the call
    began with (``ctx.api_key``), and only while the client still holds it
    (``_same_key``)."""
    view = view_of(job)
    pause = _FIRST_PAUSE
    attempts = 0
    while True:
        attempts += 1
        _same_key(ctx, path, first_sending=fresh and attempts == 1)
        reply = _answer((yield HttpRequest("POST", BATCHES_PATH,
                                           (("content-type", "application/json"),), body,
                                           sealed_model=view.parsed.model,
                                           api_key=ctx.api_key)))
        outcome = classify_create(reply, view)
        if outcome.kind == "accepted":
            return _accept(path, job, outcome.receipt)
        if outcome.kind == "refused" and outcome.refusal is not None:
            found = yield from _create_evidence(ctx, path, view)
            if found is not None:
                return _accept(path, job, found.receipt)
            current = _current(path, job)
            if current.state == "accepted":
                return current  # another process holds what the epoch signed: it stays
            save(path, current.refused(outcome.refusal))
            raise SealedCreateRefusedError(
                f"an instance that holds the sealing key refused the batch, under its signature "
                f"({outcome.reason}), and a read of the batch by its id found nothing that the "
                f"epoch signed. The SDK stops and does not seal again. The batch may exist all "
                f"the same if an earlier attempt got through. {_MAY_EXIST}",
                refusal_reason=outcome.reason, job_file=path, status_code=409)
        if outcome.kind == "rejected" and isinstance(reply, HttpAnswer):
            raise _rejected(reply, view, job, path, external)
        if outcome.kind in ("not_taken", "pool_not_taken"):
            current = _current(path, job)
            if current.state == "accepted":
                return current  # another call's sending of this body was accepted
            first = fresh and attempts == 1
            if outcome.kind == "not_taken":
                raise _not_taken(outcome, path, first_sending=first)
            # A refusal in the file is another call's: this body was sent before.
            raise _pool_not_taken(outcome, path,
                                  first_sending=first and current.state == "sealed")
        if outcome.kind in ("stopped", "gone"):
            raise _stopped(outcome, reply, path, view.batch_id)
        wait = _pause_for(outcome.retry_after, pause)
        pause = min(pause * 2, _LAST_PAUSE)
        if not (yield from _paused_within(ctx, deadline, wait)):
            raise SealedCreateUncertainError(
                f"the outcome of the create is not known: the last answer was {outcome.detail}, "
                f"and no further attempt fits in the time allowed. {_MAY_EXIST}",
                reason=outcome.reason, outcome="uncertain", job_file=path,
                status_code=reply.status if isinstance(reply, HttpAnswer) else None)


def _not_taken(outcome: _Outcome, path: Path, *, first_sending: bool) -> SealedCreateError:
    """An instance answered the ``seal`` block as an unknown field: this
    sending created nothing. Another sending of the same body may have reached
    an instance that takes sealed batches, during their rollout: an earlier
    attempt whose answer was lost, another call with this job file, or what the
    client's own hooks and transport sent again. This call knows its own
    attempts alone, so it never says that the files can go."""
    if first_sending:
        return SealedBatchesNotTakenError(
            "the gateway does not take sealed batches from this account: it answered the "
            "create's seal block as an unknown field. This sending of the body created nothing. "
            "If anything else sent the same body (another call with this job file, or a hook or a "
            "transport of your HTTP client that sends a request again), that batch may exist, and "
            "reading it takes the job file.",
            reason=outcome.reason, outcome="not_taken", job_file=path, status_code=400)
    return SealedCreateUncertainError(
        "an instance of the gateway answered the create's seal block as an unknown field: it "
        "does not take sealed batches from this account. This body may have been sent before, "
        f"without an answer that settled it, so another instance may have taken it. {_MAY_EXIST}",
        reason=outcome.reason, outcome="uncertain", job_file=path, status_code=400)


def _pool_not_taken(outcome: _Outcome, path: Path, *, first_sending: bool) -> SealedCreateError:
    """An instance takes no sealed Pool orders from this account now. It says
    so to a repeated create too, also when the batch exists, since the gateway
    can stop taking such creates while it goes on with the orders it has. So
    after an earlier sending nothing is settled, and a read may tell more: how
    the order stands, or that the time for reading it is over. This call knows its
    own attempts and what the job file records. Another sending of the body is
    recorded there only once something signed has come back for it."""
    if first_sending:
        return SealedCreateError(
            f"the gateway takes no sealed Pool orders from this account now ({outcome.detail}). It "
            "did not take this sending of the body, and the SDK does not seal again by itself. If "
            "anything else may have sent the same body (another call with this job file, or a hook "
            "or a transport of your HTTP client that sends a request again), an order may exist: "
            "refresh() the job first, once no other call is working on its job file. The job file "
            "and the stored body are kept. As long as no acceptance is known, create(job_file=...) "
            "can send the same bytes again once the gateway takes sealed Pool orders. The answer "
            "is not signed, so it proves nothing about the batch.",
            reason=outcome.reason, outcome="stopped", job_file=path, status_code=400,
            param=outcome.param)
    return SealedCreateUncertainError(
        f"an instance of the gateway takes no sealed Pool orders from this account now "
        f"({outcome.detail}). This body may have been sent before, and an earlier sending may "
        "have been accepted: refresh() the job first, once no other call is working on its job "
        f"file. {_MAY_EXIST}",
        reason=outcome.reason, outcome="uncertain", job_file=path, status_code=400,
        param=outcome.param)


# Answers after which the same bytes may go through later, once the cause is
# put right (a key, an access, a route or a size limit on the way).
_SEND_LATER: Final = (401, 403, 404, 413)
_GONE_CODES: Final = ("batch_deleted", "batch_expired", "sealing_key_lost")

_KEY_LOST: Final = (
    "The gateway reports that the sealing key was lost before the batch finished. "
    "Keep the job file and any saved body private. As the owner, contact support with the "
    "batch ID to request a refund of all charges for this job. If you still need results "
    "after confirming the loss, submit a new batch with a new job file. "
    "The SDK will not resubmit automatically."
)
# What the model and the terms of a sealed Pool order may be, for the answer that
# refuses one.
_POOL_TAKES: Final = {
    "model": 'A Pool order takes a grade as its model: "advanced", "professional" or '
             '"efficient". ',
    "pool.max_price": 'A Pool order takes as max_price a percentage in quotes from "0.01%" to '
                      '"10000%", with at most two decimal places ("85%", say). ',
    "pool.finish_within": 'A sealed Pool order takes a finish_within from 60 seconds to three '
                          'days, as a whole number with s, m, h or d ("4h", say), and not '
                          '"instant". ',
    "pool.on_deadline": 'A sealed Pool order needs "on_deadline": "cancel". Left out, it means '
                        '"spot", which a sealed order cannot have. ',
    "pool.min_privacy": 'A sealed Pool order takes "confidential" as min_privacy, or none. ',
}
_POOL_SEALED: Final = ("The model and the terms are part of what was sealed: to change one, create "
                       "a new batch with a new job file.")


def _batch_expired(batch_id: str) -> str:
    """What ``410 batch_expired`` says of this batch, by its kind."""
    days = 25 if is_pool_batch(batch_id) else 28
    return (f"The {days}-day read window from ended_at has closed. The gateway no longer serves "
            "the results. Keep the job file and any results you saved.")


def _stopped(outcome: _Outcome, reply: HttpAnswer | NoAnswer, path: Path,
             batch_id: str) -> SealedCreateError:
    status = reply.status if isinstance(reply, HttpAnswer) else None
    hint = ""
    if status == 410 and outcome.reason == "sealing_key_lost":
        hint = " " + _KEY_LOST
    elif status == 410 and outcome.reason == "batch_expired":
        hint = " " + _batch_expired(batch_id)
    elif outcome.param is not None and outcome.param != "pool" and is_pool_batch(batch_id):
        hint = " " + _POOL_TAKES.get(outcome.param, "") + _POOL_SEALED
    if isinstance(reply, HttpAnswer) and not reply.body_read:
        again = ("why is not known, and the SDK does not seal again by itself. The job file and "
                 "the stored body are kept: create(job_file=...) on a client without that hook "
                 "sends the same bytes again and reads the answer.")
    elif status in _SEND_LATER and outcome.reason not in _GONE_CODES:
        again = ("sending the same body again now would not help, and the SDK does not seal "
                 "again by itself. The job file and the stored body are kept: once that is put "
                 "right, create(job_file=...) sends the same bytes again.")
    else:
        again = ("sending the same body again would not help, and the SDK does not seal again "
                 "by itself.")
    return SealedCreateError(
        f"the gateway said no ({outcome.detail}); {again}{hint} The answer is not signed, so "
        f"it proves nothing about the batch.",
        reason=outcome.reason, outcome=outcome.kind, job_file=path, status_code=status,
        param=outcome.param)


def _rejected(reply: HttpAnswer, view: checks.BatchView, job: JobFile, path: Path,
              external: ExternalKey | None) -> SealedCreateError:
    try:
        detail = detail_from_answer(reply.body)
        plaintext = checks.open_validation_detail(detail, view, result_key_of(job, external))
    except (SealedFormatError, SealedJobFileError) as exc:
        return SealedCreateError(
            f"the gateway said a request was not valid, and its answer could not be checked "
            f"({exc.reason}). The SDK stops and does not seal again.",
            reason="detail_unverified", outcome="unchecked", job_file=path, status_code=400)
    return SealedRequestRejectedError(
        f"request {plaintext.index} is not valid ({plaintext.rule}): {plaintext.message}",
        index=plaintext.index, rule=plaintext.rule, detail_message=plaintext.message,
        job_file=path)


# --- reading -----------------------------------------------------------------------


@dataclass(frozen=True)
class Evidence:
    """Something the epoch signed for a batch, verified."""

    kind: str
    receipt: bytes | None = field(default=None, repr=False)


def _read(view: checks.BatchView, *, partial: bool = False,
          api_key: str | None = None) -> Flow[HttpAnswer | NoAnswer]:
    reply = _answer((yield HttpRequest(
        "GET", f"{BATCHES_PATH}/{view.batch_id}", read_headers(view),
        params=(("partial", "1"),) if partial else (), api_key=api_key)))
    return reply


def _signed_evidence(document: object, view: checks.BatchView) -> Evidence | None:
    """A receipt, a final summary or an individual answer in a parsed read,
    each checked independently with the key the client holds; no key and no
    statement is taken from the answer, and no warnings are emitted."""
    if not isinstance(document, dict) or document.get("sealed") is not True:
        return None
    try:
        return Evidence("receipt", checks.check_batch_object_receipt(document, view))
    except SealedFormatError:
        pass
    if "final" in document:
        try:
            checks.check_summary(summary_from_read(document), view)
        except SealedFormatError:
            pass
        else:
            return Evidence("summary")
    results = document.get("results")
    if isinstance(results, list):
        for position, item in enumerate(results):
            try:
                raw = rebuild(item, RETURNED_ANSWER)
                checks.check_partial_answer(raw, view, position=position)
            except SealedFormatError:
                continue
            return Evidence("answer")
    return None


def evidence_in(reply: HttpAnswer | NoAnswer, view: checks.BatchView) -> Evidence | None:
    """A receipt, a final summary or an answer in a read, verified with the
    key the client holds; no key and no statement is taken from the answer."""
    if not isinstance(reply, HttpAnswer) or reply.status != 200:
        return None
    try:
        document = read_api_answer(reply.body, limit=None, what="read answer")
    except SealedFormatError:
        return None
    return _signed_evidence(document, view)


def _create_evidence(ctx: Context, path: Path, view: checks.BatchView, *,
                     body_missing: bool = False) -> Flow[Evidence | None]:
    """A read inside a create belongs to the original owner of that call."""
    _same_key(ctx, path, first_sending=False, body_missing=body_missing)
    reply = yield from _read(view, api_key=ctx.api_key)
    return evidence_in(reply, view)


def _evidence(view: checks.BatchView) -> Flow[Evidence | None]:
    reply = yield from _read(view)
    return evidence_in(reply, view)


@dataclass(frozen=True)
class Summary:
    """A final summary that verified (check 1)."""

    status: str
    count: int
    completed: int
    failed: int
    created_at: int
    finalized_at: int
    ended_at: int
    usage: dict[str, object]


@dataclass(frozen=True)
class ReplacedReport:
    """What a refresh of a job made by sealing again found of the job it replaces."""

    batch_id: str
    job_file: str
    accepted: bool
    job_file_found: bool
    evidence: str | None


@dataclass(frozen=True)
class Status:
    """What a read of the job found. ``summary`` is the final summary, checked;
    when it is set, ``status`` is the summary's and ``ended`` is true. Without
    it (a running job), ``status`` and ``request_counts`` are the gateway's
    word as it gave them: not signed, and unchecked. ``receipt_verified`` says
    that this read carried a receipt that verified. ``state`` is the job
    file's (``sealed``, ``accepted`` or ``refused``)."""

    id: str
    state: str
    status: str | None
    ended: bool
    request_counts: object
    summary: Summary | None
    receipt_verified: bool
    replaced: ReplacedReport | None
    retry_after: float | None


def _gone(reply: HttpAnswer, job: JobFile) -> SealedBatchReadError:
    code = _code(reply)
    if reply.status == 410 and code == "batch_deleted":
        return SealedBatchReadError("the batch was deleted; its answers are gone",
                                    reason=code, outcome="deleted", status_code=410)
    if reply.status == 410 and code == "batch_expired":
        return SealedBatchReadError(_batch_expired(job.batch_id), reason=code, outcome="expired",
                                    status_code=410)
    if reply.status == 410 and code == "sealing_key_lost":
        return SealedBatchReadError(_KEY_LOST, reason=code, outcome="key_lost", status_code=410)
    if reply.status == 404:
        if job.state == "accepted" and job.receipt is None:
            return SealedBatchReadError(
                "the gateway says it has no such batch. The file records an accepted batch "
                "without a saved receipt", reason="not_found", outcome="not_found",
                status_code=404)
        if job.state == "accepted":
            return SealedBatchReadError(
                "the gateway says it has no such batch. The job file holds proof, signed by the "
                "epoch, that the batch was accepted: storage may have removed it since",
                reason="not_found",
                outcome="not_found", status_code=404, proof_of_acceptance=True)
        return SealedBatchReadError(
            "the gateway says it has no such batch. A 404 is not signed and proves nothing: "
            "whether the batch exists is still not known", reason="not_found",
            outcome="not_found", status_code=404)
    return SealedBatchReadError(f"the read was answered {_describe(reply)}",
                                reason=code or str(reply.status), outcome="stopped",
                                status_code=reply.status)


def _read_answering(ctx: Context, view: checks.BatchView, job: JobFile, deadline: float, *,
                    partial: bool = False) -> Flow[tuple[HttpAnswer, object]]:
    """One read of the batch, read again on ``503 batch_format_newer`` or
    ``503 sealing_key_unavailable`` (another instance answers better) while
    the next read would start by ``deadline``. The first one is made in any
    case. Anything but a 200 ends it with an error."""
    pause = _FIRST_PAUSE
    while True:
        reply = yield from _read(view, partial=partial)
        if isinstance(reply, HttpAnswer) and reply.status == 200:
            return reply, read_api_answer(reply.body, limit=None, what="read answer")
        if isinstance(reply, HttpAnswer) and reply.status not in (429, 502, 503, 504):
            raise _gone(reply, job)
        wait = _pause_for(_retry_after(reply), pause)
        pause = min(pause * 2, _LAST_PAUSE)
        if not (yield from _paused_within(ctx, deadline, wait)):
            raise SealedBatchReadError(
                f"the read gave no usable answer, and no further one fits in the time allowed: "
                f"{_describe(reply)}",
                reason="unavailable", outcome="unavailable",
                status_code=reply.status if isinstance(reply, HttpAnswer) else None)


@dataclass
class ReplacementHistory:
    """Retains the original predecessor and its first verified evidence
    across ``refresh`` and ``wait`` calls."""

    original: Replaces | None = None
    verified: ReplacedReport | None = None


def refresh(
    ctx: Context,
    path: Path,
    *,
    batch_id: str,
    seconds: float,
    history: ReplacementHistory | None = None,
) -> Flow[Status]:
    """Reads the job with its two headers: status and counts of a running job
    (and its receipt, checked, when the job file holds none yet); the summary
    of a job that has ended, checked."""
    deadline = ctx.elapsed() + seconds
    job, view = _opened(path, batch_id)
    return (yield from _refreshed(ctx, path, job, view, deadline, history))


def _opened(path: Path, batch_id: str) -> tuple[JobFile, checks.BatchView]:
    """The job file, and what a read of its batch needs of it."""
    job = read_job_file(path, expected_id=batch_id)
    return job, view_of(job)


def _refreshed(ctx: Context, path: Path, job: JobFile, view: checks.BatchView, deadline: float,
               history: ReplacementHistory | None) -> Flow[Status]:
    """``refresh`` once the job file is open: the first read starts at once."""
    if history is None:
        history = ReplacementHistory()
    if history.original is None:
        history.original = job.replaces
    replaces = history.original
    try:
        reply, document = yield from _read_answering(ctx, view, job, deadline)
    except SealedBatchReadError as exc:
        if replaces is None:
            raise
        # The new job has no answer of its own; what is known of the one it
        # replaces is reported all the same, and this job's state is unchanged.
        report = yield from _resolve_replaced(path, replaces, history)
        raise _with_replaced(exc, report, job.state) from None
    except SealedFormatError as exc:
        if replaces is None:
            raise
        report = yield from _resolve_replaced(path, replaces, history)
        raise _attach_replaced(exc, report, job.state) from None
    summary = None
    receipt_verified = False
    if isinstance(document, dict) and "final" in document:
        try:
            checked = checks.check_summary(summary_from_read(document), view)
        except SealedFormatError as exc:
            evidence = _signed_evidence(document, view)
            if evidence is not None:
                job = _accept(path, job, evidence.receipt)
            if replaces is not None:
                report = yield from _resolve_replaced(path, replaces, history)
                raise _attach_replaced(exc, report, job.state) from None
            raise
        summary = Summary(checked.status, checked.count, checked.completed, checked.failed,
                          checked.created_at, checked.finalized_at, checked.ended_at,
                          checked.usage)
        job = _accept(path, job, None)
    elif isinstance(document, dict) and "seal" in document:
        try:
            receipt = checks.check_batch_object_receipt(document, view)
            receipt_verified = True
            job = _accept(path, job, receipt if job.receipt is None else None)
        except SealedFormatError:
            receipt_verified = False
            evidence = _signed_evidence(document, view)
            if evidence is not None:
                job = _accept(path, job, evidence.receipt)
    elif isinstance(document, dict):
        evidence = _signed_evidence(document, view)
        if evidence is not None:
            job = _accept(path, job, evidence.receipt)
    replaced = None
    if replaces is not None:
        replaced = yield from _resolve_replaced(path, replaces, history)
    status = document.get("status") if isinstance(document, dict) else None
    if summary is not None:
        status = summary.status
    return Status(
        id=job.batch_id, state=job.state,
        status=status if isinstance(status, str) else None,
        ended=summary is not None,
        request_counts=(plain_numbers(document.get("request_counts"))
                        if isinstance(document, dict) else None),
        summary=summary, receipt_verified=receipt_verified, replaced=replaced,
        retry_after=_retry_after(reply))


def _replaced_note(report: ReplacedReport, state: str) -> str:
    if report.accepted:
        where = (f"its job file is {report.job_file}" if report.job_file_found else
                 f"its job file ({report.job_file}) cannot be found; it alone opens that batch's "
                 "answers")
        return (f"The batch this job replaces ({report.batch_id}) was accepted after all, "
                f"by something its epoch signed; {where}. This job's own state is still "
                f"{state}.")
    return (f"Nothing that its epoch signed was found for the batch this job "
            f"replaces ({report.batch_id}).")


def _with_replaced(exc: SealedBatchReadError, report: ReplacedReport, state: str
                   ) -> SealedBatchReadError:
    said = f"{exc} {_replaced_note(report, state)}"
    out = SealedBatchReadError(said, reason=exc.reason, outcome=exc.outcome,
                               status_code=exc.status_code,
                               proof_of_acceptance=exc.proof_of_acceptance)
    out.replaced = report
    return out


def _attach_replaced(exc: SealedFormatError, report: ReplacedReport, state: str
                     ) -> SealedFormatError:
    exc.replaced = report
    exc.args = (f"{exc} {_replaced_note(report, state)}",)
    return exc


def _resolve_replaced(
    path: Path, replaces: Replaces, history: ReplacementHistory
) -> Flow[ReplacedReport]:
    report = yield from _replaced_report(path, replaces)
    if history.verified is not None:
        report = ReplacedReport(
            batch_id=history.verified.batch_id,
            job_file=history.verified.job_file,
            accepted=history.verified.accepted,
            job_file_found=report.job_file_found,
            evidence=history.verified.evidence,
        )
    elif report.accepted:
        history.verified = report
    return report


def _replaced_report(path: Path, replaces: Replaces) -> Flow[ReplacedReport]:
    """The job this one replaces, read by its id with its header and ``enc`` and
    checked with its own result-signing key. Its file stays as it is."""
    view = replaced_view(replaces)
    found = yield from _evidence(view)
    named = Path(replaces.job_file)
    candidates = [named] if named.is_absolute() else [path.parent / named, named]
    exists = False
    for candidate in candidates:
        try:
            old = read_job_file(candidate, expected_id=replaces.batch_id)
        except (OSError, ValueError, SealedCryptoUnavailableError):
            continue
        if (
            old.epoch.id == replaces.epoch_id
            and old.epoch.result_signing_key == replaces.result_signing_key
        ):
            exists = True
            break
    return ReplacedReport(replaces.batch_id, replaces.job_file, found is not None, exists,
                          None if found is None else found.kind)


def wait(
    ctx: Context,
    path: Path,
    *,
    batch_id: str,
    seconds: float,
    history: ReplacementHistory | None = None,
) -> Flow[Status]:
    """``refresh`` until the job has ended, with the pauses the server
    suggests (``_pause_for``). The first read is always made; none starts
    after the time allowed is over, by one deadline for the whole call."""
    deadline = ctx.elapsed() + seconds
    pause = _WAIT_FIRST_PAUSE
    if history is None:
        history = ReplacementHistory()
    job, view = _opened(path, batch_id)
    while True:
        status = yield from _refreshed(ctx, path, job, view, deadline, history)
        if status.ended:
            return status
        delay = _pause_for(status.retry_after, pause)
        pause = min(pause * 1.5, _WAIT_LAST_PAUSE)
        in_time = yield from _paused_within(ctx, deadline, delay)
        if in_time:
            # The file is opened again for each read, and that takes time too.
            job, view = _opened(path, batch_id)
            in_time = ctx.elapsed() <= deadline
        if not in_time:
            timeout_exc = SealedBatchReadError(
                f"the job had not ended, and no further read fits in the time allowed (its "
                f"status was {named_status(status.status)}, as the gateway said it; not signed)",
                reason="timeout", outcome="timeout")
            if status.replaced is not None:
                timeout_exc = _with_replaced(timeout_exc, status.replaced, status.state)
            raise timeout_exc


@dataclass(frozen=True)
class PartialCandidate:
    position: int
    answer: checks.CheckedAnswer


@dataclass(frozen=True)
class PartialRejection:
    position: int
    reason: str


@dataclass(frozen=True)
class CheckedSet:
    view: checks.BatchView
    summary: Summary | None
    answers: tuple[checks.CheckedAnswer, ...]
    partial: bool
    candidates: tuple[PartialCandidate, ...] = ()
    rejected: tuple[PartialRejection, ...] = ()


def finished_answers(ctx: Context, path: Path, *, batch_id: str, seconds: float
                     ) -> Flow[CheckedSet]:
    """The finished job's summary and every answer, with checks 1 to 3 made
    over the whole set. Nothing is opened here."""
    deadline = ctx.elapsed() + seconds
    job, view = _opened(path, batch_id)
    _, document = yield from _read_answering(ctx, view, job, deadline)
    if not isinstance(document, dict) or "final" not in document:
        named = named_status(document.get("status") if isinstance(document, dict) else None)
        raise SealedBatchReadError(
            f"the job has not ended (its status is {named}, as the gateway says it; not "
            f"signed); its answers are served once it has",
            reason="not_finished", outcome="not_finished")
    try:
        parts: FinishedRead = finished_read_parts(document)
        checked_summary, answers = checks.check_answers(parts.summary, parts.answers, view)
    except SealedFormatError:
        evidence = _signed_evidence(document, view)
        if evidence is not None:
            _accept(path, job, evidence.receipt)
        raise
    _accept(path, job, None)
    summary = Summary(checked_summary.status, checked_summary.count, checked_summary.completed,
                      checked_summary.failed, checked_summary.created_at,
                      checked_summary.finalized_at, checked_summary.ended_at,
                      checked_summary.usage)
    return CheckedSet(view, summary, tuple(answers), False)


def partial_answers(ctx: Context, path: Path, *, batch_id: str, seconds: float) -> Flow[CheckedSet]:
    """For a job given up before it ended: the answers that exist, each
    verified on its own. Not the whole job."""
    deadline = ctx.elapsed() + seconds
    job, view = _opened(path, batch_id)
    _, document = yield from _read_answering(ctx, view, job, deadline, partial=True)
    if not isinstance(document, dict):
        raise SealedFormatError("read_answer", "not a read of a batch")
    if document.get("sealed") is not True:
        raise SealedFormatError("not_sealed", "the read does not say that the batch is sealed")
    if "final" in document:
        raise SealedBatchReadError("the job ended with its summary; results() gives its "
                                   "whole set of answers", reason="not_partial",
                                   outcome="stopped")
    if document.get("id") != view.batch_id:
        raise SealedFormatError("read_batch_id", "not an answer about this batch")
    results = document.get("results")
    if document.get("partial") is not True or not isinstance(results, list):
        raise SealedFormatError("read_answer", "partial results")
    candidates: list[PartialCandidate] = []
    rejected: list[PartialRejection] = []
    for position, result in enumerate(results):
        try:
            raw = rebuild(result, RETURNED_ANSWER)
        except SealedFormatError:
            rejected.append(PartialRejection(position, "answer_spelling"))
            continue
        try:
            checked = checks.check_partial_answer(raw, view, position=position)
        except SealedFormatError as exc:
            rejected.append(PartialRejection(position, exc.reason))
            continue
        candidates.append(PartialCandidate(position, checked))
    if candidates:
        _accept(path, job, None)
    ordered = sorted(candidates, key=lambda item: item.answer.index)
    chosen: dict[int, checks.CheckedAnswer] = {}
    for item in ordered:
        if item.answer.index not in chosen:
            chosen[item.answer.index] = item.answer
    return CheckedSet(
        view,
        None,
        tuple(chosen.values()),
        True,
        candidates=tuple(ordered),
        rejected=tuple(rejected),
    )


def delete(ctx: Context, path: Path, *, batch_id: str, seconds: float) -> Flow[None]:
    """Deletes a finished job's answers on the gateway's side. The job file stays."""
    deadline = ctx.elapsed() + seconds
    _, view = _opened(path, batch_id)
    pause = _FIRST_PAUSE
    while True:
        reply = _answer((yield HttpRequest("DELETE", f"{BATCHES_PATH}/{view.batch_id}",
                                           read_headers(view))))
        if isinstance(reply, HttpAnswer):
            code = _code(reply)
            if reply.status == 200:
                return None
            if reply.status == 404:
                raise SealedBatchReadError(
                    "nothing was deleted: the gateway does not delete batches at this time, or "
                    "says it has no such batch", reason="not_found", outcome="not_deleted",
                    status_code=404)
            if reply.status == 409 and code == "batch_format_old":
                raise SealedBatchReadError(
                    "this batch is older than deleting and is removed by age",
                    reason=code, outcome="format_old", status_code=409)
            if reply.status == 409 and code == "batch_not_finished":
                raise SealedBatchReadError(
                    "the job has not ended, or is being finished; only a finished job's answers "
                    "are deleted", reason=code, outcome="not_finished", status_code=409)
            if reply.status not in (429, 502, 503, 504):
                raise SealedBatchReadError(f"the delete was answered {_describe(reply)}",
                                           reason=code or str(reply.status), outcome="stopped",
                                           status_code=reply.status)
        wait = _pause_for(_retry_after(reply), pause)
        pause = min(pause * 2, _LAST_PAUSE)
        if not (yield from _paused_within(ctx, deadline, wait)):
            raise SealedBatchReadError(
                f"the delete gave no usable answer, and no further one fits in the time allowed: "
                f"{_describe(reply)}",
                reason="unavailable", outcome="unavailable")


def unsealed_body(*, endpoint: str, model: str, requests: Iterable[Mapping[str, object]],
                  pool: Mapping[str, object] | None) -> dict[str, object]:
    """Today's create: ``endpoint``, ``model``, ``pool`` if any, ``requests``,
    in that order. No ``seal`` block, ever. Sent as JSON, so that the SDK's
    check of a private-inference body applies to it as to any request."""
    document: dict[str, object] = {"endpoint": endpoint, "model": model}
    if pool is not None:
        document["pool"] = dict(pool)
    document["requests"] = [dict(item) for item in requests]
    return document


def answer_plaintext(plaintext: bytes) -> tuple[str | None, object, object]:
    """``custom_id``, ``response`` and ``error`` of an opened answer (today's
    result object); missing members are None."""
    try:
        document: object = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, None, None
    if not isinstance(document, dict):
        return None, None, None
    custom_id = document.get("custom_id")
    return (custom_id if isinstance(custom_id, str) else None, document.get("response"),
            document.get("error"))


def suites_of(job: JobFile) -> tuple[str, str]:
    """The suite of the create and the suite of the result key."""
    parsed = view_of(job).parsed
    return suite_info(parsed.suite).name, suite_info(parsed.result_suite).name
