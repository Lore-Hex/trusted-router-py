"""What a sealed batch client checks, as pure functions over bytes and keys.

Step 3's "What the client checks" (1 the summary, 2 one answer for every
index, 3 each answer's signature, 4 each answer opens), the receipt, the
signed refusal and a validation error's sealed detail. Each takes nothing
but what a sealed job file holds: the header, ``enc``, the epoch's id and
its result-signing key, and for opening the result key. No key or statement
is ever taken from what is being checked.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from trustedrouter import _sealed_crypto as crypto
from trustedrouter._sealed_errors import SealedCheckError, SealedFormatError
from trustedrouter._sealed_formats import (
    API_SEAL,
    FINAL_SUMMARY,
    MAX_CREATE_REPLY_BYTES,
    MAX_HANDED_ON_BYTES,
    RETURNED_ANSWER,
    SEALED_DETAIL,
    SIGNED_REFUSAL,
    DetailPlaintext,
    Header,
    answer_info,
    answer_message,
    b64decode,
    check_hex,
    compute_batch_id,
    create_error_info,
    create_error_message,
    header_hash,
    is_pool_batch,
    kept_runs_by_index,
    parse_detail_plaintext,
    parse_header,
    read_api_answer,
    read_one_spelling,
    receipt_message,
    refusal_message,
    seal_from_batch_object,
    suite_info,
    summary_message,
)

ResultKey = bytes | crypto.Decapsulator


@dataclass(frozen=True)
class BatchView:
    """One batch as the client holds it."""

    batch_id: str
    header: bytes
    enc: bytes
    epoch: str
    signing_key: bytes = field(repr=False)
    parsed: Header = field(repr=False)
    header_hash: bytes = field(repr=False)


def batch_view(*, header: bytes, enc: bytes, epoch: str, signing_key: bytes) -> BatchView:
    parsed = parse_header(header)
    check_hex(epoch, "epoch", 32)
    if len(signing_key) != 32:
        raise SealedFormatError("invalid_value", "the result-signing key is 32 bytes")
    return BatchView(compute_batch_id(header, enc), header, enc, epoch, signing_key, parsed,
                     header_hash(header))


# --- the receipt, the signed refusal, the validation error's detail -------------------------


def check_receipt(receipt: bytes, view: BatchView) -> None:
    """The epoch's signature over the batch id and the header hash."""
    if not crypto.ed25519_verify(view.signing_key, receipt,
                                 receipt_message(view.batch_id, view.header_hash)):
        raise SealedFormatError("receipt_signature", "the receipt does not verify")


def check_api_seal(seal: bytes, view: BatchView) -> bytes:
    """A ``seal`` object of the API's answers, in its one spelling: this
    header's hash, this epoch, and a receipt that verifies. Returns the receipt."""
    obj = read_one_spelling(seal, API_SEAL)
    if obj["header_hash"] != view.header_hash.hex():
        raise SealedFormatError("receipt_header_hash", "the seal object names another header")
    if obj["epoch"] != view.epoch:
        raise SealedFormatError("receipt_epoch", "the seal object names another epoch")
    receipt = b64decode(obj["receipt"], "receipt")
    check_receipt(receipt, view)
    return receipt


def check_batch_object_receipt(document: object, view: BatchView) -> bytes:
    """The receipt in a batch object (the reply to a create, a read of a
    running job, a stored receipt handed on)."""
    return check_api_seal(seal_from_batch_object(document, view.batch_id), view)


def check_create_reply(raw: bytes, view: BatchView) -> bytes:
    """A ``200`` or ``202`` reply to a create: the batch object with its
    ``seal`` object, or a stored receipt handed on (``{"id":..,"sealed":true,
    "seal":{..}}``, at most 4 KiB). Its size is checked before it is parsed;
    none is longer than a batch object without answers (64 KiB). Returns the
    receipt that verified."""
    document = read_api_answer(raw, limit=MAX_CREATE_REPLY_BYTES, what="create reply")
    if isinstance(document, dict) and "status" not in document and len(raw) > MAX_HANDED_ON_BYTES:
        raise SealedFormatError("too_large", "a handed-on answer exceeds 4096 bytes")
    return check_batch_object_receipt(document, view)


def check_refusal(refusal: bytes, view: BatchView) -> str:
    """A signed refusal for this batch, in its one spelling: its reason. It
    says nothing about whether the batch exists."""
    obj = read_one_spelling(refusal, SIGNED_REFUSAL)
    if obj["batch_id"] != view.batch_id:
        raise SealedFormatError("refusal_batch_id", "the refusal names another batch")
    if obj["epoch"] != view.epoch:
        raise SealedFormatError("refusal_epoch", "the refusal names another epoch")
    reason = obj["reason"]
    if not isinstance(reason, str):  # pragma: no cover - the schema checked it
        raise SealedFormatError("invalid_value", "reason")
    if not crypto.ed25519_verify(view.signing_key, b64decode(obj["sig"], "sig"),
                                 refusal_message(view.batch_id, view.header_hash, reason)):
        raise SealedFormatError("refusal_signature", "the refusal does not verify")
    return reason


def open_validation_detail(detail: bytes, view: BatchView, result_key: ResultKey
                           ) -> DetailPlaintext:
    """The detail is shown only when its ``enc`` has the result suite's
    length, its signature verifies, it opens and its plaintext holds."""
    obj = read_one_spelling(detail, SEALED_DETAIL)
    enc = b64decode(obj["enc"], "enc")
    ciphertext = b64decode(obj["ciphertext"], "ciphertext")
    result_suite = view.parsed.result_suite
    if len(enc) != suite_info(result_suite).enc_bytes:
        raise SealedFormatError("detail_enc_length", "the detail's enc is not the result suite's")
    if not crypto.ed25519_verify(view.signing_key, b64decode(obj["sig"], "sig"),
                                 create_error_message(view.batch_id, view.header_hash, enc,
                                                      ciphertext)):
        raise SealedFormatError("detail_signature", "the detail does not verify")
    try:
        info = create_error_info(view.batch_id, view.header_hash)
        plaintext = crypto.open_single(result_suite, result_key, enc, info, ciphertext)
    except SealedFormatError:
        raise SealedFormatError("detail_open", "the detail does not open") from None
    try:
        return parse_detail_plaintext(plaintext, count=view.parsed.count)
    except SealedFormatError as exc:
        raise SealedFormatError("detail_plaintext", exc.reason) from None


# --- a finished job: checks 1 to 4 -------------------------------------------------------------


@dataclass(frozen=True)
class CheckedSummary:
    status: str
    count: int
    completed: int
    failed: int
    created_at: int
    finalized_at: int
    ended_at: int
    usage: dict[str, object]
    runs: tuple[str, ...] = field(repr=False)


def _int(obj: dict[str, object], name: str) -> int:
    value = obj[name]
    if type(value) is not int:  # pragma: no cover - the schema checked it
        raise SealedFormatError("invalid_value", name)
    return value


def check_summary(summary: bytes, view: BatchView) -> CheckedSummary:
    """Check 1: the summary's form, its batch id, header hash, epoch and
    count, then its signature with the epoch's key; for a Pool job, ``kept``
    names every index exactly once."""
    try:
        obj = read_one_spelling(summary, FINAL_SUMMARY)
    except SealedFormatError as exc:
        raise SealedCheckError(1, "summary_spelling", exc.reason) from None
    if obj["batch_id"] != view.batch_id:
        raise SealedCheckError(1, "summary_batch_id")
    if obj["header_hash"] != view.header_hash.hex():
        raise SealedCheckError(1, "summary_header_hash")
    if obj["epoch"] != view.epoch:
        raise SealedCheckError(1, "summary_epoch")
    count = view.parsed.count
    if obj["count"] != count:
        raise SealedCheckError(1, "summary_count")
    if not crypto.ed25519_verify(view.signing_key, b64decode(obj["sig"], "sig"),
                                 summary_message(view.batch_id, summary)):
        raise SealedCheckError(1, "summary_signature")
    if view.parsed.pool is not None:
        kept = obj["kept"]
        if not isinstance(kept, list):  # pragma: no cover - the schema checked it
            raise SealedCheckError(1, "summary_kept")
        try:
            runs = tuple(kept_runs_by_index([e for e in kept if isinstance(e, dict)], count))
        except SealedFormatError as exc:
            raise SealedCheckError(1, "summary_kept", exc.detail) from None
    else:
        runs = ("",) * count
    usage = obj["usage"]
    status = obj["status"]
    if not isinstance(usage, dict) or not isinstance(status, str):  # pragma: no cover - checked
        raise SealedCheckError(1, "summary_spelling")
    return CheckedSummary(status, count, _int(obj, "completed"), _int(obj, "failed"),
                          _int(obj, "created_at"), _int(obj, "finalized_at"),
                          _int(obj, "ended_at"), dict(usage), runs)


@dataclass(frozen=True)
class CheckedAnswer:
    index: int
    run: str
    enc: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)


def _returned_answer(raw: bytes, position: int, check: int) -> tuple[int, str, bytes, bytes, bytes]:
    try:
        obj = read_one_spelling(raw, RETURNED_ANSWER)
    except SealedFormatError as exc:
        raise SealedCheckError(check, "answer_spelling", exc.reason, index=position) from None
    index, run = obj["index"], obj["run"]
    if type(index) is not int or not isinstance(run, str):  # pragma: no cover - checked
        raise SealedCheckError(check, "answer_spelling", index=position)
    return (index, run, b64decode(obj["enc"], "enc"), b64decode(obj["ciphertext"], "ciphertext"),
            b64decode(obj["sig"], "sig"))


def _enc_fits(view: BatchView, enc: bytes) -> bool:
    """An answer's ``enc`` has the result suite's length."""
    return len(enc) == suite_info(view.parsed.result_suite).enc_bytes


def _answer_verifies(view: BatchView, index: int, run: str, enc: bytes, ciphertext: bytes,
                     sig: bytes) -> bool:
    return crypto.ed25519_verify(view.signing_key, sig, answer_message(
        view.batch_id, view.header_hash, index, view.parsed.count, run, enc, ciphertext))


def check_answers(summary: bytes, answers: Sequence[bytes], view: BatchView
                  ) -> tuple[CheckedSummary, list[CheckedAnswer]]:
    """Checks 1 to 3 over the whole set, in index order. Nothing is opened.
    Check 3 takes each answer's run, then its ``enc``'s length, then its
    signature."""
    checked_summary = check_summary(summary, view)
    parsed = [_returned_answer(raw, position, 2) for position, raw in enumerate(answers)]
    if sorted(answer[0] for answer in parsed) != list(range(view.parsed.count)):
        raise SealedCheckError(2, "answer_set", "not exactly one answer for every index")
    out = []
    for index, run, enc, ciphertext, sig in parsed:
        if run != checked_summary.runs[index]:
            raise SealedCheckError(3, "answer_run", index=index)
        if not _enc_fits(view, enc):
            raise SealedCheckError(3, "answer_enc_length", index=index)
        if not _answer_verifies(view, index, run, enc, ciphertext, sig):
            raise SealedCheckError(3, "answer_signature", index=index)
        out.append(CheckedAnswer(index, run, enc, ciphertext))
    return checked_summary, sorted(out, key=lambda answer: answer.index)


def open_answer(answer: CheckedAnswer, view: BatchView, result_key: ResultKey) -> bytes:
    """Check 4: the answer opens under the result key's private half."""
    try:
        return crypto.open_single(
            view.parsed.result_suite, result_key, answer.enc,
            answer_info(view.batch_id, view.header_hash, answer.index, view.parsed.count,
                        answer.run),
            answer.ciphertext)
    except SealedFormatError:
        raise SealedCheckError(4, "answer_open", index=answer.index) from None


def check_finished(summary: bytes, answers: Sequence[bytes], view: BatchView,
                   result_key: ResultKey) -> list[tuple[CheckedAnswer, bytes]]:
    """Checks 1 to 4. Nothing is opened before the whole set has passed 1 to 3."""
    _, checked = check_answers(summary, answers, view)
    return [(answer, open_answer(answer, view, result_key)) for answer in checked]


def check_partial_answer(raw: bytes, view: BatchView, *, position: int = 0) -> CheckedAnswer:
    """One answer of a job given up before it ended, checked on its own:
    there is no summary, so for a Pool job its own run is the one its
    signature must bind."""
    index, run, enc, ciphertext, sig = _returned_answer(raw, position, 2)
    if index >= view.parsed.count:
        raise SealedCheckError(2, "answer_index", index=index)
    if (run == "") == is_pool_batch(view.batch_id):
        raise SealedCheckError(3, "answer_run", index=index)
    if not _enc_fits(view, enc):
        raise SealedCheckError(3, "answer_enc_length", index=index)
    if not _answer_verifies(view, index, run, enc, ciphertext, sig):
        raise SealedCheckError(3, "answer_signature", index=index)
    return CheckedAnswer(index, run, enc, ciphertext)


def check_partial_answers(answers: Sequence[bytes], view: BatchView) -> list[CheckedAnswer]:
    """The answers of a job given up before it ended, each checked on its
    own: there is no summary, so for a Pool job each answer's own run is
    the one its signature must bind, and of several for an index the first
    that verifies is taken. An answer is left out when its index is not
    below the count, when its run is not of the job's kind (a Pool job's
    answers name a run, a managed job's do not), when its ``enc`` does not
    have the result suite's length, and when it does not verify."""
    chosen: dict[int, CheckedAnswer] = {}
    for position, raw in enumerate(answers):
        try:
            answer = check_partial_answer(raw, view, position=position)
        except SealedFormatError:
            continue
        if answer.index not in chosen:
            chosen[answer.index] = answer
    return [chosen[index] for index in sorted(chosen)]
