"""Errors of the sealed batch client (sealed batches, step 4).

Every error carries ``reason``, a short stable word for the rule or the
answer that stopped the call, and a message in plain words. Neither ever
holds key material, a request or an answer: a result key's seed, a shared
secret and an opened answer stay out of every error, as they stay out of
every log line. One error holds private text of another kind:
``SealedRequestRejectedError`` carries the rule and the message that the
gateway sealed to this client about a request that is not valid, and they can
quote from that request (its ``custom_id``, for one).

The errors of this module are a family of their own, under
``SealedBatchError``. They are not ``TrustedRouterError``. A sealed call can
also raise what is not about the batch: ``AttestationVerificationError`` for a
model that needs an image-pinned gateway policy when the client has none,
``ValueError`` for arguments that do not go together, and ``OSError`` for a
file that cannot be written.
"""

from __future__ import annotations

from pathlib import Path


class SealedBatchError(Exception):
    """Base of the errors about a sealed batch, its key and its files (see
    the module for what else a sealed call can raise)."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.replaced: object = None


class SealedFormatError(SealedBatchError, ValueError):
    """Bytes that are not in their form, or a value a format cannot hold.

    ``index`` is the position of the request or answer concerned, when
    there is one.
    """

    def __init__(self, reason: str, detail: str = "", *, index: int | None = None) -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason, reason=reason)
        self.detail = detail
        self.index = index


class SealedCheckError(SealedFormatError):
    """One of the client's checks of a finished job refused what came back.

    ``check`` is the number of the check in step 3's "What the client
    checks": 1 the summary, 2 one answer for every index, 3 each answer's
    signature, 4 each answer opens under the result key.
    """

    def __init__(
        self, check: int, reason: str, detail: str = "", *, index: int | None = None
    ) -> None:
        super().__init__(reason, detail, index=index)
        self.check = check


class SealedCryptoUnavailableError(SealedBatchError):
    """This Python cannot do what a suite needs (the cryptography package,
    or ML-KEM-768 for the X-Wing suite)."""


class SealingKeyError(SealedBatchError):
    """The sealing key could not be got or checked, so nothing was sealed.

    ``step`` is the step of step 4's "Getting and checking the sealing key"
    that could not be made or refused (1 to 6).
    """

    def __init__(self, message: str, *, reason: str, step: int) -> None:
        super().__init__(message, reason=reason)
        self.step = step


class SealedJobFileError(SealedBatchError, ValueError):
    """A sealed job file that is not in its form, or that does not hold
    together (a seed that does not give its public key, among others)."""

    def __init__(self, message: str, *, reason: str, path: Path | None = None) -> None:
        super().__init__(message, reason=reason)
        self.path = path


class SealedCreateError(SealedBatchError):
    """A sealed create that did not end accepted.

    ``outcome`` says what is known: ``uncertain`` (the batch may exist and
    may be running), ``refused`` (an instance that holds the key refused the
    body, under its signature; the batch may exist all the same),
    ``rejected`` (the gateway found a request not valid, under its
    signature), ``unchecked`` (the gateway said a request was not valid but
    its answer could not be checked), ``not_taken`` (the gateway does not
    take sealed batches from this account), ``gone`` (a 410 response, see
    ``reason``) or ``stopped`` (any other answer after which the SDK does not
    send again; the message says whether the same bytes can go later, once
    something is put right). ``job_file`` is where the job is kept; it stays.
    ``param`` is what the gateway's answer was about, when it named the
    ``model``, the ``pool`` or one of its terms (``pool.on_deadline``, say).
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        outcome: str,
        job_file: Path | None,
        status_code: int | None = None,
        param: str | None = None,
    ) -> None:
        super().__init__(message, reason=reason)
        self.outcome = outcome
        self.job_file = job_file
        self.status_code = status_code
        self.param = param


class SealedCreateUncertainError(SealedCreateError):
    """The outcome of the create is not known: the batch may exist."""


class SealedCreateRefusedError(SealedCreateError):
    """A signed refusal verified and a read by the batch id found nothing
    that the epoch signed. The batch may exist all the same."""

    def __init__(
        self, message: str, *, refusal_reason: str, job_file: Path | None, status_code: int
    ) -> None:
        super().__init__(
            message,
            reason="sealing_key_expired",
            outcome="refused",
            job_file=job_file,
            status_code=status_code,
        )
        self.refusal_reason = refusal_reason


class SealedRequestRejectedError(SealedCreateError):
    """The gateway found a request not valid, and said which under the
    epoch's signature, sealed to the result key.

    ``index`` is the request's position, ``rule`` a short word for the rule
    it broke and ``detail_message`` the gateway's text. They are for people
    to read; nothing should be decided by them.
    """

    def __init__(
        self,
        message: str,
        *,
        index: int,
        rule: str,
        detail_message: str,
        job_file: Path | None,
    ) -> None:
        super().__init__(
            message,
            reason="sealed_request_rejected",
            outcome="rejected",
            job_file=job_file,
            status_code=400,
        )
        self.index = index
        self.rule = rule
        self.detail_message = detail_message


class SealedBatchesNotTakenError(SealedCreateError):
    """The gateway does not take sealed batches from this account: it
    answered the create's ``seal`` block as it answers an unknown field."""


class SealedBatchReadError(SealedBatchError):
    """A sealed batch could not be read or the requested operation failed.

    HTTP 410 with ``batch_expired`` means that the time for reading is over:
    it ends 28 days after ``ended_at``, or 25 for a Pool order. (A job whose
    status is ``expired`` is another matter: it ended, and its results can be
    read until then.)
    For HTTP 410 with ``sealing_key_lost``, keep the local files private and
    contact support with the batch ID to request a refund. Deletion outcomes
    are retained for compatibility.

    ``outcome`` is one of ``deleted``, ``expired``, ``key_lost``,
    ``not_found``, ``not_finished``, ``not_deleted``, ``format_old``,
    ``unavailable``, ``timeout`` and ``stopped``. ``proof_of_acceptance`` is
    true on a read's 404 when the job file holds the epoch's signed receipt:
    the batch was accepted, and storage may have removed it since. ``replaced``
    is, for a job made by sealing again, what a read found of the job it
    replaces.
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        outcome: str,
        status_code: int | None = None,
        proof_of_acceptance: bool = False,
    ) -> None:
        super().__init__(message, reason=reason)
        self.outcome = outcome
        self.status_code = status_code
        self.proof_of_acceptance = proof_of_acceptance
        self.replaced: object = None
