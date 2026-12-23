"""Managed encrypted batches (preview).

This preview covers managed chat completions. Save finished results before
the 28-day read window from the final summary's ``ended_at`` closes.

A **sealed** batch is encrypted on this machine, request by request, to a key
that exists only inside attested gateway enclaves; each answer comes back
sealed to a result key that this client made and never sends, and signed by
the key's epoch. The SDK checks the receipt, the final summary and every
answer before it shows anything. An **unsealed** batch (``create_unsealed``)
is encrypted at rest using the cloud key service. A batch says which it is
in its ``sealed`` field. The ``provider_native`` field marks an unsealed batch
uploaded to a model provider as a file for the provider's batch price.
A sealed batch is never uploaded this way.

    job = client.batches.create(
        endpoint="/v1/chat/completions",
        model="...",
        requests=[{"custom_id": "a", "body": {...}}],
        job_file="orders-2026-12.sealed.json",
    )
    job.wait(timeout=86_400)
    for result in job.results():
        result.custom_id, result.response, result.error

**The job file is the job.** ``create`` writes it, and the sealed body beside
it, before it sends anything. It holds the result key's private seed in the
clear: whoever has the file can read the answers, and without it nobody can.
Keep it where your secrets live; the SDK never prints the seed and never puts
it into an error or a log line. On Linux and macOS both files are readable by
their owner only (mode 0600); Windows does not keep that mode, so there they
take the access rules of their folder: keep them in a folder only you can
read.

Where the installed ``cryptography`` has ML-KEM-768, the SDK seals with the
X-Wing suite; otherwise with X25519, which loses the protection against a
later quantum computer for that batch, and nothing else.

With ``trustedrouter[sealed]`` this build checks signed custody evidence
offline. Live retrieval and root refresh are pending, so ``create``
refuses to seal new requests. If a gateway reports the seal block as an
unknown field, ``create`` reports that the gateway does not accept sealed jobs.
"""

from __future__ import annotations

import contextlib
import os
import time
import warnings
from collections.abc import AsyncIterator, Generator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

import httpx

from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_engine as engine
from trustedrouter import _sealed_trust as trust
from trustedrouter import _transport
from trustedrouter._errors import InternalError, _json_or_raise
from trustedrouter._requests import _acredential_free_request, _credential_free_request
from trustedrouter._retry import RetryController
from trustedrouter._sealed_engine import (
    ExternalKey,
    ReplacedReport,
    Status,
    Summary,
)
from trustedrouter._sealed_errors import (
    SealedBatchError,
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
from trustedrouter._sealed_formats import check_batch_id
from trustedrouter._sealed_jobfile import check_job_id, read_job_file
from trustedrouter._verified_transport import require_verified

if TYPE_CHECKING:
    from trustedrouter._client_async import AsyncTrustedRouter
    from trustedrouter._client_sync import TrustedRouter

__all__ = [
    "AsyncBatches",
    "AsyncSealedBatchJob",
    "Batches",
    "ExternalResultKey",
    "ReplacedBatch",
    "SealedBatchError",
    "SealedBatchJob",
    "SealedBatchReadError",
    "SealedBatchResult",
    "SealedBatchStatus",
    "SealedBatchSummary",
    "SealedBatchesNotTakenError",
    "SealedCheckError",
    "SealedCreateError",
    "SealedCreateRefusedError",
    "SealedCreateUncertainError",
    "SealedCryptoUnavailableError",
    "SealedFormatError",
    "SealedJobFileError",
    "SealedRequestRejectedError",
    "SealingKeyError",
]

SealedBatchStatus = Status
SealedBatchSummary = Summary
ReplacedBatch = ReplacedReport
ExternalResultKey = ExternalKey

T = TypeVar("T")
_DEFAULT_READ_SECONDS = engine.DEFAULT_READ_SECONDS


def _clock() -> float:
    return time.time()


@dataclass(frozen=True)
class SealedBatchResult:
    """One answer, verified and opened. ``response`` and ``error`` are those of
    today's result object; ``plaintext`` is the answer as it opened."""

    index: int
    custom_id: str | None
    response: object = field(repr=False)
    error: object
    run: str = ""
    plaintext: bytes = field(default=b"", repr=False)
    partial: bool = False


def _result(answer: checks.CheckedAnswer, view: checks.BatchView, key: checks.ResultKey,
            *, partial: bool) -> SealedBatchResult:
    plaintext = checks.open_answer(answer, view, key)
    custom_id, response, error = engine.answer_plaintext(plaintext)
    return SealedBatchResult(answer.index, custom_id, response, error, answer.run, plaintext,
                             partial)


def _warn_partial_rejections(rejected: Sequence[engine.PartialRejection]) -> None:
    if not rejected:
        return
    ordered = sorted(rejected, key=lambda item: item.position)
    details = ", ".join(f"{item.position}:{item.reason}" for item in ordered)
    noun = "answer" if len(ordered) == 1 else "answers"
    warnings.warn(
        f"partial_results rejected {len(ordered)} {noun} (position:reason): {details}",
        UserWarning,
        stacklevel=4,
    )


def _open_partial_results(
    checked: engine.CheckedSet, key: checks.ResultKey
) -> Generator[SealedBatchResult, None, None]:
    rejected = list(checked.rejected)
    opened_indices: set[int] = set()
    try:
        for candidate in checked.candidates:
            if candidate.answer.index in opened_indices:
                continue
            try:
                result = _result(candidate.answer, checked.view, key, partial=True)
            except SealedCheckError as exc:
                rejected.append(engine.PartialRejection(candidate.position, exc.reason))
                continue
            opened_indices.add(candidate.answer.index)
            yield result
    finally:
        _warn_partial_rejections(rejected)


def _path(value: str | os.PathLike[str]) -> Path:
    return Path(os.fspath(value))


def _host_root(client: TrustedRouter | AsyncTrustedRouter) -> str:
    """The batch routes and ``/sealing-key`` live at the API host's root."""
    return client.base_url.rsplit("/v1", 1)[0]


def _request_kwargs(client: TrustedRouter | AsyncTrustedRouter, step: engine.HttpRequest
                    ) -> dict[str, Any]:
    headers = httpx.Headers(client._default_headers)
    for name, value in step.headers:
        headers[name] = value
    if client.workspace_id:
        headers["x-trustedrouter-workspace"] = client.workspace_id
    if client.api_key:
        headers["authorization"] = f"Bearer {client.api_key}"
    kwargs: dict[str, Any] = {"headers": headers}
    if step.content is not None:
        # Sealed creates send the stored bytes, so the ordinary JSON check
        # cannot see the model. Use the header bound to these bytes on every
        # attempt, including a resend from a job file.
        if not step.sealed_model:
            raise ValueError("sealed create missing its model")
        require_verified(client._verified or client._client, _host_root(client) + step.path,
                         {"json": {"model": step.sealed_model}})
        kwargs["content"] = step.content
    if step.params:
        kwargs["params"] = dict(step.params)
    return kwargs


def _answer(response: httpx.Response) -> engine.HttpAnswer:
    return engine.HttpAnswer(response.status_code, httpx.Headers(response.headers),
                             response.content)


def _check_create_arguments(endpoint: str | None, model: str | None,
                            requests: Iterable[Mapping[str, Any]] | None) -> bool:
    """True for a new batch, False for sending a stored body again."""
    given = [value is not None for value in (endpoint, model, requests)]
    if all(given):
        return True
    if not any(given):
        return False
    raise ValueError("a new sealed batch needs endpoint, model and requests; to send a stored "
                     "body again, pass job_file alone")


def _check_resend_arguments(pool: object, keep_custom_ids: object, replaces: object) -> None:
    """Sending a stored body again takes the job file (and ``timeout``,
    ``result_key``); what only a new batch takes is refused, not ignored."""
    given = [name for name, value in (("pool", pool), ("keep_custom_ids", keep_custom_ids),
                                      ("replaces", replaces)) if value is not None]
    if given:
        raise ValueError(f"{', '.join(given)} only go with a new batch; to send a stored body "
                         "again, pass job_file alone")


class _SyncDriver:
    def __init__(self, client: TrustedRouter) -> None:
        self._client = client

    def send(self, step: engine.HttpRequest) -> engine.HttpAnswer | engine.NoAnswer:
        root = _host_root(self._client)
        try:
            if step.path == trust.SEALING_KEY_PATH:
                # Anonymous, like /attestation: no credential rides this request.
                return _answer(_credential_free_request(self._client._client, step.method,
                                                        root + step.path))
            controller = RetryController(lambda: [root], max_retries=0, regional_failover=False)
            response = _transport.request_with_retry(
                self._client._verified or self._client._client, controller, step.method,
                step.path, _request_kwargs(self._client, step))
        except (InternalError, httpx.TransportError) as exc:
            return engine.NoAnswer(type(exc).__name__)
        return _answer(response)

    def run(self, flow: engine.Flow[T]) -> T:
        try:
            step = next(flow)
            while True:
                if isinstance(step, engine.Pause):
                    _transport.pause(step.seconds)
                    step = flow.send(None)
                else:
                    step = flow.send(self.send(step))
        except StopIteration as stop:
            value: T = stop.value
            return value


class _AsyncDriver:
    def __init__(self, client: AsyncTrustedRouter) -> None:
        self._client = client

    async def send(self, step: engine.HttpRequest) -> engine.HttpAnswer | engine.NoAnswer:
        root = _host_root(self._client)
        try:
            if step.path == trust.SEALING_KEY_PATH:
                return _answer(await _acredential_free_request(self._client._client, step.method,
                                                               root + step.path))
            controller = RetryController(lambda: [root], max_retries=0, regional_failover=False)
            response = await _transport.arequest_with_retry(
                self._client._verified or self._client._client, controller, step.method,
                step.path, _request_kwargs(self._client, step))
        except (InternalError, httpx.TransportError) as exc:
            return engine.NoAnswer(type(exc).__name__)
        return _answer(response)

    async def run(self, flow: engine.Flow[T]) -> T:
        try:
            step = next(flow)
            while True:
                if isinstance(step, engine.Pause):
                    await _transport.apause(step.seconds)
                    step = flow.send(None)
                else:
                    step = flow.send(await self.send(step))
        except StopIteration as stop:
            value: T = stop.value
            return value


def _context(client: TrustedRouter | AsyncTrustedRouter) -> engine.Context:
    return engine.Context(api_key=client.api_key, checker=trust.production_checker(),
                          clock=_clock)


class SealedBatchJob:
    """A sealed batch, by its job file."""

    def __init__(self, client: TrustedRouter, job_file: Path,
                 result_key: ExternalResultKey | None = None) -> None:
        self._client = client
        self._driver = _SyncDriver(client)
        self.job_file = job_file
        self._result_key = result_key
        job = read_job_file(job_file)
        self.id = self._opened_id = job.batch_id
        self.suite, self.result_suite = engine.suites_of(job)
        self._replacement_history = engine.ReplacementHistory(original=job.replaces)

    def __repr__(self) -> str:
        return f"SealedBatchJob(id={self.id!r}, job_file={str(self.job_file)!r})"

    @property
    def state(self) -> str:
        """``sealed``, ``accepted`` or ``refused``, as the job file says now."""
        return read_job_file(self.job_file, expected_id=self._opened_id).state

    def refresh(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> SealedBatchStatus:
        """Reads the job: its status and counts while it runs (and its receipt,
        checked, when the job file holds none yet); its summary, checked, once
        it has ended."""
        return self._driver.run(engine.refresh(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout,
            history=self._replacement_history))

    def wait(self, *, timeout: float) -> SealedBatchStatus:
        """``refresh`` until the job has ended, with the pauses the server
        suggests, for at most ``timeout`` seconds."""
        return self._driver.run(engine.wait(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout,
            history=self._replacement_history))

    def results(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> Iterator[SealedBatchResult]:
        """Every answer of the finished job, in request order, each verified
        and opened. Nothing is yielded before the summary and the whole set of
        answers have passed their checks; an answer that then fails to open
        ends the iteration with ``SealedCheckError`` (check 4). One opened
        answer is held at a time."""
        checked = self._driver.run(engine.finished_answers(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))
        job = read_job_file(self.job_file, expected_id=self._opened_id)
        key = engine.result_key_of(job, self._result_key)
        for answer in checked.answers:
            yield _result(answer, checked.view, key, partial=False)

    def partial_results(self, *, timeout: float = _DEFAULT_READ_SECONDS
                        ) -> Iterator[SealedBatchResult]:
        """Compatibility method. The preview serves only complete results."""
        checked = self._driver.run(engine.partial_answers(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))
        job = read_job_file(self.job_file, expected_id=self._opened_id)
        key = engine.result_key_of(job, self._result_key)
        yield from _open_partial_results(checked, key)

    def delete(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> None:
        """Compatibility method. Owner deletion is unavailable in the preview."""
        self._driver.run(engine.delete(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))


class AsyncSealedBatchJob:
    """Async form of :class:`SealedBatchJob`."""

    def __init__(self, client: AsyncTrustedRouter, job_file: Path,
                 result_key: ExternalResultKey | None = None) -> None:
        self._client = client
        self._driver = _AsyncDriver(client)
        self.job_file = job_file
        self._result_key = result_key
        job = read_job_file(job_file)
        self.id = self._opened_id = job.batch_id
        self.suite, self.result_suite = engine.suites_of(job)
        self._replacement_history = engine.ReplacementHistory(original=job.replaces)

    def __repr__(self) -> str:
        return f"AsyncSealedBatchJob(id={self.id!r}, job_file={str(self.job_file)!r})"

    @property
    def state(self) -> str:
        return read_job_file(self.job_file, expected_id=self._opened_id).state

    async def refresh(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> SealedBatchStatus:
        return await self._driver.run(engine.refresh(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout,
            history=self._replacement_history))

    async def wait(self, *, timeout: float) -> SealedBatchStatus:
        return await self._driver.run(engine.wait(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout,
            history=self._replacement_history))

    async def results(self, *, timeout: float = _DEFAULT_READ_SECONDS
                      ) -> AsyncIterator[SealedBatchResult]:
        checked = await self._driver.run(engine.finished_answers(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))
        job = read_job_file(self.job_file, expected_id=self._opened_id)
        key = engine.result_key_of(job, self._result_key)
        for answer in checked.answers:
            yield _result(answer, checked.view, key, partial=False)

    async def partial_results(self, *, timeout: float = _DEFAULT_READ_SECONDS
                              ) -> AsyncIterator[SealedBatchResult]:
        """Compatibility method. The preview serves only complete results."""
        checked = await self._driver.run(engine.partial_answers(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))
        job = read_job_file(self.job_file, expected_id=self._opened_id)
        key = engine.result_key_of(job, self._result_key)
        with contextlib.closing(_open_partial_results(checked, key)) as results:
            for result in results:
                yield result

    async def delete(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> None:
        """Compatibility method. Owner deletion is unavailable in the preview."""
        await self._driver.run(engine.delete(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))


class Batches:
    """Batch API with a preview of encrypted managed chat completions."""

    def __init__(self, client: TrustedRouter) -> None:
        self._client = client
        self._driver = _SyncDriver(client)

    def create(
        self,
        *,
        job_file: str | os.PathLike[str],
        endpoint: str | None = None,
        model: str | None = None,
        requests: Iterable[Mapping[str, Any]] | None = None,
        pool: Mapping[str, str] | None = None,
        keep_custom_ids: bool | None = None,
        timeout: float = engine.DEFAULT_CREATE_SECONDS,
        result_key: ExternalResultKey | None = None,
        replaces: str | os.PathLike[str] | None = None,
    ) -> SealedBatchJob:
        """Preview of encrypted managed batches. Leave ``pool`` unset.

        This build refuses to seal new requests until it can verify live
        custody evidence. The intended workflow follows.

        Gets and checks the sealing key, makes the result key, seals, writes
        the job file and the sealed body (``job_file``, and its ``.body``
        beside it), sends the create, checks the receipt, marks the job file
        accepted and removes the stored body. A create whose outcome is not
        known is sent again, the same bytes, for up to ``timeout`` seconds.
        Private models require an image-pinned gateway policy even when
        sealed. Without one the SDK keeps both files and sends no create.

        ``job_file`` alone sends a stored body again: the job file of a create
        whose outcome was not known (``pool``, ``keep_custom_ids`` and
        ``replaces`` go with a new batch only, and are refused there).
        ``replaces`` names the job file of a batch whose requests these are,
        sealed again on the caller's word: a second batch may then run and be
        charged beside the first. The job file keeps the ``custom_id`` list
        unless ``keep_custom_ids=False``.
        """
        path = _path(job_file)
        if _check_create_arguments(endpoint, model, requests):
            if endpoint is None or model is None or requests is None:  # pragma: no cover
                raise ValueError("endpoint, model and requests")
            flow = engine.create(
                _context(self._client), endpoint=endpoint, model=model, requests=requests,
                job_file=path, pool=pool, keep_custom_ids=keep_custom_ids is not False,
                seconds=timeout, external=result_key,
                replaces=None if replaces is None else _path(replaces))
        else:
            _check_resend_arguments(pool, keep_custom_ids, replaces)
            flow = engine.resend(_context(self._client), job_file=path, seconds=timeout,
                                 external=result_key)
        created = self._driver.run(flow)
        opened = SealedBatchJob(self._client, path, result_key)
        check_job_id(path, opened.id, created.batch_id)
        return opened

    def open(self, job_file: str | os.PathLike[str], *,
             result_key: ExternalResultKey | None = None) -> SealedBatchJob:
        """Loads a job file, checked to hold together. No network."""
        return SealedBatchJob(self._client, _path(job_file), result_key)

    def _json(self, method: str, path: str, body: Mapping[str, object] | None = None
              ) -> dict[str, Any]:
        step = engine.HttpRequest(method, path)
        root = _host_root(self._client)
        controller = RetryController(lambda: [root], max_retries=self._client.max_retries,
                                     regional_failover=False)
        kwargs = _request_kwargs(self._client, step)
        if body is not None:
            kwargs["json"] = body
        return _json_or_raise(_transport.request_with_retry(
            self._client._verified or self._client._client, controller, method, path, kwargs))

    def create_unsealed(self, *, endpoint: str, model: str,
                        requests: Iterable[Mapping[str, Any]],
                        pool: Mapping[str, str] | None = None) -> dict[str, Any]:
        """An unsealed batch, as today's API has it: no job file, no ``seal``
        block. Returns the batch object."""
        return self._json("POST", engine.BATCHES_PATH, engine.unsealed_body(
            endpoint=endpoint, model=model, requests=requests, pool=pool))

    def retrieve_unsealed(self, batch_id: str) -> dict[str, Any]:
        """An unsealed batch by its id, with its results once it has ended."""
        return self._json("GET", f"{engine.BATCHES_PATH}/{check_batch_id(batch_id)}")

    def delete_unsealed(self, batch_id: str) -> dict[str, Any]:
        """Compatibility method. The gateway has no batch deletion route."""
        return self._json("DELETE", f"{engine.BATCHES_PATH}/{check_batch_id(batch_id)}")


class AsyncBatches:
    """Async form of :class:`Batches`."""

    def __init__(self, client: AsyncTrustedRouter) -> None:
        self._client = client
        self._driver = _AsyncDriver(client)

    async def create(
        self,
        *,
        job_file: str | os.PathLike[str],
        endpoint: str | None = None,
        model: str | None = None,
        requests: Iterable[Mapping[str, Any]] | None = None,
        pool: Mapping[str, str] | None = None,
        keep_custom_ids: bool | None = None,
        timeout: float = engine.DEFAULT_CREATE_SECONDS,
        result_key: ExternalResultKey | None = None,
        replaces: str | os.PathLike[str] | None = None,
    ) -> AsyncSealedBatchJob:
        """Async form of :meth:`Batches.create`."""
        path = _path(job_file)
        if _check_create_arguments(endpoint, model, requests):
            if endpoint is None or model is None or requests is None:  # pragma: no cover
                raise ValueError("endpoint, model and requests")
            flow = engine.create(
                _context(self._client), endpoint=endpoint, model=model, requests=requests,
                job_file=path, pool=pool, keep_custom_ids=keep_custom_ids is not False,
                seconds=timeout, external=result_key,
                replaces=None if replaces is None else _path(replaces))
        else:
            _check_resend_arguments(pool, keep_custom_ids, replaces)
            flow = engine.resend(_context(self._client), job_file=path, seconds=timeout,
                                 external=result_key)
        created = await self._driver.run(flow)
        opened = AsyncSealedBatchJob(self._client, path, result_key)
        check_job_id(path, opened.id, created.batch_id)
        return opened

    def open(self, job_file: str | os.PathLike[str], *,
             result_key: ExternalResultKey | None = None) -> AsyncSealedBatchJob:
        """Loads a job file, checked to hold together. No network."""
        return AsyncSealedBatchJob(self._client, _path(job_file), result_key)

    async def _json(self, method: str, path: str, body: Mapping[str, object] | None = None
              ) -> dict[str, Any]:
        step = engine.HttpRequest(method, path)
        root = _host_root(self._client)
        controller = RetryController(lambda: [root], max_retries=self._client.max_retries,
                                     regional_failover=False)
        kwargs = _request_kwargs(self._client, step)
        if body is not None:
            kwargs["json"] = body
        return _json_or_raise(await _transport.arequest_with_retry(
            self._client._verified or self._client._client, controller, method, path, kwargs))

    async def create_unsealed(self, *, endpoint: str, model: str,
                              requests: Iterable[Mapping[str, Any]],
                              pool: Mapping[str, str] | None = None) -> dict[str, Any]:
        return await self._json("POST", engine.BATCHES_PATH, engine.unsealed_body(
            endpoint=endpoint, model=model, requests=requests, pool=pool))

    async def retrieve_unsealed(self, batch_id: str) -> dict[str, Any]:
        return await self._json("GET", f"{engine.BATCHES_PATH}/{check_batch_id(batch_id)}")

    async def delete_unsealed(self, batch_id: str) -> dict[str, Any]:
        """Compatibility method. The gateway has no batch deletion route."""
        return await self._json("DELETE", f"{engine.BATCHES_PATH}/{check_batch_id(batch_id)}")
