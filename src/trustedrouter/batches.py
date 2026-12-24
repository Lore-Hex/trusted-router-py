"""Managed encrypted batches (preview).

This preview covers the gateway's four batch endpoints, and sealed Pool orders
(``pool``, see ``create``) on all of them but ``/v1/embeddings``. Save finished
results before the read window from the final summary's ``ended_at`` closes: it is
28 days, or 25 for a Pool order.

A **sealed** batch is encrypted on this machine, request by request, to the
gateway's sealing key. The checks establish that when the key's attestation
token was minted, an enclave running an image on the signed custody list held
the key's private half. Each answer comes back signed by the key's epoch and
sealed to a result key, which this client makes or the caller passes in
(``result_key``, kept elsewhere): its public half goes in the batch's header,
and its private half is never sent. What each call checks is in its own
docstring: ``create`` accepts the batch on what the epoch signed for it;
``refresh`` checks a receipt it has not had yet and, once the job has ended,
the signed summary, while the status and counts of a running job are the
gateway's word, unchecked; ``wait`` ends on a summary that verifies;
``results`` yields nothing before the summary and the whole set of answers
have passed their checks. An **unsealed** batch (``create_unsealed``) is
encrypted at rest using the cloud key service. A batch says which it is in
its ``sealed`` field. The ``provider_native`` field marks an unsealed batch
uploaded to a model provider as a file for the provider's batch price.
A sealed batch is never uploaded this way.

    job = client.batches.create(
        endpoint="/v1/chat/completions",
        model="...",
        requests=[{"custom_id": "a", "body": {...}}],
        job_file="orders-2026-12.sealed.json",
    )
    job.wait(timeout=26 * 3600)  # up to 25 hours for the job, and time to poll
    for result in job.results():
        result.custom_id, result.response, result.error

**The job file is the job.** ``create`` writes it, and the sealed body beside
it, before it sends the batch. For a result key this client made, it holds the
key's private seed in the clear: whoever has the file can read the answers,
and without it nobody can. Keep it where your secrets live; the SDK never
prints the seed and never puts it into an error or a log line. For a key
passed in as ``result_key``, it keeps that key's name and public half only. On
Linux and macOS both files are readable by their owner only (mode 0600);
Windows does not keep that mode, so there they take the access rules of their
folder: keep them in a folder only you can read.

Where the installed ``cryptography`` has ML-KEM-768, the SDK seals with the
X-Wing suite; otherwise with X25519, which loses the protection against a
later quantum computer for that batch, and nothing else.

Sealed batches are a preview. A new ``create`` gets the sealing key and
checks it before it seals: among the checks, it asks both trust hosts for the
custody list and its Sigstore bundle, needs one host's list to verify against
that host's own bundle under a refreshed Sigstore root (the packaged one until
a refresh succeeds), and needs that list to authorize the image the
attestation token attests. Everything that can wait is prepared before the
key is fetched; then, with nothing that can wait in between, it decides once
more at a fresh reading of the clock (on the newest of the lists the check
kept that is within its times then) and encapsulates to the epoch's key in
one hold of a lock, and reads the clock once more before that encapsulation
is used. Unless every check passes, it refuses to seal (``SealingKeyError``).
And a gateway that does not take sealed batches from an account answers its
create as an unknown field, which ``create`` reports plainly.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import os
import threading
import time
import warnings
from collections.abc import (
    AsyncIterator,
    Callable,
    Generator,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

import httpcore
import httpx

from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_engine as engine
from trustedrouter import _sealed_trust as trust
from trustedrouter import _transport
from trustedrouter._errors import _json_or_raise
from trustedrouter._requests import (
    _CREATE_OWNER,
    _create_binding,
    _credential_free,
    _own_query_only,
)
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
    """The time of day, which the dates of the sealing key's evidence are
    held against."""
    return time.time()


def _elapsed() -> float:
    """The clock that the ``timeout`` of a call is counted on: setting the
    machine's time of day does not move it."""
    return time.monotonic()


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
    # A create's step carries the key it is sent with: the one its owner was
    # hashed from, taken once when the call began.
    api_key = step.api_key if step.api_key is not None else client.api_key
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"
    kwargs: dict[str, Any] = {"headers": headers}
    url = _host_root(client) + step.path
    if step.api_key is not None:
        # A caller's default HTTP auth must not replace this call's owner.
        target = httpx.URL(url)
        if target.userinfo:
            raise httpx.InvalidURL("sealed creates require a URL without user information")
        kwargs["auth"] = httpx.Auth()
        kwargs["extensions"] = {
            _CREATE_OWNER: _create_binding(target, headers["authorization"])}
    if step.content is not None:
        if not step.sealed_model:
            raise ValueError("sealed create missing its model")
        kwargs["content"] = step.content
    if step.params:
        kwargs["params"] = dict(step.params)
    # Every attempt, a read and a delete too: a private host needs a verified
    # connection, and so does a private model. A sealed create sends the
    # stored bytes, where the ordinary JSON check cannot see the model: it
    # goes by the header bound to them, on a resend from a job file as well.
    require_verified(client._verified or client._client, url,
                     {"json": {"model": step.sealed_model}})
    return kwargs


def _request(client: TrustedRouter | AsyncTrustedRouter, step: engine.HttpRequest
             ) -> tuple[httpx.Request, dict[str, Any]]:
    """The request of one attempt, and how its client sends it. It is built
    here, and not inside ``Client.request``, so that its answer can be told
    from what any other request was answered (``_heard``, ``_answer_behind``)."""
    kwargs = _request_kwargs(client, step)
    _transport._apply_reserved_headers(kwargs, None)
    # A redirect is a new request, which the SDK does not make.
    how = {"follow_redirects": False,
           **({"auth": kwargs.pop("auth")} if "auth" in kwargs else {})}
    return (client._verified or client._client).build_request(
        step.method, _host_root(client) + step.path, **kwargs), how


def _asked(about: httpx.Response | httpx.HTTPStatusError) -> httpx.Request | None:
    """The request that a response or an error is about."""
    try:
        return about.request
    except RuntimeError:  # httpx's word for one that was given none
        return None


def _place(request: httpx.Request) -> tuple[str, httpx.URL]:
    """Where a request goes, but for its query, which the client's
    authentication may sign, and the fragment, which is not sent."""
    return request.method, request.url.copy_with(query=None, fragment=None)


def _heard(response: httpx.Response, place: tuple[str, httpx.URL]
           ) -> engine.HttpAnswer | engine.NoAnswer:
    """The gateway's answer in what the client returned for the request that
    went to ``place``, which was noted before it was sent. The client's
    authentication can put a request of its own in its place, which counts at
    the same method and URL (but for the query). It can also end with the
    answer to a request to somewhere else, such as one for a token that was
    refused: then the batch was not asked about."""
    asked = _asked(response)
    if asked is None or _place(asked) != place:
        return engine.NoAnswer("a response to another request")
    return _answer(response)


def _answer(response: httpx.Response) -> engine.HttpAnswer:
    return engine.HttpAnswer(response.status_code, httpx.Headers(response.headers),
                             response.content)


def _answer_behind(error: httpx.HTTPStatusError, request: httpx.Request,
                   place: tuple[str, httpx.URL]) -> engine.HttpAnswer | engine.NoAnswer:
    """The gateway's answer to ``request`` when a response hook of the
    caller's client raised for its status (``response.raise_for_status()``).
    httpx runs those hooks before it reads the body, and closes the response
    when one raises: the status and headers are there, and the body only when
    the transport had it whole already. Nothing else of the error goes on.

    The error counts when it and its response are about this very request
    object, and that still goes to ``place``, noted before it was sent. A
    status that any other request was answered (one that a hook or
    the client's authentication made, however like this one it is, or the
    fetch of Google's key set before a request on a verified connection) says
    nothing of this one, which then has no answer. Nor has it one when the
    error was raised for a success, whose body is all that counts."""
    response = error.response
    if (_asked(error) is not request or _asked(response) is not request
            or _place(request) != place or response.is_success):
        return engine.NoAnswer(type(error).__name__)
    try:
        return _answer(response)
    except httpx.ResponseNotRead:
        return engine.HttpAnswer(response.status_code, httpx.Headers(response.headers), b"",
                                 body_read=False)


def _key_answer_behind(error: httpx.HTTPStatusError, request: httpx.Request,
                       place: tuple[str, httpx.URL]) -> engine.HttpAnswer | engine.NoAnswer:
    """``_answer_behind`` for ``GET /sealing-key``: the status alone."""
    answer = _answer_behind(error, request, place)
    if isinstance(answer, engine.NoAnswer):
        return answer
    return engine.HttpAnswer(answer.status, httpx.Headers(), b"", body_read=False)


# What sending a request of a sealed call and reading its answer can raise: a
# transport failure (an ``OSError`` from a transport passed in among them), and
# a URL, header or body that cannot be read (a body whose content coding does
# not decode, say; httpx builds the next request of a redirect even when it
# follows none). Each is no answer, named by its type alone: nothing of the
# exception (its request, with the API key in its headers, or its response)
# goes on. An ``HTTPStatusError``, although it is an ``HTTPError``, is caught
# before them: it can be a response hook's word about an answer that did come
# (``_answer_behind``).
_UNREAD = (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError, UnicodeError, OSError, EOFError,
           httpcore.TimeoutException, httpcore.NetworkError, httpcore.ProtocolError)


def _unread_errors(client: TrustedRouter | AsyncTrustedRouter) -> tuple[type[Exception], ...]:
    # A verified stream reads directly from the TLS implementation.
    # Keep the optional package out of ordinary SDK imports.
    if client._verified is not None:
        from trustedrouter.session import _load_pyopenssl

        try:
            ssl, _ = _load_pyopenssl()
        except ImportError:
            return _UNREAD
        return (*_UNREAD, ssl.Error)
    return _UNREAD


# The GET's own Accept-Encoding: only the codings check 1 reads, whatever the
# client sends by default (httpx adds brotli or zstd where they are installed).
_KEY_HEADERS = {"accept-encoding": trust.ENVELOPE_ACCEPT_ENCODING}


def _key_request(client: httpx.Client | httpx.AsyncClient, url: str) -> httpx.Request:
    """The ``GET /sealing-key``: none of the client's credentials, headers of
    the SDK's own, and none of the client's default query parameters."""
    if httpx.URL(url).userinfo:
        raise httpx.InvalidURL("sealed creates require a URL without user information")
    request = _credential_free(client, "GET", url, headers=_KEY_HEADERS)
    _own_query_only(request, url)
    return request


def _sealing_key(client: httpx.Client, url: str) -> engine.HttpAnswer | engine.NoAnswer:
    """``GET /sealing-key``, anonymous like /attestation (no credential rides
    it), accepting only the content codings check 1 reads, and streamed: a
    status other than 200 keeps its status alone, nothing of its body, and a
    200's body is read as it arrives within check 1's limits
    (``trust.EnvelopeReader``), which refuses it at the first chunk past a
    limit and closes it. What cannot be read, a transport failure among it,
    is no answer, which check 1 refuses."""
    try:
        request = _key_request(client, url)
        place = _place(request)
        try:
            response = client.send(request, auth=None, follow_redirects=False, stream=True)
        except httpx.HTTPStatusError as exc:
            return _key_answer_behind(exc, request, place)
        try:
            if response.status_code != 200:
                return engine.HttpAnswer(response.status_code, httpx.Headers(response.headers),
                                         b"")
            if response.is_stream_consumed:  # read whole already, as a mock transport's is
                reader = trust.EnvelopeReader()
                reader.feed(response.content)
            else:
                reader = trust.EnvelopeReader(response.headers.get("content-encoding"))
                for chunk in response.iter_raw():
                    reader.feed(chunk)
            return engine.HttpAnswer(200, httpx.Headers(response.headers), reader.body())
        finally:
            response.close()
    except _UNREAD as exc:
        return engine.NoAnswer(type(exc).__name__)


async def _asealing_key(client: httpx.AsyncClient, url: str
                        ) -> engine.HttpAnswer | engine.NoAnswer:
    """``_sealing_key`` for the async client."""
    try:
        request = _key_request(client, url)
        place = _place(request)
        try:
            response = await client.send(request, auth=None, follow_redirects=False, stream=True)
        except httpx.HTTPStatusError as exc:
            return _key_answer_behind(exc, request, place)
        try:
            if response.status_code != 200:
                return engine.HttpAnswer(response.status_code, httpx.Headers(response.headers),
                                         b"")
            if response.is_stream_consumed:
                reader = trust.EnvelopeReader()
                reader.feed(response.content)
            else:
                reader = trust.EnvelopeReader(response.headers.get("content-encoding"))
                async for chunk in response.aiter_raw():
                    reader.feed(chunk)
            return engine.HttpAnswer(200, httpx.Headers(response.headers), reader.body())
        finally:
            await response.aclose()
    except _UNREAD as exc:
        return engine.NoAnswer(type(exc).__name__)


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


def _ran(run: Callable[[], engine.Reply]) -> tuple[engine.Reply, Exception | None]:
    """What ``run()`` returned, or what it raised, for the flow to raise at its step."""
    try:
        return run(), None
    except Exception as exc:  # noqa: BLE001 -- Raised in the flow, at the step that ran.
        return None, exc


def _next_step(flow: engine.Flow[T], reply: engine.Reply, failure: Exception | None
               ) -> engine.Step:
    """The flow's step after a blocking one: its reply sent in, or what it
    raised raised in the flow (outside any handler of the driver's)."""
    if failure is not None:
        return flow.throw(failure)
    return flow.send(reply)


def _stoppable(run: Callable[[], engine.Reply], stop: threading.Event
               ) -> tuple[engine.Reply, Exception | None]:
    with trust.stopping_on(stop):
        return _ran(run)


async def _off_loop(run: Callable[[], engine.Reply]) -> tuple[engine.Reply, Exception | None]:
    """``run()`` on a worker thread, so that the event loop goes on meanwhile.
    When the call is cancelled, the work is told to stop (``trust.stopping_on``:
    no later fetch or refresh starts, and a fetch under way ends at its next
    wait, within its deadline) and waited for before the cancellation goes
    on: nothing of it outlives the call, and what it ends with is dropped.

    What is awaited is the executor's own future for the thread, which
    completes only when the thread has returned, and which no cancellation
    reaches: not one of the call's, nor one of the loop's shutdown, which
    cancels tasks (a task wrapping the thread would be cancelled while the
    thread runs on)."""
    stop = threading.Event()
    worker = asyncio.get_running_loop().run_in_executor(
        None, functools.partial(contextvars.copy_context().run, _stoppable, run, stop))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        stop.set()
        while not worker.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({worker})
        if not worker.cancelled():
            worker.exception()  # taken, so that it is not reported as never retrieved
        raise


class _SyncDriver:
    def __init__(self, client: TrustedRouter) -> None:
        self._client = client

    def send(self, step: engine.HttpRequest) -> engine.HttpAnswer | engine.NoAnswer:
        client = self._client
        if step.path == trust.SEALING_KEY_PATH:
            return _sealing_key(client._client, _host_root(client) + step.path)
        try:
            request, how = _request(client, step)
            place = _place(request)
            try:
                response = (client._verified or client._client).send(request, **how)
            except httpx.HTTPStatusError as exc:
                return _answer_behind(exc, request, place)
        except _unread_errors(client) as exc:
            return engine.NoAnswer(type(exc).__name__)
        return _heard(response, place)

    def run(self, flow: engine.Flow[T]) -> T:
        try:
            step = next(flow)
            while True:
                if isinstance(step, engine.Pause):
                    _transport.pause(step.seconds)
                    step = flow.send(None)
                elif isinstance(step, engine.Blocking):
                    step = _next_step(flow, *_ran(step.run))
                else:
                    step = flow.send(self.send(step))
        except StopIteration as stop:
            value: T = stop.value
            return value
        finally:
            # A flow left at a step (an interrupt, say) ends here: what it
            # holds open, such as a body file not yet named, goes with it.
            flow.close()


class _AsyncDriver:
    def __init__(self, client: AsyncTrustedRouter) -> None:
        self._client = client

    async def send(self, step: engine.HttpRequest) -> engine.HttpAnswer | engine.NoAnswer:
        client = self._client
        if step.path == trust.SEALING_KEY_PATH:
            return await _asealing_key(client._client, _host_root(client) + step.path)
        try:
            request, how = _request(client, step)
            place = _place(request)
            try:
                response = await (client._verified or client._client).send(request, **how)
            except httpx.HTTPStatusError as exc:
                return _answer_behind(exc, request, place)
        except _unread_errors(client) as exc:
            return engine.NoAnswer(type(exc).__name__)
        return _heard(response, place)

    async def run(self, flow: engine.Flow[T]) -> T:
        try:
            step = next(flow)
            while True:
                if isinstance(step, engine.Pause):
                    await _transport.apause(step.seconds)
                    step = flow.send(None)
                elif isinstance(step, engine.Blocking):
                    # The readiness check, the key check and the final
                    # decision: off the event loop.
                    step = _next_step(flow, *(await _off_loop(step.run)))
                else:
                    step = flow.send(await self.send(step))
        except StopIteration as stop:
            value: T = stop.value
            return value
        finally:
            # A cancelled call ends its flow here: what it holds open, such
            # as a body file not yet named, goes with it.
            flow.close()


def _context(client: TrustedRouter | AsyncTrustedRouter) -> engine.Context:
    """The call's context: the client's API key taken once, as the call
    finds it, and a way to read it as it is later (``engine.Context``)."""
    return engine.Context(api_key=client.api_key, checker=trust.production_checker(),
                          clock=_clock, elapsed=_elapsed, api_key_now=lambda: client.api_key)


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
        """Reads the job. While it runs: its ``status`` and ``request_counts``
        as the gateway says them, unsigned and unchecked (``summary`` is
        None), and its receipt, checked, when the job file holds none yet.
        Once it has ended: its signed summary, checked, whose status is the
        one returned. The read of a finished job brings every answer with it.
        They are not opened here, and whether they are all there and verify is
        for ``results`` (one alone may be verified, as evidence that the batch
        was accepted). ``timeout`` bounds when a read may start, as for
        ``wait``."""
        return self._driver.run(engine.refresh(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout,
            history=self._replacement_history))

    def wait(self, *, timeout: float) -> SealedBatchStatus:
        """``refresh`` until the job has ended, and return that status: its
        ``summary`` is the final summary, which has verified. Whether the
        answers are all there, and verify, is for ``results``. A job that ended
        as ``expired`` or ``failed`` is returned like one that ``completed``:
        what became of each request is in its answer.

        A Pool order runs for at most its ``finish_within`` and 25 hours,
        counted from the create. The summary normally comes right after the
        order's end, and later if the gateway was interrupted. When this
        call's time is over first, call it again on the same job.

        ``timeout`` bounds when a read of the job may start: the first is
        always made, and none starts once that many seconds are over (when
        the next one would, the call ends at once). A read under way is not
        cut short; it has the HTTP client's own timeouts.
        Between reads it pauses as the server suggests, for at most 60 seconds
        at a time. For a job made with ``replaces=``, each read is followed by
        one of the job it replaces."""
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
        """Compatibility method. The preview serves complete results only, and
        answers this read as any other read of the job, so the first advance
        raises, and what it raises depends on the job:

        - it is running: :class:`SealedFormatError`, ``reason ==
          "read_answer"`` (an ordinary status, which holds no partial results);
        - it has ended: :class:`SealedBatchReadError`, ``reason ==
          "not_partial"``; ``results`` gives its answers;
        - its read window has closed, or its sealing key was lost:
          :class:`SealedBatchReadError` with ``outcome`` ``"expired"`` or
          ``"key_lost"``, as from any other read. Nothing else that this
          method raises says that the key was lost.

        The read is made when the iterator is first advanced, not when this is
        called. Where a gateway does serve partial results, each answer is
        verified on its own, in index order."""
        checked = self._driver.run(engine.partial_answers(
            _context(self._client), self.job_file, batch_id=self._opened_id, seconds=timeout))
        job = read_job_file(self.job_file, expected_id=self._opened_id)
        key = engine.result_key_of(job, self._result_key)
        yield from _open_partial_results(checked, key)

    def delete(self, *, timeout: float = _DEFAULT_READ_SECONDS) -> None:
        """Compatibility method. Owner deletion is unavailable in the preview:
        there is no delete route, so this raises :class:`SealedBatchReadError`.
        The job file stays."""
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
    """Batch API with a preview of sealed (encrypted) batches."""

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
        """Preview of encrypted managed batches, and with ``pool`` of Pool
        orders.

        ``pool`` makes the batch an order in the Pool, with a grade as its
        ``model`` (``professional``, say) and terms such as ``{"max_price":
        "85%", "finish_within": "4h", "on_deadline": "cancel"}``. For now a
        sealed order takes a ``finish_within`` from 60 seconds to three days,
        and not ``"instant"``; its ``on_deadline`` has to be given, as
        ``"cancel"`` (left out, it means ``"spot"``, which a sealed order
        cannot have); its ``min_privacy`` is ``"confidential"``, or left out.
        The terms are sent as they are given. A block without a valid form
        raises ``SealedFormatError`` before anything is sealed or sent. A term
        that the gateway does not take ends the call with
        ``SealedCreateError``, whose ``param`` names it. The create does not
        check the credit for the order. If the gateway records a refusal for
        too little credit, the job ends as ``failed``. If it first records
        that the time to place the order is over (one hour from the create, or
        ``finish_within`` if that is shorter), the job ends as ``expired``.
        Neither costs anything.

        Prepares what can wait (the body file, the seal ID, the result key
        and the serialized requests), gets and checks the sealing key, then
        decides on it once more at a fresh reading of the clock and
        encapsulates to the epoch's key in one hold of a lock, reading the
        clock once more after the encapsulation: the seal is authorized by
        that decision and that last look together (if a check fails,
        ``SealingKeyError``: nothing is sealed or sent, and no file is left).
        It then seals, writes the job file and the sealed body (``job_file``,
        and its ``.body`` beside it), sends the create, checks the receipt,
        marks the job file accepted and removes the stored body. A create
        whose outcome is not known is sent again, the same bytes. ``timeout``
        bounds when an attempt may start, counted from the first, which is
        always made: none starts once that many seconds are over (when the
        next one would, the call ends at once). An attempt under way is not
        cut short; it has the HTTP client's own timeouts. Every attempt, and
        a read that the create makes for proof that the batch was accepted,
        goes with the API key the call began with, the one the batch's owner
        is hashed from. The SDK looks at the client's key before each of them:
        when it has changed, nothing more is sent.
        Private models require an image-pinned gateway policy even when
        sealed. Without one the SDK keeps both files and sends no create.

        ``job_file`` alone sends a stored body again, the bytes sealed before,
        with no new fetch or check of the sealing key: the job file of a create
        whose outcome was not known (``pool``, ``keep_custom_ids`` and
        ``replaces`` go with a new batch only, and are refused there).
        ``replaces`` names the job file of a batch whose requests these are,
        sealed again on the caller's word: a second batch may then run and be
        charged beside the first. It names only a job not known to be
        accepted. After preparing the temporary body, the SDK reads that job
        again before publishing either new file or sending the body. Another
        process could still send the earlier job. The job file keeps the
        ``custom_id`` list unless ``keep_custom_ids=False``.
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
