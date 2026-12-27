"""How long each call waits, and that a dead connection is noticed meanwhile."""

from __future__ import annotations

import http.server
import json
import socket
import threading
from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any

import anyio
import httpx
import pytest

from trustedrouter import (
    DEFAULT_ANSWER_TIMEOUT_SECONDS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    AsyncTrustedRouter,
    TrustedRouter,
    _verified_transport,
    _waiting,
    session,
)
from trustedrouter._verified_transport import _AsyncSocket, _Socket
from trustedrouter.attestation import AttestationPolicy

HI: list[Any] = [{"role": "user", "content": "hi"}]
PIN = AttestationPolicy(gcp_audience="a", expected_image_digest="sha256:" + "a" * 64)
ORDINARY = {part: 120.0 for part in ("connect", "read", "write", "pool")}
ANSWER = {**ORDINARY, "read": 3600.0}
CALLS: dict[str, tuple[dict[str, Any], dict[str, float]]] = {
    "messages": ({"model": "m", "messages": HI}, ANSWER),
    "responses": ({"model": "m", "input": "hi"}, ANSWER),
    # A stream, collected by the SDK: only its silences are limited.
    "chat_completions": ({"model": "m", "messages": HI}, ORDINARY),
    "embeddings": ({"model": "m", "input": "hi"}, ORDINARY),
    "responses_input_tokens": ({"model": "m", "input": "hi"}, ORDINARY),
    "models": ({}, ORDINARY),
    "fusion": ({"messages": HI}, {part: 600.0 for part in ORDINARY}),
    "request": (
        {"method": "POST", "path": "/messages", "json": {}, "idempotency_key": "i"},
        ORDINARY,
    ),
    "chat_completions_stream": ({"model": "m", "messages": HI}, ORDINARY),
    "chat_completions_chunk_stream": ({"model": "m", "messages": HI}, ORDINARY),
    "chat_completions_raw_stream": ({"model": "m", "messages": HI}, ORDINARY),
    "responses_stream": ({"model": "m", "input": "hi"}, ORDINARY),
    "responses_raw_stream": ({"model": "m", "input": "hi"}, ORDINARY),
}


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, float]]]:
    """The timeouts that reach the network, of SDK-owned clients and others."""
    timeouts: list[dict[str, float]] = []
    monkeypatch.setattr("trustedrouter.client._retry_sleep", lambda *_args, **_kwargs: 0.0)

    def answer(_transport: object, request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions["timeout"])
        return httpx.Response(503, json={"error": {"message": "enough"}})

    async def aanswer(transport: object, request: httpx.Request) -> httpx.Response:
        return answer(transport, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", aanswer)
    yield timeouts


async def _call(is_async: bool, name: str, client: dict[str, Any], call: dict[str, Any]) -> None:
    options: dict[str, Any] = {
        "api_key": "k",
        "base_url": "https://gateway.test/v1",
        "max_retries": 0,
        **client,
    }
    with pytest.raises(Exception, match="enough"):
        if is_async:
            async with AsyncTrustedRouter(**options) as asdk:
                result = getattr(asdk, name)(**CALLS[name][0], **call)
                if isinstance(result, AsyncIterator):
                    async for _ in result:
                        pass
                else:
                    await result
        else:
            with TrustedRouter(**options) as sdk:
                result = getattr(sdk, name)(**CALLS[name][0], **call)
                if isinstance(result, Iterator):
                    for _ in result:
                        pass


@pytest.mark.parametrize(
    ("name", "is_async"),
    [
        (name, sdk is AsyncTrustedRouter)
        for name in CALLS
        for sdk in (TrustedRouter, AsyncTrustedRouter)
        if hasattr(sdk, name)
    ],
)
async def test_only_whole_answers_are_awaited_for_an_hour(
    seen: list[dict[str, float]], name: str, is_async: bool
) -> None:
    await _call(is_async, name, {}, {})
    assert seen == [CALLS[name][1]]
    seen.clear()
    await _call(is_async, name, {"max_retries": 2}, {})
    assert seen == [CALLS[name][1]] * 3
    assert DEFAULT_ANSWER_TIMEOUT_SECONDS == 3600.0
    assert DEFAULT_REQUEST_TIMEOUT_SECONDS == 120.0


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("name", ["messages", "responses"])
async def test_a_timeout_that_was_given_counts(
    seen: list[dict[str, float]], name: str, is_async: bool
) -> None:
    make = httpx.AsyncClient if is_async else httpx.Client
    parts = {"connect": 2.0, "read": 120.0, "write": 3.0, "pool": 4.0}
    for client, call in (
        ({"timeout": httpx.Timeout(**parts)}, {}),
        ({}, {"timeout": httpx.Timeout(**parts)}),
        ({"client": make(timeout=httpx.Timeout(**parts))}, {}),
        ({"client": make(timeout=11.0)}, {"timeout": httpx.Timeout(**parts)}),
    ):
        await _call(is_async, name, client, call)
        assert seen.pop() == parts
    given: list[tuple[dict[str, Any], dict[str, Any], float | None]] = [
        ({"timeout": 7.0}, {}, 7.0),
        ({"timeout": 120.0}, {}, 120.0),  # the default's number, but asked for
        ({"timeout": None}, {}, None),
        ({}, {"timeout": 9.0}, 9.0),
        ({}, {"timeout": 120.0}, 120.0),
        ({}, {"timeout": None}, 3600.0),  # in a call, None is "not given"
        ({}, {"timeout": httpx.Timeout(None)}, None),
        ({"timeout": 7.0}, {"timeout": 9.0}, 9.0),
        ({"client": make()}, {}, 5.0),  # httpx's own default
        ({"client": make(timeout=11.0)}, {}, 11.0),
        ({"client": make(timeout=11.0)}, {"timeout": 9.0}, 9.0),
    ]
    for client, call, expected in given:
        await _call(is_async, name, client, call)
        assert seen.pop()["read"] == expected


@pytest.mark.parametrize("is_async", [False, True])
async def test_input_tokens_and_fusion_look_at_their_own_timeout(
    seen: list[dict[str, float]], is_async: bool
) -> None:
    given: list[tuple[str, Any, float | None]] = [
        ("responses_input_tokens", {}, 7.0),
        ("responses_input_tokens", {"timeout": 2.0}, 2.0),
        ("responses_input_tokens", {"timeout": httpx.Timeout(None)}, None),
        ("fusion", {}, 600.0),
        ("fusion", {"timeout": 2.0}, 2.0),
        ("fusion", {"timeout": None}, 7.0),
    ]
    for name, call, expected in given:
        await _call(is_async, name, {"timeout": 7.0}, call)
        assert seen.pop()["read"] == expected, (name, call)


class _Slow:
    """A verified connection, and its clock, that is silent for a while and then answers."""

    def __init__(self, silence: float) -> None:
        self.now, self.silence = 0.0, silence
        body = json.dumps({"error": {"message": "enough"}}).encode()
        self.answer = b"HTTP/1.1 418 No\r\ncontent-length: %d\r\n\r\n%s" % (len(body), body)

    def monotonic(self) -> float:
        return self.now

    def read(self, _max_bytes: int, timeout: float | None = None) -> bytes:
        if timeout is not None and self.now + timeout < self.silence:
            # Far from the answer, a short wait passes for a long one: fewer of them.
            self.now += max(timeout, min(50.0, self.silence - self.now - 50.0))
            raise TimeoutError("silent")
        self.now = max(self.now, self.silence)
        answer, self.answer = self.answer, b""
        return answer

    def write(self, _buffer: bytes, timeout: float | None = None) -> None: ...

    def close(self) -> None: ...


@pytest.mark.parametrize("theirs", [False, True])
@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(
    ("name", "client", "call", "limit"),
    [
        ("messages", {}, {}, 3600.0),
        ("responses", {}, {}, 3600.0),
        ("responses", {"timeout": 7.0}, {}, 7.0),
        ("messages", {}, {"timeout": 120.0}, 120.0),
        ("messages", {"timeout": None}, {}, None),
        ("responses", {}, {"timeout": httpx.Timeout(7.0, read=None)}, None),
        ("request", {}, {}, 120.0),
        ("responses_stream", {}, {}, 120.0),
    ],
)
async def test_the_same_limits_hold_on_a_verified_connection(
    monkeypatch: pytest.MonkeyPatch,
    theirs: bool,
    is_async: bool,
    name: str,
    client: dict[str, Any],
    call: dict[str, Any],
    limit: float | None,
) -> None:
    async def ask(silence: float) -> float:
        slow = _Slow(silence)
        monkeypatch.setattr(_verified_transport, "_open", lambda *_args: slow)
        monkeypatch.setattr(_verified_transport, "time", slow)
        options = {"gateway_policy": PIN, **client}
        if theirs:
            # The caller's own client is not used for inference here, so its limit is none.
            options["client"] = (httpx.AsyncClient if is_async else httpx.Client)(timeout=11.0)
        await _call(is_async, name, options, call)
        return slow.now

    if limit is None:
        assert await ask(4000.0) == 4000.0
        return
    assert await ask(limit - 0.5) == limit - 0.5
    with pytest.raises(AssertionError, match=r"silent|imed? ?out"):
        await ask(limit + 0.5)


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps({"data": []}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None: ...


@pytest.fixture
def address() -> Iterator[str]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Hello)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    thread.join()
    server.server_close()


def _checked(stream: Any) -> None:
    sock = stream.get_extra_info("socket")
    assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0
    # Asked for the first time after a minute, then every 15 s, and given up after four times.
    idle = "TCP_KEEPIDLE" if hasattr(socket, "TCP_KEEPIDLE") else "TCP_KEEPALIVE"
    for name, value in ((idle, 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
        if hasattr(socket, name):  # not every system and Python has them all
            assert sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, name)) == value, name


async def test_the_system_watches_the_connections_of_the_sdk(address: str) -> None:
    assert len(_waiting.SOCKET_OPTIONS) >= 2
    with TrustedRouter(api_key="k", base_url=address) as sdk:
        with sdk._client.stream("GET", address) as response:
            _checked(response.extensions["network_stream"])
    async with AsyncTrustedRouter(api_key="k", base_url=address) as asdk:
        async with asdk._client.stream("GET", address) as response:
            _checked(response.extensions["network_stream"])


def test_a_proxy_from_the_environment_is_used_and_watched(
    address: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("all", "no"):
        monkeypatch.delenv(f"{name}_proxy", raising=False)
        monkeypatch.delenv(f"{name}_proxy".upper(), raising=False)
    monkeypatch.setenv("http_proxy", address)
    with TrustedRouter(api_key="k", base_url=address) as sdk:
        # The name does not exist: only the proxy can answer.
        with sdk._client.stream("GET", "http://gateway.invalid/") as response:
            assert response.status_code == 200
            _checked(response.extensions["network_stream"])


def test_a_system_that_refuses_a_setting_still_connects() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        _waiting.watch(ours)  # not TCP on most systems, so most settings fail
        ours.sendall(b"x")
        assert theirs.recv(1) == b"x"


@pytest.mark.parametrize("event", ["connection", "socks"])
async def test_a_connection_to_any_kind_of_proxy_is_watched(event: str) -> None:
    options: list[tuple[int, int, int]] = []
    made = SimpleNamespace(setsockopt=lambda *option: options.append(option))
    info = {"return_value": SimpleNamespace(get_extra_info=lambda _name: made)}
    _waiting._on_event(f"{event}.connect_tcp.started", {})
    _waiting._on_event(f"{event}.connect_tcp.complete", info)
    assert options == _waiting.SOCKET_OPTIONS
    options.clear()
    await _waiting._on_event_async(f"{event}.connect_tcp.complete", info)
    assert options == _waiting.SOCKET_OPTIONS


@pytest.mark.parametrize("limit", [7.0, 3600.0, 100_000.0])
def test_a_verified_read_waits_for_all_of_its_limit(
    monkeypatch: pytest.MonkeyPatch, limit: float
) -> None:
    ssl, _ = session._load_pyopenssl()
    clock = SimpleNamespace(now=50.0)
    clock.monotonic = lambda: clock.now
    waits: list[float] = []

    def recv(_max_bytes: int) -> bytes:
        raise ssl.WantReadError

    def select(readers: list[Any], *others: Any) -> tuple[list[Any], list[Any], list[Any]]:
        waits.append(others[2])
        # The first time something comes that is not yet a whole record.
        clock.now += 2.0 if len(waits) == 1 else others[2]
        return (readers if len(waits) == 1 else []), [], []

    monkeypatch.setattr(session, "time", clock)
    monkeypatch.setattr(session, "select", SimpleNamespace(select=select))
    given: Any = SimpleNamespace(_raw_socket=object(), connection=SimpleNamespace(recv=recv))
    with pytest.raises(TimeoutError, match="TLS read timeout"):
        _Socket(given).read(1, limit)
    assert waits == [limit, limit - 2.0]
    assert clock.now == 50.0 + limit


def test_a_verified_read_without_a_limit_waits_on(monkeypatch: pytest.MonkeyPatch) -> None:
    ssl, _ = session._load_pyopenssl()
    waits: list[float | None] = []
    silences = iter([True, True, False])

    def recv(_max_bytes: int) -> bytes:
        if next(silences):
            raise ssl.WantReadError
        return b"answer"

    def select(readers: list[Any], *_others: Any) -> tuple[list[Any], list[Any], list[Any]]:
        waits.append(_others[2] if len(_others) > 2 else None)
        return readers, [], []

    system = SimpleNamespace(select=select)
    monkeypatch.setattr(session, "select", system)
    given: Any = SimpleNamespace(_raw_socket=object(), connection=SimpleNamespace(recv=recv))
    assert _Socket(given).read(1, None) == b"answer"
    assert waits == [None, None]

    silences = iter([True])
    system.select = lambda *_args: ([], [], [])
    with pytest.raises(TimeoutError, match="TLS read timeout"):
        _Socket(given).read(1, 7.0)

    # A limit of the program's own, by a signal for example, ends the wait too.
    def alarm(*_args: Any) -> Any:
        raise TimeoutError("the program's own")

    silences = iter([True, False])
    system.select = alarm
    with pytest.raises(TimeoutError, match="the program's own"):
        _Socket(given).read(1, None)


async def test_a_stream_that_is_cancelled_gives_no_event_and_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = b'data: {"type":"response.output_text.delta","delta":"late"}\n\n'
    head = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 1000\r\n\r\n"
    closed: list[bool] = []
    with anyio.CancelScope() as scope:

        class Stream(_Slow):
            def read(self, _max_bytes: int, timeout: float | None = None) -> bytes:
                nonlocal head
                if head:
                    answer, head = head, b""
                    return answer
                # The program's own limit ends while the event is on its way.
                anyio.from_thread.run_sync(scope.cancel)
                return event

            def close(self) -> None:
                closed.append(True)

        monkeypatch.setattr(_verified_transport, "_open", lambda *_args: Stream(0.0))
        async with AsyncTrustedRouter(
            api_key="k", base_url="https://gateway.test/v1", gateway_policy=PIN, max_retries=0
        ) as sdk:
            async for one in sdk.responses_stream(input="hi"):
                raise AssertionError(one)
    assert scope.cancelled_caught
    assert closed


@pytest.mark.parametrize("limit", [0.0, float("nan")])
async def test_a_read_without_time_takes_what_is_here_already(limit: float) -> None:
    ssl, _ = session._load_pyopenssl()
    here = [b"event"]

    def recv(_max_bytes: int) -> bytes:
        if not here:
            raise ssl.WantReadError
        return here.pop()

    given: Any = SimpleNamespace(_raw_socket=object(), connection=SimpleNamespace(recv=recv))
    assert await _AsyncSocket(_Socket(given)).read(1, limit) == b"event"
    with pytest.raises(TimeoutError):
        await _AsyncSocket(_Socket(given)).read(1, limit)


@pytest.mark.parametrize("limit", [0.0, 0.5, 3600.0, None])
@pytest.mark.parametrize("ending", [TimeoutError, OSError, None])
async def test_a_cancellation_during_the_last_read_wins(
    monkeypatch: pytest.MonkeyPatch, limit: float | None, ending: type[Exception] | None
) -> None:
    clock = SimpleNamespace(now=0.0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(_verified_transport, "time", clock)
    with anyio.CancelScope() as scope:

        class Ends:
            def read(self, _max_bytes: int, timeout: float) -> bytes:
                anyio.from_thread.run_sync(scope.cancel)
                clock.now += timeout
                if ending:
                    raise ending("the read's own end")
                return b"answer"

        await _AsyncSocket(Ends()).read(1, limit)  # type: ignore[arg-type]
    assert scope.cancelled_caught


async def test_a_cancelled_call_does_not_wait_for_its_answer() -> None:
    waits: list[float] = []
    with anyio.CancelScope() as scope:

        class Silent:
            def read(self, _max_bytes: int, timeout: float) -> bytes:
                waits.append(timeout)
                if len(waits) > 1:
                    return b"the answer was awaited"
                anyio.from_thread.run_sync(scope.cancel)
                raise TimeoutError

        await _AsyncSocket(Silent()).read(1, 3600.0)  # type: ignore[arg-type]
    assert scope.cancelled_caught
    assert waits == [pytest.approx(1.0)]


@pytest.mark.parametrize(
    "steps",  # how long each wait for a thread takes, and then the read
    [[(2.0, 0.0)], [(0.0, 1.0), (2.0, 0.0)], [(0.0, 2.0)], [(0.0, 1.0), (0.0, 2.0)]],
)
async def test_an_answer_after_the_deadline_is_too_late(
    monkeypatch: pytest.MonkeyPatch, steps: list[tuple[float, float]]
) -> None:
    clock = SimpleNamespace(now=0.0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(_verified_transport, "time", clock)
    left, took = list(steps), 0.0

    class Late:
        def read(self, _max_bytes: int, _timeout: float) -> bytes:
            clock.now += took
            if left:
                raise TimeoutError
            return b"late"

    async def run_sync(read: Any) -> Any:
        nonlocal took
        wait, took = left.pop(0)
        clock.now += wait
        return read()

    monkeypatch.setattr(anyio.to_thread, "run_sync", run_sync)
    with pytest.raises(TimeoutError):
        await _AsyncSocket(Late()).read(1, 1.25)  # type: ignore[arg-type]
    assert left == []


async def test_a_read_does_not_wait_for_a_thread_beyond_its_limit() -> None:
    threads = anyio.to_thread.current_default_thread_limiter()
    others = [object() for _ in range(int(threads.available_tokens))]
    for other in others:
        threads.acquire_on_behalf_of_nowait(other)
    try:
        # The outer limit is for a read that has lost its own: without a thread it would never end.
        with anyio.move_on_after(30) as lost:
            with pytest.raises(TimeoutError):
                await _AsyncSocket(None).read(1, 0.001)  # type: ignore[arg-type]
        assert not lost.cancelled_caught
    finally:
        for other in others:
            threads.release_on_behalf_of(other)


def test_a_verified_connection_is_watched(monkeypatch: pytest.MonkeyPatch) -> None:
    ours, theirs = socket.create_server(("127.0.0.1", 0)), socket.socket()
    with ours, theirs:
        theirs.connect(ours.getsockname())
        verified = SimpleNamespace(_raw_socket=theirs)
        monkeypatch.setattr(_verified_transport, "verify_gateway_session", lambda **_: verified)
        _verified_transport._open(httpx.Request("POST", "https://gateway.test/v1"), PIN)
        _checked(SimpleNamespace(get_extra_info=lambda _name: theirs))
