"""How long each call waits, and that a dead connection is noticed meanwhile."""

from __future__ import annotations

import http.server
import json
import socket
import threading
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from trustedrouter import (
    DEFAULT_ANSWER_TIMEOUT_SECONDS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    AsyncTrustedRouter,
    TrustedRouter,
    _waiting,
)
from trustedrouter._verified_transport import _AsyncSocket
from trustedrouter.attestation import AttestationPolicy

HI: list[Any] = [{"role": "user", "content": "hi"}]
ORDINARY = {part: DEFAULT_REQUEST_TIMEOUT_SECONDS for part in ("connect", "read", "write", "pool")}
ANSWER = {**ORDINARY, "read": 3600.0}
CALLS: dict[str, tuple[dict[str, Any], dict[str, float]]] = {
    "messages": ({"model": "m", "messages": HI}, ANSWER),
    "responses": ({"model": "m", "input": "hi"}, ANSWER),
    # A stream, collected by the SDK: only its silences are limited.
    "chat_completions": ({"model": "m", "messages": HI}, ORDINARY),
    "embeddings": ({"model": "m", "input": "hi"}, ORDINARY),
    "responses_input_tokens": ({"model": "m", "input": "hi"}, ORDINARY),
    "models": ({}, ORDINARY),
}


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, float]]]:
    """The timeouts that reach the network, of SDK-owned clients and others."""
    timeouts: list[dict[str, float]] = []

    def answer(_transport: object, request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions["timeout"])
        return httpx.Response(418, json={"error": {"message": "enough"}})

    async def aanswer(transport: object, request: httpx.Request) -> httpx.Response:
        return answer(transport, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", aanswer)
    yield timeouts


async def _call(is_async: bool, name: str, client: dict[str, Any], call: dict[str, Any]) -> None:
    base: dict[str, Any] = {"api_key": "k", "base_url": "https://gateway.test/v1"}
    with pytest.raises(Exception, match="enough"):
        if is_async:
            async with AsyncTrustedRouter(**base, **client) as asdk:
                await getattr(asdk, name)(**CALLS[name][0], **call)
        else:
            with TrustedRouter(**base, **client) as sdk:
                getattr(sdk, name)(**CALLS[name][0], **call)


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("name", CALLS)
async def test_only_whole_answers_are_awaited_for_an_hour(
    seen: list[dict[str, float]], name: str, is_async: bool
) -> None:
    await _call(is_async, name, {}, {})
    assert seen == [CALLS[name][1]]
    assert DEFAULT_ANSWER_TIMEOUT_SECONDS == 3600.0


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("name", ["messages", "responses"])
async def test_a_timeout_that_was_given_counts(
    seen: list[dict[str, float]], name: str, is_async: bool
) -> None:
    make = httpx.AsyncClient if is_async else httpx.Client
    given: list[tuple[dict[str, Any], dict[str, Any], float | None]] = [
        ({"timeout": 7.0}, {}, 7.0),
        ({"timeout": 120.0}, {}, 120.0),  # the default's number, but asked for
        ({"timeout": None}, {}, None),
        ({}, {"timeout": 9.0}, 9.0),
        ({"timeout": 7.0}, {"timeout": 9.0}, 9.0),
        ({"client": make(timeout=11.0)}, {}, 11.0),
        ({"client": make(timeout=11.0)}, {"timeout": 9.0}, 9.0),
    ]
    for client, call, expected in given:
        await _call(is_async, name, client, call)
        assert seen.pop()["read"] == expected


async def test_verified_calls_do_not_go_over_the_callers_client() -> None:
    pin = AttestationPolicy(gcp_audience="a", expected_image_digest="sha256:" + "a" * 64)
    with httpx.Client() as theirs, TrustedRouter(client=theirs, gateway_policy=pin) as sdk:
        assert sdk._answer_timeout(None) is _waiting.ANSWER_TIMEOUT
        assert sdk._answer_timeout(9.0) == 9.0
    async with (
        httpx.AsyncClient() as atheirs,
        AsyncTrustedRouter(client=atheirs, gateway_policy=pin) as asdk,
    ):
        assert asdk._answer_timeout(None) is _waiting.ANSWER_TIMEOUT
        assert asdk._answer_timeout(9.0) == 9.0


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
    for level, option, value in _waiting.SOCKET_OPTIONS:
        got = sock.getsockopt(level, option)
        # Systems answer "on" with a number of their own.
        assert got == value or (option == socket.SO_KEEPALIVE and got), (level, option, got)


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


async def test_a_cancelled_call_does_not_wait_for_its_answer() -> None:
    waits: list[float] = []

    class Silent:
        def read(self, _max_bytes: int, timeout: float) -> bytes:
            waits.append(timeout)
            if len(waits) < 4:
                raise TimeoutError
            return b"answer"

    stream = _AsyncSocket(Silent())  # type: ignore[arg-type]
    assert await stream.read(1, 3600.0) == b"answer"
    assert waits == [1.0] * 4
    waits.clear()
    with pytest.raises(TimeoutError):
        await stream.read(1, 0.0)
    assert len(waits) == 1
