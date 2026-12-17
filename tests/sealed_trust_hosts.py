"""Stand-ins for the trust hosts and the attestation key-set address (no network).

The production sealing-key checker fetches its evidence through a client
built on the transport it is given; these tests give it ``TrustHosts``'s, or
``ScriptedNetwork``'s, an in-process network under httpx's own transport for
the tests of a fetch's deadline. ``forbid_network`` fails any real connection
or name lookup, on every thread, and keeps a record of each attempt, which a
library that catches the failure cannot hide.
"""

from __future__ import annotations

import builtins
import contextlib
import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, NoReturn

import httpcore
import httpx
import pytest

from trustedrouter import _sealed_custody as custody
from trustedrouter import _sealed_trust as trust
from trustedrouter.attestation import GCP_JWKS_URI

PRIMARY, MIRROR = custody.HOSTS
KEY_SET = GCP_JWKS_URI
Route = Callable[[httpx.Request], httpx.Response]


def list_url(host: str) -> str:
    return host + custody.LIST_PATH


def bundle_url(host: str) -> str:
    return host + custody.BUNDLE_PATH


def no_refresh() -> NoReturn:
    """A Sigstore root refresh that fails, as it does without a network."""
    raise OSError("no network in these tests")


class TrustHosts:
    """What each trust address answers (404 where nothing is served), and
    every request it got."""

    def __init__(self) -> None:
        self.routes: dict[str, Route] = {}
        self.seen: list[httpx.Request] = []

    def serve(self, url: str, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.routes[url] = lambda request: httpx.Response(200, content=body, headers=headers)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        route = self.routes.get(str(request.url))
        return httpx.Response(404) if route is None else route(request)

    def urls(self) -> list[str]:
        return [str(request.url) for request in self.seen]

    def checker(self, **kwargs: Any) -> trust.ProductionSealingKeyChecker:
        kwargs.setdefault("refresh", no_refresh)
        return trust.ProductionSealingKeyChecker(
            transport=httpx.MockTransport(self.handler), **kwargs
        )


def forbid_network(monkeypatch: pytest.MonkeyPatch) -> list[tuple[object, ...]]:
    """Fail each connection or name lookup, made on any thread (the async
    client's worker that runs a check, a fetch's watchdog, anything a test
    left running), and keep a record of each attempt."""
    attempts: list[tuple[object, ...]] = []

    def refuse(*args: Any, **kwargs: Any) -> NoReturn:
        attempts.append(args)
        raise AssertionError("a test reached for the network")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    return attempts


STALL = object()  # a script step: send nothing until the client shuts the connection


class SkippingClock:
    """The real monotonic clock, plus whatever time a script lets pass at once."""

    def __init__(self) -> None:
        self.skipped = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.skipped


class _ClientEnd(httpcore.NetworkStream):
    """httpcore's side of one local socket pair."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(max_bytes)
        except OSError as exc:
            raise httpcore.ReadError(str(exc)) from exc

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.sock.settimeout(timeout)
        try:
            self.sock.sendall(buffer)
        except OSError as exc:
            raise httpcore.WriteError(str(exc)) from exc

    def close(self) -> None:
        self.sock.close()

    def start_tls(self, ssl_context: Any, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        return self  # no TLS in process: the trace still reports this connection

    def get_extra_info(self, info: str) -> Any:
        return self.sock if info == "socket" else None


class ScriptedNetwork(httpcore.NetworkBackend):
    """An in-process network for httpx's own transport (``transport()``):
    each connection is one end of a local socket pair, and a thread answers
    on the other end as the script for the request's URL says. A step is
    bytes to send, a number of seconds to let pass on ``clock`` at once, or
    ``STALL``. Each stall records how it ended: ``"shutdown"`` when the
    client shut the connection, ``"timeout"`` when ``stall_seconds`` of real
    time passed first (and the script went on)."""

    def __init__(self, clock: SkippingClock, stall_seconds: float = 3.0) -> None:
        self.clock = clock
        self.stall_seconds = stall_seconds
        self.scripts: dict[str, list[object]] = {}
        self.stalls: list[str] = []
        self.urls: list[str] = []
        self._threads: list[threading.Thread] = []

    def serve(self, url: str, body: bytes) -> None:
        self.scripts[url] = [answer(body)]

    def transport(self) -> httpx.HTTPTransport:
        transport = httpx.HTTPTransport()
        transport._pool = httpcore.ConnectionPool(network_backend=self,
                                                  max_keepalive_connections=0)
        return transport

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None, socket_options: Any = None
                    ) -> httpcore.NetworkStream:
        client, server = socket.socketpair()
        thread = threading.Thread(target=self._answer, args=(server,), daemon=True)
        self._threads.append(thread)
        thread.start()
        return _ClientEnd(client)

    def connect_unix_socket(self, path: str, timeout: float | None = None,
                            socket_options: Any = None) -> httpcore.NetworkStream:
        raise NotImplementedError

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def join(self) -> None:
        for thread in self._threads:
            thread.join(10)

    def _answer(self, sock: socket.socket) -> None:
        with sock:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(65536)
                if not chunk:
                    return
                head += chunk
            target = head.split(b" ", 2)[1].decode()
            host = next(line.split(b":", 1)[1].strip().decode()
                        for line in head.split(b"\r\n")[1:] if line.lower().startswith(b"host:"))
            url = f"https://{host}{target}"
            self.urls.append(url)
            for step in self.scripts.get(url, [answer(b"", "404 Not Found")]):
                if step is STALL:
                    sock.settimeout(self.stall_seconds)
                    try:
                        ended = sock.recv(1) == b""
                    except TimeoutError:
                        ended = False
                    self.stalls.append("shutdown" if ended else "timeout")
                    if ended:
                        return
                elif isinstance(step, bytes):
                    with contextlib.suppress(OSError):
                        sock.sendall(step)
                else:
                    assert isinstance(step, (int, float))
                    self.clock.skipped += step


def answer(body: bytes, status: str = "200 OK") -> bytes:
    """A whole HTTP/1.1 response with ``body``."""
    return f"HTTP/1.1 {status}\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body


@contextlib.contextmanager
def without_sigstore() -> Iterator[None]:
    """As if the ``trustedrouter[sealed]`` extra were not installed."""
    original = builtins.__import__

    def missing(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "sigstore" or name.startswith("sigstore."):
            raise ImportError(name)
        return original(name, *args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(builtins, "__import__", missing)
        yield
