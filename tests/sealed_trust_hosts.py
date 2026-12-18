"""Stand-ins for the trust hosts and the attestation key-set address (no network).

The production sealing-key checker fetches its evidence through a client
built on the transport it is given; these tests give it ``TrustHosts``'s, or
``ScriptedNetwork``'s: the checker's own transport over an in-process network
of loopback listeners, for the tests of a fetch's deadline. ``forbid_network``
fails any real connection or name lookup, on every thread, and keeps a record
of each attempt, which a library that catches the failure cannot hide.
"""

from __future__ import annotations

import _socket
import builtins
import contextlib
import datetime
import functools
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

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


# The real connect, taken before any test replaces it: the scripted network
# connects to its own loopback listeners with it, and so does the socket pair
# below, on every platform.
_LOOPBACK_CONNECT = socket.socket.connect


def loopback_pair(family: int = socket.AF_INET, type: int = socket.SOCK_STREAM,
                  proto: int = 0) -> tuple[socket.socket, socket.socket]:
    """``socket.socketpair()`` where the platform has none (Windows): two
    sockets connected over the loopback address, as Python's own fallback
    makes them, but with the real connect. An event loop makes such a pair
    for itself, which is not the network."""
    host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    with socket.socket(family, type, proto) as listener:
        listener.bind((host, 0))
        listener.listen()
        client = socket.socket(family, type, proto)
        try:
            _LOOPBACK_CONNECT(client, listener.getsockname()[:2])
            server, _ = listener.accept()
        except BaseException:
            client.close()
            raise
    if server.getpeername()[:2] != client.getsockname()[:2]:
        server.close()
        client.close()
        raise ConnectionError("another connection took the loopback pair's listener")
    return server, client


def forbid_network(monkeypatch: pytest.MonkeyPatch) -> list[tuple[object, ...]]:
    """Fail each connection or name lookup, made on any thread (the async
    client's worker that runs a check, a name lookup's helper, anything a test
    left running), and keep a record of each attempt. Where the platform has
    no socket pair of its own, Python makes one with ``connect``: that pair
    (an event loop's) is made with ``loopback_pair`` instead."""
    attempts: list[tuple[object, ...]] = []

    def refuse(*args: Any, **kwargs: Any) -> NoReturn:
        attempts.append(args)
        raise AssertionError("a test reached for the network")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    if not hasattr(_socket, "socketpair"):
        monkeypatch.setattr(socket, "socketpair", loopback_pair)
    return attempts


STALL = object()  # a script step: send nothing until the client ends the connection


class SkippingClock:
    """The real monotonic clock, plus whatever time a script lets pass at once."""

    def __init__(self) -> None:
        self.skipped = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.skipped


@dataclass(frozen=True)
class LoopbackTLS:
    """A test authority's TLS: the client's context trusts it alone, and the
    server's holds one certificate for every stand-in host."""

    client: ssl.SSLContext
    server: ssl.SSLContext


@functools.cache
def loopback_tls() -> LoopbackTLS:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    start = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
    end = datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trust hosts test authority")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(start).not_valid_after(end)
          .add_extension(x509.BasicConstraints(True, None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False,
                                       False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTS[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(False, None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False,
                                         False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(ca_key, hashes.SHA256()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as folder:
        chain, private = Path(folder) / "chain.pem", Path(folder) / "private.pem"
        chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                              serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        server.load_cert_chain(chain, private)
    client = ssl.create_default_context(
        cadata=ca.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    return LoopbackTLS(client, server)


HOSTS = tuple(httpx.URL(url).host for url in (KEY_SET, PRIMARY, MIRROR))


def trust_threads() -> list[str]:
    """The names of the checker's helper threads still running."""
    return sorted(thread.name for thread in threading.enumerate()
                  if thread.name.startswith("trustedrouter-trust") and thread.is_alive())


class ScriptedNetwork:
    """An in-process network under the production checker's own transport
    (``transport()``), which looks up, connects, shakes hands and reads as it
    does in production: only the name lookup and the connect itself are the
    network's. Each host has a listening socket on the loopback address, and
    a thread of its own answers each connection, after a TLS handshake with
    a test authority's certificate, as the script for the request's URL says.

    A step is bytes to send, a number of seconds to let pass on ``clock`` at
    once, or ``STALL``. Each stall records how it ended: ``"shutdown"`` when
    the client ended the connection, ``"timeout"`` when ``stall_seconds`` of
    real time passed first (and the script went on). A host's name lookup
    follows ``lookups[host]`` the same way (its ``STALL`` lasts until
    ``release()``, or ``stall_seconds``), and a host in ``stalled_handshakes``
    lets that many seconds pass once the client's hello is in, and never
    answers it."""

    def __init__(self, clock: SkippingClock, stall_seconds: float = 3.0) -> None:
        self.clock = clock
        self.stall_seconds = stall_seconds
        self.scripts: dict[str, list[object]] = {}
        self.lookups: dict[str, list[object]] = {}
        self.stalled_handshakes: dict[str, float] = {}
        self.stalls: list[str] = []
        self.stalling = threading.Event()
        self.urls: list[str] = []
        self.looked_up: list[str] = []
        self.connected: list[str] = []
        self._released = threading.Event()
        self._listeners: dict[str, socket.socket] = {}
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()

    def serve(self, url: str, body: bytes) -> None:
        self.scripts[url] = [answer(body)]

    def transport(self) -> trust._TrustTransport:
        return _ScriptedTransport(self)

    def release(self) -> None:
        """End every stalled name lookup."""
        self._released.set()

    def lookup(self, host: str, port: int) -> list[Any]:
        self.looked_up.append(host)
        for step in self.lookups.get(host, []):
            if step is STALL:
                self._released.wait(self.stall_seconds)
            else:
                assert isinstance(step, (int, float))
                self.clock.skipped += step
        address = self._listener(host).getsockname()
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address)]

    def connect(self, sock: socket.socket, address: Any) -> None:
        with self._lock:
            host, listener = next((host, listener) for host, listener in self._listeners.items()
                                  if listener.getsockname() == address)
        _LOOPBACK_CONNECT(sock, address)
        server, _ = listener.accept()
        self.connected.append(host)
        thread = threading.Thread(target=self._answer, args=(server, host), daemon=True,
                                  name=f"scripted-{host}")
        self._threads.append(thread)
        thread.start()

    def join(self) -> None:
        """Wait for every answering thread, fail if one is still running, and
        close the listeners."""
        for thread in self._threads:
            thread.join(10)
        running = [thread.name for thread in self._threads if thread.is_alive()]
        with self._lock:
            for listener in self._listeners.values():
                listener.close()
        assert running == [], running

    def _listener(self, host: str) -> socket.socket:
        with self._lock:
            if host not in self._listeners:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.bind(("127.0.0.1", 0))
                listener.listen(8)
                listener.settimeout(10)
                self._listeners[host] = listener
            return self._listeners[host]

    def _stall(self, sock: socket.socket) -> bool:
        """Wait for the client to end the connection; whether it did."""
        self.stalling.set()
        sock.settimeout(self.stall_seconds)
        try:
            while sock.recv(65536):
                pass
            ended = True
        except TimeoutError:
            ended = False
        except OSError:  # the client's end reset
            ended = True
        self.stalls.append("shutdown" if ended else "timeout")
        return ended

    def _answer(self, raw: socket.socket, host: str) -> None:
        with raw:
            raw.settimeout(self.stall_seconds)
            if host in self.stalled_handshakes:
                raw.recv(65536)  # the client's hello
                self.clock.skipped += self.stalled_handshakes[host]
                self._stall(raw)
                return
            try:
                sock = loopback_tls().server.wrap_socket(raw, server_side=True)
            except OSError:  # the client gave up during the handshake
                return
            with sock:
                self._run(sock, host)

    def _run(self, sock: ssl.SSLSocket, host: str) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            try:
                chunk = sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            head += chunk
        target = head.split(b" ", 2)[1].decode()
        url = f"https://{host}{target}"
        self.urls.append(url)
        for step in self.scripts.get(url, [answer(b"", "404 Not Found")]):
            if step is STALL:
                if self._stall(sock):
                    return
            elif isinstance(step, bytes):
                with contextlib.suppress(OSError):
                    sock.sendall(step)
            else:
                assert isinstance(step, (int, float))
                self.clock.skipped += step


class _ScriptedTransport(trust._TrustTransport):
    """The production transport, with the scripted network's name lookup and
    connect in place of the operating system's."""

    def __init__(self, network: ScriptedNetwork) -> None:
        super().__init__(ssl_context=loopback_tls().client)
        self._network = network

    def _lookup(self, host: str, port: int) -> list[Any]:
        return self._network.lookup(host, port)

    def _connect(self, sock: socket.socket, address: Any) -> None:
        self._network.connect(sock, address)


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
