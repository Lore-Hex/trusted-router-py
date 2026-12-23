"""The production sealing-key checker, with no network.

Its own client fetches the key set and both trust hosts' list and bundle
pairs. Here every fetch goes to a mock transport (tests/sealed_trust_hosts.py)
and a guard fails any real connection or name lookup. The Sigstore roots are
a test authority's (tests/sealed_authority.py): the packaged root is replaced
as test_sealed_custody.py does it, and the refresh is passed in.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import functools
import gzip
import hashlib
import importlib.resources
import inspect
import json
import os
import signal
import socket
import ssl
import struct
import threading
import time
import warnings
import zlib
from collections.abc import AsyncIterator, Callable, Iterator
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest

pytest.importorskip("cryptography")

from sealed_authority import NOW, Authority, wire
from sealed_standin import API_KEY, ROOT, StandIn
from sealed_trust_hosts import (
    KEY_SET,
    MIRROR,
    PRIMARY,
    STALL,
    Route,
    ScriptedNetwork,
    SkippingClock,
    TrustHosts,
    answer,
    bundle_url,
    forbid_network,
    list_url,
    no_refresh,
    trust_threads,
)
from test_sealed_trust import DIGEST, custody_list, envelope, jwks, rsa_key

import trustedrouter.batches as batches_module
from trustedrouter import AsyncTrustedRouter, TrustedRouter
from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_custody as custody
from trustedrouter import _sealed_engine as engine
from trustedrouter import _sealed_trust as trust
from trustedrouter._requests import _DEFAULT_USER_AGENT
from trustedrouter._sealed_errors import SealingKeyError
from trustedrouter._sealed_formats import SUITE_X25519
from trustedrouter._sealed_jobfile import new_file, read_job_file

if TYPE_CHECKING:
    from sigstore.verify import Verifier

SUITES = (SUITE_X25519,)
OLDER = custody_list()  # the list the key's document names
NEWER = custody_list(issued_at=NOW)
ELSEWHERE = "https://elsewhere.test/moved.json"
ENDPOINT = "/v1/chat/completions"
MODEL = "meta-llama/llama-3.3-70b-instruct"
REQUESTS = [
    {"custom_id": f"request-{i}", "body": {"messages": [{"role": "user", "content": f"hi {i}"}]}}
    for i in range(2)
]
_ROOT_FILES = count()
# The limits the checker must keep, written out so that a changed constant fails.
LIST_LIMIT, BUNDLE_LIMIT, KEY_SET_LIMIT = 16 * 1024, 64 * 1024, 256 * 1024
FETCH_SECONDS, ROOT_MAX_AGE = 10.0, 12 * 3600


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    attempts = forbid_network(monkeypatch)
    yield
    assert attempts == []


@pytest.fixture
def packaged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Authority:
    """The root packaged with sigstore, replaced by a test authority's root
    as test_sealed_custody.py's outside_production_trust fixture does."""
    authority = Authority()
    store = tmp_path / "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev"
    store.mkdir()
    (store / "trusted_root.json").write_bytes(authority.trust())
    # The TUF root an update starts from. Only its presence is checked here:
    # no test runs sigstore's own update.
    (store / "root.json").write_bytes(b"{}")
    original = importlib.resources.files

    def files(package: str) -> Any:
        return tmp_path if package == "sigstore._store" else original(package)

    monkeypatch.setattr(importlib.resources, "files", files)
    return authority


def root_of(authority: Authority, tmp_path: Path) -> Verifier:
    """A Sigstore verifier for ``authority``'s root, as a refresh returns one."""
    from sigstore.models import TrustedRoot
    from sigstore.verify import Verifier

    path = tmp_path / f"refreshed-{next(_ROOT_FILES)}.json"
    path.write_bytes(authority.trust())
    return Verifier(trusted_root=TrustedRoot.from_file(str(path)))


def serve_key_set(hosts: TrustHosts) -> None:
    hosts.serve(KEY_SET, wire(jwks(rsa_key())))


def serve_pair(hosts: TrustHosts, host: str, authority: Authority, raw: bytes) -> custody.Pair:
    signed = custody.Pair(raw, wire(authority.bundle(raw)))
    hosts.serve(list_url(host), signed.raw)
    hosts.serve(bundle_url(host), signed.bundle)
    return signed


def raises(error: type[httpx.TransportError]) -> Route:
    def route(request: httpx.Request) -> httpx.Response:
        raise error("the stand-in host did not answer", request=request)

    return route


def check(checker: trust.ProductionSealingKeyChecker) -> trust.CheckedSealingKey:
    return checker.check(envelope(), now=NOW, suites=SUITES)


def listed(checker: trust.ProductionSealingKeyChecker) -> bytes:
    evidence = check(checker).evidence
    assert evidence is not None
    return evidence.custody_list


def refused(call: Callable[[], object], step: int, reason: str) -> SealingKeyError:
    with pytest.raises(SealingKeyError) as caught:
        call()
    assert (caught.value.step, caught.value.reason) == (step, reason), str(caught.value)
    return caught.value


class Body(httpx.SyncByteStream):
    """A body sent one byte at a time, four times past ``limit``; it counts
    the bytes read and whether it was closed."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.read = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        while self.read < 4 * self.limit:
            self.read += 1
            yield b" "

    def close(self) -> None:
        self.closed = True


class Slow(httpx.SyncByteStream):
    """A body whose second half arrives after the fetch's time is up."""

    def __init__(self, body: bytes, clock: dict[str, float]) -> None:
        self.body = body
        self.clock = clock

    def __iter__(self) -> Iterator[bytes]:
        yield self.body[:10]
        self.clock["now"] += FETCH_SECONDS + 1
        yield self.body[10:]


def test_the_guard_refuses_and_records_an_attempt_on_any_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Name lookups that never leave the process stand in for the network here.
    looked_up: list[object] = []

    def lookup(host: object, *args: object, **kwargs: object) -> list[object]:
        looked_up.append(host)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    attempts = forbid_network(monkeypatch)
    failures: list[str] = []

    def worker() -> None:
        try:
            socket.getaddrinfo("elsewhere.test", 443)
        except AssertionError as exc:
            failures.append(str(exc))

    other = threading.Thread(target=worker)
    other.start()
    other.join()
    # A worker thread is refused and recorded, as the test's own thread is.
    assert failures == ["a test reached for the network"]
    assert looked_up == [] and attempts == [("elsewhere.test", 443)]
    with pytest.raises(AssertionError, match="reached for the network"):
        socket.getaddrinfo("here.test", 443)
    with socket.socket() as sock, pytest.raises(AssertionError, match="reached for the network"):
        sock.connect_ex(("here.test", 443))
    assert looked_up == [] and len(attempts) == 3


# --- the trust hosts ---------------------------------------------------------------------------


def test_both_hosts_are_asked_and_the_newest_list_is_used(packaged: Authority) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    newer = serve_pair(hosts, MIRROR, packaged, NEWER)
    checked = check(hosts.checker())
    assert checked.evidence is not None and checked.custody_list_issued_at == NOW
    assert (checked.evidence.custody_list, checked.evidence.custody_bundle) == (
        newer.raw,
        newer.bundle,
    )
    urls = [KEY_SET, list_url(PRIMARY), bundle_url(PRIMARY), list_url(MIRROR), bundle_url(MIRROR)]
    assert [(r.method, str(r.url)) for r in hosts.seen] == [("GET", url) for url in urls]


PRIMARY_FAILURES = [
    "error",
    "timeout",
    "redirect",
    "not-found",
    "partial",
    "list-over-limit",
    "bundle-over-limit",
    "bundle-error",
    "encoded",
    "slow",
]


@pytest.mark.parametrize("kind", PRIMARY_FAILURES)
def test_a_primary_that_fails_supplies_no_pair_and_the_mirror_is_used(
    packaged: Authority, kind: str
) -> None:
    # The primary would give the newer list; each failure leaves the mirror's older one.
    hosts, clock = TrustHosts(), {"now": 0.0}
    serve_key_set(hosts)
    newer = serve_pair(hosts, PRIMARY, packaged, NEWER)
    serve_pair(hosts, MIRROR, packaged, OLDER)
    primary_list, primary_bundle = list_url(PRIMARY), bundle_url(PRIMARY)
    routes: dict[str, tuple[str, Route]] = {
        "error": (primary_list, raises(httpx.ConnectError)),
        "timeout": (primary_list, raises(httpx.ReadTimeout)),
        "redirect": (primary_list, lambda r: httpx.Response(302, headers={"location": ELSEWHERE})),
        "not-found": (primary_list, lambda r: httpx.Response(404, content=newer.raw)),
        "partial": (primary_list, lambda r: httpx.Response(206, content=newer.raw)),
        "bundle-error": (primary_bundle, raises(httpx.RemoteProtocolError)),
        "encoded": (primary_list, lambda r: httpx.Response(
            200, content=gzip.compress(newer.raw), headers={"content-encoding": "gzip"})),
        "slow": (primary_list, lambda r: httpx.Response(200, stream=Slow(newer.raw, clock))),
    }
    if kind == "list-over-limit":
        serve_pair(hosts, PRIMARY, packaged, NEWER.ljust(LIST_LIMIT + 1))
    elif kind == "bundle-over-limit":
        hosts.serve(primary_bundle, newer.bundle.ljust(BUNDLE_LIMIT + 1))
    else:
        url, route = routes[kind]
        hosts.routes[url] = route
    hosts.serve(ELSEWHERE, newer.raw)
    assert listed(hosts.checker(monotonic=lambda: clock["now"])) == OLDER
    assert ELSEWHERE not in hosts.urls()


def test_without_a_pair_from_either_host_the_list_is_unavailable(packaged: Authority) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    hosts.routes[list_url(PRIMARY)] = raises(httpx.ConnectError)
    refused(lambda: check(hosts.checker()), 4, "custody_list_unavailable")
    assert hosts.urls() == [KEY_SET, list_url(PRIMARY), list_url(MIRROR)]


GOOD_KEYS = wire(jwks(rsa_key()))
KEY_SET_FAILURES: dict[str, Route] = {
    "error": raises(httpx.ConnectError),
    "timeout": raises(httpx.ConnectTimeout),
    "not-found": lambda r: httpx.Response(404, content=GOOD_KEYS),
    "server-error": lambda r: httpx.Response(500, content=GOOD_KEYS),
    "redirect": lambda r: httpx.Response(307, headers={"location": ELSEWHERE}),
    "partial": lambda r: httpx.Response(206, content=GOOD_KEYS),
    "over-limit": lambda r: httpx.Response(
        200, content=GOOD_KEYS.ljust(KEY_SET_LIMIT + 1)),
    "duplicate": lambda r: httpx.Response(200, content=b'{"keys":[],' + GOOD_KEYS[1:]),
    "no-keys": lambda r: httpx.Response(200, content=b'{"other":[]}'),
    "keys-not-a-list": lambda r: httpx.Response(200, content=b'{"keys":{}}'),
    "not-json": lambda r: httpx.Response(200, content=b"<html>a key set page</html>"),
    "not-an-object": lambda r: httpx.Response(200, content=b"[" + GOOD_KEYS + b"]"),
    "encoded": lambda r: httpx.Response(
        200, content=gzip.compress(GOOD_KEYS), headers={"content-encoding": "gzip"}),
}


@pytest.mark.parametrize("kind", list(KEY_SET_FAILURES))
def test_a_key_set_that_cannot_be_used_refuses_check_2(packaged: Authority, kind: str) -> None:
    hosts = TrustHosts()
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    hosts.routes[KEY_SET] = KEY_SET_FAILURES[kind]
    hosts.serve(ELSEWHERE, GOOD_KEYS)
    error = refused(lambda: check(hosts.checker()), 2, "attestation_keys_unavailable")
    assert "stand-in" not in str(error) and "page" not in str(error)
    assert hosts.urls() == [KEY_SET]


@pytest.mark.parametrize("target", ["key-set", "list", "bundle"])
def test_a_body_over_its_limit_is_not_read_past_one_byte_more(
    packaged: Authority, target: str
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, NEWER)
    serve_pair(hosts, MIRROR, packaged, OLDER)
    url, limit = {
        "key-set": (KEY_SET, KEY_SET_LIMIT),
        "list": (list_url(PRIMARY), LIST_LIMIT),
        "bundle": (bundle_url(PRIMARY), BUNDLE_LIMIT),
    }[target]
    body = Body(limit)
    hosts.routes[url] = lambda request: httpx.Response(200, stream=body)
    checker = hosts.checker()
    if target == "key-set":
        refused(lambda: check(checker), 2, "attestation_keys_unavailable")
    else:
        assert listed(checker) == OLDER
    assert (body.read, body.closed) == (limit + 1, True)


# --- the transport ------------------------------------------------------------------------------


def test_trust_requests_carry_no_credential_cookie_or_sdk_header(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    serve_pair(hosts, MIRROR, packaged, OLDER)

    def with_cookie(route: Route) -> Route:
        def answer(request: httpx.Request) -> httpx.Response:
            response = route(request)
            response.headers["set-cookie"] = "trust-visit=1; Path=/"
            return response

        return answer

    hosts.routes = {url: with_cookie(route) for url, route in hosts.routes.items()}
    api = api_standin(monkeypatch, hosts)
    # A clock that stands still: each fetch's timeouts start at the whole 10
    # seconds that remain of its deadline.
    monkeypatch.setattr(trust, "_SHARED_CHECKER", hosts.checker(monotonic=lambda: 0.0))
    lent = httpx.Client(
        transport=httpx.MockTransport(api.handler),
        headers={"x-lent-client": "lent"},
        cookies={"lent-visit": "1"},
    )
    client = TrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        workspace_id="workspace-under-test",
        headers={"x-caller-header": "for-the-api"},
        client=lent,
    )
    job = client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=tmp_path / "a.sealed.json"
    )
    assert job.state == "accepted" and len(hosts.seen) == 5
    for request in hosts.seen:
        assert sorted(request.headers.keys()) == [
            "accept",
            "accept-encoding",
            "connection",
            "host",
            "user-agent",
        ]
        assert request.headers["user-agent"] == trust.TRUST_USER_AGENT != _DEFAULT_USER_AGENT
        assert request.headers["accept-encoding"] == "identity"
        assert request.extensions["timeout"] == dict.fromkeys(
            ("connect", "read", "write", "pool"), FETCH_SECONDS
        )
    # What the SDK adds to its API requests, none of which went to a trust address.
    post = next(r for r in api.seen if r.method == "POST")
    assert post.headers["authorization"] == f"Bearer {API_KEY}"
    assert post.headers["x-trustedrouter-workspace"] == "workspace-under-test"
    assert post.headers["x-caller-header"] == "for-the-api"
    assert post.headers["x-lent-client"] == "lent" and "lent-visit=1" in post.headers["cookie"]
    assert post.headers["user-agent"] == _DEFAULT_USER_AGENT


def test_the_environment_gives_no_proxy_and_no_ca_bundle(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://proxy.test:3128")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "missing"))
    # A client that took them would not even be built here.
    with pytest.raises(OSError):
        httpx.Client(trust_env=True)
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    serve_pair(hosts, MIRROR, packaged, OLDER)
    built: list[trust._TrustTransport] = []
    handled: list[trust._TrustTransport] = []
    original_init = trust._TrustTransport.__init__

    def build(self: trust._TrustTransport, *args: Any, **kwargs: Any) -> None:
        original_init(self, *args, **kwargs)
        built.append(self)

    def handle(self: trust._TrustTransport, request: httpx.Request) -> httpx.Response:
        handled.append(self)
        return hosts.handler(request)

    monkeypatch.setattr(trust._TrustTransport, "__init__", build)
    monkeypatch.setattr(trust._TrustTransport, "handle_request", handle)
    # No transport given: the checker builds its production client, once, on
    # its own transport, with httpx's CA bundle (the context above would not
    # even be built with the one the environment names) and no proxy.
    checker = trust.ProductionSealingKeyChecker(refresh=no_refresh)
    assert listed(checker) == OLDER and listed(checker) == OLDER
    assert len(built) == 1 and len(handled) == 10 and set(map(id, handled)) == {id(built[0])}
    context = built[0]._ssl_context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    client = checker._client
    assert client is not None and client.trust_env is False and client._mounts == {}


def test_the_trust_fetches_write_no_tls_keys_whatever_the_environment_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import certifi

    log = tmp_path / "tls.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(log))
    context = trust._TrustTransport()._ssl_context
    assert context.keylog_filename is None and not log.exists()
    # It verifies as the default context would: the chain, to certifi's CA
    # bundle, with the same flags, and the host name.
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    strict = ssl.VERIFY_X509_PARTIAL_CHAIN | ssl.VERIFY_X509_STRICT
    assert context.verify_flags & strict == strict
    bundle = certifi.where()
    assert len(context.get_ca_certs()) == Path(bundle).read_text().count("BEGIN CERTIFICATE")
    # A key log named in a folder that does not exist stops nothing either.
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "absent" / "tls.log"))
    trust.trust_client().close()
    assert not (tmp_path / "absent").exists() and not log.exists()


def test_a_trust_client_that_cannot_be_made_refuses_check_2_with_nothing_of_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import certifi

    monkeypatch.setattr(certifi, "where", lambda: str(tmp_path / f"{MARKER}.pem"))
    checker = trust.ProductionSealingKeyChecker(refresh=no_refresh)
    error = refused(lambda: check(checker), 2, "trust_client_unavailable")
    assert chain(error) == [error] and MARKER not in carried(error)
    assert checker._client is None


# --- the Sigstore root --------------------------------------------------------------------------


def test_a_refreshed_root_is_used(packaged: Authority, tmp_path: Path) -> None:
    refreshed_by = Authority()
    calls: list[int] = []

    def refresh() -> Verifier:
        calls.append(1)
        return root_of(refreshed_by, tmp_path)

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, refreshed_by, OLDER)
    checker = hosts.checker(refresh=refresh)
    assert listed(checker) == OLDER
    # A list that only the packaged root verifies is not taken, and the
    # packaged root is not named as the one that may be outdated.
    serve_pair(hosts, PRIMARY, packaged, NEWER)
    error = refused(lambda: check(checker), 4, "custody_signature_invalid")
    assert "packaged" not in str(error)
    assert calls == [1]


def test_without_a_refresh_the_packaged_root_is_used(packaged: Authority) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=no_refresh)
    assert listed(checker) == OLDER
    serve_pair(hosts, PRIMARY, Authority(), NEWER)
    error = refused(lambda: check(checker), 4, "custody_signature_invalid")
    assert "packaged Sigstore root may be outdated" in str(error)


def test_the_root_is_refreshed_again_once_12_hours_old(
    packaged: Authority, tmp_path: Path
) -> None:
    first, second = Authority(), Authority()
    clock = {"now": 1000.0}
    answers: list[Callable[[], Verifier]] = [
        lambda: root_of(first, tmp_path),
        no_refresh,
        lambda: root_of(second, tmp_path),
    ]
    calls: list[float] = []

    def refresh() -> Verifier:
        calls.append(clock["now"])
        return answers[len(calls) - 1]()

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, first, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    assert listed(checker) == OLDER
    clock["now"] += ROOT_MAX_AGE - 1
    assert listed(checker) == OLDER and calls == [1000.0]
    # 12 hours on: a refresh, which fails and keeps the refreshed root.
    clock["now"] += 1
    assert listed(checker) == OLDER and len(calls) == 2
    clock["now"] += ROOT_MAX_AGE + 1
    serve_pair(hosts, PRIMARY, second, NEWER)
    assert listed(checker) == NEWER and len(calls) == 3
    # The list history held across the new root.
    serve_pair(hosts, PRIMARY, second, OLDER)
    refused(lambda: check(checker), 4, "custody_list_rollback")


def test_a_failed_refresh_is_tried_again_after_10_minutes(
    packaged: Authority, tmp_path: Path
) -> None:
    later = Authority()
    clock = {"now": 1000.0}
    answers: list[Callable[[], Verifier]] = [
        no_refresh,
        no_refresh,
        lambda: root_of(later, tmp_path),
        no_refresh,
        lambda: root_of(later, tmp_path),
    ]
    calls: list[float] = []

    def refresh() -> Verifier:
        calls.append(clock["now"])
        return answers[len(calls) - 1]()

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    # The first refresh fails: the packaged root, and no new attempt for 10 minutes.
    assert listed(checker) == OLDER and calls == [1000.0]
    clock["now"] = 1000.0 + 9 * 60 + 59
    assert listed(checker) == OLDER and calls == [1000.0]
    clock["now"] = 1000.0 + 10 * 60
    assert listed(checker) == OLDER and calls == [1000.0, 1600.0]
    # It failed again; 10 minutes on it succeeds, and the refreshed root is used.
    clock["now"] = 1600.0 + 10 * 60
    serve_pair(hosts, PRIMARY, later, NEWER)
    assert listed(checker) == NEWER and calls == [1000.0, 1600.0, 2200.0]
    # After a success, no attempt before it is 12 hours old.
    for since in (10 * 60, 12 * 3600 - 1):
        clock["now"] = 2200.0 + since
        assert listed(checker) == NEWER and len(calls) == 3
    clock["now"] = 2200.0 + 12 * 3600
    assert listed(checker) == NEWER and len(calls) == 4
    # That attempt failed and kept the refreshed root: again 10 minutes on.
    failed_at = clock["now"]
    clock["now"] = failed_at + 9 * 60 + 59
    assert listed(checker) == NEWER and len(calls) == 4
    clock["now"] = failed_at + 10 * 60
    assert listed(checker) == NEWER and calls[4:] == [failed_at + 10 * 60]


def test_the_default_refresh_is_sigstores_own_tuf_update(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from sigstore.verify import Verifier

    refreshed_by = Authority()
    calls: list[dict[str, object]] = []

    def production(**kwargs: object) -> Verifier:
        calls.append(kwargs)
        return root_of(refreshed_by, tmp_path)

    monkeypatch.setattr(Verifier, "production", production)
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, refreshed_by, OLDER)
    checker = trust.ProductionSealingKeyChecker(transport=httpx.MockTransport(hosts.handler))
    assert listed(checker) == OLDER
    assert calls == [{"offline": False}]


# --- one checker per process, through batches ---------------------------------------------------


def api_standin(monkeypatch: pytest.MonkeyPatch, hosts: TrustHosts) -> StandIn:
    """The API side of the sealed create tests, with this process's one
    production checker fetching from ``hosts``."""
    api = StandIn()
    api.envelope = envelope()
    monkeypatch.setattr(trust, "_SHARED_CHECKER", hosts.checker())
    monkeypatch.setattr(batches_module, "_clock", lambda: float(NOW))
    return api


def sync_client(api: StandIn) -> TrustedRouter:
    return TrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.Client(transport=httpx.MockTransport(api.handler)),
    )


def test_the_production_checker_is_one_per_process() -> None:
    seen: list[object] = []
    threads = [
        threading.Thread(target=lambda: seen.append(trust.production_checker()))
        for _ in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(seen) == 8 and all(checker is trust.production_checker() for checker in seen)
    assert isinstance(seen[0], trust.ProductionSealingKeyChecker)


def test_a_create_with_the_production_checker_seals_and_keeps_its_evidence(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    signed = serve_pair(hosts, PRIMARY, packaged, OLDER)
    serve_pair(hosts, MIRROR, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    path = tmp_path / "a.sealed.json"
    job = sync_client(api).batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path
    )
    stored = read_job_file(path)
    assert job.state == "accepted" == stored.state and job.id in api.jobs
    assert [json.loads(r) for r in api.jobs[job.id].requests] == REQUESTS
    sent = json.loads(api.envelope)
    evidence = stored.key_evidence
    assert (evidence.document, evidence.att) == (base64.b64decode(sent["document"]), sent["att"])
    assert (evidence.custody_list, evidence.custody_bundle) == (signed.raw, signed.bundle)
    assert [(r.method, r.url.path) for r in api.seen] == [
        ("GET", "/sealing-key"),
        ("POST", "/api/beta/batches"),
    ]
    assert len(hosts.seen) == 5


async def test_an_async_create_makes_the_same_check(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    signed = serve_pair(hosts, MIRROR, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(api.handler)),
    )
    path = tmp_path / "a.sealed.json"
    job = await client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path
    )
    assert job.state == "accepted"
    assert read_job_file(path).key_evidence.custody_bundle == signed.bundle


def test_the_one_checker_refuses_an_older_list_after_a_newer_one_across_creates(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, NEWER)
    api = api_standin(monkeypatch, hosts)
    client = sync_client(api)
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    first = client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=jobs / "a.sealed.json"
    )
    assert first.state == "accepted"
    # The hosts now serve the older list, which the key's document still names.
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    posts = sum(1 for r in api.seen if r.method == "POST")
    refused(
        lambda: client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=jobs / "b.sealed.json"
        ),
        4,
        "custody_list_rollback",
    )
    assert sum(1 for r in api.seen if r.method == "POST") == posts
    assert [p.name for p in jobs.iterdir()] == ["a.sealed.json"]


# --- the final decision to seal -----------------------------------------------------------------


@pytest.fixture
def jobs(tmp_path: Path) -> Path:
    """An empty folder for job files, beside what the fixtures write to tmp_path."""
    folder = tmp_path / "jobs"
    folder.mkdir()
    return folder


def engine_clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    """The creates' clock (``batches._clock``), to move by hand."""
    clock = {"now": float(NOW)}
    monkeypatch.setattr(batches_module, "_clock", lambda: clock["now"])
    return clock


def counted_seals(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """One entry for each body sealed (``engine._seal_body``, which seals the
    requests once the final decision has passed)."""
    sealed: list[int] = []
    seal = engine._seal_body

    def counted(*args: Any, **kwargs: Any) -> Any:
        sealed.append(1)
        return seal(*args, **kwargs)

    monkeypatch.setattr(engine, "_seal_body", counted)
    return sealed


def sent(api: StandIn) -> list[tuple[str, str]]:
    return [(request.method, request.url.path) for request in api.seen]


def create(client: TrustedRouter, path: Path) -> Any:
    return client.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path)


GET_KEY, POST = ("GET", "/sealing-key"), ("POST", "/api/beta/batches")
ELSEWHERE_DIGEST = "sha256:" + "cd" * 32


@pytest.mark.parametrize("rerun", ["stale", "fresh"])
@pytest.mark.parametrize(
    ("kind", "step", "reason"),
    [("token", 2, "token_expired"), ("list", 4, "custody_list_expired")],
)
def test_evidence_that_expires_while_its_key_is_checked_is_not_sealed_to(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, kind: str, step: int,
    reason: str, rerun: str,
) -> None:
    # The token, or the list, expires one second after NOW: valid when the
    # check begins, and expired by the time it returns (the clock moves on
    # during the Sigstore refresh, as it would during a slow one).
    hosts = TrustHosts()
    serve_key_set(hosts)
    if kind == "token":
        answer_now = envelope(claim_changes=lambda c: c.update(exp=NOW + 1))
        serve_pair(hosts, PRIMARY, packaged, OLDER)
    else:
        answer_now = envelope()
        serve_pair(hosts, PRIMARY, packaged,
                   custody_list(issued_at=NOW - 60, expires_at=NOW + 1))
    api = api_standin(monkeypatch, hosts)
    api.envelope = answer_now
    clock = engine_clock(monkeypatch)

    def refresh() -> Verifier:
        clock["now"] += 1
        if rerun == "fresh":  # what the API and the trust hosts give next
            if kind == "token":
                api.envelope = envelope()
            else:
                serve_pair(hosts, PRIMARY, packaged,
                           custody_list(issued_at=NOW, expires_at=NOW + 86400))
        raise OSError("no network in these tests")

    monkeypatch.setattr(trust, "_SHARED_CHECKER", hosts.checker(refresh=refresh))
    sealed = counted_seals(monkeypatch)
    path = jobs / "a.sealed.json"
    if rerun == "fresh":
        assert create(sync_client(api), path).state == "accepted"
        assert sealed == [1] and sent(api) == [GET_KEY, GET_KEY, POST]
        return
    refused(lambda: create(sync_client(api), path), step, reason)
    # Once more from the GET, and only once: nothing sealed, written or sent.
    assert sealed == [] and list(jobs.iterdir()) == []
    assert sent(api) == [GET_KEY, GET_KEY]


def test_a_second_decision_that_fails_refuses_with_no_third_key_step(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    # Every check takes a second, and every answer's token expires a second
    # after it was fetched: each check passes, and each decision fails.
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    api.envelope = envelope(claim_changes=lambda c: c.update(exp=NOW + 1))
    clock = engine_clock(monkeypatch)
    checker = hosts.checker()
    monkeypatch.setattr(trust, "_SHARED_CHECKER", checker)
    check_first = checker.check

    def slow(answer: bytes, *, now: int, suites: Any) -> trust.CheckedSealingKey:
        checked = check_first(answer, now=now, suites=suites)
        clock["now"] += 1
        expires = int(clock["now"]) + 1
        api.envelope = envelope(claim_changes=lambda c: c.update(exp=expires))
        return checked

    monkeypatch.setattr(checker, "check", slow)
    sealed = counted_seals(monkeypatch)
    refused(lambda: create(sync_client(api), jobs / "a.sealed.json"), 2, "token_expired")
    assert sealed == [] and list(jobs.iterdir()) == []
    assert sent(api) == [GET_KEY, GET_KEY]


@pytest.mark.parametrize("newer_names_the_image", [False, True])
def test_a_newer_list_accepted_between_check_and_seal_is_the_one_decided_on(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path,
    newer_names_the_image: bool,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    client = sync_client(api)
    checker = trust.production_checker()
    sealed = counted_seals(monkeypatch)
    newer = custody_list(
        issued_at=NOW,
        image_digests=sorted([DIGEST, ELSEWHERE_DIGEST]) if newer_names_the_image
        else [ELSEWHERE_DIGEST],
    )
    check_first = checker.check
    second: list[Any] = []

    def between_check_and_seal(answer: bytes, *, now: int, suites: Any) -> trust.CheckedSealingKey:
        checked = check_first(answer, now=now, suites=suites)
        if not second:
            # Another create meets a newer list while this one is between
            # its check and its seal.
            second.append(None)
            serve_pair(hosts, PRIMARY, packaged, newer)
            try:
                second[0] = create(client, jobs / "b.sealed.json")
            except SealingKeyError as exc:
                second[0] = exc
        return checked

    monkeypatch.setattr(checker, "check", between_check_and_seal)
    path = jobs / "a.sealed.json"
    if not newer_names_the_image:
        error = refused(lambda: create(client, path), 5, "image_digest_not_in_custody_list")
        assert isinstance(second[0], SealingKeyError) and second[0].step == 5, error
        assert sealed == [] and list(jobs.iterdir()) == []
        assert sent(api) == [GET_KEY, GET_KEY, GET_KEY]
        return
    # The rerun decides on the newer list, which still names the image.
    assert create(client, path).state == "accepted" and second[0].state == "accepted"
    assert read_job_file(path).key_evidence.custody_list == newer
    assert sealed == [1, 1] and sent(api) == [GET_KEY, GET_KEY, POST, GET_KEY, POST]


@pytest.mark.parametrize("rerun", ["stale", "stale-known", "fresh"])
def test_a_root_put_in_use_between_check_and_seal_is_the_one_decided_on(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jobs: Path, rerun: str
) -> None:
    first, second = Authority(), Authority()
    roots = iter([root_of(first, tmp_path), root_of(second, tmp_path)])
    clock = {"now": 1000.0}
    hosts = TrustHosts()
    serve_key_set(hosts)
    # In the fresh case the first list is the newer one: had it entered the
    # history under the root no longer in use, the older list the second
    # root verifies would be refused as a rollback.
    serve_pair(hosts, PRIMARY, first, NEWER if rerun == "fresh" else OLDER)
    api = api_standin(monkeypatch, hosts)
    checker = hosts.checker(refresh=lambda: next(roots), clock=lambda: clock["now"])
    monkeypatch.setattr(trust, "_SHARED_CHECKER", checker)
    if rerun == "stale-known":
        # An earlier create put this very list in the history, under the first
        # root: whether the key is decided on then turns on the root alone.
        assert create(sync_client(api), tmp_path / "earlier.sealed.json").state == "accepted"
        api.seen.clear()
    sealed = counted_seals(monkeypatch)
    verify = custody._verify
    other: list[SealingKeyError] = []
    started: list[int] = []

    def paused(root: Any, pair: custody.Pair) -> int:
        if not started:
            # Just as this check verifies under the first root, another one,
            # 12 hours on, puts the second root in use and is refused.
            started.append(1)
            clock["now"] += ROOT_MAX_AGE
            other.append(refused(lambda: check(checker), 4, "custody_signature_invalid"))
            if rerun == "fresh":
                serve_pair(hosts, PRIMARY, second, OLDER)
        return verify(root, pair)

    monkeypatch.setattr(custody, "_verify", paused)
    path = jobs / "a.sealed.json"
    if rerun != "fresh":
        refused(lambda: create(sync_client(api), path), 4, "custody_signature_invalid")
        assert sealed == [] and list(jobs.iterdir()) == []
        assert sent(api) == [GET_KEY, GET_KEY] and len(other) == 1
        return
    assert create(sync_client(api), path).state == "accepted"
    assert read_job_file(path).key_evidence.custody_list == OLDER
    assert sealed == [1] and sent(api) == [GET_KEY, GET_KEY, POST]


def serve_ahead(hosts: TrustHosts, authority: Authority, raw: bytes,
                clock: dict[str, float] | None = None) -> None:
    """``raw`` from the mirror, logged one second after NOW; with ``clock``,
    the clock moves on by a second as the first check gets its bundle."""
    bundle = wire(authority.bundle(raw, at=NOW + 1))
    moved: list[int] = []

    def delivered(request: httpx.Request) -> httpx.Response:
        if clock is not None and not moved:
            moved.append(1)
            clock["now"] += 1
        return httpx.Response(200, content=bundle)

    hosts.serve(list_url(MIRROR), raw)
    hosts.routes[bundle_url(MIRROR)] = delivered


def ahead_of_the_clock(*digests: str) -> bytes:
    """A list issued 301 seconds after NOW: more than 5 minutes ahead of a
    check's clock at NOW, and within its times one second later."""
    return custody_list(issued_at=NOW + 301, expires_at=NOW + 86400, image_digests=sorted(digests))


@pytest.mark.parametrize("names_the_image", [False, True])
def test_a_newer_list_within_its_times_at_the_decision_is_the_one_decided_on(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, names_the_image: bool,
) -> None:
    # The mirror's list is newer, signed and logged, but at the check's
    # clock (NOW) it is issued more than 5 minutes ahead, so the check
    # chooses the primary's. The clock reaches NOW + 1 as the mirror's bundle
    # comes, and at the decision the newer list is within its times.
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    clock = engine_clock(monkeypatch)
    ahead = (ahead_of_the_clock(DIGEST, ELSEWHERE_DIGEST) if names_the_image
             else ahead_of_the_clock(ELSEWHERE_DIGEST))
    serve_ahead(hosts, packaged, ahead, clock)
    sealed = counted_seals(monkeypatch)
    path = jobs / "a.sealed.json"
    if not names_the_image:
        # Nothing is sealed with the older list: the key step runs once more,
        # chooses the newer list, and refuses the image it does not name.
        refused(lambda: create(sync_client(api), path), 5, "image_digest_not_in_custody_list")
        assert sealed == [] and list(jobs.iterdir()) == []
        assert sent(api) == [GET_KEY, GET_KEY]
        return
    assert create(sync_client(api), path).state == "accepted"
    assert read_job_file(path).key_evidence.custody_list == ahead
    assert sealed == [1] and sent(api) == [GET_KEY, GET_KEY, POST]


def test_a_check_keeps_each_list_that_verified_and_the_decision_chooses_among_them(
    packaged: Authority,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    ahead = ahead_of_the_clock(DIGEST)
    serve_ahead(hosts, packaged, ahead)
    checker = hosts.checker()
    key = check(checker)
    fresh = key.freshness
    assert fresh is not None and key.evidence is not None
    # Chosen at the check: the primary's list. Kept for the decision: both.
    assert key.evidence.custody_list == OLDER
    assert [(c.issued_at, c.sha256) for c in fresh.lists] == [
        (NOW - 3600, hashlib.sha256(OLDER).digest()), (NOW + 301, hashlib.sha256(ahead).digest())]
    assert trust.decide(checker, key, clock=lambda: float(NOW)).at == NOW

    def deciding_with(raw: bytes, now: int) -> trust.SealDecision:
        other = trust.parse_custody_list(raw)
        changed = dataclasses.replace(key, freshness=dataclasses.replace(
            fresh, lists=(*fresh.lists[:1], other)))
        return trust.decide(checker, changed, clock=lambda: float(now))

    # Other bytes at the chosen list's own time are a conflict; a newer list
    # past its expiry, or still ahead of the clock, is not chosen; an older
    # one never is.
    refused(lambda: deciding_with(custody_list(image_digests=[ELSEWHERE_DIGEST]), NOW), 4,
            "custody_list_conflict")
    expired = custody_list(issued_at=NOW - 1800, expires_at=NOW - 1)
    assert deciding_with(expired, NOW).at == NOW
    assert deciding_with(ahead_of_the_clock(DIGEST), NOW).at == NOW
    assert deciding_with(custody_list(issued_at=NOW - 7200), NOW).at == NOW
    refused(lambda: trust.decide(checker, key, clock=lambda: float(NOW + 1)), 4,
            "custody_list_newer")
    refused(lambda: trust.decide(checker, key, clock=lambda: float(NOW)), 4,
            "custody_list_superseded")
    # A list issued more than 5 minutes after its log time is kept for nothing.
    hosts.serve(bundle_url(MIRROR), wire(packaged.bundle(ahead, at=NOW)))
    kept = check(hosts.checker()).freshness
    assert kept is not None and [c.issued_at for c in kept.lists] == [NOW - 3600]


def test_evidence_that_expires_during_the_encapsulation_is_not_sealed_with(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    # The token expires one second after NOW. The decision passes at NOW, and
    # the clock reaches NOW + 1 inside the encapsulation, as it validates the
    # epoch's key: what the encapsulation made is dropped, and nothing is
    # sealed with it.
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    api.envelope = envelope(claim_changes=lambda c: c.update(exp=NOW + 1))
    clock = engine_clock(monkeypatch)
    validate = crypto.check_public_key
    entered: list[int] = []

    def slow_to_validate(suite: str, public: bytes) -> None:
        if not entered:
            entered.append(1)
            clock["now"] += 1
        validate(suite, public)

    monkeypatch.setattr(crypto, "check_public_key", slow_to_validate)
    sealed = counted_seals(monkeypatch)
    refused(lambda: create(sync_client(api), jobs / "a.sealed.json"), 2, "token_expired")
    assert entered == [1] and sealed == [] and list(jobs.iterdir()) == []
    assert sent(api) == [GET_KEY, GET_KEY]


def test_the_decision_applies_its_rules_at_a_fresh_reading_under_the_history_lock(
    packaged: Authority,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker()
    key = check(checker)
    offline = checker._offline
    assert offline is not None
    held: list[bool] = []

    def clock() -> float:
        held.append(offline._lock.locked())
        return float(NOW)

    decision = trust.decide(checker, key, clock=clock)
    # Two readings, both under the lock: the decision's, and the last look
    # once its work has returned.
    assert (decision.key, decision.at) == (key, NOW) and held == [True, True]
    assert not offline._lock.locked()
    # A key this checker did not check is not decided on.
    refused(lambda: trust.decide(hosts.checker(), key, clock=clock), 4, "no_evidence")
    without = trust.CheckedSealingKey(key.epoch, key.suite, key.key_id, key.public_key)
    refused(lambda: trust.decide(checker, without, clock=clock), 4, "no_evidence")
    # Each rule that time can change, at the second where it stops holding.
    fresh = key.freshness
    assert fresh is not None and (fresh.token_iat, fresh.list_issued_at) == (NOW - 60, NOW - 3600)

    def with_times(**changes: Any) -> trust.CheckedSealingKey:
        return dataclasses.replace(key, freshness=dataclasses.replace(fresh, **changes))

    window = key.epoch.seal_not_after - 61
    lasting = with_times(token_iat=window - 60, token_exp=window + 1800,
                         list_expires_at=window + 86400)
    assert trust.decide(checker, lasting, clock=lambda: float(window)).at == window
    refused(lambda: trust.decide(checker, lasting, clock=lambda: float(window + 1)), 6,
            "seal_window")
    rows: list[tuple[dict[str, int | None], int, int, int, str]] = [
        ({"token_exp": NOW + 5}, NOW + 5, NOW + 4, 2, "token_expired"),
        ({"token_iat": NOW + 61}, NOW, NOW + 1, 2, "token_from_future"),
        ({"token_exp": NOW + 86400}, NOW + 7141, NOW + 7140, 2, "token_too_old"),
        ({"token_nbf": NOW + 61}, NOW, NOW + 1, 2, "token_not_yet_valid"),
        ({"list_expires_at": NOW + 9}, NOW + 9, NOW + 8, 4, "custody_list_expired"),
        # A clock gone back since the check: the list (whose identity the
        # history holds) is then issued more than 5 minutes ahead of it.
        ({"token_iat": NOW - 4000, "token_nbf": None}, NOW - 3901, NOW - 3900, 4,
         "custody_list_future_clock"),
    ]

    def decided(changed: trust.CheckedSealingKey, now: int) -> trust.SealDecision:
        return trust.decide(checker, changed, clock=lambda: float(now))

    for changes, fails_at, holds_at, step, reason in rows:
        changed = with_times(**changes)
        refused(functools.partial(decided, changed, fails_at), step, reason)
        assert decided(changed, holds_at).at == holds_at


# --- what can wait comes before the final decision ----------------------------------------------


class KeptElsewhere:
    """A result key kept elsewhere, whose public key runs ``on_read`` as it is read."""

    def __init__(self, on_read: Callable[[], None]) -> None:
        self.suite = SUITE_X25519
        self._private, self._public = crypto.derive_key_pair(self.suite, os.urandom(32))
        self.name = "key-store/result-key"
        self.on_read = on_read
        self.reads = 0

    @property
    def public_key(self) -> bytes:
        self.reads += 1
        self.on_read()
        return self._public

    def decapsulate(self, enc: bytes) -> bytes:
        return crypto.decapsulate(self.suite, self._private, enc)


# Where a change is made: in each step a create prepares before its GET (the
# body's file, the randomness, the result key a caller passes in), in the
# header made for the checked key, and at the latest point before the history
# lock is taken for the final decision.
BEFORE_THE_GET = ("body-file", "randomness", "result-key")
AFTER_THE_CHECK = ("header", "before-the-lock")
# What a check refuses each change with.
CHANGES = {
    "token-expires": (2, "token_expired"),
    "list-expires": (4, "custody_list_expired"),
    "newer-list-without-the-image": (5, "image_digest_not_in_custody_list"),
    "root-replaced": (4, "custody_signature_invalid"),
}


@pytest.mark.parametrize("point", BEFORE_THE_GET + AFTER_THE_CHECK)
@pytest.mark.parametrize("change", ["none", *CHANGES])
def test_evidence_that_changes_while_a_create_prepares_is_not_sealed_to(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jobs: Path,
    change: str, point: str,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    # The token, or the list, expires a second after NOW.
    serve_pair(hosts, PRIMARY, packaged,
               custody_list(issued_at=NOW - 60, expires_at=NOW + 1)
               if change == "list-expires" else OLDER)
    api = api_standin(monkeypatch, hosts)
    if change == "token-expires":
        api.envelope = envelope(claim_changes=lambda c: c.update(exp=NOW + 1))
    clock = engine_clock(monkeypatch)
    checker = trust.production_checker()
    assert isinstance(checker, trust.ProductionSealingKeyChecker)
    check(checker)  # the root in use, and the list in the history
    offline = checker._offline
    assert offline is not None
    made: list[str] = []

    def make_the_change() -> None:
        if made:
            return
        made.append(change)
        if change in ("token-expires", "list-expires"):
            clock["now"] += 1
        elif change == "newer-list-without-the-image":
            # Another check accepts a newer list, which no longer names the image.
            serve_pair(hosts, PRIMARY, packaged,
                       custody_list(issued_at=NOW, image_digests=[ELSEWHERE_DIGEST]))
            refused(lambda: check(checker), 5, "image_digest_not_in_custody_list")
        elif change == "root-replaced":
            offline.use(root_of(Authority(), tmp_path))

    result_key: KeptElsewhere | None = None
    if point == "body-file":
        open_file = new_file

        @contextlib.contextmanager
        def changed_file(path: Path) -> Iterator[Any]:
            make_the_change()
            with open_file(path) as handle:
                yield handle

        monkeypatch.setattr(engine, "new_file", changed_file)
    elif point == "randomness":
        draw = engine._fresh_randomness

        def changed_randomness() -> Any:
            make_the_change()
            return draw()

        monkeypatch.setattr(engine, "_fresh_randomness", changed_randomness)
    elif point == "result-key":
        result_key = KeptElsewhere(make_the_change)
    elif point == "header":
        make_header = engine._header

        def changed_header(*args: Any, **kwargs: Any) -> bytes:
            make_the_change()
            return make_header(*args, **kwargs)

        monkeypatch.setattr(engine, "_header", changed_header)
    else:
        deciding = checker.deciding

        def changed_deciding(key: trust.CheckedSealingKey) -> Any:
            make_the_change()
            return deciding(key)

        monkeypatch.setattr(checker, "deciding", changed_deciding)
    # The check after encapsulation can also stop the body. Check entry
    # to encapsulation separately to catch a clock read before the lock.
    entered: list[int] = []
    encapsulate = crypto.encapsulate

    def counted(suite: str, public: bytes) -> crypto.KemOutput:
        entered.append(1)
        return encapsulate(suite, public)

    monkeypatch.setattr(crypto, "encapsulate", counted)
    sealed = counted_seals(monkeypatch)
    path = jobs / "a.sealed.json"

    def created() -> Any:
        return sync_client(api).batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                               job_file=path, result_key=result_key)

    if change == "none":
        assert created().state == "accepted" and made == ["none"]
        assert entered == [1]
        assert sealed == [1] and sent(api) == [GET_KEY, POST]
        return
    step, reason = CHANGES[change]
    refused(created, step, reason)
    assert made == [change] and sealed == [] and list(jobs.iterdir()) == []
    assert entered == []
    # Before the GET the check meets the change. After the check the final
    # decision does, and the key step runs once more from the GET, whose
    # check meets it too.
    assert sent(api) == ([GET_KEY] if point in BEFORE_THE_GET else [GET_KEY, GET_KEY])


def test_a_result_key_kept_elsewhere_is_read_once_before_the_get(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    gets_before: list[int] = []
    held = KeptElsewhere(lambda: gets_before.append(len(api.seen)))
    job = sync_client(api).batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                          job_file=jobs / "a.sealed.json", result_key=held)
    assert job.state == "accepted" and held.reads == 1 and gets_before == [0]
    assert read_job_file(jobs / "a.sealed.json").result_key.public_key == held._public


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_decision_and_the_start_of_the_seal_share_one_hold_of_the_lock(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    checker = trust.production_checker()
    assert isinstance(checker, trust.ProductionSealingKeyChecker)
    # Each step as it happens: whether the history lock is held, and whether
    # it runs on the thread of the test (the event loop's, for the async client).
    events: list[tuple[str, bool, bool]] = []

    def noted(event: str) -> None:
        offline = checker._offline
        events.append((event, offline is not None and offline._lock.locked(),
                       threading.current_thread() is threading.main_thread()))

    ready, check_first, deciding = checker.ready, checker.check, checker.deciding

    def noted_ready() -> None:
        noted("ready")
        ready()

    def noted_check(answer: bytes, *, now: int, suites: Any) -> trust.CheckedSealingKey:
        checked = check_first(answer, now=now, suites=suites)
        noted("checked")
        return checked

    @contextlib.contextmanager
    def noted_deciding(key: trust.CheckedSealingKey) -> Iterator[None]:
        with deciding(key):
            noted("decision")
            yield
        noted("released")

    monkeypatch.setattr(checker, "ready", noted_ready)
    monkeypatch.setattr(checker, "check", noted_check)
    monkeypatch.setattr(checker, "deciding", noted_deciding)
    draw, open_file, seal = engine._fresh_randomness, new_file, engine._seal_body

    def noted_randomness() -> Any:
        noted("randomness")
        drawn = draw()

        def encapsulate(suite: str, public: bytes) -> Any:
            noted("encapsulation")
            return drawn.encapsulate(suite, public)

        return dataclasses.replace(drawn, encapsulate=encapsulate)

    @contextlib.contextmanager
    def noted_file(path: Path) -> Iterator[Any]:
        noted("body file")
        with open_file(path) as handle:
            yield handle

    def noted_seal(*args: Any, **kwargs: Any) -> Any:
        noted("seal")
        return seal(*args, **kwargs)

    monkeypatch.setattr(engine, "_fresh_randomness", noted_randomness)
    monkeypatch.setattr(engine, "new_file", noted_file)
    monkeypatch.setattr(engine, "_seal_body", noted_seal)

    def handler(request: httpx.Request) -> httpx.Response:
        noted(request.method)
        return api.handler(request)

    path = jobs / "a.sealed.json"
    if driver == "sync":
        client = TrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                               client=httpx.Client(transport=httpx.MockTransport(handler)))
        assert create(client, path).state == "accepted"
    else:
        aclient = AsyncTrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                                     client=httpx.AsyncClient(
                                         transport=httpx.MockTransport(handler)))
        job = await aclient.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                           job_file=path)
        assert job.state == "accepted"
    # What can wait before the GET; the decision and the encapsulation under
    # one hold of the lock; the requests sealed once it is released. (The
    # check makes sure of its readiness too.)
    assert [(event, locked) for event, locked, _ in events] == [
        ("ready", False), ("randomness", False), ("body file", False), ("GET", False),
        ("ready", False), ("checked", False), ("decision", True), ("encapsulation", True),
        ("released", False), ("seal", False), ("POST", False),
    ]
    # The async client runs what can wait on the lock, the network or an
    # import off its event loop.
    off_the_loop = {"ready", "checked", "decision", "encapsulation", "released"}
    assert {event for event, _, on_loop in events if not on_loop} == (
        off_the_loop if driver == "async" else set())


async def test_an_async_check_runs_off_the_event_loop_and_a_cancelled_create_leaves_nothing(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    held, release, checked = threading.Event(), threading.Event(), threading.Event()
    key_set = hosts.routes[KEY_SET]

    def held_key_set(request: httpx.Request) -> httpx.Response:
        held.set()
        release.wait(3)
        return key_set(request)

    hosts.routes[KEY_SET] = held_key_set
    api = api_standin(monkeypatch, hosts)
    checker = trust.production_checker()
    check_first = checker.check

    def check_and_say_so(answer: bytes, *, now: int, suites: Any) -> trust.CheckedSealingKey:
        try:
            return check_first(answer, now=now, suites=suites)
        finally:
            checked.set()

    monkeypatch.setattr(checker, "check", check_and_say_so)
    sealed = counted_seals(monkeypatch)
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(api.handler)),
    )
    path = jobs / "a.sealed.json"
    task = asyncio.create_task(client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=path))
    for _ in range(500):
        if held.is_set():
            break
        await asyncio.sleep(0.01)
    # An unrelated coroutine goes on while the check's fetch is held.
    ticks = 0
    for _ in range(20):
        await asyncio.sleep(0.001)
        ticks += 1
    assert held.is_set() and not release.is_set() and not task.done() and ticks == 20
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    assert await asyncio.to_thread(checked.wait, 10)
    assert sealed == [] and list(jobs.iterdir()) == [] and sent(api) == [GET_KEY]


async def test_an_async_readiness_check_runs_off_the_event_loop_before_the_get(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    checker = trust.production_checker()
    held, release = threading.Event(), threading.Event()
    threads: list[threading.Thread] = []
    ready = checker.ready

    def held_ready() -> None:
        threads.append(threading.current_thread())
        held.set()
        release.wait(2)
        ready()

    monkeypatch.setattr(checker, "ready", held_ready)
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(api.handler)),
    )
    task = asyncio.create_task(client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=jobs / "a.sealed.json"))
    for _ in range(500):
        if held.is_set():
            break
        await asyncio.sleep(0.01)
    ticks = 0
    for _ in range(20):
        await asyncio.sleep(0.001)
        ticks += 1
    # While the readiness check is held, the event loop goes on and nothing is sent.
    assert held.is_set() and ticks == 20 and not task.done() and sent(api) == []
    assert threads[0] is not threading.main_thread()
    release.set()
    assert (await task).state == "accepted" and sent(api) == [GET_KEY, POST]


# Where the check is held when its call is cancelled: the first fetch, a
# fetch with others after it, and the last fetch before the root's refresh.
HELD_AT = {
    "key-set": KEY_SET,
    "primary-list": list_url(PRIMARY),
    "last-bundle": bundle_url(MIRROR),
}


@pytest.mark.parametrize("held", list(HELD_AT))
async def test_a_cancelled_async_create_stops_its_check_and_waits_for_it(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, held: str
) -> None:
    # The held host never answers, and nothing releases it: the cancellation
    # itself ends the fetch.
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    network.serve(KEY_SET, GOOD_KEYS)
    for host in (PRIMARY, MIRROR):
        pair = custody.Pair(NEWER, wire(packaged.bundle(NEWER)))
        network.serve(list_url(host), pair.raw)
        network.serve(bundle_url(host), pair.bundle)
    network.scripts[HELD_AT[held]] = [STALL]
    fetched = [KEY_SET, list_url(PRIMARY), bundle_url(PRIMARY), list_url(MIRROR),
               bundle_url(MIRROR)]
    refreshes: list[int] = []

    def refresh() -> Verifier:
        refreshes.append(1)
        raise OSError("no network in these tests")

    checker = trust.ProductionSealingKeyChecker(transport=network.transport(), refresh=refresh,
                                                monotonic=clock)
    monkeypatch.setattr(trust, "_SHARED_CHECKER", checker)
    monkeypatch.setattr(batches_module, "_clock", lambda: float(NOW))
    api = StandIn()
    api.envelope = envelope()
    ended = threading.Event()
    check_first = checker.check

    def check_and_say_so(answer: bytes, *, now: int, suites: Any) -> trust.CheckedSealingKey:
        try:
            return check_first(answer, now=now, suites=suites)
        finally:
            ended.set()

    monkeypatch.setattr(checker, "check", check_and_say_so)
    sealed = counted_seals(monkeypatch)
    client = AsyncTrustedRouter(
        api_key=API_KEY,
        base_url=f"{ROOT}/v1",
        telemetry=False,
        client=httpx.AsyncClient(transport=httpx.MockTransport(api.handler)),
    )
    task = asyncio.create_task(client.batches.create(
        endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=jobs / "a.sealed.json"))
    for _ in range(500):
        if network.stalling.is_set():
            break
        await asyncio.sleep(0.01)
    assert network.stalling.is_set() and not task.done()
    started = time.monotonic()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # The check ended before the cancellation went on, within a wait or two
    # of it, and no helper of it is left.
    assert ended.is_set() and time.monotonic() - started < 2.0
    assert trust_threads() == []
    network.join()
    # The client ended the stalled connection, and no later fetch or refresh began.
    assert network.stalls == ["shutdown"] and refreshes == []
    assert network.urls == fetched[:fetched.index(HELD_AT[held]) + 1]
    assert sealed == [] and list(jobs.iterdir()) == [] and sent(api) == [GET_KEY]


@pytest.mark.parametrize("ended_by", ["cancel", "loop-shutdown"])
def test_an_async_create_ended_during_its_check_returns_only_once_the_check_has(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jobs: Path,
    ended_by: str,
) -> None:
    # The check is held in its Sigstore refresh, which nothing interrupts. The
    # call is cancelled, or the event loop ends with it still running
    # (asyncio.run then cancels every task, the work's own included). Either
    # way it returns once the check has ended: nothing of the check (the root
    # put in use, the time of the refresh, the list history) changes later.
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    held, release = threading.Event(), threading.Event()
    root = root_of(packaged, tmp_path)

    def refresh() -> Verifier:
        held.set()
        release.wait(10)
        return root

    checker = hosts.checker(refresh=refresh)
    monkeypatch.setattr(trust, "_SHARED_CHECKER", checker)
    monkeypatch.setattr(batches_module, "_clock", lambda: float(NOW))
    api = StandIn()
    api.envelope = envelope()

    def state() -> tuple[object, ...]:
        offline = checker._offline
        held_by = None if offline is None else (offline._root, offline._newest)
        return checker._schedule, offline, held_by

    at_return: list[tuple[object, ...]] = []

    async def main() -> None:
        client = AsyncTrustedRouter(
            api_key=API_KEY,
            base_url=f"{ROOT}/v1",
            telemetry=False,
            client=httpx.AsyncClient(transport=httpx.MockTransport(api.handler)),
        )
        task = asyncio.create_task(client.batches.create(
            endpoint=ENDPOINT, model=MODEL, requests=REQUESTS, job_file=jobs / "a.sealed.json"))
        task.add_done_callback(lambda _: at_return.append(state()))
        for _ in range(500):
            if held.is_set():
                break
            await asyncio.sleep(0.01)
        assert held.is_set() and not task.done()
        threading.Timer(0.3, release.set).start()
        if ended_by == "cancel":
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(main())
    release.set()
    assert len(at_return) == 1 and at_return == [state()]
    assert list(jobs.iterdir()) == [] and sent(api) == [GET_KEY]


class Interrupt(BaseException):
    """What an interrupt raises in the middle of a call (as KeyboardInterrupt does)."""


def test_a_root_whose_install_is_interrupted_is_refreshed_again(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    clock = {"now": 1000.0}
    refreshes: list[float] = []

    def refresh() -> Verifier:
        refreshes.append(clock["now"])
        return root_of(packaged, tmp_path)

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    assert listed(checker) == OLDER and refreshes == [1000.0]
    recorded = checker._schedule
    clock["now"] += ROOT_MAX_AGE
    use = custody.OfflineVerifier.use

    def interrupted(self: custody.OfflineVerifier, root: Verifier) -> None:
        raise Interrupt

    monkeypatch.setattr(custody.OfflineVerifier, "use", interrupted)
    with pytest.raises(Interrupt):
        check(checker)
    # The refreshed root was not put in use, and nothing says that a refresh
    # succeeded: the refresh is still due, and the next check makes it.
    assert len(refreshes) == 2 and checker._schedule == recorded and checker._refresh_due()
    monkeypatch.setattr(custody.OfflineVerifier, "use", use)
    assert listed(checker) == OLDER and len(refreshes) == 3 and not checker._refresh_due()


def test_an_interrupt_at_the_get_leaves_no_file_behind(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    def interrupted(request: httpx.Request) -> httpx.Response:
        raise Interrupt

    key = KeyAnswer(packaged, monkeypatch, interrupted)
    with pytest.raises(Interrupt) as caught:
        create(key.client(), jobs / "a.sealed.json")
    # The body's file is opened before the GET: the call ends the create's
    # flow, and with it the file, even while the interrupt is still held.
    assert caught.value is not None and list(jobs.iterdir()) == []
    assert key.sealed == [] and sent(key.api) == [GET_KEY]


# --- the /sealing-key answer --------------------------------------------------------------------

ENVELOPE_LIMIT = 1024 * 1024
MARKER = "body-marker"


class Chunks(httpx.SyncByteStream):
    """A body sent in ``chunks``; it counts the bytes read and whether it was closed."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.read = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self.chunks:
            self.read += len(chunk)
            yield chunk

    def close(self) -> None:
        self.closed = True


class AsyncChunks(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.read = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            self.read += len(chunk)
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def pieces(data: bytes, size: int) -> list[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)]


class KeyAnswer:
    """The API stand-in, with ``route`` answering ``GET /sealing-key``, and the
    production checker's trust hosts serving all the evidence; it counts the
    refresh attempts and the seals."""

    def __init__(self, packaged: Authority, monkeypatch: pytest.MonkeyPatch,
                 route: Route) -> None:
        self.hosts = TrustHosts()
        serve_key_set(self.hosts)
        serve_pair(self.hosts, PRIMARY, packaged, OLDER)
        self.api = api_standin(monkeypatch, self.hosts)
        self.refreshes: list[int] = []

        def refresh() -> Verifier:
            self.refreshes.append(1)
            raise OSError("no network in these tests")

        monkeypatch.setattr(trust, "_SHARED_CHECKER", self.hosts.checker(refresh=refresh))
        self.sealed = counted_seals(monkeypatch)
        self.route = route
        self.client_headers: dict[str, str] = {}  # the clients' own default headers
        self.client_params: dict[str, str] = {}  # and their default query parameters

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/sealing-key":
            self.api.seen.append(request)
            return self.route(request)
        return self.api.handler(request)

    def client(self) -> TrustedRouter:
        return TrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                             client=httpx.Client(transport=httpx.MockTransport(self.handler),
                                                 headers=self.client_headers,
                                                 params=self.client_params))

    def async_client(self) -> AsyncTrustedRouter:
        return AsyncTrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                                  client=httpx.AsyncClient(
                                      transport=httpx.MockTransport(self.handler),
                                      headers=self.client_headers,
                                      params=self.client_params))

    def nothing_after(self, jobs: Path) -> None:
        """No trust request, refresh, sealing, file or POST after the answer."""
        assert self.hosts.seen == [] and self.refreshes == [] and self.sealed == []
        assert list(jobs.iterdir()) == [] and sent(self.api) == [GET_KEY]


@pytest.mark.parametrize("coding", ["identity", "gzip"])
def test_an_answer_past_1_mib_is_refused_at_check_1_as_it_streams(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, coding: str
) -> None:
    whole = envelope() + b" " * (ENVELOPE_LIMIT + 512 * 1024)
    sent_bytes = whole if coding == "identity" else gzip.compress(whole)
    body = Chunks(pieces(sent_bytes, 64 * 1024 if coding == "identity" else 1024))
    headers = {} if coding == "identity" else {"content-encoding": "gzip"}
    key = KeyAnswer(packaged, monkeypatch,
                    lambda request: httpx.Response(200, headers=headers, stream=body))
    error = refused(lambda: create(key.client(), jobs / "a.sealed.json"), 1,
                    "invalid_envelope")
    assert "exceeds" in str(error)
    # Given up at the chunk that took it past the limit, and closed.
    assert body.closed and body.read < len(sent_bytes)
    if coding == "identity":
        assert body.read <= ENVELOPE_LIMIT + 64 * 1024
    key.nothing_after(jobs)


async def test_an_async_answer_past_1_mib_is_refused_at_check_1_as_it_streams(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    whole = envelope() + b" " * (ENVELOPE_LIMIT + 512 * 1024)
    body = AsyncChunks(pieces(whole, 64 * 1024))
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(200, stream=body))
    client = AsyncTrustedRouter(api_key=API_KEY, base_url=f"{ROOT}/v1", telemetry=False,
                                client=httpx.AsyncClient(
                                    transport=httpx.MockTransport(key.handler)))
    with pytest.raises(SealingKeyError) as caught:
        await client.batches.create(endpoint=ENDPOINT, model=MODEL, requests=REQUESTS,
                                    job_file=jobs / "a.sealed.json")
    assert (caught.value.step, caught.value.reason) == (1, "invalid_envelope")
    assert body.closed and body.read <= ENVELOPE_LIMIT + 64 * 1024
    key.nothing_after(jobs)


@pytest.mark.parametrize("coding", ["gzip", "deflate", "x-gzip"])
def test_a_compressed_answer_is_decoded_within_the_limit(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, coding: str
) -> None:
    import zlib

    whole = envelope()
    compressed = zlib.compress(whole) if coding == "deflate" else gzip.compress(whole)
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, headers={"content-encoding": coding}, stream=Chunks(pieces(compressed, 100))))
    assert create(key.client(), jobs / "a.sealed.json").state == "accepted"
    assert key.sealed == [1]


def test_an_answer_that_does_not_decode_is_refused_at_check_1(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    compressed = gzip.compress(envelope())
    cases = {
        "cut short": ("gzip", [compressed[: len(compressed) // 2]]),
        "does not decode": ("gzip", [compressed[:10], b"\xff" * 64]),
        "trailing": ("gzip", [compressed, b"more"]),
        "coding": ("br", [compressed]),
    }
    said = {"cut short": "cut short", "does not decode": "does not decode",
            "trailing": "does not decode", "coding": "content coding"}
    for name, (coding, chunks) in cases.items():
        body = Chunks(chunks)
        key = KeyAnswer(packaged, monkeypatch, functools.partial(
            lambda request, coding, body: httpx.Response(
                200, headers={"content-encoding": coding}, stream=body),
            coding=coding, body=body))
        error = refused(functools.partial(create, key.client(), jobs / "a.sealed.json"), 1,
                        "invalid_envelope")
        assert body.closed and said[name] in str(error), name
        key.nothing_after(jobs)


def test_an_answer_not_in_its_form_is_refused_before_any_evidence_is_fetched(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    for raw in (b'{"document":"stand-in"}', b"<html>" + MARKER.encode() + b"</html>", b""):
        key = KeyAnswer(packaged, monkeypatch, functools.partial(
            lambda request, raw: httpx.Response(200, stream=Chunks([raw])), raw=raw))
        error = refused(functools.partial(create, key.client(), jobs / "a.sealed.json"), 1,
                        "invalid_envelope")
        assert MARKER not in str(error)
        key.nothing_after(jobs)


def test_an_answer_other_than_200_is_refused_with_its_status_alone(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    error_body = json.dumps({"error": {"code": f"https://example.invalid/{MARKER}",
                                       "message": MARKER}}).encode()
    body = Chunks([error_body])
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        503, headers={"content-type": "application/json"}, stream=body))
    error = refused(lambda: create(key.client(), jobs / "a.sealed.json"), 1,
                    "sealing_key_unavailable")
    assert "status 503" in str(error) and MARKER not in repr(error)
    assert body.read == 0 and body.closed
    key.nothing_after(jobs)


@pytest.mark.parametrize(
    "location",
    [f"http:relative/{MARKER}", f"https://xn--a.example/{MARKER}",
     f"https://exa\x80mple.test/{MARKER}"],
    ids=["not-a-url", "not-idna", "not-ascii"],
)
def test_a_redirect_this_client_cannot_read_is_no_answer(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, location: str
) -> None:
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        302, headers={b"location": location.encode("latin-1")}))
    error = refused(lambda: create(key.client(), jobs / "a.sealed.json"), 1,
                    "sealing_key_unavailable")
    assert "no answer" in str(error) and not any(MARKER in repr(e) for e in chain(error))
    key.nothing_after(jobs)


def chain(error: BaseException) -> list[BaseException]:
    """``error`` and every exception it carries, as cause or as context."""
    seen: list[BaseException] = []
    pending: list[BaseException | None] = [error]
    while pending:
        current = pending.pop()
        if current is None or any(current is e for e in seen):
            continue
        seen.append(current)
        pending += [current.__cause__, current.__context__]
    return seen


def carried(error: BaseException) -> str:
    """What ``error``, and each exception it carries, hold, as text."""
    return "".join(repr(e) + repr(e.args) + repr(getattr(e, "__dict__", {}))
                   for e in chain(error))


REPLIES = {
    "duplicate-member": f'{{"document":"{MARKER}","document":"{MARKER}"}}'.encode(),
    "incomplete": f'{{"document":"{MARKER}'.encode(),
}


@pytest.mark.parametrize("reply", list(REPLIES))
def test_a_reply_that_does_not_parse_carries_nothing_of_itself(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, reply: str
) -> None:
    raw = REPLIES[reply]
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, stream=Chunks([raw])))
    error = refused(lambda: create(key.client(), jobs / "a.sealed.json"), 1, "invalid_envelope")
    assert chain(error) == [error] and MARKER not in carried(error)
    key.nothing_after(jobs)
    # The key set of check 2, likewise.
    hosts = TrustHosts()
    hosts.serve(KEY_SET, raw)
    error = refused(lambda: check(hosts.checker()), 2, "attestation_keys_unavailable")
    assert chain(error) == [error] and MARKER not in carried(error)


class Failing(httpx.SyncByteStream):
    """A body whose reading fails after its first chunk."""

    def __init__(self, error: Exception) -> None:
        self.error = error
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        yield b'{"docu'
        raise self.error

    def close(self) -> None:
        self.closed = True


class AsyncFailing(httpx.AsyncByteStream):
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"docu'
        raise self.error

    async def aclose(self) -> None:
        self.closed = True


FAILURES: dict[str, Callable[[], Exception]] = {
    "os-error": lambda: OSError(MARKER),
    "read-error": lambda: httpx.ReadError(MARKER),
}


async def created_by(driver: str, key: KeyAnswer, path: Path) -> Any:
    """``create`` through the sync or the async client."""
    if driver == "sync":
        return create(key.client(), path)
    return await key.async_client().batches.create(endpoint=ENDPOINT, model=MODEL,
                                                   requests=REQUESTS, job_file=path)


async def refused_by(driver: str, key: KeyAnswer, path: Path, step: int, reason: str
                     ) -> SealingKeyError:
    with pytest.raises(SealingKeyError) as caught:
        await created_by(driver, key, path)
    assert (caught.value.step, caught.value.reason) == (step, reason), str(caught.value)
    return caught.value


@pytest.mark.parametrize("failure", list(FAILURES))
@pytest.mark.parametrize("where", ["transport", "stream"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_a_get_that_fails_on_its_way_is_refused_at_check_1_with_nothing_of_it(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str, where: str,
    failure: str,
) -> None:
    streams: list[Failing | AsyncFailing] = []

    def route(request: httpx.Request) -> httpx.Response:
        if where == "transport":
            raise FAILURES[failure]()
        stream = (Failing if driver == "sync" else AsyncFailing)(FAILURES[failure]())
        streams.append(stream)
        return httpx.Response(200, stream=stream)

    key = KeyAnswer(packaged, monkeypatch, route)
    error = await refused_by(driver, key, jobs / "a.sealed.json", 1, "sealing_key_unavailable")
    assert "no answer" in str(error) and MARKER not in carried(error)
    assert all(stream.closed for stream in streams) and len(streams) == (where == "stream")
    key.nothing_after(jobs)


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_key_get_asks_only_for_the_codings_check_1_reads(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str
) -> None:
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, content=envelope()))
    # A client whose own default asks for brotli and zstd too, as httpx's
    # does where their decoders are installed.
    key.client_headers = {"accept-encoding": "br, zstd, gzip, deflate"}
    assert (await created_by(driver, key, jobs / "a.sealed.json")).state == "accepted"
    gets = [request for request in key.api.seen if request.url.path == "/sealing-key"]
    assert [request.headers["accept-encoding"] for request in gets] == [
        "identity, gzip, deflate"]


@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_the_key_get_carries_none_of_the_clients_query_parameters(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str
) -> None:
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, content=envelope()))
    # A client that adds its own query parameters to every request it sends.
    key.client_params = {"marker": MARKER}
    assert (await created_by(driver, key, jobs / "a.sealed.json")).state == "accepted"
    gets = [request for request in key.api.seen if request.url.path == "/sealing-key"]
    assert [str(request.url) for request in gets] == [f"{ROOT}/sealing-key"]
    # The batch route's own requests keep them, as every other call of the SDK
    # does: what is held to the call is the route and the API key.
    posts = [request for request in key.api.seen if request.method == "POST"]
    assert [str(request.url) for request in posts] == [
        f"{ROOT}/api/beta/batches?marker={MARKER}"]


def gzip_of_size(data: bytes, size: int) -> bytes:
    """``data`` in gzip, exactly ``size`` bytes as sent: in stored blocks,
    then empty ones, and a name in the gzip header of the length that makes
    up the rest."""

    def stored(chunk: bytes, final: int) -> bytes:
        return bytes([final]) + struct.pack("<HH", len(chunk), len(chunk) ^ 0xFFFF) + chunk

    blocks = b"".join(stored(data[i:i + 0xFFFF], 0) for i in range(0, len(data), 0xFFFF))
    trailer = struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)
    spare = size - (10 + len(blocks) + 5 + 8)
    name = (spare - 1) % 5 + 1  # with its closing zero byte
    header = b"\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\xff" + b"n" * (name - 1) + b"\x00"
    out = header + blocks + stored(b"", 0) * ((spare - name) // 5) + stored(b"", 1) + trailer
    assert len(out) == size and gzip.decompress(out) == data
    return out


def padded(size: int) -> bytes:
    """The stand-in's answer, with spaces after it to ``size`` bytes."""
    raw = envelope()
    return raw + b" " * (size - len(raw))


SENT_LIMIT = 2 * ENVELOPE_LIMIT


@pytest.mark.parametrize("coding", ["identity", "gzip"])
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_an_answer_at_exactly_its_limits_is_taken(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str, coding: str
) -> None:
    # 1 MiB decoded; and in gzip, 2 MiB as sent as well.
    whole = padded(ENVELOPE_LIMIT)
    sent_bytes = whole if coding == "identity" else gzip_of_size(whole, SENT_LIMIT)
    headers = {} if coding == "identity" else {"content-encoding": "gzip"}
    chunks = pieces(sent_bytes, 64 * 1024)
    body: Chunks | AsyncChunks = Chunks(chunks) if driver == "sync" else AsyncChunks(chunks)
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, headers=headers, stream=body))
    assert (await created_by(driver, key, jobs / "a.sealed.json")).state == "accepted"
    assert key.sealed == [1] and body.read == len(sent_bytes) and body.closed


ENDINGS = {
    "cut-short": (200, lambda c: [c[: len(c) // 2]], "invalid_envelope", "cut short"),
    "trailing-data": (200, lambda c: [c, b"more"], "invalid_envelope", "does not decode"),
    "not-200": (503, lambda c: [c], "sealing_key_unavailable", "status 503"),
}


@pytest.mark.parametrize("ending", list(ENDINGS))
@pytest.mark.parametrize("driver", ["sync", "async"])
async def test_both_clients_refuse_an_answer_cut_short_followed_by_more_or_not_200(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, driver: str, ending: str
) -> None:
    status, chunks_of, reason, said = ENDINGS[ending]
    chunks = chunks_of(gzip.compress(envelope()))
    body: Chunks | AsyncChunks = Chunks(chunks) if driver == "sync" else AsyncChunks(chunks)
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        status, headers={"content-encoding": "gzip"}, stream=body))
    error = await refused_by(driver, key, jobs / "a.sealed.json", 1, reason)
    assert said in str(error) and body.closed
    assert body.read == (0 if status != 200 else sum(map(len, chunks)))
    key.nothing_after(jobs)


# --- each trust fetch's deadline ----------------------------------------------------------------


class Late(httpx.SyncByteStream):
    """A body whose bytes arrive at second 9, and whose end at second 18."""

    def __init__(self, body: bytes, clock: dict[str, float]) -> None:
        self.body = body
        self.clock = clock

    def __iter__(self) -> Iterator[bytes]:
        self.clock["now"] += 9
        yield self.body
        self.clock["now"] += 9


@pytest.mark.parametrize("target", ["key-set", "primary", "mirror"])
def test_a_body_that_ends_after_the_deadline_is_not_used(
    packaged: Authority, target: str
) -> None:
    hosts, clock = TrustHosts(), {"now": 0.0}
    serve_key_set(hosts)
    primary = serve_pair(hosts, PRIMARY, packaged, NEWER if target == "primary" else OLDER)
    mirror = serve_pair(hosts, MIRROR, packaged, NEWER if target == "mirror" else OLDER)
    url, body = {
        "key-set": (KEY_SET, GOOD_KEYS),
        "primary": (list_url(PRIMARY), primary.raw),
        "mirror": (list_url(MIRROR), mirror.raw),
    }[target]
    hosts.routes[url] = lambda request: httpx.Response(200, stream=Late(body, clock))
    checker = hosts.checker(monotonic=lambda: clock["now"])
    if target == "key-set":
        refused(lambda: check(checker), 2, "attestation_keys_unavailable")
    else:
        assert listed(checker) == OLDER


def scripted_checker(network: ScriptedNetwork, clock: SkippingClock
                     ) -> trust.ProductionSealingKeyChecker:
    return trust.ProductionSealingKeyChecker(transport=network.transport(), refresh=no_refresh,
                                             monotonic=clock)


def test_headers_that_are_slow_to_come_are_given_up_at_the_deadline() -> None:
    # Three header reads of 9 seconds each: the second is still waiting when
    # the 10 seconds are up, and the fetch gives it up there, at its next wait.
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    network.scripts[KEY_SET] = [9, b"HTTP/1.1 200 OK\r\n", 9, STALL,
                                b"content-length: 2\r\n", 9, b"\r\n{}"]
    started = time.monotonic()
    refused(lambda: check(scripted_checker(network, clock)), 2, "attestation_keys_unavailable")
    network.join()
    assert network.stalls == ["shutdown"]
    assert time.monotonic() - started < network.stall_seconds


def test_a_body_that_stalls_just_before_the_deadline_is_given_up_there(
    packaged: Authority,
) -> None:
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    network.serve(KEY_SET, GOOD_KEYS)
    newer = custody.Pair(NEWER, wire(packaged.bundle(NEWER)))
    older = custody.Pair(OLDER, wire(packaged.bundle(OLDER)))
    head = f"HTTP/1.1 200 OK\r\ncontent-length: {len(newer.raw)}\r\n\r\n".encode()
    network.scripts[list_url(PRIMARY)] = [head + newer.raw[:10], 9.9, STALL, newer.raw[10:]]
    network.serve(bundle_url(PRIMARY), newer.bundle)
    network.serve(list_url(MIRROR), older.raw)
    network.serve(bundle_url(MIRROR), older.bundle)
    started = time.monotonic()
    assert listed(scripted_checker(network, clock)) == OLDER
    network.join()
    assert network.stalls == ["shutdown"]
    assert time.monotonic() - started < network.stall_seconds
    assert network.urls == [KEY_SET, list_url(PRIMARY), list_url(MIRROR), bundle_url(MIRROR)]


def test_a_fetch_in_time_over_the_scripted_network_is_used(packaged: Authority) -> None:
    # The positive control for the two tests above: the same network, in time.
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    network.serve(KEY_SET, GOOD_KEYS)
    newer = custody.Pair(NEWER, wire(packaged.bundle(NEWER)))
    network.scripts[list_url(PRIMARY)] = [9, answer(newer.raw)]
    network.serve(bundle_url(PRIMARY), newer.bundle)
    assert listed(scripted_checker(network, clock)) == NEWER
    network.join()


def test_a_fetch_starts_its_timeouts_at_the_time_that_remains() -> None:
    readings = iter([100.0, 103.0])
    deadline = trust._Deadline(lambda: next(readings))
    assert deadline.timeout() == httpx.Timeout(7.0)


def serve_scripted(network: ScriptedNetwork, packaged: Authority) -> None:
    """The key set, the newer list from the primary and the older from the mirror."""
    network.serve(KEY_SET, GOOD_KEYS)
    for host, raw in ((PRIMARY, NEWER), (MIRROR, OLDER)):
        network.serve(list_url(host), raw)
        network.serve(bundle_url(host), wire(packaged.bundle(raw)))


PRIMARY_HOST, MIRROR_HOST, KEY_SET_HOST = (
    httpx.URL(url).host for url in (PRIMARY, MIRROR, KEY_SET))


def lookups_all_free() -> bool:
    """Whether every name lookup the fetches may run at once is free again."""
    taken = [trust._lookups.acquire(blocking=False) for _ in range(trust._MAX_LOOKUPS + 1)]
    for got in taken:
        if got:
            trust._lookups.release()
    return taken == [True] * trust._MAX_LOOKUPS + [False]


def test_a_name_lookup_that_does_not_return_is_given_up_and_the_mirror_used(
    packaged: Authority,
) -> None:
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    serve_scripted(network, packaged)
    # The primary's lookup lets the fetch's 10 seconds pass, and does not return.
    network.lookups[PRIMARY_HOST] = [FETCH_SECONDS + 1, STALL]
    started = time.monotonic()
    try:
        assert listed(scripted_checker(network, clock)) == OLDER
        elapsed = time.monotonic() - started
        # The one helper left is the lookup, which cannot be interrupted.
        assert trust_threads() == ["trustedrouter-trust-lookup"]
    finally:
        network.release()
    for _ in range(500):
        if not trust_threads():
            break
        time.sleep(0.01)
    assert trust_threads() == [] and elapsed < network.stall_seconds
    network.join()
    # Its late answer was dropped: nothing connected to the primary.
    assert network.looked_up == [KEY_SET_HOST, PRIMARY_HOST, MIRROR_HOST, MIRROR_HOST]
    assert network.connected == [KEY_SET_HOST, MIRROR_HOST, MIRROR_HOST]
    assert network.urls == [KEY_SET, list_url(MIRROR), bundle_url(MIRROR)]
    assert lookups_all_free()


def test_a_handshake_that_stalls_is_given_up_at_the_deadline_and_the_mirror_used(
    packaged: Authority,
) -> None:
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    serve_scripted(network, packaged)
    # The primary takes the client's hello, lets 11 seconds pass, and answers nothing.
    network.stalled_handshakes[PRIMARY_HOST] = FETCH_SECONDS + 1
    started = time.monotonic()
    assert listed(scripted_checker(network, clock)) == OLDER
    elapsed = time.monotonic() - started
    network.join()
    assert network.stalls == ["shutdown"] and elapsed < network.stall_seconds
    assert trust_threads() == [] and lookups_all_free()
    assert network.urls == [KEY_SET, list_url(MIRROR), bundle_url(MIRROR)]


def test_each_address_is_tried_with_the_time_that_remains() -> None:
    clock = {"now": 100.0}
    tried: list[float | None] = []

    class ThreeAddresses(trust._TrustTransport):
        def _lookup(self, host: str, port: int) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{n}", port))
                    for n in (1, 2, 3)]

        def _connect(self, sock: socket.socket, address: Any) -> None:
            tried.append(sock.gettimeout())
            clock["now"] += 6  # each attempt takes 6 seconds, then fails
            raise TimeoutError

    with trust._Deadline(lambda: clock["now"]) as deadline, pytest.raises(trust._Unanswered):
        ThreeAddresses()._connected("trust.test", 443, deadline)
    # The third address would start after the 10 seconds: it is not tried.
    assert tried == [10.0, 4.0] and trust_threads() == []


def test_past_the_lookups_that_may_run_at_once_a_fetch_gets_no_answer() -> None:
    taken = [trust._lookups.acquire(blocking=False) for _ in range(trust._MAX_LOOKUPS)]
    try:
        assert all(taken)
        started: list[int] = []

        def lookup() -> list[Any]:
            started.append(1)
            return []

        with trust._Deadline(time.monotonic) as deadline, pytest.raises(trust._Unanswered):
            trust._looked_up(lookup, deadline)
        assert started == [] and trust_threads() == []
    finally:
        for _ in taken:
            trust._lookups.release()


def test_a_lookup_whose_thread_ends_late_is_given_up_with_its_fetch() -> None:
    # The lookup answers at once, but its thread ends only once a finalizer
    # of one of its thread-local values returns. The fetch waits for that as
    # for any stage of it: until its call is stopped.
    ending, local = threading.Event(), threading.local()

    class EndsLate:
        def __del__(self) -> None:
            ending.wait(5)

    def lookup() -> list[Any]:
        local.value = EndsLate()
        return []

    stop = threading.Event()
    stopper, releaser = threading.Timer(0.2, stop.set), threading.Timer(2.0, ending.set)
    stopper.start()
    releaser.start()
    started = time.monotonic()
    try:
        with trust._Deadline(time.monotonic, stop) as deadline, pytest.raises(trust._Unanswered):
            trust._looked_up(lookup, deadline)
        assert time.monotonic() - started < 1.5
    finally:
        ending.set()
        releaser.cancel()
        for _ in range(500):
            if not trust_threads():
                break
            time.sleep(0.01)
    assert trust_threads() == []


def test_each_fetch_closes_its_connection_with_its_response(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    serve_scripted(network, packaged)
    opened: list[trust._Connection] = []
    closed: list[trust._Connection] = []
    open_first, close_first = trust._Connection.__init__, trust._Connection.close

    def opening(self: trust._Connection, sock: socket.socket, deadline: Any) -> None:
        opened.append(self)
        open_first(self, sock, deadline)

    def closing(self: trust._Connection) -> None:
        closed.append(self)
        close_first(self)

    monkeypatch.setattr(trust._Connection, "__init__", opening)
    monkeypatch.setattr(trust._Connection, "close", closing)
    assert listed(scripted_checker(network, clock)) == NEWER
    network.join()
    # One connection for each of the five fetches, each closed by the client
    # once its response was read: none is kept for the next fetch.
    assert len(opened) == len(network.urls) == 5
    assert all(connection in closed for connection in opened)
    assert all(connection._sock.fileno() == -1 for connection in opened)


# What a host that is not an HTTP server sends: a reply in no form HTTP has,
# or nothing at all before it ends the connection.
NOT_HTTP: dict[str, list[object]] = {"garbled": [b"not an answer\r\n\r\n"], "nothing": []}


@pytest.mark.parametrize("reply", list(NOT_HTTP))
def test_a_host_that_does_not_answer_in_http_gives_no_answer_and_the_mirror_is_used(
    packaged: Authority, reply: str
) -> None:
    clock = SkippingClock()
    network = ScriptedNetwork(clock)
    serve_scripted(network, packaged)
    network.scripts[list_url(PRIMARY)] = NOT_HTTP[reply]
    assert listed(scripted_checker(network, clock)) == OLDER
    network.join()
    assert trust_threads() == [] and lookups_all_free()
    assert network.urls == [KEY_SET, list_url(PRIMARY), list_url(MIRROR), bundle_url(MIRROR)]


def test_a_fetch_whose_call_was_stopped_sends_nothing() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, content=b"{}")

    stop = threading.Event()
    stop.set()
    with trust.trust_client(httpx.MockTransport(handler)) as client, trust.stopping_on(stop):
        assert trust._fetched(client, KEY_SET, limit=KEY_SET_LIMIT, clock=time.time) is None
    assert seen == []


# --- what a fetch can raise ---------------------------------------------------------------------

BAD_LOCATIONS = [f"http:relative/{MARKER}", f"https://xn--a.example/{MARKER}",
                 f"https://exa\x80mple.test/{MARKER}"]


@pytest.mark.parametrize("location", BAD_LOCATIONS, ids=["not-a-url", "not-idna", "not-ascii"])
@pytest.mark.parametrize("target", ["key-set", "primary", "mirror"])
def test_a_response_this_client_cannot_read_is_an_unanswered_fetch(
    packaged: Authority, target: str, location: str
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, NEWER if target == "primary" else OLDER)
    serve_pair(hosts, MIRROR, packaged, NEWER if target == "mirror" else OLDER)
    url = {"key-set": KEY_SET, "primary": list_url(PRIMARY), "mirror": list_url(MIRROR)}[target]
    hosts.routes[url] = lambda request: httpx.Response(
        302, headers={b"location": location.encode("latin-1")})
    checker = hosts.checker()
    if target == "key-set":
        error = refused(lambda: check(checker), 2, "attestation_keys_unavailable")
        assert not any(MARKER in repr(e) for e in chain(error))
        assert all(isinstance(e, (SealingKeyError, trust._Unanswered)) for e in chain(error))
    else:
        # The other host is still asked, and its list is used.
        assert listed(checker) == OLDER
    with pytest.raises(trust._Unanswered) as caught:
        trust._fetch(trust.trust_client(httpx.MockTransport(hosts.handler)), url,
                     limit=KEY_SET_LIMIT, clock=time.monotonic)
    assert caught.value.__context__ is None and caught.value.__cause__ is None


# --- the Sigstore root's schedule ---------------------------------------------------------------


def test_a_slow_failed_refresh_is_tried_again_10_minutes_after_it_ended(
    packaged: Authority,
) -> None:
    clock = {"now": 1000.0}
    calls: list[float] = []

    def slow_failure() -> Verifier:
        calls.append(clock["now"])
        clock["now"] += 42
        raise OSError("no network in these tests")

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=slow_failure, clock=lambda: clock["now"])
    assert listed(checker) == OLDER and calls == [1000.0]
    clock["now"] = 1042.0 + 10 * 60 - 1
    assert listed(checker) == OLDER and calls == [1000.0]
    clock["now"] = 1042.0 + 10 * 60
    assert listed(checker) == OLDER and calls == [1000.0, 1642.0]


def test_with_neither_root_a_failed_refresh_still_waits_10_minutes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No packaged root (an empty store) and a refresh that fails.
    original = importlib.resources.files
    monkeypatch.setattr(importlib.resources, "files", lambda package: tmp_path
                        if package == "sigstore._store" else original(package))
    clock = {"now": 1000.0}
    calls: list[float] = []

    def failure() -> Verifier:
        calls.append(clock["now"])
        raise OSError("no network in these tests")

    hosts = TrustHosts()
    serve_key_set(hosts)
    checker = hosts.checker(refresh=failure, clock=lambda: clock["now"])
    for at, attempts in [(1000.0, 1), (1042.0, 1), (1599.0, 1), (1600.0, 2)]:
        clock["now"] = at
        refused(lambda: check(checker), 4, "sigstore_root_unavailable")
        assert len(calls) == attempts, at


def test_a_clock_gone_back_makes_the_refresh_due(packaged: Authority, tmp_path: Path) -> None:
    clock = {"now": 100_000.0}
    calls: list[float] = []

    def refresh() -> Verifier:
        calls.append(clock["now"])
        return root_of(packaged, tmp_path)

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    assert listed(checker) == OLDER and calls == [100_000.0]
    clock["now"] = 99_999.0
    assert listed(checker) == OLDER and calls == [100_000.0, 99_999.0]


def test_the_schedule_follows_the_wall_clock_not_the_monotonic_one(
    packaged: Authority,
) -> None:
    # A machine that slept: the wall clock moved on, the monotonic one did not.
    wall = {"now": 1000.0}
    calls: list[float] = []
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)

    def failure() -> Verifier:
        calls.append(wall["now"])
        raise OSError("no network in these tests")

    checker = hosts.checker(refresh=failure, clock=lambda: wall["now"], monotonic=lambda: 0.0)
    assert listed(checker) == OLDER and len(calls) == 1
    wall["now"] += 10 * 60
    assert listed(checker) == OLDER and len(calls) == 2
    parameters = inspect.signature(trust.ProductionSealingKeyChecker).parameters
    assert parameters["clock"].default is time.time
    assert parameters["monotonic"].default is time.monotonic


# --- what a refusal says about the root ---------------------------------------------------------


def test_a_refreshed_root_kept_after_a_failed_update_is_named_as_possibly_outdated(
    packaged: Authority, tmp_path: Path
) -> None:
    earlier, later = Authority(), Authority()
    clock = {"now": 1000.0}
    answers: list[Callable[[], Verifier]] = [lambda: root_of(earlier, tmp_path), no_refresh]

    def refresh() -> Verifier:
        return answers.pop(0)()

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, earlier, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    assert listed(checker) == OLDER
    # 12 hours on, the update fails; a list signed under another root does not verify.
    clock["now"] += ROOT_MAX_AGE + 1
    serve_pair(hosts, PRIMARY, later, NEWER)
    error = refused(lambda: check(checker), 4, "custody_signature_invalid")
    assert str(error).endswith(
        ". The Sigstore root could not be updated: the root in use may be outdated")
    assert answers == []


@pytest.mark.parametrize("unverified_first", [True, False])
def test_the_note_on_the_root_stays_whatever_the_order_of_the_failures(
    packaged: Authority, unverified_first: bool
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    # A pair signed under another root, and a pair whose bundle is not one.
    unverified, malformed = (PRIMARY, MIRROR) if unverified_first else (MIRROR, PRIMARY)
    serve_pair(hosts, unverified, Authority(), NEWER)
    hosts.serve(list_url(malformed), OLDER)
    hosts.serve(bundle_url(malformed), b"{}")
    error = refused(lambda: check(hosts.checker()), 4,
                    "invalid_custody_bundle" if unverified_first else "custody_signature_invalid")
    assert str(error).endswith(
        ". The Sigstore root could not be updated: the packaged Sigstore root may be outdated")


def test_a_failure_that_is_not_a_signature_says_nothing_of_the_root(packaged: Authority) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    hosts.serve(list_url(PRIMARY), OLDER)
    hosts.serve(bundle_url(PRIMARY), b"{}")
    error = refused(lambda: check(hosts.checker()), 4, "invalid_custody_bundle")
    assert "Sigstore root" not in str(error)


@pytest.mark.parametrize("meanwhile", ["update-fails", "root-replaced"])
def test_the_note_on_the_root_is_read_as_the_refusal_is_made(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, meanwhile: str
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, Authority(), NEWER)  # signed under a root no checker here holds
    refreshed = Authority()
    if meanwhile == "update-fails":
        # The refresh succeeded: the root in use is up to date as the check begins.
        checker = hosts.checker(refresh=lambda: root_of(refreshed, tmp_path))
    else:
        # The refresh failed: the packaged root is in use, as possibly outdated.
        checker = hosts.checker()
    verify = custody._verify

    def meanwhile_verified(root: Any, pair: custody.Pair) -> int:
        offline = checker._offline
        assert offline is not None
        if meanwhile == "update-fails":
            offline.update_failed()  # another check's update of this root fails
        else:
            offline.use(root_of(refreshed, tmp_path))  # another check puts a new root in use
        return verify(root, pair)

    monkeypatch.setattr(custody, "_verify", meanwhile_verified)
    error = refused(lambda: check(checker), 4, "custody_signature_invalid")
    if meanwhile == "update-fails":
        # The same root, whose update has failed since: the refusal says so.
        assert str(error).endswith(
            ". The Sigstore root could not be updated: the root in use may be outdated")
    else:
        # Another root since: the refusal speaks of the one that verified the list.
        assert str(error).endswith(
            ". The Sigstore root could not be updated: the packaged Sigstore root may be outdated")


# --- concurrency, fork, and the pairs -----------------------------------------------------------


def test_concurrent_first_use_makes_one_refresh_one_client_and_one_history(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    serve_pair(hosts, MIRROR, packaged, NEWER)
    refreshes: list[int] = []
    clients: list[int] = []
    build = trust.trust_client

    def refresh() -> Verifier:
        refreshes.append(1)
        time.sleep(0.05)  # long enough for the others to queue behind it
        raise OSError("no network in these tests")

    def counted_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
        clients.append(1)
        time.sleep(0.05)  # and here too
        return build(transport)

    monkeypatch.setattr(trust, "trust_client", counted_client)
    monkeypatch.setattr(trust, "_SHARED_CHECKER", hosts.checker(refresh=refresh))
    barrier = threading.Barrier(8)
    keys: list[trust.CheckedSealingKey] = []
    errors: list[BaseException] = []

    def first_use() -> None:
        barrier.wait()
        try:
            keys.append(trust.production_checker().check(envelope(), now=NOW, suites=SUITES))
        except BaseException as exc:  # noqa: BLE001 -- Reported below, with every thread's.
            errors.append(exc)

    threads = [threading.Thread(target=first_use) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == [] and len(keys) == 8
    assert refreshes == [1] and clients == [1]
    # One history: every check took the newer list, and every key is decided on.
    assert {key.evidence.custody_list for key in keys if key.evidence} == {NEWER}
    for key in keys:
        assert trust.decide(trust.production_checker(), key, clock=lambda: float(NOW)).key is key


@pytest.mark.skipif(not hasattr(os, "fork"), reason="fork is POSIX only")
def test_a_forked_child_has_new_locks_and_no_client_and_keeps_the_history(
    packaged: Authority,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, NEWER)
    checker = hosts.checker()
    key = check(checker)
    offline = checker._offline
    assert offline is not None and checker._client is not None
    # Another thread holds every lock at the fork.
    locks = [checker._client_lock, checker._root_lock, offline._lock]
    holding, done = threading.Event(), threading.Event()

    def hold() -> None:
        for lock in locks:
            lock.acquire()
        holding.set()
        done.wait(30)
        for lock in locks:
            lock.release()

    holder = threading.Thread(target=hold)
    holder.start()
    assert holding.wait(10)
    try:
        with warnings.catch_warnings():
            # Python warns of a fork with other threads running: here, that is the point.
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:  # the child: it reports by its exit status alone
            signal.alarm(10)  # and, however it goes, it ends within 10 seconds
            code = 1
            try:
                newest = offline._newest
                if all(lock.acquire(timeout=2) for lock in
                       (checker._client_lock, checker._root_lock, offline._lock)) \
                        and checker._client is None and newest is not None \
                        and newest.sha256 == hashlib.sha256(NEWER).digest():
                    code = 0
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert status == 0
    finally:
        done.set()
        holder.join()
    assert key.evidence is not None and checker._client is not None


@pytest.mark.skipif(not hasattr(os, "fork"), reason="fork is POSIX only")
def test_a_child_forked_between_a_refresh_and_its_root_put_in_use_refreshes_again(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    clock = {"now": 1000.0}
    roots = [lambda: root_of(packaged, tmp_path), lambda: root_of(Authority(), tmp_path)]
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    checker = hosts.checker(refresh=lambda: roots.pop(0)(), clock=lambda: clock["now"])
    assert listed(checker) == OLDER
    offline = checker._offline
    assert offline is not None and checker._schedule == (1000.0, False)
    # 12 hours on, a refresh returns a new root while another thread holds the
    # history: putting the new root in use waits for it.
    clock["now"] += ROOT_MAX_AGE
    use, using = offline.use, threading.Event()

    def noted_use(verifier: Verifier) -> None:
        using.set()
        use(verifier)

    monkeypatch.setattr(offline, "use", noted_use)
    holding, done = threading.Event(), threading.Event()

    def hold() -> None:
        with offline._lock:
            holding.set()
            done.wait(30)

    holder = threading.Thread(target=hold)
    holder.start()
    refresher = threading.Thread(target=checker._verifier)
    try:
        assert holding.wait(10)
        refresher.start()
        assert using.wait(10)
        with warnings.catch_warnings():
            # Python warns of a fork with other threads running: here, that is the point.
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:  # the child: it reports by its exit status alone
            signal.alarm(10)  # and, however it goes, it ends within 10 seconds
            code = 1
            try:
                kept = checker._offline
                newest = kept._newest if kept is not None else None
                # The old root, the refresh due again, and the list history kept.
                if kept is not None and kept._root.generation == 0 \
                        and checker._refresh_due() and newest is not None \
                        and newest.sha256 == hashlib.sha256(OLDER).digest():
                    code = 0
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert status == 0
    finally:
        done.set()
        holder.join()
        refresher.join(10)
    # The parent put the new root in use, and then its schedule.
    assert offline._root.generation == 1 and checker._schedule == (clock["now"], False)


def test_bundles_swapped_between_the_hosts_are_refused(packaged: Authority) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    primary = custody.Pair(NEWER, wire(packaged.bundle(NEWER)))
    mirror = custody.Pair(OLDER, wire(packaged.bundle(OLDER)))
    # Each host's list with the other host's bundle: neither pair verifies.
    hosts.serve(list_url(PRIMARY), primary.raw)
    hosts.serve(bundle_url(PRIMARY), mirror.bundle)
    hosts.serve(list_url(MIRROR), mirror.raw)
    hosts.serve(bundle_url(MIRROR), primary.bundle)
    refused(lambda: check(hosts.checker()), 4, "custody_signature_invalid")


def test_a_list_from_one_host_and_a_bundle_from_the_other_are_no_pair(
    packaged: Authority,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    signed = custody.Pair(OLDER, wire(packaged.bundle(OLDER)))
    hosts.serve(list_url(PRIMARY), signed.raw)  # the primary's bundle is missing
    hosts.serve(bundle_url(MIRROR), signed.bundle)  # the mirror's list is missing
    refused(lambda: check(hosts.checker()), 4, "custody_list_unavailable")
    assert hosts.urls() == [KEY_SET, list_url(PRIMARY), bundle_url(PRIMARY), list_url(MIRROR)]


# --- the chunks of a body, and the TUF root an update starts from -------------------------------


def test_a_chunk_past_the_limit_is_not_copied() -> None:
    body = bytearray()
    assert not trust._within(body, b"x" * (64 * 1024), 16 * 1024) and body == b""
    body += b"y" * (16 * 1024 - 5)
    assert not trust._within(body, b"z" * 6, 16 * 1024) and len(body) == 16 * 1024 - 5
    assert trust._within(body, b"z" * 5, 16 * 1024) and len(body) == 16 * 1024


@pytest.mark.parametrize("sizes", [[64 * 1024], [LIST_LIMIT - 10, 20]], ids=["large", "crossing"])
def test_a_list_whose_chunk_passes_the_limit_supplies_no_pair(
    packaged: Authority, sizes: list[int]
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, MIRROR, packaged, OLDER)
    body = Chunks([b" " * size for size in sizes])
    hosts.routes[list_url(PRIMARY)] = lambda request: httpx.Response(200, stream=body)
    assert listed(hosts.checker()) == OLDER
    assert body.read == sum(sizes) and body.closed


def test_without_the_packaged_tuf_root_the_update_is_not_tried(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from sigstore.verify import Verifier

    (tmp_path / "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev" / "root.json").unlink()
    calls: list[object] = []
    monkeypatch.setattr(Verifier, "production", lambda **kwargs: calls.append(kwargs))
    with pytest.raises(FileNotFoundError):
        custody.refreshed()
    # Through the checker: a failed refresh, and the packaged root in use.
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    clock = {"now": 1000.0}
    checker = trust.ProductionSealingKeyChecker(
        transport=httpx.MockTransport(hosts.handler), clock=lambda: clock["now"])
    assert listed(checker) == OLDER
    assert calls == [] and checker._schedule == (1000.0, True)


# --- what each layer of a rule holds on its own ---------------------------------------------------


def test_a_reporter_given_no_client_reports_in_process(monkeypatch: pytest.MonkeyPatch) -> None:
    # The suite's telemetry fixture (conftest.py): the reporter a client starts
    # on its own sends nothing out of the process.
    from trustedrouter._telemetry import TelemetryReporter

    attempts = forbid_network(monkeypatch)
    reporter = TelemetryReporter(control_base_url="https://control.example.invalid/v1",
                                 api_key_provider=lambda: None, workspace_id=None,
                                 sdk_identity={"name": "trustedrouter-py", "version": "0"})
    with reporter._http_client_factory() as client:
        reply = client.post("https://control.example.invalid/v1/telemetry", json={})
    assert reply.status_code == 202 and attempts == []


class Drip(httpx.SyncByteStream):
    """A body in three chunks, at seconds 9, 11 and 13; it counts the chunks taken."""

    def __init__(self, body: bytes, clock: dict[str, float]) -> None:
        self.parts = [body[:1], body[1:2], body[2:]]
        self.clock = clock
        self.taken = 0

    def __iter__(self) -> Iterator[bytes]:
        for seconds, part in zip((9, 2, 2), self.parts, strict=True):
            self.clock["now"] += seconds
            self.taken += 1
            yield part


def test_a_body_still_coming_after_the_deadline_is_read_no_further() -> None:
    hosts, clock = TrustHosts(), {"now": 0.0}
    drip = Drip(GOOD_KEYS, clock)
    hosts.routes[KEY_SET] = lambda request: httpx.Response(200, stream=drip)
    refused(lambda: check(hosts.checker(monotonic=lambda: clock["now"])), 2,
            "attestation_keys_unavailable")
    assert drip.taken == 2


def test_headers_that_complete_after_the_deadline_leave_the_body_unread() -> None:
    hosts, clock = TrustHosts(), {"now": 0.0}
    body = Chunks([GOOD_KEYS])

    def late(request: httpx.Request) -> httpx.Response:
        clock["now"] += 11
        return httpx.Response(200, stream=body)

    hosts.routes[KEY_SET] = late
    refused(lambda: check(hosts.checker(monotonic=lambda: clock["now"])), 2,
            "attestation_keys_unavailable")
    assert body.read == 0 and body.closed


def test_a_fetch_is_sent_with_the_time_that_remains() -> None:
    # Three seconds pass between the start of the fetch and its request.
    readings: list[int] = []

    def clock() -> float:
        readings.append(1)
        return 100.0 if len(readings) == 1 else 103.0

    timeouts: list[object] = []

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions["timeout"])
        return httpx.Response(200, content=b"{}")

    with trust.trust_client(httpx.MockTransport(handler)) as client:
        assert trust._fetch(client, KEY_SET, limit=KEY_SET_LIMIT, clock=clock) == b"{}"
    assert timeouts == [{"connect": 7.0, "read": 7.0, "write": 7.0, "pool": 7.0}]


def test_a_compressed_answer_that_decodes_to_little_is_not_read_past_2_mib(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path
) -> None:
    import zlib

    # A deflate stream that opens with empty blocks (5 bytes each, nothing
    # decoded) past 2 MiB, and then holds a valid answer.
    whole = envelope()
    raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    sent_bytes = (b"\x78\x9c" + b"\x00\x00\x00\xff\xff" * (2 * ENVELOPE_LIMIT // 5 + 1)
                  + raw.compress(whole) + raw.flush() + zlib.adler32(whole).to_bytes(4, "big"))
    assert zlib.decompress(sent_bytes) == whole
    body = Chunks(pieces(sent_bytes, 64 * 1024))
    key = KeyAnswer(packaged, monkeypatch, lambda request: httpx.Response(
        200, headers={"content-encoding": "deflate"}, stream=body))
    error = refused(lambda: create(key.client(), jobs / "a.sealed.json"), 1, "invalid_envelope")
    assert "as sent" in str(error)
    assert body.closed and body.read <= 2 * ENVELOPE_LIMIT + 64 * 1024
    key.nothing_after(jobs)


def test_the_key_step_names_the_status_of_a_reply_and_nothing_in_it() -> None:
    # The engine on its own (the drivers do not read such a body at all).
    ctx = engine.Context(api_key=None, checker=TrustHosts().checker(), clock=time.time,
                         elapsed=time.monotonic)
    flow = engine._checked_key(ctx, (SUITE_X25519,))
    assert next(flow) == engine.HttpRequest("GET", "/sealing-key")
    body = json.dumps({"error": {"code": f"https://example.invalid/{MARKER}",
                                 "message": MARKER}}).encode()
    with pytest.raises(SealingKeyError) as caught:
        flow.send(engine.HttpAnswer(503, httpx.Headers({"content-type": "application/json"}),
                                    body))
    assert (caught.value.step, caught.value.reason) == (1, "sealing_key_unavailable")
    assert "status 503" in str(caught.value) and MARKER not in repr(caught.value)


def test_a_successful_update_after_a_failed_one_takes_the_note_away(
    packaged: Authority, tmp_path: Path
) -> None:
    earlier, later = Authority(), Authority()
    clock = {"now": 1000.0}
    answers: list[Callable[[], Verifier]] = [
        lambda: root_of(earlier, tmp_path), no_refresh, lambda: root_of(later, tmp_path)]

    def refresh() -> Verifier:
        return answers.pop(0)()

    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, earlier, OLDER)
    checker = hosts.checker(refresh=refresh, clock=lambda: clock["now"])
    assert listed(checker) == OLDER
    # 12 hours on the update fails, and the root in use may be outdated.
    clock["now"] += ROOT_MAX_AGE
    serve_pair(hosts, PRIMARY, later, NEWER)
    assert "could not be updated" in str(refused(lambda: check(checker), 4,
                                                 "custody_signature_invalid"))
    # 10 minutes on it succeeds: a list the new root does not verify is refused
    # with nothing said of the root.
    clock["now"] += 10 * 60
    serve_pair(hosts, PRIMARY, earlier, NEWER)
    error = refused(lambda: check(checker), 4, "custody_signature_invalid")
    assert "Sigstore root" not in str(error) and answers == []


@pytest.mark.parametrize("names_image", [False, True])
def test_history_retains_a_newly_eligible_list_after_its_host_disappears(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, names_image: bool
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    clock = engine_clock(monkeypatch)
    newer = ahead_of_the_clock(DIGEST if names_image else ELSEWHERE_DIGEST)
    serve_ahead(hosts, packaged, newer, clock)
    once = hosts.routes[bundle_url(MIRROR)]

    def last_bundle(request: httpx.Request) -> httpx.Response:
        del hosts.routes[list_url(MIRROR)]
        return once(request)

    hosts.routes[bundle_url(MIRROR)] = last_bundle
    sealed = counted_seals(monkeypatch)
    for name in ("one", "two"):
        refused(functools.partial(create, sync_client(api), jobs / name), 4,
                "custody_list_rollback")
    assert sent(api) == [GET_KEY, GET_KEY, GET_KEY]
    assert sealed == [] and list(jobs.iterdir()) == []


def test_intervening_history_does_not_hide_the_newest_eligible_list(
    packaged: Authority,
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    serve_ahead(hosts, packaged, ahead_of_the_clock(ELSEWHERE_DIGEST))
    checker = hosts.checker()
    pending = check(checker)
    del hosts.routes[list_url(MIRROR)]
    serve_pair(hosts, PRIMARY, packaged, NEWER)
    other = check(checker)
    with pytest.raises(SealingKeyError):
        trust.decide(checker, pending, clock=lambda: float(NOW + 1))
    refused(lambda: trust.decide(checker, other, clock=lambda: float(NOW + 1)), 4,
            "custody_list_superseded")
    refused(lambda: check(checker), 4, "custody_list_rollback")


@pytest.mark.parametrize("same", [False, True])
def test_decision_compares_a_newly_eligible_list_to_equal_time_history(
    packaged: Authority, monkeypatch: pytest.MonkeyPatch, jobs: Path, same: bool
) -> None:
    hosts = TrustHosts()
    serve_key_set(hosts)
    serve_pair(hosts, PRIMARY, packaged, OLDER)
    api = api_standin(monkeypatch, hosts)
    clock = engine_clock(monkeypatch)
    current = ahead_of_the_clock(DIGEST)
    serve_ahead(hosts, packaged, current if same else ahead_of_the_clock(ELSEWHERE_DIGEST), clock)
    checker = trust.production_checker()
    assert isinstance(checker, trust.ProductionSealingKeyChecker)
    deciding = checker.deciding
    observed: list[bytes] = []

    def intervening(key: trust.CheckedSealingKey) -> Any:
        if not observed:
            # A different check sees the new primary alone. A retry would
            # see only this same primary, after the mirror disappears.
            del hosts.routes[list_url(MIRROR)]
            hosts.serve(list_url(PRIMARY), current)
            hosts.serve(bundle_url(PRIMARY), wire(packaged.bundle(current, at=NOW + 1)))
            other = checker.check(envelope(), now=NOW + 1, suites=SUITES)
            assert other.evidence is not None
            observed.append(other.evidence.custody_list)
        return deciding(key)

    monkeypatch.setattr(checker, "deciding", intervening)
    sealed = counted_seals(monkeypatch)
    path = jobs / "a.sealed.json"
    if same:
        assert create(sync_client(api), path).state == "accepted"
        assert read_job_file(path).key_evidence.custody_list == current
        assert sealed == [1] and sent(api) == [GET_KEY, GET_KEY, POST]
    else:
        refused(lambda: create(sync_client(api), path), 4, "custody_list_conflict")
        assert sealed == [] and list(jobs.iterdir()) == []
        assert sent(api) == [GET_KEY]
    assert observed == [current]
