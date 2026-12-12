"""Detached check 4 using synthetic certificates and a private, one-leaf log."""

from __future__ import annotations

import builtins
import importlib.resources
import json
from pathlib import Path
from typing import Any

import pytest
from sealed_authority import IDENTITY, ISSUER, NOW, Authority, wire
from test_sealed_trust import DIGEST, custody_list, document, envelope, jwks, rsa_key

from trustedrouter import _sealed_custody as custody
from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import SealingKeyError
from trustedrouter._sealed_formats import SUITE_X25519

SUITES = (SUITE_X25519,)
Pair = custody.Pair
Verifier = custody.OfflineVerifier


@pytest.fixture
def outside_production_trust(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Authority:
    """Replace only the packaged trust file. Sigstore performs all checks."""
    authority = Authority()
    store = tmp_path / "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev"
    store.mkdir()
    (store / "trusted_root.json").write_bytes(authority.trust())
    original = importlib.resources.files

    def files(package: str) -> Any:
        return tmp_path if package == "sigstore._store" else original(package)

    monkeypatch.setattr(importlib.resources, "files", files)
    return authority


def pair(authority: Authority, raw: bytes, **kw: Any) -> Pair:
    return Pair(raw, wire(authority.bundle(raw, **kw)))


def check(
    verifier: Verifier,
    primary: Pair | None,
    mirror: Pair | None = None,
    *,
    now: int = NOW,
    doc: bytes | None = None,
) -> Any:
    return verifier.check(
        envelope(doc), jwks=jwks(rsa_key()), now=now, suites=SUITES, primary=primary, mirror=mirror
    )


def refuses(
    verifier: Verifier,
    primary: Pair | None,
    reason: str,
    mirror: Pair | None = None,
    *,
    now: int = NOW,
    doc: bytes | None = None,
    step: int = 4,
) -> None:
    with pytest.raises(SealingKeyError) as error:
        check(verifier, primary, mirror, now=now, doc=doc)
    assert (error.value.step, error.value.reason) == (step, reason)
    assert "test.invalid" not in str(error.value)


def test_pins_and_limits() -> None:
    assert custody.SIGNER == IDENTITY
    assert custody.ISSUER == ISSUER
    assert custody.HOSTS == ("https://trust.trustedrouter.com", "https://trust.quill.lorehex.co")
    assert custody.LIST_PATH == "/gcp/custody-accepted.json"
    assert custody.BUNDLE_PATH == "/gcp/custody-accepted.json.bundle"
    assert trust.MAX_CUSTODY_LIST_BYTES == 16 * 1024
    assert trust.MAX_CUSTODY_BUNDLE_BYTES == 64 * 1024


def test_no_optional_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    original = builtins.__import__

    def missing(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("sigstore"):
            raise ImportError
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(SealingKeyError, match=r"trustedrouter\[sealed\]") as error:
        Verifier()
    assert (error.value.step, error.value.reason) == (4, "sigstore_missing")


def test_missing_packaged_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importlib.resources, "files", lambda package: tmp_path)
    with pytest.raises(SealingKeyError) as error:
        Verifier()
    assert (error.value.step, error.value.reason) == (4, "sigstore_root_unavailable")


def test_exact_bytes_and_replay(outside_production_trust: Authority) -> None:
    ca = outside_production_trust
    original = pair(ca, custody_list())
    verifier = Verifier()
    answer = envelope()
    params: dict[str, Any] = dict(
        jwks=jwks(rsa_key()), suites=SUITES, primary=original, mirror=None, now=NOW
    )
    first = verifier.check(answer, **params)
    assert first.evidence is not None
    assert first.evidence.custody_list == original.raw
    assert first.evidence.custody_bundle == original.bundle
    assert first.image_digest == DIGEST
    assert verifier.check(answer, **params) == first
    refuses(verifier, Pair(original.raw + b" ", original.bundle), "custody_signature_invalid")
    refuses(verifier, pair(Authority(), original.raw), "custody_signature_invalid")


@pytest.mark.parametrize(
    "change", ["identity", "issuer", "sct", "signature", "expired", "time", "promise", "proof"]
)
def test_sigstore_rules(outside_production_trust: Authority, change: str) -> None:
    raw = custody_list()
    changes: dict[str, dict[str, Any]] = {
        "identity": {"identity": IDENTITY.replace("custody-list", "publish-trust")},
        "issuer": {"issuer": ISSUER + "/"},
        "sct": {"broken_sct": True},
        "signature": {"broken_signature": True},
        "expired": {"signed_at": NOW - 61},
    }
    signed = outside_production_trust.bundle(raw, **changes.get(change, {}))
    entry = signed["verificationMaterial"]["tlogEntries"][0]
    if change == "time":
        entry["integratedTime"] = str(NOW + 1)
    if change == "promise":
        entry["inclusionPromise"]["signedEntryTimestamp"] = "AQ=="
    if change == "proof":
        entry["inclusionProof"]["rootHash"] = "AA=="
    refuses(Verifier(), Pair(raw, wire(signed)), "custody_signature_invalid")


@pytest.mark.parametrize(
    "change",
    [
        "old",
        "dsse",
        "bare",
        "chain",
        "algorithm",
        "two",
        "no-log",
        "missing",
        "boolean",
        "float",
        "zero",
        "space",
        "range",
        "no-promise",
        "duplicate",
        "large",
    ],
)
def test_bundle_form(outside_production_trust: Authority, change: str) -> None:
    raw = custody_list()
    signed = outside_production_trust.bundle(raw)
    material = signed["verificationMaterial"]
    entries = material["tlogEntries"]
    entry = entries[0]
    times = {
        "boolean": True,
        "float": 1.5,
        "zero": "0",
        "space": " " + str(NOW),
        "range": str((1 << 53) + 1),
    }
    if change in times:
        entry["integratedTime"] = times[change]
    elif change == "old":
        signed["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.3"
    elif change == "dsse":
        signed["dsseEnvelope"] = None
    elif change == "bare":
        material.pop("certificate")
        material["publicKey"] = {"hint": "unit"}
    elif change == "algorithm":
        signed["messageSignature"]["messageDigest"]["algorithm"] = "SHA2_512"
    elif change == "chain":
        material["x509CertificateChain"] = None
    elif change == "two":
        entries.append(entry)
    elif change == "no-log":
        entries.clear()
    elif change == "missing":
        entry.pop("integratedTime")
    elif change == "no-promise":
        entry.pop("inclusionPromise")
    encoded = wire(signed)
    if change == "duplicate":
        encoded = encoded.replace(b'"logIndex":"0"', b'"logIndex":"0","logIndex":"0"', 1)
    if change == "large":
        encoded = encoded.ljust(65537)
    refuses(Verifier(), Pair(raw, encoded), "invalid_custody_bundle")


def test_size_boundaries(outside_production_trust: Authority) -> None:
    verifier = Verifier()
    raw = custody_list(issued_at=NOW).ljust(16384)
    signed = pair(outside_production_trust, raw)
    check(verifier, Pair(raw, signed.bundle.ljust(65536)))
    refuses(verifier, pair(outside_production_trust, raw + b" "), "invalid_custody_list")


def test_both_hosts_and_no_cross_pairing(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    a = pair(ca, custody_list())
    b = pair(ca, custody_list(issued_at=NOW))
    mixed_a, mixed_b = Pair(a.raw, b.bundle), Pair(b.raw, a.bundle)
    refuses(verifier, None, "custody_list_unavailable")
    refuses(verifier, mixed_a, "custody_signature_invalid", mixed_b)
    assert check(verifier, None, a).evidence.custody_list == a.raw
    assert check(verifier, mixed_b, a).evidence.custody_list == a.raw
    assert check(verifier, a, mixed_b).evidence.custody_list == a.raw
    assert check(verifier, a, b).evidence.custody_bundle == b.bundle
    assert check(verifier, b, a).evidence.custody_bundle == b.bundle
    refuses(verifier, a, "custody_list_rollback")


def test_equal_time_conflicts(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    a = pair(ca, custody_list(issued_at=NOW))
    b = pair(ca, a.raw + b"\n")
    refuses(verifier, a, "custody_list_conflict", b)
    check(verifier, a, pair(ca, a.raw))
    refuses(verifier, b, "custody_list_conflict")


def test_removed_image_cannot_fall_back(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    a = pair(ca, custody_list())
    b = pair(ca, custody_list(issued_at=NOW, image_digests=["sha256:" + "cd" * 32]))
    refuses(verifier, a, "image_digest_not_in_custody_list", b, step=5)
    refuses(verifier, a, "custody_list_rollback")


def test_check_four_on_signed_bytes(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    original = custody_list()
    old = pair(ca, custody_list(issued_at=NOW - 3601))
    refuses(verifier, old, "custody_list_older_than_document")
    refuses(verifier, pair(ca, original + b" "), "custody_list_hash_mismatch")
    too_late = pair(ca, custody_list(issued_at=NOW + 301), at=NOW + 1)
    refuses(verifier, too_late, "custody_list_future_clock")
    both = custody_list(issued_at=NOW + 300)
    refuses(verifier, pair(ca, both, at=NOW - 1), "custody_list_future_log_time")
    assert check(verifier, pair(ca, both)).custody_list_issued_at == NOW + 300


def test_expired_replay(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    a = pair(ca, custody_list(issued_at=NOW, expires_at=NOW + 1))
    check(verifier, a)
    refuses(verifier, a, "custody_list_expired", now=NOW + 1)


def test_old_signature_for_reformatted_document(outside_production_trust: Authority) -> None:
    ca = outside_production_trust
    raw = custody_list()
    listed = pair(ca, raw)
    assert json.loads(raw) == json.loads(raw + b" ")
    refuses(Verifier(), listed, "custody_list_hash_mismatch", doc=document(raw + b" "))


def test_integer_log_time_preserves_evidence(outside_production_trust: Authority) -> None:
    raw = custody_list()
    signed = outside_production_trust.bundle(raw)
    signed["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = NOW
    original = Pair(raw, wire(signed))
    assert check(Verifier(), original).evidence.custody_bundle == original.bundle


def test_bound_verified_log_time(
    outside_production_trust: Authority,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sigstore.models import Bundle

    signed = pair(outside_production_trust, custody_list())
    changed = pair(outside_production_trust, custody_list(), at=NOW + 1)
    monkeypatch.setattr(Bundle, "to_json", lambda self: changed.bundle.decode())
    refuses(Verifier(), signed, "invalid_custody_bundle")


def test_malformed_newer_does_not_pin(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    newer = pair(ca, custody_list(issued_at=NOW, extra=True))
    older = pair(ca, custody_list())
    refuses(verifier, newer, "invalid_custody_list")
    assert check(verifier, newer, older).evidence.custody_list == older.raw


def test_every_replay_rechecks_time(outside_production_trust: Authority) -> None:
    verifier = Verifier()
    current = pair(outside_production_trust, custody_list())
    check(verifier, current)
    refuses(verifier, current, "token_expired", now=NOW + 1800, step=2)
    refuses(verifier, current, "invalid_clock", now=True)


def test_bound_document_before_advancing_history(outside_production_trust: Authority) -> None:
    ca, verifier = outside_production_trust, Verifier()
    newest = pair(ca, custody_list(issued_at=NOW))
    unbound = envelope(claim_changes=lambda claims: claims.update(eat_nonce="00" * 32))
    with pytest.raises(SealingKeyError) as error:
        verifier.check(
            unbound, jwks=jwks(rsa_key()), now=NOW, suites=SUITES, primary=newest, mirror=None
        )
    assert (error.value.step, error.value.reason) == (3, "document_binding_mismatch")
    check(verifier, pair(ca, custody_list()))


def test_concurrent_replay(
    outside_production_trust: Authority, monkeypatch: pytest.MonkeyPatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    ca, verifier = outside_production_trust, Verifier()
    old = pair(ca, custody_list())
    new = pair(ca, custody_list(issued_at=NOW))
    pending, resume = Event(), Event()
    original = custody._verify

    def wait_after_verification(value: Any, listing: Pair) -> int:
        at = original(value, listing)
        if listing is old:
            pending.set()
            assert resume.wait(timeout=10)
        return at

    monkeypatch.setattr(custody, "_verify", wait_after_verification)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(check, verifier, old)
        try:
            assert pending.wait(timeout=10)
            check(verifier, new)
        finally:
            resume.set()
        with pytest.raises(SealingKeyError) as error:
            first.result(timeout=10)
        assert error.value.reason == "custody_list_rollback"


def test_mutable_inputs(outside_production_trust: Authority) -> None:
    verifier = Verifier()
    original = pair(outside_production_trust, custody_list())
    raw: Any = bytearray(original.raw)
    encoded: Any = bytearray(original.bundle)
    refuses(verifier, Pair(raw, original.bundle), "invalid_custody_list")
    refuses(verifier, Pair(original.raw, encoded), "invalid_custody_bundle")
