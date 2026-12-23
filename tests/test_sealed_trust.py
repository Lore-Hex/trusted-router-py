"""Getting and checking the sealing key: each check alone, with a test issuer.

The token is signed by an RSA key made here and served in a test key set; the
custody list is given as if its Sigstore bundle had verified. The separate
test_sealed_custody.py suite checks signed bundles with an offline log.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from sealed_trust_hosts import TrustHosts, forbid_network, without_sigstore

from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_formats as formats
from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import SealingKeyError

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

EPOCHS = json.loads((Path(__file__).parent / "fixtures/sealed-batches/epochs.json").read_bytes())
EPOCH = EPOCHS["epochs"]["epoch"]
NOW = 1_801_100_000
DIGEST = "sha256:" + "ab" * 32
KID = "test-kid"


@cache
def rsa_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwks(key: rsa.RSAPrivateKey, kid: str = KID) -> dict[str, Any]:
    numbers = key.public_key().public_numbers()
    n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": b64url(n),
                "e": b64url(numbers.e.to_bytes(3, "big")),
            }
        ]
    }


def token(
    claims: dict[str, Any],
    header: dict[str, Any] | None = None,
    key: rsa.RSAPrivateKey | None = None,
) -> str:
    head = b64url(json.dumps(header or {"alg": "RS256", "kid": KID, "typ": "JWT"}).encode())
    body = b64url(json.dumps(claims).encode())
    signature = (key or rsa_key()).sign(
        f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    return f"{head}.{body}.{b64url(signature)}"


def claims(nonce: str) -> dict[str, Any]:
    rules = trust.PRODUCTION_TOKEN_RULES
    return {
        "iss": rules.issuer,
        "aud": trust.SEALING_KEY_AUDIENCE,
        "exp": NOW + 1800,
        "iat": NOW - 60,
        "nbf": NOW - 60,
        "eat_nonce": nonce,
        "swname": "CONFIDENTIAL_SPACE",
        "dbgstat": "disabled-since-boot",
        "hwmodel": "GCP_INTEL_TDX",
        "google_service_accounts": [rules.service_account],
        "submods": {
            "confidential_space": {"support_attributes": ["LATEST", "STABLE"]},
            "gce": {
                "project_number": rules.project_number,
                "instance_id": "1234",
                "zone": "us-central1-a",
            },
            "container": {"image_digest": DIGEST},
        },
    }


def custody_list(**changes: Any) -> bytes:
    document = {
        "schema": trust.CUSTODY_LIST_SCHEMA,
        "plane": "gcp",
        "issued_at": NOW - 3600,
        "expires_at": NOW - 3600 + 14 * 86400,
        "image_digests": [DIGEST],
    }
    document.update(changes)
    return json.dumps(document, separators=(",", ":")).encode()


def epoch_entry(**changes: Any) -> dict[str, Any]:
    record = EPOCH["record"]
    entry = {
        "epoch_id": record["epoch_id"],
        "created_at": record["created_at"],
        "seal_not_after": record["seal_not_after"],
        "open_not_after": record["open_not_after"],
        "rule": record["rule"],
        "genesis_digest": record["genesis_digest"],
        "genesis_list_issued_at": record["genesis_list_issued_at"],
        "keys": [
            {"key_id": k["id"], "suite": suite, "public_key": k["public_b64"]}
            for suite, k in EPOCH["suites"].items()
        ],
        "result_signing_key": {
            "alg": "Ed25519",
            "public_key": EPOCH["result_signing"]["public_b64"],
        },
        "possession_key": {"alg": "Ed25519", "public_key": EPOCH["result_signing"]["public_b64"]},
        "preferred": True,
    }
    entry.update(changes)
    return entry


def document(listed: bytes | None = None, **changes: Any) -> bytes:
    listed = custody_list() if listed is None else listed
    doc = {
        "v": 1,
        "as_of": NOW - 120,
        "custody_list": {
            "issued_at": json.loads(listed)["issued_at"],
            "sha256": hashlib.sha256(listed).hexdigest(),
        },
        "epochs": [epoch_entry()],
        "pending": [],
        "open_only": [],
        "a_future_field": 1,
    }
    doc.update(changes)
    return json.dumps(doc).encode()


def envelope(
    doc: bytes | None = None,
    *,
    claim_changes: Callable[[dict[str, Any]], None] | None = None,
    header: dict[str, Any] | None = None,
    key: rsa.RSAPrivateKey | None = None,
    **changes: Any,
) -> bytes:
    doc = document() if doc is None else doc
    token_claims = claims(trust.document_binding(doc).hex())
    if claim_changes is not None:
        claim_changes(token_claims)
    out = {
        "document": base64.b64encode(doc).decode(),
        "att": token(token_claims, header, key),
        "att_kind": "gcp-cs-jwt",
    }
    out.update(changes)
    return json.dumps(out).encode()


def check(
    raw: bytes | None = None,
    *,
    listed: bytes | None = None,
    integrated: int = NOW - 3590,
    now: int = NOW,
    key_set: dict[str, Any] | None = None,
    suites: tuple[str, ...] = (formats.SUITE_X25519,),
) -> trust.CheckedSealingKey:
    return trust.check_envelope(
        envelope() if raw is None else raw,
        jwks=jwks(rsa_key()) if key_set is None else key_set,
        custody_list=custody_list() if listed is None else listed,
        custody_bundle=b"{}",
        integrated_time=integrated,
        now=now,
        suites=suites,
    )


def refused(step: int, reason: str, call: Callable[[], object]) -> None:
    with pytest.raises(SealingKeyError) as caught:
        call()
    assert (caught.value.step, caught.value.reason) == (step, reason), str(caught.value)
    assert f"check {step}" in str(caught.value)


def test_a_key_that_passes_every_check() -> None:
    checked = check()
    assert checked.suite == formats.SUITE_X25519
    assert checked.epoch.epoch_id == EPOCH["record"]["epoch_id"]
    assert checked.public_key == base64.b64decode(
        EPOCH["suites"][formats.SUITE_X25519]["public_b64"]
    )
    assert checked.key_id == EPOCH["suites"][formats.SUITE_X25519]["id"]
    assert checked.epoch.result_signing_key == base64.b64decode(
        EPOCH["result_signing"]["public_b64"]
    )
    assert checked.image_digest == DIGEST
    assert checked.evidence is not None and checked.evidence.custody_list == custody_list()
    # X-Wing where the client has it, as the document offers both.
    both = (formats.SUITE_XWING, formats.SUITE_X25519)
    assert check(suites=both).suite == formats.SUITE_XWING
    assert "public_key" not in repr(checked) and "att" not in repr(checked.evidence)


def test_the_binding_is_appendix_a_canonical_of_the_document() -> None:
    doc = document()
    expected = hashlib.sha256(
        b"trustedrouter-sealed-v1/sealing-key-document\x00" + len(doc).to_bytes(4, "big") + doc
    ).digest()
    assert trust.document_binding(doc) == expected


# Step 1: the answer and the document in their form.


@pytest.mark.parametrize(
    "raw,reason",
    [
        (b"[]", "invalid_envelope"),
        # Named: pytest puts a test's id into the environment, and Windows takes
        # no variable of more than 32,767 characters.
        pytest.param(b"x" * (trust.MAX_ENVELOPE_BYTES + 1), "invalid_envelope", id="too-large"),
        (json.dumps({"document": "AA==", "att": "a.b.c"}).encode(), "invalid_envelope"),
        (
            json.dumps({"document": "AA==", "att": "a.b.c", "att_kind": "other"}).encode(),
            "invalid_att_kind",
        ),
        (
            json.dumps({"document": "A", "att": "a.b.c", "att_kind": "gcp-cs-jwt"}).encode(),
            "invalid_envelope",
        ),
        (
            json.dumps({"document": "AA==", "att": "", "att_kind": "gcp-cs-jwt"}).encode(),
            "invalid_envelope",
        ),
        (
            b'{"document":"AA==","document":"AA==","att":"a.b.c","att_kind":"gcp-cs-jwt"}',
            "invalid_envelope",
        ),
    ],
)
def test_step_1_the_answer_in_its_form(raw: bytes, reason: str) -> None:
    refused(1, reason, lambda: trust.parse_envelope(raw))


@pytest.mark.parametrize(
    "change",
    [
        {"v": 2},
        {"custody_list": {"issued_at": 1, "sha256": "AB" * 32}},
        {"epochs": {}},
        {"epochs": [epoch_entry(seal_not_after=1)]},
        {"epochs": [epoch_entry(), epoch_entry()]},
        {"epochs": [epoch_entry(keys=[])]},
        {"epochs": [epoch_entry(preferred="yes")]},
        {"epochs": [epoch_entry(result_signing_key={"alg": "RS256", "public_key": "AA=="})]},
        {"epochs": [epoch_entry(epoch_id="X" * 32)]},
        {"as_of": -1},
    ],
    ids=lambda c: next(iter(c)),
)
def test_step_3_the_document_in_its_form(change: dict[str, Any]) -> None:
    # Check 3, as step 4's table and the shared vector number it.
    refused(3, "invalid_document", lambda: check(envelope(document(**change))))


def test_step_3_a_key_whose_id_does_not_name_it() -> None:
    keys = copy.deepcopy(epoch_entry()["keys"])
    keys[0]["key_id"] = "0" * 32
    refused(
        3, "invalid_document", lambda: check(envelope(document(epochs=[epoch_entry(keys=keys)])))
    )


# Step 2: the attestation token.


def _with(path: str, value: Any) -> Callable[[dict[str, Any]], None]:
    def change(token_claims: dict[str, Any]) -> None:
        target = token_claims
        *parents, last = path.split(".")
        for name in parents:
            target = target[name]
        if value is _DROP:
            del target[last]
        else:
            target[last] = value

    return change


_DROP = object()


@pytest.mark.parametrize(
    "path,value,reason",
    [
        ("iss", "https://accounts.google.com", "invalid_issuer"),
        ("aud", "trustedrouter-custody-peer-v1", "invalid_audience"),
        ("aud", ["trustedrouter-sealing-key-v1", "other"], "invalid_audience"),
        ("exp", NOW, "token_expired"),
        ("exp", "soon", "invalid_token_time"),
        ("iat", NOW + 61, "token_from_future"),
        ("iat", NOW - 2 * 3600 - 1, "token_too_old"),
        ("nbf", NOW + 61, "token_not_yet_valid"),
        ("eat_nonce", ["a" * 64, "b" * 64], "invalid_nonce"),
        ("eat_nonce", "A" * 64, "invalid_nonce"),
        ("swname", "GCE", "invalid_swname"),
        ("dbgstat", "enabled", "debug_enabled"),
        ("submods.confidential_space.support_attributes", ["LATEST"], "missing_stable_attribute"),
        ("hwmodel", "GCP_SHIELDED_VM", "invalid_hardware"),
        ("submods.gce.project_number", "1", "invalid_project_number"),
        (
            "google_service_accounts",
            ["someone@else.iam.gserviceaccount.com"],
            "invalid_service_account",
        ),
        ("submods.container.image_digest", "sha256:" + "AB" * 32, "invalid_image_digest"),
        ("submods.gce.instance_id", _DROP, "missing_vm_identity"),
        ("submods", [], "invalid_submods"),
    ],
)
def test_step_2_each_claim_alone(path: str, value: Any, reason: str) -> None:
    refused(2, reason, lambda: check(envelope(claim_changes=_with(path, value))))


def test_step_2_the_nonce_may_be_a_list_of_one() -> None:
    doc = document()
    one = trust.document_binding(doc).hex()
    assert check(envelope(doc, claim_changes=_with("eat_nonce", [one]))).image_digest == DIGEST
    assert check(envelope(doc, claim_changes=_with("aud", [trust.SEALING_KEY_AUDIENCE])))


@pytest.mark.parametrize(
    "header,reason",
    [
        ({"alg": "RS256", "kid": KID, "crit": ["exp"]}, "unsupported_critical_header"),
        ({"alg": "HS256", "kid": KID}, "invalid_token_alg"),
        ({"alg": "RS256"}, "missing_kid"),
        ({"alg": "RS256", "kid": "another-kid"}, "unknown_kid"),
    ],
)
def test_step_2_the_token_header(header: dict[str, Any], reason: str) -> None:
    refused(2, reason, lambda: check(envelope(header=header)))


def test_step_2_the_signature_and_the_key() -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refused(2, "invalid_signature", lambda: check(envelope(key=other)))
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 -- the check under test refuses it
    refused(2, "rsa_key_too_small", lambda: check(envelope(key=small), key_set=jwks(small)))
    raw = json.loads(envelope())
    head, body, signature = raw["att"].split(".")
    for broken in (
        f"{head}.{body}",
        f"{head}..{signature}",
        "\u00e9.b.c",
        f"{head}.{body}.{signature}!",
    ):
        changed = json.dumps({**raw, "att": broken}).encode()
        with pytest.raises(SealingKeyError) as caught:
            check(changed)
        assert caught.value.step == 2


# Step 3: the binding.


def test_step_3_a_token_bound_to_other_bytes() -> None:
    doc = document()
    refused(
        3,
        "document_binding_mismatch",
        lambda: check(envelope(doc, claim_changes=_with("eat_nonce", "0" * 64))),
    )
    # The same document with one byte changed after the token was minted.
    raw = json.loads(envelope(doc))
    raw["document"] = base64.b64encode(doc.replace(b'"as_of"', b'"as_of" ')).decode()
    refused(3, "document_binding_mismatch", lambda: check(json.dumps(raw).encode()))


# Step 4: the custody list's rules (its signature is not checked by this build).


@pytest.mark.parametrize(
    "listed,integrated,reason",
    [
        (custody_list(expires_at=NOW), NOW, "custody_list_expired"),
        (
            custody_list(issued_at=NOW + 301, expires_at=NOW + 86400),
            NOW + 301,
            "custody_list_future_clock",
        ),
        (
            custody_list(issued_at=NOW, expires_at=NOW + 86400),
            NOW - 301,
            "custody_list_future_log_time",
        ),
        (custody_list(schema="tr.other/1"), NOW, "invalid_custody_list"),
        (custody_list(plane="aws"), NOW, "invalid_custody_list"),
        (custody_list(extra=1), NOW, "invalid_custody_list"),
        (custody_list(image_digests=[]), NOW, "invalid_custody_list"),
        (custody_list(image_digests=["sha256:" + "f" * 64, DIGEST]), NOW, "invalid_custody_list"),
        (custody_list(image_digests=[DIGEST, DIGEST]), NOW, "invalid_custody_list"),
        (custody_list(expires_at=NOW - 3600 + 15 * 86400 + 1), NOW, "invalid_custody_list"),
        (custody_list(expires_at=NOW - 3600), NOW, "invalid_custody_list"),
    ],
)
def test_step_4_each_rule_alone(listed: bytes, integrated: int, reason: str) -> None:
    refused(
        4,
        reason,
        lambda: check(envelope(document(custody_list())), listed=listed, integrated=integrated),
    )


def test_step_4_against_the_list_the_document_names() -> None:
    newer = custody_list(issued_at=NOW - 60, expires_at=NOW - 60 + 14 * 86400)
    # A list older than the document's: refused.
    refused(
        4,
        "custody_list_older_than_document",
        lambda: check(envelope(document(newer)), listed=custody_list()),
    )
    # The same issued_at with other bytes: refused.
    other_bytes = custody_list(image_digests=[DIGEST, "sha256:" + "cd" * 32])
    refused(
        4,
        "custody_list_hash_mismatch",
        lambda: check(envelope(document(custody_list())), listed=other_bytes),
    )
    # A newer list than the document's: accepted.
    assert check(envelope(document(custody_list())), listed=newer, integrated=NOW - 50)


# Step 5 and step 6.


def test_step_5_the_image_must_be_in_the_list() -> None:
    listed = custody_list(image_digests=["sha256:" + "cd" * 32])
    refused(
        5,
        "image_digest_not_in_custody_list",
        lambda: check(envelope(document(listed)), listed=listed),
    )


def test_step_6_the_preferred_epoch_and_its_window() -> None:
    seal_not_after = EPOCH["record"]["seal_not_after"]
    parsed = trust.parse_sealing_key_document(document())
    suites = (formats.SUITE_X25519,)
    epoch, key = trust.choose_key(parsed, now=seal_not_after - 61, suites=suites)
    assert (epoch.epoch_id, key.suite) == (EPOCH["record"]["epoch_id"], formats.SUITE_X25519)
    refused(
        6, "seal_window", lambda: trust.choose_key(parsed, now=seal_not_after - 60, suites=suites)
    )
    refused(
        6,
        "no_preferred_epoch",
        lambda: check(envelope(document(epochs=[epoch_entry(preferred=False)]))),
    )
    refused(6, "no_usable_suite", lambda: check(suites=("another-suite",)))


def test_the_production_checker_refuses_at_step_4_before_anything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without the Sigstore verifier, a check cannot be made: refused before
    # any request. The shared checker is only asked whether it is ready.
    attempts = forbid_network(monkeypatch)
    hosts = TrustHosts()
    checker = hosts.checker()
    shared = trust.production_checker()
    with without_sigstore():
        refused(4, "sigstore_missing", checker.ready)
        refused(
            4,
            "sigstore_missing",
            lambda: checker.check(envelope(), now=NOW, suites=(formats.SUITE_X25519,)),
        )
        refused(4, "sigstore_missing", shared.ready)
        with pytest.raises(SealingKeyError, match=r"trustedrouter\[sealed\]"):
            checker.ready()
    assert hosts.seen == [] and attempts == []
    assert isinstance(shared, trust.ProductionSealingKeyChecker)
    assert shared is trust.production_checker()


def test_the_token_rules_are_compiled_in() -> None:
    rules = trust.PRODUCTION_TOKEN_RULES
    assert rules.issuer == "https://confidentialcomputing.googleapis.com"
    assert trust.SEALING_KEY_AUDIENCE == "trustedrouter-sealing-key-v1"
    with pytest.raises(AttributeError):
        rules.issuer = "x"  # type: ignore[misc]
    assert crypto.xwing_supported() in (True, False)
