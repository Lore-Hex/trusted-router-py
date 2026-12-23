"""Getting and checking the sealing key (sealed batches, step 4).

What a client checks before it seals, numbered as step 4's table numbers
them:

1. ``GET /sealing-key`` from the API host, and the answer's form: at most
   1 MiB once decoded, exactly ``document``, ``att`` and ``att_kind``, of
   the kind ``gcp-cs-jwt``.
2. The attestation token: its signature (the SDK's existing RS256 verifier
   with Google's key set), the issuer, the audience
   ``trustedrouter-sealing-key-v1``, the time window and the production
   Confidential Space claims (``sealed-batches.md``, "Verifying").
3. The token's single nonce is the binding of the exact document bytes, and
   the document is in its form.
4. A custody list whose Sigstore bundle verifies for the release pipeline's
   signer; not expired; issued not more than 5 minutes ahead of the
   client's clock or of the log's time for its signature; at least as new
   as the list the document names, and the same bytes at the same
   ``issued_at``.
5. The token's image digest is in that list.
6. The preferred epoch is inside its seal window, with a minute to spare.

The production checker below fetches the key set of check 2 and both trust
hosts' signed list pairs over its own transport, and the verifier in
_sealed_custody checks those pairs with a refreshed Sigstore root, keeping
every list that verified and meets the rules no clock changes. Once a check
has returned, ``decide_then`` makes the one final decision to seal and
starts the seal: under the checker's list history lock, at a fresh reading
of the clock, every rule that time can change is applied again to the
evidence the check selected, the newest of the lists it kept included, and
the encapsulation to the epoch key follows under the same lock, with nothing
that can wait in between; once it returns, the clock is read and the rules
applied once more.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import contextvars
import functools
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import threading
import time
import weakref
import zlib
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import TYPE_CHECKING, Any, Final, Protocol, TypeVar

import httpcore
import httpx

from trustedrouter._sealed_errors import SealingKeyError
from trustedrouter._sealed_formats import (
    canonical,
    key_id,
    suite_info,
)

if TYPE_CHECKING:
    from sigstore.verify import Verifier

    from trustedrouter._sealed_custody import OfflineVerifier

SEALING_KEY_PATH: Final = "/sealing-key"
SEALING_KEY_AUDIENCE: Final = "trustedrouter-sealing-key-v1"
DOCUMENT_BINDING_LABEL: Final = "trustedrouter-sealed-v1/sealing-key-document"
ATTESTATION_KIND: Final = "gcp-cs-jwt"
CUSTODY_LIST_SCHEMA: Final = "tr.custody-accepted/1"
CUSTODY_LIST_PLANE: Final = "gcp"
ALLOWED_HWMODELS: Final = ("GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX")
MAX_ENVELOPE_BYTES: Final = 1024 * 1024
MAX_TOKEN_BYTES: Final = 64 * 1024
MAX_CUSTODY_LIST_BYTES: Final = 16 * 1024
MAX_CUSTODY_BUNDLE_BYTES: Final = 64 * 1024
MAX_CUSTODY_LIST_DIGESTS: Final = 64
MAX_CUSTODY_LIST_LIFETIME_SECONDS: Final = 15 * 86400
MAX_CUSTODY_LIST_SKEW_SECONDS: Final = 300
MIN_RSA_KEY_BITS: Final = 2048
MAX_RSA_KEY_BITS: Final = 16384
MAX_TOKEN_FUTURE_SKEW_SECONDS: Final = 60
MAX_TOKEN_AGE_SECONDS: Final = 2 * 3600
SEAL_WINDOW_SPARE_SECONDS: Final = 60
MAX_SAFE_INT: Final = 1 << 53
MAX_KEY_SET_BYTES: Final = 256 * 1024
TRUST_FETCH_SECONDS: Final = 10.0
SIGSTORE_ROOT_MAX_AGE_SECONDS: Final = 12 * 3600
# A first refresh that fails must not leave every list refused for half a day.
SIGSTORE_REFRESH_RETRY_SECONDS: Final = 10 * 60
TRUST_USER_AGENT: Final = "trustedrouter-python"

_T = TypeVar("_T")
_DIGEST_RE: Final = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_HEX32_RE: Final = re.compile(r"\A[0-9a-f]{32}\Z", re.ASCII)
_HEX64_RE: Final = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_B64URL_RE: Final = re.compile(r"\A[A-Za-z0-9_-]+\Z", re.ASCII)


@dataclass(frozen=True)
class TokenRules:
    """Who may have minted a sealing-key token. Compiled in, not an option."""

    issuer: str
    project_number: str
    service_account: str


# The production Confidential Space workload: the values the gateway's own
# reference check (tools/sealing_key_check.py) holds.
PRODUCTION_TOKEN_RULES: Final = TokenRules(
    issuer="https://confidentialcomputing.googleapis.com",
    project_number="44325983244",
    service_account="quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
)


def _refuse(step: int, reason: str, message: str) -> SealingKeyError:
    return SealingKeyError(f"sealing key check {step} refused ({reason}): {message}",
                           reason=reason, step=step)


def _duplicates_refused(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for name, value in pairs:
        if name in out:
            raise ValueError(f"duplicate member {name!r}")
        out[name] = value
    return out


def _refuse_constant(value: str) -> object:
    raise ValueError(f"the constant {value}")


# What a parser gives back in place of a value it could not read. Each refusal
# below is raised once the parser's handler has ended, so that it carries
# neither the parser's exception nor the text that exception holds.
_UNREADABLE: Final = object()


def _json_value(raw: bytes) -> object:
    try:
        value: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_duplicates_refused,
                                   parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return _UNREADABLE
    return value


def _strict_object(raw: bytes, *, limit: int, step: int, reason: str, what: str
                   ) -> dict[str, object]:
    if len(raw) > limit:
        raise _refuse(step, reason, f"{what} exceeds {limit} bytes")
    value = _json_value(raw)
    if value is _UNREADABLE:
        raise _refuse(step, reason, f"{what} is not one JSON object")
    if not isinstance(value, dict):
        raise _refuse(step, reason, f"{what} is not a JSON object")
    return value


def _safe_int(value: object, *, step: int, reason: str, what: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_SAFE_INT:
        raise _refuse(step, reason, f"{what} must be an integer from 0 to 2^53")
    return value


def _text(value: object, *, step: int, reason: str, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise _refuse(step, reason, f"{what} must be a non-empty string")
    return value


def _b64_value(value: str) -> bytes | None:
    if not value.isascii():
        return None
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None


def _b64(value: object, *, step: int, reason: str, what: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise _refuse(step, reason, f"{what} must be non-empty base64")
    decoded = _b64_value(value)
    if decoded is None:
        raise _refuse(step, reason, f"{what} is not standard base64")
    if base64.b64encode(decoded).decode("ascii") != value:
        raise _refuse(step, reason, f"{what} is not canonical base64")
    return decoded


def _b64url(segment: str, *, reason: str) -> bytes:
    if not segment or _B64URL_RE.fullmatch(segment) is None or len(segment) % 4 == 1:
        raise _refuse(2, reason, "not base64url")
    decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise _refuse(2, reason, "not canonical base64url")
    return decoded


def _digest(value: object, *, step: int, reason: str, what: str) -> str:
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise _refuse(step, reason, f"{what} is not a sha256 image digest")
    return value


def document_binding(document: bytes) -> bytes:
    """Appendix A's document binding: SHA-256 of canonical(sealing-key-document, document)."""
    return hashlib.sha256(canonical(DOCUMENT_BINDING_LABEL, document)).digest()


# --- the envelope and the document --------------------------------------------------------------


@dataclass(frozen=True)
class SealingKeyEnvelope:
    document: bytes
    att: str = field(repr=False)


def parse_envelope(raw: bytes) -> SealingKeyEnvelope:
    """``{"document":"<base64>","att":"<token>","att_kind":"gcp-cs-jwt"}``."""
    obj = _strict_object(raw, limit=MAX_ENVELOPE_BYTES, step=1, reason="invalid_envelope",
                         what="the /sealing-key answer")
    if set(obj) != {"document", "att", "att_kind"}:
        raise _refuse(1, "invalid_envelope", "the answer must hold exactly document, att, att_kind")
    if obj["att_kind"] != ATTESTATION_KIND:
        raise _refuse(1, "invalid_att_kind", f"att_kind must be {ATTESTATION_KIND}")
    att = _text(obj["att"], step=1, reason="invalid_envelope", what="att")
    document = _b64(obj["document"], step=1, reason="invalid_envelope", what="document")
    return SealingKeyEnvelope(document, att)


@dataclass(frozen=True)
class EpochKey:
    key_id: str
    suite: str
    public_key: bytes = field(repr=False)


@dataclass(frozen=True)
class SealingEpoch:
    epoch_id: str
    created_at: int
    seal_not_after: int
    open_not_after: int
    rule: str
    genesis_digest: str
    genesis_list_issued_at: int
    keys: tuple[EpochKey, ...]
    result_signing_key: bytes = field(repr=False)
    preferred: bool


@dataclass(frozen=True)
class SealingKeyDocument:
    v: int
    as_of: int
    custody_list_issued_at: int
    custody_list_sha256: bytes
    epochs: tuple[SealingEpoch, ...]


def _signing_key(value: object, what: str) -> bytes:
    if not isinstance(value, dict) or value.get("alg") != "Ed25519":
        raise _refuse(3, "invalid_document", f"{what} must be an Ed25519 key")
    public = _b64(value.get("public_key"), step=3, reason="invalid_document", what=what)
    if len(public) != 32:
        raise _refuse(3, "invalid_document", f"{what} must be 32 bytes")
    return public


def _hex_id(value: object, what: str) -> str:
    """A 32-digit lowercase hex id of the document (check 3)."""
    if not isinstance(value, str) or _HEX32_RE.fullmatch(value) is None:
        raise _refuse(3, "invalid_document", f"{what} must be 32 lowercase hex digits")
    return value


def _epoch(value: object) -> SealingEpoch:
    if not isinstance(value, dict):
        raise _refuse(3, "invalid_document", "an epoch must be an object")
    epoch_id = _hex_id(value.get("epoch_id"), "epoch_id")
    times = [_safe_int(value.get(name), step=3, reason="invalid_document", what=name)
             for name in ("created_at", "seal_not_after", "open_not_after")]
    if not times[0] < times[1] < times[2]:
        raise _refuse(3, "invalid_document", "an epoch's times are out of order")
    raw_keys = value.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise _refuse(3, "invalid_document", "an epoch's keys must be a non-empty list")
    keys = []
    for raw in raw_keys:
        if not isinstance(raw, dict):
            raise _refuse(3, "invalid_document", "an epoch key must be an object")
        kid = _hex_id(raw.get("key_id"), "key_id")
        keys.append(EpochKey(kid, _text(raw.get("suite"), step=3, reason="invalid_document",
                                         what="suite"),
                             _b64(raw.get("public_key"), step=3, reason="invalid_document",
                                  what="public_key")))
    preferred = value.get("preferred", False)
    if not isinstance(preferred, bool):
        raise _refuse(3, "invalid_document", "preferred must be true or false")
    return SealingEpoch(
        epoch_id=epoch_id, created_at=times[0], seal_not_after=times[1], open_not_after=times[2],
        rule=_text(value.get("rule"), step=3, reason="invalid_document", what="rule"),
        genesis_digest=_digest(value.get("genesis_digest"), step=3, reason="invalid_document",
                               what="genesis_digest"),
        genesis_list_issued_at=_safe_int(value.get("genesis_list_issued_at"), step=3,
                                         reason="invalid_document", what="genesis_list_issued_at"),
        keys=tuple(keys),
        result_signing_key=_signing_key(value.get("result_signing_key"), "result_signing_key"),
        preferred=preferred,
    )


def parse_sealing_key_document(document: bytes) -> SealingKeyDocument:
    """The published document. Its readers ignore fields they do not know;
    a member given twice is refused."""
    obj = _strict_object(document, limit=MAX_ENVELOPE_BYTES, step=3, reason="invalid_document",
                         what="the sealing-key document")
    if obj.get("v") != 1 or type(obj.get("v")) is not int:
        raise _refuse(3, "invalid_document", "the document's v must be 1")
    custody = obj.get("custody_list")
    if not isinstance(custody, dict):
        raise _refuse(3, "invalid_document", "custody_list must be an object")
    sha = custody.get("sha256")
    if not isinstance(sha, str) or _HEX64_RE.fullmatch(sha) is None:
        raise _refuse(3, "invalid_document", "custody_list.sha256 must be 64 lowercase hex")
    raw_epochs = obj.get("epochs")
    if not isinstance(raw_epochs, list):
        raise _refuse(3, "invalid_document", "epochs must be a list")
    epochs = tuple(_epoch(item) for item in raw_epochs)
    if sum(1 for epoch in epochs if epoch.preferred) > 1:
        raise _refuse(3, "invalid_document", "at most one epoch may be preferred")
    if len({epoch.epoch_id for epoch in epochs}) != len(epochs):
        raise _refuse(3, "invalid_document", "an epoch is named twice")
    return SealingKeyDocument(
        v=1,
        as_of=_safe_int(obj.get("as_of"), step=3, reason="invalid_document", what="as_of"),
        custody_list_issued_at=_safe_int(custody.get("issued_at"), step=3,
                                         reason="invalid_document", what="custody_list.issued_at"),
        custody_list_sha256=bytes.fromhex(sha),
        epochs=epochs,
    )


# --- step 2: the attestation token ----------------------------------------------------------------


@dataclass(frozen=True)
class TokenClaims:
    image_digest: str
    nonce: bytes
    iat: int
    exp: int
    nbf: int | None
    instance_id: str
    zone: str


def _jwk_size_checked(jwks: Mapping[str, object], kid: str) -> None:
    keys = jwks.get("keys")
    matching = next((k for k in keys if isinstance(k, dict) and k.get("kid") == kid), None) \
        if isinstance(keys, list) else None
    if matching is None:
        raise _refuse(2, "unknown_kid", "the token names a key that is not in the key set")
    modulus = matching.get("n")
    if not isinstance(modulus, str):
        raise _refuse(2, "invalid_jwk", "the key's modulus")
    bits = int.from_bytes(_b64url(modulus, reason="invalid_jwk"), "big").bit_length()
    if not MIN_RSA_KEY_BITS <= bits <= MAX_RSA_KEY_BITS:
        raise _refuse(2, "rsa_key_too_small" if bits < MIN_RSA_KEY_BITS else "invalid_jwk",
                      f"an RSA key of {bits} bits")


def check_token_times(*, exp: int, iat: int, nbf: int | None, now: int) -> None:
    if exp <= now:
        raise _refuse(2, "token_expired", "the token's exp is not in the future")
    if iat > now + MAX_TOKEN_FUTURE_SKEW_SECONDS:
        raise _refuse(2, "token_from_future", "the token's iat is more than 60s ahead")
    if now - iat > MAX_TOKEN_AGE_SECONDS:
        raise _refuse(2, "token_too_old", "the token's iat is older than 2 hours")
    if nbf is not None and nbf > now + MAX_TOKEN_FUTURE_SKEW_SECONDS:
        raise _refuse(2, "token_not_yet_valid", "the token's nbf is more than 60s ahead")


def verify_token(token: str, *, jwks: Mapping[str, object], now: int,
                 rules: TokenRules = PRODUCTION_TOKEN_RULES) -> TokenClaims:
    """Step 2: the signature first (by the key the header names, from the key
    set, never from the token), then every claim at its documented place."""
    if not token.isascii():
        raise _refuse(2, "invalid_token", "the token is not ASCII")
    raw = token.encode("ascii")
    if len(raw) > MAX_TOKEN_BYTES:
        raise _refuse(2, "token_too_large", f"the token exceeds {MAX_TOKEN_BYTES} bytes")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise _refuse(2, "invalid_token", "a compact JWT has 3 non-empty segments")
    header = _strict_object(_b64url(parts[0], reason="invalid_token_header"), limit=MAX_TOKEN_BYTES,
                            step=2, reason="invalid_token_header", what="the token header")
    if "crit" in header:
        raise _refuse(2, "unsupported_critical_header", "a critical JWT header is refused")
    if header.get("alg") != "RS256":
        raise _refuse(2, "invalid_token_alg", "the token's alg must be RS256")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise _refuse(2, "missing_kid", "the token header must name a kid")
    _jwk_size_checked(jwks, kid)
    signature = _b64url(parts[2], reason="invalid_signature")
    if not _rs256_verifies(jwks, header, f"{parts[0]}.{parts[1]}".encode("ascii"), signature):
        raise _refuse(2, "invalid_signature", "the token's RS256 signature does not verify")
    payload = _strict_object(_b64url(parts[1], reason="invalid_token_payload"),
                             limit=MAX_TOKEN_BYTES, step=2, reason="invalid_token_payload",
                             what="the token's claims")
    return _claims(payload, now=now, rules=rules)


def _rs256_verifies(jwks: Mapping[str, object], header: Mapping[str, object],
                    signing_input: bytes, signature: bytes) -> bool:
    from trustedrouter.attestation import AttestationVerificationError, _verify_rs256

    try:
        _verify_rs256(jwks, header, signing_input, signature)
    except AttestationVerificationError:
        return False
    return True


def _claims(payload: dict[str, object], *, now: int, rules: TokenRules) -> TokenClaims:
    if payload.get("iss") != rules.issuer:
        raise _refuse(2, "invalid_issuer", "an unexpected token issuer")
    aud = payload.get("aud")
    if not (aud == SEALING_KEY_AUDIENCE or aud == [SEALING_KEY_AUDIENCE]):
        raise _refuse(2, "invalid_audience", f"the audience must be {SEALING_KEY_AUDIENCE}")
    exp = _safe_int(payload.get("exp"), step=2, reason="invalid_token_time", what="exp")
    iat = _safe_int(payload.get("iat"), step=2, reason="invalid_token_time", what="iat")
    nbf = (_safe_int(payload["nbf"], step=2, reason="invalid_token_time", what="nbf")
           if "nbf" in payload else None)
    check_token_times(exp=exp, iat=iat, nbf=nbf, now=now)
    raw_nonce = payload.get("eat_nonce")
    if isinstance(raw_nonce, list) and len(raw_nonce) == 1:
        raw_nonce = raw_nonce[0]
    if not isinstance(raw_nonce, str) or _HEX64_RE.fullmatch(raw_nonce) is None:
        raise _refuse(2, "invalid_nonce", "eat_nonce must be one string of 64 lowercase hex")
    if payload.get("swname") != "CONFIDENTIAL_SPACE":
        raise _refuse(2, "invalid_swname", "swname must be CONFIDENTIAL_SPACE")
    if payload.get("dbgstat") != "disabled-since-boot":
        raise _refuse(2, "debug_enabled", "dbgstat must be disabled-since-boot")
    submods = payload.get("submods")
    if not isinstance(submods, dict):
        raise _refuse(2, "invalid_submods", "submods must be an object")
    space = submods.get("confidential_space")
    attributes = space.get("support_attributes") if isinstance(space, dict) else None
    if not isinstance(attributes, list) or "STABLE" not in attributes:
        raise _refuse(2, "missing_stable_attribute", "support_attributes must contain STABLE")
    if payload.get("hwmodel") not in ALLOWED_HWMODELS:
        raise _refuse(2, "invalid_hardware", "hwmodel is not a confidential hardware model")
    gce = submods.get("gce")
    if not isinstance(gce, dict) or gce.get("project_number") != rules.project_number:
        raise _refuse(2, "invalid_project_number", "submods.gce.project_number")
    accounts = payload.get("google_service_accounts")
    if not isinstance(accounts, list) or rules.service_account not in accounts:
        raise _refuse(2, "invalid_service_account", "google_service_accounts")
    container = submods.get("container")
    image_digest = _digest(container.get("image_digest") if isinstance(container, dict) else None,
                           step=2, reason="invalid_image_digest",
                           what="submods.container.image_digest")
    instance_id = _text(gce.get("instance_id"), step=2, reason="missing_vm_identity",
                        what="submods.gce.instance_id")
    zone = _text(gce["zone"], step=2, reason="missing_vm_identity", what="submods.gce.zone") \
        if "zone" in gce else ""
    return TokenClaims(image_digest, bytes.fromhex(raw_nonce), iat, exp, nbf, instance_id, zone)


# --- step 4 on a given list ------------------------------------------------------------


@dataclass(frozen=True)
class CustodyList:
    issued_at: int
    expires_at: int
    image_digests: tuple[str, ...]
    sha256: bytes


def parse_custody_list(raw: bytes) -> CustodyList:
    """``{"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":..,
    "expires_at":..,"image_digests":[..]}``: exactly these fields, 1 to 64
    digests sorted without duplicates, a lifetime of at most 15 days."""
    obj = _strict_object(raw, limit=MAX_CUSTODY_LIST_BYTES, step=4, reason="invalid_custody_list",
                         what="the custody list")
    if set(obj) != {"schema", "plane", "issued_at", "expires_at", "image_digests"}:
        raise _refuse(4, "invalid_custody_list", "the custody list's fields")
    if obj["schema"] != CUSTODY_LIST_SCHEMA or obj["plane"] != CUSTODY_LIST_PLANE:
        raise _refuse(4, "invalid_custody_list", "the custody list's schema or plane")
    issued = _safe_int(obj["issued_at"], step=4, reason="invalid_custody_list", what="issued_at")
    expires = _safe_int(obj["expires_at"], step=4, reason="invalid_custody_list",
                        what="expires_at")
    if not 0 < expires - issued <= MAX_CUSTODY_LIST_LIFETIME_SECONDS:
        raise _refuse(4, "invalid_custody_list", "the custody list's lifetime")
    digests = obj["image_digests"]
    if not isinstance(digests, list) or not 1 <= len(digests) <= MAX_CUSTODY_LIST_DIGESTS:
        raise _refuse(4, "invalid_custody_list", "image_digests must hold 1 to 64 digests")
    checked = [_digest(d, step=4, reason="invalid_custody_list", what="an image digest")
               for d in digests]
    if checked != sorted(set(checked)):
        raise _refuse(4, "invalid_custody_list", "image_digests must be sorted, without duplicates")
    return CustodyList(issued, expires, tuple(checked), hashlib.sha256(raw).digest())


def check_list_clock(*, issued_at: int, expires_at: int, now: int) -> None:
    """Step 4's rules on a list's times against the client's clock: not
    expired, and issued no more than 5 minutes ahead of the clock."""
    if now >= expires_at:
        raise _refuse(4, "custody_list_expired", "the custody list has expired")
    if issued_at > now + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise _refuse(4, "custody_list_future_clock",
                      "the custody list was issued more than 5 minutes ahead of this clock")


def check_custody_list(custody: CustodyList, *, integrated_time: int, now: int,
                       document: SealingKeyDocument) -> None:
    """Step 4's rules on a list whose signature verified at ``integrated_time``:
    its times against the clock, then the rules that no reading of the clock
    changes."""
    check_list_clock(issued_at=custody.issued_at, expires_at=custody.expires_at, now=now)
    check_list_standing(custody, integrated_time=integrated_time, document=document)


def check_list_standing(custody: CustodyList, *, integrated_time: int,
                        document: SealingKeyDocument) -> None:
    """Step 4's rules on a list that no reading of the clock changes: issued
    no more than 5 minutes ahead of its log time, and at least as new as the
    list the document names (the same bytes at the same ``issued_at``)."""
    if custody.issued_at > integrated_time + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise _refuse(4, "custody_list_future_log_time",
                      "the custody list was issued more than 5 minutes ahead of its log time")
    if custody.issued_at < document.custody_list_issued_at:
        raise _refuse(4, "custody_list_older_than_document",
                      "the custody list is older than the one the document names")
    if custody.issued_at == document.custody_list_issued_at and not hmac.compare_digest(
            custody.sha256, document.custody_list_sha256):
        raise _refuse(4, "custody_list_hash_mismatch",
                      "the custody list differs from the one the document names at its issued_at")


# --- the whole check ----------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyEvidence:
    """What the client verified before it sealed, kept in the job file."""

    document: bytes = field(repr=False)
    att: str = field(repr=False)
    custody_list: bytes = field(repr=False)
    custody_bundle: bytes = field(repr=False)


@dataclass(frozen=True)
class Freshness:
    """What a check selected that time can change, for the final decision to
    seal: the token's times, the list's times and SHA-256, which Sigstore
    root verified the list (its generation in the verifier), and every list
    that verified in the same check and passed the rules that no reading of
    the clock changes, whether or not its times let it be chosen then
    (``lists``): the decision chooses among them again at its own reading of
    the clock."""

    token_iat: int
    token_exp: int
    token_nbf: int | None
    list_issued_at: int
    list_expires_at: int
    list_sha256: bytes = field(repr=False)
    root: int = 0
    lists: tuple[CustodyList, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class CheckedSealingKey:
    epoch: SealingEpoch
    suite: str
    key_id: str
    public_key: bytes = field(repr=False)
    image_digest: str = ""
    custody_list_issued_at: int = 0
    evidence: KeyEvidence | None = field(default=None, repr=False)
    freshness: Freshness | None = field(default=None, repr=False)


def check_seal_window(epoch: SealingEpoch, *, now: int) -> None:
    """Step 6's window rule: ``epoch`` can still be sealed to at ``now``, with
    a minute to spare. ``decide`` applies it again once the check returns."""
    if not now + SEAL_WINDOW_SPARE_SECONDS < epoch.seal_not_after:
        raise _refuse(6, "seal_window", "the preferred epoch's seal window ends within a minute")


def check_newest_list(fresh: Freshness, *, now: int,
                      remember: Callable[[CustodyList | None], None] | None = None) -> None:
    """Check 4's newest list, chosen again at ``now``: no list of the check
    (``fresh.lists``) other than the one it chose is within its times at
    ``now`` and as new as that one or newer. A list issued more than 5
    minutes ahead of the check's clock was not chosen then, and can be
    within its times a moment later."""
    for other in fresh.lists:
        if other.sha256 == fresh.list_sha256 or other.issued_at < fresh.list_issued_at:
            continue
        try:
            check_list_clock(issued_at=other.issued_at, expires_at=other.expires_at, now=now)
        except SealingKeyError:
            continue
        if other.issued_at == fresh.list_issued_at:
            raise _refuse(4, "custody_list_conflict", "the trust hosts' lists differ at one time")
        # The other verified list now passes check 4. Advance history
        # under the same lock, even if the retry cannot reach that host.
        if remember is not None:
            remember(other)
        raise _refuse(4, "custody_list_newer",
                      "a newer custody list that verified is within its times at the decision")


@dataclass(frozen=True)
class SealDecision:
    """The final decision to seal with ``key``, made at ``at`` by the client's
    clock while the checker's list history lock was held."""

    key: CheckedSealingKey
    at: int


def decide(checker: SealingKeyChecker, key: CheckedSealingKey, *,
           clock: Callable[[], float]) -> SealDecision:
    """The one final decision to seal with ``key`` (``decide_then``, with
    nothing after it)."""
    return decide_then(checker, key, clock=clock, then=lambda decision: decision)


def _holding(key: CheckedSealingKey, now: int,
             remember: Callable[[CustodyList | None], None] | None) -> None:
    """Every rule that time can change, applied to the evidence ``key``'s
    check selected, at ``now``: the token's issue time, expiry and future
    skew (check 2); the list's expiry and issue time, and that no other list
    of the check is now the newest (check 4); and the epoch's seal window
    with its minute to spare (check 6)."""
    fresh = key.freshness
    if fresh is not None:
        check_newest_list(fresh, now=now, remember=remember)
        if remember is not None:
            remember(None)  # the prepared list must still be current
        check_token_times(exp=fresh.token_exp, iat=fresh.token_iat, nbf=fresh.token_nbf,
                          now=now)
        check_list_clock(issued_at=fresh.list_issued_at, expires_at=fresh.list_expires_at,
                         now=now)
    check_seal_window(key.epoch, now=now)


def decide_then(checker: SealingKeyChecker, key: CheckedSealingKey, *,
                clock: Callable[[], float], then: Callable[[SealDecision], _T]) -> _T:
    """The one final decision to seal with ``key``, made after its check has
    returned, and then ``then`` with it (a create passes the start of its
    seal: the encapsulation to the epoch key), under one hold of the
    checker's list history lock.

    Under that lock (``deciding``, with no network there) the clock is read
    afresh, and every rule that time can change is applied again to the
    evidence the check selected (``_holding``), the newest list among those
    of the check included. The checker refuses there too when the list is no
    longer the newest it has accepted, or when the Sigstore root that
    verified the list is no longer the one in use. ``then`` runs only once
    the decision has passed, before the lock is released; it must not wait
    (no file, no network, no caller's code), so that nothing that can wait
    comes between the last look at the evidence and the seal.

    Once ``then`` has returned, the clock is read once more and the same
    rules are applied again. When one no longer holds, what ``then`` made
    (the encapsulation) is dropped unused and the decision is refused. The
    seal is authorized there, by the decision and this last look together:
    what comes after them (sealing the requests into the body with that
    encapsulation, writing the files) looks at the evidence no more.
    """
    with checker.deciding(key) as remember:
        now = int(clock())
        _holding(key, now, remember)
        made = then(SealDecision(key, now))
        _holding(key, int(clock()), remember)
        return made


def choose_key(document: SealingKeyDocument, *, now: int, suites: Sequence[str]
               ) -> tuple[SealingEpoch, EpochKey]:
    """Step 6: the preferred epoch inside its seal window with a minute to
    spare, and of its keys the first of ``suites`` (X-Wing where it can)."""
    preferred = [epoch for epoch in document.epochs if epoch.preferred]
    if not preferred:
        raise _refuse(6, "no_preferred_epoch", "the document names no preferred epoch")
    epoch = preferred[0]
    check_seal_window(epoch, now=now)
    for suite in suites:
        for key in epoch.keys:
            if key.suite != suite:
                continue
            if len(key.public_key) != suite_info(suite).public_bytes \
                    or key_id(suite, key.public_key) != key.key_id:
                raise _refuse(3, "invalid_document", "an epoch key does not match its key id")
            return epoch, key
    raise _refuse(6, "no_usable_suite", "the preferred epoch has no key of a suite this client has")


def _authenticated_document(envelope: bytes, *, jwks: Mapping[str, object], now: int,
                            rules: TokenRules
                            ) -> tuple[SealingKeyEnvelope, TokenClaims, SealingKeyDocument]:
    parsed = parse_envelope(envelope)
    claims = verify_token(parsed.att, jwks=jwks, now=now, rules=rules)
    if not hmac.compare_digest(claims.nonce, document_binding(parsed.document)):
        raise _refuse(3, "document_binding_mismatch",
                      "the token's nonce is not the binding of the document")
    return parsed, claims, parse_sealing_key_document(parsed.document)


def check_envelope(envelope: bytes, *, jwks: Mapping[str, object], custody_list: bytes,
                   custody_bundle: bytes, integrated_time: int, now: int,
                   suites: Sequence[str], rules: TokenRules = PRODUCTION_TOKEN_RULES
                   ) -> CheckedSealingKey:
    """Steps 2 to 6 on a ``/sealing-key`` answer, with a custody list whose
    Sigstore signature verified at ``integrated_time`` (step 4's signature
    check is the caller's)."""
    parsed, claims, document = _authenticated_document(
        envelope, jwks=jwks, now=now, rules=rules
    )
    custody = parse_custody_list(custody_list)
    check_custody_list(custody, integrated_time=integrated_time, now=now, document=document)
    return _checked_key(parsed, claims, document, custody, custody_list, custody_bundle,
                        now=now, suites=suites)


def _checked_key(parsed: SealingKeyEnvelope, claims: TokenClaims, document: SealingKeyDocument,
                 custody: CustodyList, custody_list: bytes, custody_bundle: bytes, *,
                 now: int, suites: Sequence[str], root: int = 0,
                 lists: Sequence[CustodyList] = ()) -> CheckedSealingKey:
    if claims.image_digest not in custody.image_digests:
        raise _refuse(5, "image_digest_not_in_custody_list",
                      "the token's image digest is not in the custody list")
    epoch, key = choose_key(document, now=now, suites=suites)
    return CheckedSealingKey(
        epoch=epoch, suite=key.suite, key_id=key.key_id, public_key=key.public_key,
        image_digest=claims.image_digest, custody_list_issued_at=custody.issued_at,
        evidence=KeyEvidence(parsed.document, parsed.att, custody_list, custody_bundle),
        freshness=Freshness(claims.iat, claims.exp, claims.nbf, custody.issued_at,
                            custody.expires_at, custody.sha256, root, tuple(lists)),
    )


class SealingKeyChecker(Protocol):
    """Makes every check of step 4 on a ``/sealing-key`` answer, or refuses."""

    def ready(self) -> None:
        """Raise ``SealingKeyError`` when a check cannot be made in this build,
        before anything is fetched or sealed."""

    def check(self, envelope: bytes, *, now: int, suites: Sequence[str]) -> CheckedSealingKey: ...

    def deciding(
        self, key: CheckedSealingKey,
    ) -> contextlib.AbstractContextManager[Callable[[CustodyList | None], None] | None]:
        """Hold this checker's list history while ``decide_then`` makes the
        final decision to seal with ``key`` and starts the seal, and refuse
        first where what only this checker knows (the newest list it accepted,
        the Sigstore root it uses) no longer holds for ``key``. A stateful
        checker supplies a function that records the newer verified list
        selected during the decision, before the lock is released."""
        ...


# --- check 1's reading of the answer --------------------------------------------------------------

# Bytes as sent, beside the decoded limit: a compressed answer that decodes to
# little is still not read without end.
MAX_ENVELOPE_SENT_BYTES: Final = 2 * MAX_ENVELOPE_BYTES
# What ``GET /sealing-key`` says it accepts: the content codings that
# ``EnvelopeReader`` reads, and no other.
ENVELOPE_ACCEPT_ENCODING: Final = "identity, gzip, deflate"


def _within(body: bytearray, chunk: bytes, limit: int) -> bool:
    """Append ``chunk`` to ``body`` when it fits in what is left of ``limit``.
    A chunk that does not fit is not copied."""
    if len(chunk) > limit - len(body):
        return False
    body += chunk
    return True


def _decompressed(decoder: zlib._Decompress, data: bytes, limit: int) -> bytes | None:
    """At most ``limit`` bytes decoded from ``data``, or None where it does not decode."""
    try:
        return decoder.decompress(data, limit)
    except zlib.error:
        return None


class EnvelopeReader:
    """Check 1's reading of a 200 answer to ``GET /sealing-key``, a chunk at a
    time as it arrives: decoded from its content coding (identity, gzip or
    deflate), and refused at the first chunk that would take it past 1 MiB
    decoded (or 2 MiB as sent), or that does not decode. A refusal names the
    rule only, nothing of the answer.

    A response that was read whole before the SDK reads it (a mock
    transport's, or one whose body a response hook of a client passed in read
    first) comes decoded: then only the decoded limit can be checked, and the
    limit as sent cannot."""

    def __init__(self, content_encoding: str | None = None) -> None:
        coding = (content_encoding or "identity").strip().lower()
        self._decoder: zlib._Decompress | None = None
        if coding in ("gzip", "x-gzip"):
            self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif coding == "deflate":
            self._decoder = zlib.decompressobj()
        elif coding != "identity":
            raise _refuse(1, "invalid_envelope",
                          "the answer is in a content coding this client does not read")
        self._body = bytearray()
        self._sent = 0

    def feed(self, raw: bytes) -> None:
        """Take the next chunk as it was sent."""
        self._sent += len(raw)
        if self._sent > MAX_ENVELOPE_SENT_BYTES:
            raise _refuse(1, "invalid_envelope", "the /sealing-key answer exceeds "
                          f"{MAX_ENVELOPE_SENT_BYTES} bytes as sent")
        decoder = self._decoder
        if decoder is None:
            self._take(raw)
            return
        data = raw
        while data:
            if decoder.eof:
                raise _refuse(1, "invalid_envelope", "the answer does not decode")
            # At most one byte past what is left: enough to know it is too much.
            out = _decompressed(decoder, data, MAX_ENVELOPE_BYTES - len(self._body) + 1)
            if out is None:
                raise _refuse(1, "invalid_envelope", "the answer does not decode")
            self._take(out)
            data = decoder.unconsumed_tail or decoder.unused_data

    def body(self) -> bytes:
        """The decoded answer, once every chunk was taken."""
        if self._decoder is not None and not self._decoder.eof:
            raise _refuse(1, "invalid_envelope", "the answer's compressed stream is cut short")
        return bytes(self._body)

    def _take(self, chunk: bytes) -> None:
        if not _within(self._body, chunk, MAX_ENVELOPE_BYTES):
            raise self._too_large()

    @staticmethod
    def _too_large() -> SealingKeyError:
        return _refuse(1, "invalid_envelope",
                       f"the /sealing-key answer exceeds {MAX_ENVELOPE_BYTES} bytes")


# --- the trust fetches ------------------------------------------------------------------------

# The longest a fetch waits on its connection at once: between two waits it
# looks at its deadline, and at whether its call was stopped.
_WAIT_SECONDS: Final = 0.05
_LEAST_WAIT_SECONDS: Final = 0.001
# Name lookups that may run at once. A lookup cannot be interrupted: one that
# a fetch stopped waiting for runs on by itself until the resolver ends it.
_MAX_LOOKUPS: Final = 8
_lookups = threading.BoundedSemaphore(_MAX_LOOKUPS)
_STOP: Final[contextvars.ContextVar[threading.Event | None]] = contextvars.ContextVar(
    "trustedrouter_trust_stop", default=None)
_FETCHING: Final[contextvars.ContextVar[_Deadline | None]] = contextvars.ContextVar(
    "trustedrouter_trust_fetch", default=None)
_AddressInfo = tuple[socket.AddressFamily, socket.SocketKind, int, str, Any]


class _Unanswered(Exception):
    """A trust fetch that gave nothing to use. It holds no detail of the
    network or of the body, and is raised outside any handler, so that it
    carries no other exception either."""


class CheckStopped(Exception):
    """A check that stopped because its call was cancelled (``stopping_on``)."""


@contextlib.contextmanager
def stopping_on(stop: threading.Event) -> Iterator[None]:
    """Make the checks run in this context stop once ``stop`` is set: a fetch
    under way ends at its next wait (one on its connection lasts at most
    50 ms; a connect or a write under way first ends, within the fetch's
    deadline), and no later fetch or Sigstore refresh starts. The async
    client sets it when its call is cancelled, and waits for the check to
    end."""
    token = _STOP.set(stop)
    try:
        yield
    finally:
        _STOP.reset(token)


def _go_on() -> None:
    """Raise ``CheckStopped`` once this context's stop is set."""
    stop = _STOP.get()
    if stop is not None and stop.is_set():
        raise CheckStopped


# What a fetch can raise while the response is handled: a transport failure,
# and a URL, header or body that cannot be read (httpx builds the next
# request of a redirect even when it follows none).
_FETCH_FAILURES: Final = (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError, UnicodeError,
                          OSError, httpcore.TimeoutException, httpcore.NetworkError,
                          httpcore.ProtocolError)


class _Deadline:
    """One trust fetch's 10 seconds by ``clock``, from its start through the
    end of the body, in every stage: the name lookup, each address tried, the
    TLS handshake, the request and every read.

    The checker's transport (``_TrustTransport``) never waits on its
    connection for more than 50 ms at once, and looks at the deadline between
    two waits; a connect or a write waits at most the time that remains. The
    name lookup, which cannot be interrupted, runs on a helper thread that the
    fetch stops waiting for at the deadline, and its result is dropped. The
    request's own timeouts start at the time that remains, and the fetch
    looks at the clock once the headers are in, at each chunk and when the
    body is complete: a response that completes after the time is up is not
    used. A fetch also ends at its call's stop (``stopping_on``)."""

    def __init__(self, clock: Callable[[], float], stop: threading.Event | None = None) -> None:
        self._clock = clock
        self._end = clock() + TRUST_FETCH_SECONDS
        self._stop = stop
        self._token: contextvars.Token[_Deadline | None] | None = None

    def __enter__(self) -> _Deadline:
        self._token = _FETCHING.set(self)
        return self

    def __exit__(self, *exc: object) -> None:
        if self._token is not None:
            _FETCHING.reset(self._token)

    def timeout(self) -> httpx.Timeout:
        return httpx.Timeout(max(self._end - self._clock(), 0.0))

    def check(self) -> None:
        """Give the fetch up once its time is up, or its call was stopped."""
        if (self._stop is not None and self._stop.is_set()) or self._clock() > self._end:
            raise _Unanswered

    def left(self) -> float:
        """The time that remains, for a wait that is not cut short."""
        self.check()
        return max(self._end - self._clock(), _LEAST_WAIT_SECONDS)

    def wait(self) -> float:
        """How long the next wait on the connection may last."""
        return min(self.left(), _WAIT_SECONDS)


def _looked_up(lookup: Callable[[], list[_AddressInfo]], deadline: _Deadline
               ) -> list[_AddressInfo]:
    """``lookup()``, a name lookup, on a helper thread that the fetch waits
    for until its deadline, the end of the thread included. A lookup cannot
    be interrupted: one still running then runs on by itself, and its result
    is dropped with it. At most ``_MAX_LOOKUPS`` run at once; past that a
    fetch gets no answer."""
    deadline.check()
    lookups = _lookups  # the one a forked child replaces is not the one taken here
    if not lookups.acquire(blocking=False):
        raise _Unanswered
    found: list[list[_AddressInfo]] = []
    done = threading.Event()

    def run() -> None:
        addresses: list[_AddressInfo] = []
        try:
            addresses = lookup()
        except Exception:  # noqa: BLE001 -- A failed lookup gives no address, and no detail.
            addresses = []
        finally:
            found.append(addresses)
            done.set()
            lookups.release()

    thread = threading.Thread(target=run, name="trustedrouter-trust-lookup", daemon=True)
    try:
        thread.start()
    except BaseException:
        lookups.release()
        raise
    while not done.is_set():
        done.wait(deadline.wait())
    # The answer is in, and the helper ends with it. Its end (a finalizer of
    # one of its thread-local values, say) is waited for as any stage of the
    # fetch: a wait at a time, given up with the fetch at its deadline or
    # when its call is stopped.
    while thread.is_alive():
        thread.join(deadline.wait())
    return found[0]


class _Connection(httpcore.NetworkStream):
    """One trust fetch's connection, under httpcore's HTTP/1.1: every wait on
    it as its ``_Deadline`` says."""

    def __init__(self, sock: socket.socket, deadline: _Deadline) -> None:
        self._sock = sock
        self._deadline = deadline

    def start_tls(self, ssl_context: ssl.SSLContext, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        tls = ssl_context.wrap_socket(self._sock, server_hostname=server_hostname,
                                      do_handshake_on_connect=False)
        self._sock = tls
        self._sliced(tls.do_handshake)
        return self

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._sliced(functools.partial(self._sock.recv, max_bytes))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        if buffer:
            self._sock.settimeout(self._deadline.left())
            self._sock.sendall(buffer)

    def close(self) -> None:
        self._sock.close()

    def _sliced(self, wait: Callable[[], _T]) -> _T:
        """``wait()``, in waits of at most 50 ms with the deadline looked at
        before each: one that times out is taken up again where it was."""
        while True:
            self._sock.settimeout(self._deadline.wait())
            try:
                return wait()
            except TimeoutError:
                continue


class _TrustBody(httpx.SyncByteStream):
    def __init__(self, response: httpcore.Response, connection: _Connection) -> None:
        self._response = response
        self._connection = connection

    def __iter__(self) -> Iterator[bytes]:
        yield from self._response.iter_stream()

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()


def _tls_context() -> ssl.SSLContext:
    """The trust fetches' TLS: the chain verified to certifi's CA bundle (the
    one httpx uses) and the host name checked, with the verification flags of
    Python 3.13's default context. It is made here rather than by
    ``ssl.create_default_context``, which writes the keys of each connection
    to a file the environment names (``SSLKEYLOGFILE``): no key of a trust
    fetch is written anywhere."""
    import certifi

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies the chain and the host name
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | ssl.VERIFY_X509_STRICT
    context.load_verify_locations(cafile=certifi.where())
    return context


class _TrustTransport(httpx.BaseTransport):
    """The production checker's transport for the evidence of checks 2 and 4:
    HTTP/1.1 over TLS, verified with httpx's own CA bundle (never one the
    environment names) and with no key log (``_tls_context``), on a new
    connection for each request, closed with its response; every stage of it
    within its fetch's deadline (``_Deadline``). It makes a request only
    inside ``_fetch``."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        self._ssl_context = _tls_context() if ssl_context is None else ssl_context

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        deadline = _FETCHING.get()
        url = request.url
        if deadline is None or url.scheme != "https":
            raise httpx.UnsupportedProtocol("a trust fetch is made over HTTPS, in its deadline",
                                            request=request)
        host, port = url.raw_host.decode("ascii"), url.port or 443
        connection = _Connection(self._connected(host, port, deadline), deadline)
        try:
            connection.start_tls(self._ssl_context, host)
            http = httpcore.HTTP11Connection(httpcore.Origin(b"https", url.raw_host, port),
                                             connection)
            response = http.handle_request(httpcore.Request(
                request.method,
                httpcore.URL(scheme=b"https", host=url.raw_host, port=port, target=url.raw_path),
                headers=request.headers.raw, content=request.content,
                extensions=request.extensions))
        except BaseException:
            connection.close()
            raise
        return httpx.Response(response.status, headers=response.headers,
                              stream=_TrustBody(response, connection))

    def _connected(self, host: str, port: int, deadline: _Deadline) -> socket.socket:
        """A socket connected to one of ``host``'s addresses, each tried in
        turn with the time that remains."""
        for family, kind, proto, _, address in _looked_up(
                functools.partial(self._lookup, host, port), deadline):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(deadline.left())
                self._connect(sock, address)
            except OSError:
                sock.close()
                continue
            except BaseException:
                sock.close()
                raise
            return sock
        raise _Unanswered

    def _lookup(self, host: str, port: int) -> list[_AddressInfo]:
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)

    def _connect(self, sock: socket.socket, address: Any) -> None:
        sock.connect(address)


def trust_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    """The production checker's own client for the evidence of checks 2 and 4
    (Google's key set and the two trust hosts), on its own transport
    (``_TrustTransport``).

    It takes nothing from the environment (``trust_env=False``: no CA bundle,
    no proxy), follows no redirect, keeps no cookie and sends no credential
    and none of the SDK's headers: a plain user agent, and ``identity`` as
    the only encoding it takes, so that a size limit counts the bytes sent.
    It keeps no connection open between fetches: each fetch makes its own,
    within its own deadline.
    """
    return httpx.Client(
        transport=_TrustTransport() if transport is None else transport,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(TRUST_FETCH_SECONDS),
        cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
        headers={
            "user-agent": TRUST_USER_AGENT,
            "accept": "application/json",
            "accept-encoding": "identity",
        },
    )


def _made_trust_client(transport: httpx.BaseTransport | None) -> httpx.Client:
    """``trust_client``, or check 2's refusal when it cannot be made (its TLS
    context, say), raised once the failure's handler has ended, so that it
    carries nothing of the failure."""
    client: httpx.Client | None = None
    try:
        client = trust_client(transport)
    except Exception:  # noqa: BLE001 -- Whatever failed, the refusal names its check alone.
        client = None
    if client is None:
        raise _refuse(2, "trust_client_unavailable",
                      "the client for the trust fetches could not be made")
    return client


def _fetch(client: httpx.Client, url: str, *, limit: int, clock: Callable[[], float]) -> bytes:
    """``GET url``: status 200 and the body as sent, within one deadline of 10
    seconds from the start of the fetch through the end of the body
    (``_Deadline``). The body is read as a stream and given up at the chunk
    that would take it past ``limit`` bytes, before that chunk is copied.
    Whatever goes wrong is ``_Unanswered``, with nothing of the response. A
    fetch whose call was stopped sends nothing."""
    with _Deadline(clock, _STOP.get()) as deadline:
        deadline.check()
        try:
            with client.stream("GET", url, timeout=deadline.timeout()) as response:
                deadline.check()
                encoding = response.headers.get("content-encoding", "identity").strip().lower()
                if response.status_code != 200 or encoding != "identity":
                    raise _Unanswered
                body = bytearray()
                for chunk in response.iter_bytes():
                    deadline.check()
                    if not _within(body, chunk, limit):
                        raise _Unanswered
                # Complete: a body that completed late is not used either.
                deadline.check()
                return bytes(body)
        except _FETCH_FAILURES:
            pass
    raise _Unanswered


def _fetched(client: httpx.Client, url: str, *, limit: int, clock: Callable[[], float]
             ) -> bytes | None:
    """``_fetch``, or None where the fetch was not answered."""
    try:
        return _fetch(client, url, limit=limit, clock=clock)
    except _Unanswered:
        return None


def _key_set(client: httpx.Client, clock: Callable[[], float]) -> dict[str, object]:
    """Check 2's key set, from Google's address for the Confidential Space signer."""
    from trustedrouter.attestation import GCP_JWKS_URI

    raw = _fetched(client, GCP_JWKS_URI, limit=MAX_KEY_SET_BYTES, clock=clock)
    if raw is None:
        raise _refuse(2, "attestation_keys_unavailable",
                      "the attestation key set could not be fetched")
    keys = _strict_object(raw, limit=MAX_KEY_SET_BYTES, step=2,
                          reason="attestation_keys_unavailable", what="the attestation key set")
    if not isinstance(keys.get("keys"), list):
        raise _refuse(2, "attestation_keys_unavailable", "the attestation key set has no keys list")
    return keys


class ProductionSealingKeyChecker:
    """All six checks, on evidence this checker fetches for itself.

    ``check`` reads the answer's form first (check 1), then fetches Google's
    key set for the attestation token and the custody list and its bundle
    from each trust host (primary, then mirror), through its own client
    (``trust_client``), never the caller's or the SDK's API client; each of
    those fetches has 10 seconds in all, from its name lookup to the end of
    its body (``_Deadline``). A host whose list or bundle cannot be fetched
    supplies no pair, and neither host can vouch for a list: each is checked
    against its own bundle. The Sigstore root is refreshed through
    sigstore-python's own TUF update, on its own transport and timeouts: at
    the first check, and again at the first check once the last refresh is
    12 hours old by the wall clock (or the clock has gone back). A refresh
    that fails keeps the root in use (until one succeeds, the root packaged
    with sigstore) and is due again at the first check 10 minutes or more
    after it ended. ``deciding`` holds the list history for the final
    decision to seal and the encapsulation that follows it
    (``decide_then``). The async client runs ``check`` on a worker thread
    and stops it when its call is cancelled (``stopping_on``). In a forked
    child the checker starts with new locks and a new client, and keeps the
    list history.
    """

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        refresh: Callable[[], Verifier] | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._transport = transport
        self._refresh = refresh
        self._clock = clock
        self._monotonic = monotonic
        self._client: httpx.Client | None = None
        self._client_lock = threading.Lock()
        self._offline: OfflineVerifier | None = None
        # When the last refresh ended, and whether it failed: one value, put
        # in place after the root it gave (``_verifier``).
        self._schedule: tuple[float, bool] | None = None
        self._root_lock = threading.Lock()
        _reset_in_forked_children(self)

    def ready(self) -> None:
        """Refuse (check 4, ``sigstore_missing``) where the Sigstore verifier
        is not installed. No network."""
        from trustedrouter._sealed_custody import require_sigstore

        require_sigstore()

    def check(self, envelope: bytes, *, now: int, suites: Sequence[str]) -> CheckedSealingKey:
        from trustedrouter._sealed_custody import HOSTS, fetch_pair

        self.ready()
        parse_envelope(envelope)  # check 1, before any evidence is fetched
        client = self._trust_client()
        jwks = _key_set(client, self._monotonic)
        primary, mirror = [fetch_pair(client, host, self._monotonic) for host in HOSTS]
        return self._verifier().check(envelope, jwks=jwks, now=now, suites=suites,
                                      primary=primary, mirror=mirror)

    def deciding(
        self, key: CheckedSealingKey,
    ) -> contextlib.AbstractContextManager[Callable[[CustodyList | None], None] | None]:
        offline = self._offline
        if offline is None:
            raise _refuse(4, "no_evidence", "this checker has not checked a list")
        return offline.deciding(key)

    def _trust_client(self) -> httpx.Client:
        with self._client_lock:
            if self._client is None:
                self._client = _made_trust_client(self._transport)
            return self._client

    def _verifier(self) -> OfflineVerifier:
        from trustedrouter._sealed_custody import OfflineVerifier, refreshed

        with self._root_lock:
            if not self._refresh_due():
                if self._offline is None:
                    # Until a refresh succeeds, the packaged root (which may fail to load).
                    failed = self._schedule is not None and self._schedule[1]
                    self._offline = OfflineVerifier(None, update_failed=failed)
                return self._offline
            _go_on()  # a stopped check starts no refresh
            root: Verifier | None
            try:
                root = (self._refresh or refreshed)()
            except Exception:  # noqa: BLE001 -- No network, a read-only home, a TUF error.
                root = None  # A failed refresh keeps the root in use.
            ended = (self._clock(), root is None)
            # The root in place first, then the schedule, in one value: a
            # child forked in between keeps its root and the refresh due.
            if root is None:
                try:
                    if self._offline is None:
                        self._offline = OfflineVerifier(None, update_failed=True)
                    else:
                        self._offline.update_failed()
                except Exception:
                    # Not even the packaged root loads: the failed attempt counts all the same.
                    self._schedule = ended
                    raise
            elif self._offline is None:
                self._offline = OfflineVerifier(root)
            else:
                self._offline.use(root)
            # Recorded once the root is in place: an install that did not end
            # (an interrupt) records nothing, and the refresh stays due.
            self._schedule = ended
            return self._offline

    def _refresh_due(self) -> bool:
        """Never tried; the clock has gone back since the last attempt; 10
        minutes or more after one that failed; 12 hours or more after one
        that succeeded."""
        if self._schedule is None:
            return True
        attempted_at, failed = self._schedule
        elapsed = self._clock() - attempted_at
        if elapsed < 0:
            return True
        if failed:
            return elapsed >= SIGSTORE_REFRESH_RETRY_SECONDS
        return elapsed >= SIGSTORE_ROOT_MAX_AGE_SECONDS

    def _reset_after_fork(self) -> None:
        """In a forked child: new locks (another thread of the parent may have
        held one at the fork) and no client (the parent's connections are not
        the child's). The list history stays."""
        self._client_lock = threading.Lock()
        self._root_lock = threading.Lock()
        self._client = None
        if self._offline is not None:
            self._offline.reset_after_fork()


def _reset_in_forked_children(checker: ProductionSealingKeyChecker) -> None:
    if not hasattr(os, "register_at_fork"):  # pragma: no cover - not on Windows
        return
    ref = weakref.ref(checker)

    def reset() -> None:
        alive = ref()
        if alive is not None:
            alive._reset_after_fork()

    os.register_at_fork(after_in_child=reset)


def _new_lookups() -> None:
    """In a forked child: a new count of lookups (the parent's helper threads
    are not the child's)."""
    global _lookups
    _lookups = threading.BoundedSemaphore(_MAX_LOOKUPS)


if hasattr(os, "register_at_fork"):  # pragma: no branch - not on Windows
    os.register_at_fork(after_in_child=_new_lookups)


_SHARED_CHECKER = ProductionSealingKeyChecker()


def production_checker() -> SealingKeyChecker:
    """This process's one production checker, so that its list history (never
    an older list after a newer one) holds across creates."""
    return _SHARED_CHECKER
