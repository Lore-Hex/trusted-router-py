"""Getting and checking the sealing key (sealed batches, step 4).

What a client checks before it seals, numbered as step 4's table numbers
them:

1. ``GET /sealing-key`` from the API host.
2. The attestation token: its signature (the SDK's existing RS256 verifier
   with Google's key set), the issuer, the audience
   ``trustedrouter-sealing-key-v1``, the time window and the production
   Confidential Space claims (``sealed-batches.md``, "Verifying").
3. The token's single nonce is the binding of the exact document bytes.
4. A custody list whose Sigstore bundle verifies for the release pipeline's
   signer; not expired; issued not more than 5 minutes ahead of the
   client's clock or of the log's time for its signature; at least as new
   as the list the document names, and the same bytes at the same
   ``issued_at``.
5. The token's image digest is in that list.
6. The preferred epoch is inside its seal window, with a minute to spare.

The offline verifier in _sealed_custody checks both signed list pairs.
The production checker still refuses before sending anything while trust
transport and refresh are unavailable.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Protocol

from trustedrouter._sealed_errors import SealedFormatError, SealingKeyError
from trustedrouter._sealed_formats import (
    canonical,
    check_hex,
    key_id,
    suite_info,
)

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

_DIGEST_RE: Final = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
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


def _strict_object(raw: bytes, *, limit: int, step: int, reason: str, what: str
                   ) -> dict[str, object]:
    if len(raw) > limit:
        raise _refuse(step, reason, f"{what} exceeds {limit} bytes")
    try:
        value: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_duplicates_refused,
                                   parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _refuse(step, reason, f"{what} is not one JSON object") from None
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


def _b64(value: object, *, step: int, reason: str, what: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise _refuse(step, reason, f"{what} must be non-empty base64")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise _refuse(step, reason, f"{what} is not standard base64") from None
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
        raise _refuse(1, "invalid_document", f"{what} must be an Ed25519 key")
    public = _b64(value.get("public_key"), step=1, reason="invalid_document", what=what)
    if len(public) != 32:
        raise _refuse(1, "invalid_document", f"{what} must be 32 bytes")
    return public


def _epoch(value: object) -> SealingEpoch:
    if not isinstance(value, dict):
        raise _refuse(1, "invalid_document", "an epoch must be an object")
    try:
        epoch_id = check_hex(value.get("epoch_id"), "epoch_id", 32)
    except SealedFormatError as exc:
        raise _refuse(1, "invalid_document", exc.detail) from None
    times = [_safe_int(value.get(name), step=1, reason="invalid_document", what=name)
             for name in ("created_at", "seal_not_after", "open_not_after")]
    if not times[0] < times[1] < times[2]:
        raise _refuse(1, "invalid_document", "an epoch's times are out of order")
    raw_keys = value.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise _refuse(1, "invalid_document", "an epoch's keys must be a non-empty list")
    keys = []
    for raw in raw_keys:
        if not isinstance(raw, dict):
            raise _refuse(1, "invalid_document", "an epoch key must be an object")
        try:
            kid = check_hex(raw.get("key_id"), "key_id", 32)
        except SealedFormatError as exc:
            raise _refuse(1, "invalid_document", exc.detail) from None
        keys.append(EpochKey(kid, _text(raw.get("suite"), step=1, reason="invalid_document",
                                         what="suite"),
                             _b64(raw.get("public_key"), step=1, reason="invalid_document",
                                  what="public_key")))
    preferred = value.get("preferred", False)
    if not isinstance(preferred, bool):
        raise _refuse(1, "invalid_document", "preferred must be true or false")
    return SealingEpoch(
        epoch_id=epoch_id, created_at=times[0], seal_not_after=times[1], open_not_after=times[2],
        rule=_text(value.get("rule"), step=1, reason="invalid_document", what="rule"),
        genesis_digest=_digest(value.get("genesis_digest"), step=1, reason="invalid_document",
                               what="genesis_digest"),
        genesis_list_issued_at=_safe_int(value.get("genesis_list_issued_at"), step=1,
                                         reason="invalid_document", what="genesis_list_issued_at"),
        keys=tuple(keys),
        result_signing_key=_signing_key(value.get("result_signing_key"), "result_signing_key"),
        preferred=preferred,
    )


def parse_sealing_key_document(document: bytes) -> SealingKeyDocument:
    """The published document. Its readers ignore fields they do not know;
    a member given twice is refused."""
    obj = _strict_object(document, limit=MAX_ENVELOPE_BYTES, step=1, reason="invalid_document",
                         what="the sealing-key document")
    if obj.get("v") != 1 or type(obj.get("v")) is not int:
        raise _refuse(1, "invalid_document", "the document's v must be 1")
    custody = obj.get("custody_list")
    if not isinstance(custody, dict):
        raise _refuse(1, "invalid_document", "custody_list must be an object")
    sha = custody.get("sha256")
    if not isinstance(sha, str) or _HEX64_RE.fullmatch(sha) is None:
        raise _refuse(1, "invalid_document", "custody_list.sha256 must be 64 lowercase hex")
    raw_epochs = obj.get("epochs")
    if not isinstance(raw_epochs, list):
        raise _refuse(1, "invalid_document", "epochs must be a list")
    epochs = tuple(_epoch(item) for item in raw_epochs)
    if sum(1 for epoch in epochs if epoch.preferred) > 1:
        raise _refuse(1, "invalid_document", "at most one epoch may be preferred")
    if len({epoch.epoch_id for epoch in epochs}) != len(epochs):
        raise _refuse(1, "invalid_document", "an epoch is named twice")
    return SealingKeyDocument(
        v=1,
        as_of=_safe_int(obj.get("as_of"), step=1, reason="invalid_document", what="as_of"),
        custody_list_issued_at=_safe_int(custody.get("issued_at"), step=1,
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
    from trustedrouter.attestation import AttestationVerificationError, _verify_rs256

    try:
        raw = token.encode("ascii")
    except UnicodeEncodeError:
        raise _refuse(2, "invalid_token", "the token is not ASCII") from None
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
    try:
        _verify_rs256(jwks, header, f"{parts[0]}.{parts[1]}".encode("ascii"), signature)
    except AttestationVerificationError:
        raise _refuse(2, "invalid_signature",
                      "the token's RS256 signature does not verify") from None
    payload = _strict_object(_b64url(parts[1], reason="invalid_token_payload"),
                             limit=MAX_TOKEN_BYTES, step=2, reason="invalid_token_payload",
                             what="the token's claims")
    return _claims(payload, now=now, rules=rules)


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


def check_custody_list(custody: CustodyList, *, integrated_time: int, now: int,
                       document: SealingKeyDocument) -> None:
    """Step 4's rules on a list whose signature verified at ``integrated_time``."""
    if now >= custody.expires_at:
        raise _refuse(4, "custody_list_expired", "the custody list has expired")
    if custody.issued_at > now + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise _refuse(4, "custody_list_future_clock",
                      "the custody list was issued more than 5 minutes ahead of this clock")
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

    document: bytes
    att: str = field(repr=False)
    custody_list: bytes = field(repr=False)
    custody_bundle: bytes = field(repr=False)


@dataclass(frozen=True)
class CheckedSealingKey:
    epoch: SealingEpoch
    suite: str
    key_id: str
    public_key: bytes = field(repr=False)
    image_digest: str = ""
    custody_list_issued_at: int = 0
    evidence: KeyEvidence | None = field(default=None, repr=False)


def choose_key(document: SealingKeyDocument, *, now: int, suites: Sequence[str]
               ) -> tuple[SealingEpoch, EpochKey]:
    """Step 6: the preferred epoch inside its seal window with a minute to
    spare, and of its keys the first of ``suites`` (X-Wing where it can)."""
    preferred = [epoch for epoch in document.epochs if epoch.preferred]
    if not preferred:
        raise _refuse(6, "no_preferred_epoch", "the document names no preferred epoch")
    epoch = preferred[0]
    if not now + SEAL_WINDOW_SPARE_SECONDS < epoch.seal_not_after:
        raise _refuse(6, "seal_window", "the preferred epoch's seal window ends within a minute")
    for suite in suites:
        for key in epoch.keys:
            if key.suite != suite:
                continue
            if len(key.public_key) != suite_info(suite).public_bytes \
                    or key_id(suite, key.public_key) != key.key_id:
                raise _refuse(1, "invalid_document", "an epoch key does not match its key id")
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
                 now: int, suites: Sequence[str]) -> CheckedSealingKey:
    if claims.image_digest not in custody.image_digests:
        raise _refuse(5, "image_digest_not_in_custody_list",
                      "the token's image digest is not in the custody list")
    epoch, key = choose_key(document, now=now, suites=suites)
    return CheckedSealingKey(
        epoch=epoch, suite=key.suite, key_id=key.key_id, public_key=key.public_key,
        image_digest=claims.image_digest, custody_list_issued_at=custody.issued_at,
        evidence=KeyEvidence(parsed.document, parsed.att, custody_list, custody_bundle),
    )


class SealingKeyChecker(Protocol):
    """Makes every check of step 4 on a ``/sealing-key`` answer, or refuses."""

    def ready(self) -> None:
        """Raise ``SealingKeyError`` when a check cannot be made in this build,
        before anything is fetched or sealed."""

    def check(self, envelope: bytes, *, now: int, suites: Sequence[str]) -> CheckedSealingKey: ...


class ProductionSealingKeyChecker:
    """Refuse until trust transport and root refresh are available."""

    MESSAGE: Final = (
        "sealing key check 4 cannot be made (custody_list_unverifiable). This preview checks "
        "Sigstore bundles offline with trustedrouter[sealed] but cannot fetch and refresh "
        "custody evidence yet. Nothing was sealed. create_unsealed() makes an unsealed batch"
    )

    def ready(self) -> None:
        raise SealingKeyError(self.MESSAGE, reason="custody_list_unverifiable", step=4)

    def check(self, envelope: bytes, *, now: int, suites: Sequence[str]) -> CheckedSealingKey:
        self.ready()
        raise AssertionError("unreachable")  # pragma: no cover


def production_checker() -> SealingKeyChecker:
    return ProductionSealingKeyChecker()
