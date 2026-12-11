"""HPKE for sealed batches, on the ``cryptography`` package.

The create of a sealed batch is one HPKE context (RFC 9180, base mode) with
many messages, its ``info`` the whole header. ``cryptography``'s own HPKE
seals single messages only, so RFC 9180's key schedule and context are
carried here (step 4, "Suites"). Every primitive comes from
``cryptography``: X25519, ML-KEM-768, SHAKE256, SHA3-256, HMAC-SHA256 for
HKDF, AES-GCM, ChaCha20-Poly1305 and Ed25519. X-Wing is composed from
``cryptography``'s ML-KEM-768 and X25519: draft-ietf-hpke-pq's
``DeriveKeyPair`` as Go 1.26's ``crypto/hpke`` implements it, X-Wing's
SHAKE256 expansion of its private key and its SHA3-256 combiner. No ML-KEM
arithmetic is carried here; where ``cryptography`` has no ML-KEM-768, X-Wing
is refused by name.

``cryptography`` is optional for the SDK: it is imported where a key is
used, and its absence is a ``SealedCryptoUnavailableError`` that says so.

Sealing draws fresh randomness. Fixing it, for the shared test vectors, is
possible only through the private ``_encapsulate_x25519_with`` and the
private ``_sender_from_kem_output``; no public call reaches either.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, Protocol

from trustedrouter._sealed_errors import SealedCryptoUnavailableError, SealedFormatError
from trustedrouter._sealed_formats import SUITE_X25519, SUITE_XWING, suite_info

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
        MLKEM768PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

KEM_X25519: Final = 0x0020
KEM_XWING: Final = 0x647A
KDF_HKDF_SHA256: Final = 0x0001
AEAD_KEY_BYTES: Final = {0x0001: 16, 0x0002: 32, 0x0003: 32}
_MLKEM768_PUBLIC_BYTES: Final = 1184
_MLKEM768_CIPHERTEXT_BYTES: Final = 1088
# X-Wing's combiner label, the six ASCII characters backslash . / / ^ backslash.
_XWING_LABEL: Final = b"\\.//^\\"
# Any scalar serves: X25519 clamps it, which maps a point of small order (and
# only such a point) to the all-zero result that cryptography refuses.
_X25519_TRIAL_SCALAR: Final = b"\x01" * 32
_MISSING: Final = (
    "sealed batches need the `cryptography` package, which is not installed "
    "(pip install cryptography)"
)


def _missing(exc: ImportError) -> SealedCryptoUnavailableError:
    return SealedCryptoUnavailableError(_MISSING, reason="cryptography_missing")


@functools.cache
def xwing_supported() -> bool:
    """Whether ``cryptography`` here has ML-KEM-768, which the X-Wing suite needs."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError:  # pragma: no cover - only without the package or an old one
        return False
    try:
        mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(64))
    except UnsupportedAlgorithm:
        return False
    return True


def require_suite(suite: str) -> None:
    """Refuse, by name, a suite this Python cannot use."""
    info = suite_info(suite)
    _hmac_sha256(b"", b"")  # raises when cryptography is missing
    if info.kem_id == KEM_XWING and not xwing_supported():
        raise SealedCryptoUnavailableError(
            "the X-Wing suite needs ML-KEM-768, and the installed `cryptography` has none "
            "on its backend; a newer `cryptography` has it",
            reason="xwing_unavailable",
        )


def preferred_suites() -> tuple[str, ...]:
    """The suites this Python can use, X-Wing first where it can."""
    return (SUITE_XWING, SUITE_X25519) if xwing_supported() else (SUITE_X25519,)


# --- primitives, each from cryptography ------------------------------------------------


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes, hmac
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    mac = hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac.finalize()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def _shake256(data: bytes, length: int) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    digest = hashes.Hash(hashes.SHAKE256(digest_size=length))
    digest.update(data)
    return digest.finalize()


def _sha3_256(data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    digest = hashes.Hash(hashes.SHA3_256())
    digest.update(data)
    return digest.finalize()


def _x25519_public(private: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def _x25519_generate() -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    return X25519PrivateKey.generate().private_bytes_raw()


def _x25519_exchange(private: bytes, public: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(
            X25519PublicKey.from_public_bytes(public))
    except ValueError:
        # The all-zero result: the peer's point has a small order.
        raise SealedFormatError("x25519_small_order") from None


def _mlkem_private(seed: bytes) -> MLKEM768PrivateKey:
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)


def _mlkem_public_from_seed(seed: bytes) -> bytes:
    return _mlkem_private(seed).public_key().public_bytes_raw()


def _mlkem_decapsulate(seed: bytes, ciphertext: bytes) -> bytes:
    try:
        return _mlkem_private(seed).decapsulate(ciphertext)
    except ValueError:
        raise SealedFormatError("hpke_open", "ML-KEM-768 ciphertext") from None


def _mlkem_public(public: bytes) -> MLKEM768PublicKey:
    """``cryptography``'s ML-KEM-768 public key, which makes FIPS 203's checks
    of an encapsulation key (its length and its modulus check)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    try:
        return mlkem.MLKEM768PublicKey.from_public_bytes(public)
    except ValueError:
        raise SealedFormatError("public_key_unusable", "ML-KEM-768 part") from None


def _mlkem_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    shared_secret, ciphertext = _mlkem_public(public).encapsulate()
    return shared_secret, ciphertext


def _aead(aead_id: int, key: bytes) -> AESGCM | ChaCha20Poly1305:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    if aead_id in (0x0001, 0x0002):
        return AESGCM(key)
    if aead_id == 0x0003:
        return ChaCha20Poly1305(key)
    raise SealedFormatError("unknown_suite", "AEAD")


def ed25519_verify(public: bytes, signature: bytes, message: bytes) -> bool:
    """Ed25519 by the epoch's result-signing key."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - only without the package
        raise _missing(exc) from exc
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- RFC 9180's labelled KDF, and draft-ietf-hpke-pq's SHAKE256 derive ------------------------


def kem_suite_id(kem_id: int) -> bytes:
    return b"KEM" + kem_id.to_bytes(2, "big")


def hpke_suite_id(kem_id: int, kdf_id: int, aead_id: int) -> bytes:
    return (b"HPKE" + kem_id.to_bytes(2, "big") + kdf_id.to_bytes(2, "big")
            + aead_id.to_bytes(2, "big"))


def labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _hmac_sha256(salt, b"HPKE-v1" + suite_id + label + ikm)


def labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info
    return _hkdf_expand(prk, labeled_info, length)


def _shake256_labeled_derive(suite_id: bytes, ikm: bytes, label: bytes, context: bytes,
                             length: int) -> bytes:
    """LabeledDerive of draft-ietf-hpke-pq's one-stage SHAKE256 KDF, as Go 1.26 has it."""
    data = (ikm + b"HPKE-v1" + suite_id + len(label).to_bytes(2, "big") + label
            + length.to_bytes(2, "big") + context)
    return _shake256(data, length)


# --- the KEMs ------------------------------------------------------------------------------------


def _xwing_expand(private: bytes) -> tuple[bytes, bytes]:
    """X-Wing's 32-byte private key expanded with SHAKE256: the ML-KEM-768
    seed d || z (64 bytes) and the X25519 private key (32 bytes)."""
    if len(private) != 32:
        raise SealedFormatError("invalid_value", "an X-Wing private key is 32 bytes")
    expanded = _shake256(private, 96)
    return expanded[:64], expanded[64:]


def _xwing_combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return _sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL)


def _xwing_public_key(private: bytes) -> bytes:
    seed_m, sk_x = _xwing_expand(private)
    return _mlkem_public_from_seed(seed_m) + _x25519_public(sk_x)


def derive_key_pair(suite: str, ikm: bytes) -> tuple[bytes, bytes]:
    """The suite's ``DeriveKeyPair``: (private key, public key).

    X25519: RFC 9180, 7.1.3; the private key is the 32 derived bytes,
    unclamped. X-Wing: draft-ietf-hpke-pq's SHAKE256 ``LabeledDerive`` with
    the suite id ``KEM`` 0x647a and the label ``DeriveKeyPair`` to X-Wing's
    32-byte private key, as Go 1.26's ``crypto/hpke`` derives it.
    """
    info = suite_info(suite)
    require_suite(suite)
    suite_id = kem_suite_id(info.kem_id)
    if info.kem_id == KEM_X25519:
        prk = labeled_extract(suite_id, b"", b"dkp_prk", ikm)
        private = labeled_expand(suite_id, prk, b"sk", b"", 32)
        return private, _x25519_public(private)
    private = _shake256_labeled_derive(suite_id, ikm, b"DeriveKeyPair", b"", 32)
    return private, _xwing_public_key(private)


def public_key_from_private(suite: str, private: bytes) -> bytes:
    info = suite_info(suite)
    require_suite(suite)
    if info.kem_id == KEM_X25519:
        return _x25519_public(private)
    return _xwing_public_key(private)


def check_public_key(suite: str, public: bytes) -> None:
    """The trial encapsulation of step 3: a key the suite cannot seal to is
    refused (an X25519 point of small order, the all-zero key among them; an
    X-Wing key whose ML-KEM-768 part fails FIPS 203's checks, or whose X25519
    half is of small order)."""
    info = suite_info(suite)
    require_suite(suite)
    if len(public) != info.public_bytes:
        raise SealedFormatError("public_key_unusable", "the public key has another length")
    try:
        if info.kem_id == KEM_X25519:
            _x25519_exchange(_X25519_TRIAL_SCALAR, public)
        else:
            _mlkem_public(public[:_MLKEM768_PUBLIC_BYTES])
            _x25519_exchange(_X25519_TRIAL_SCALAR, public[_MLKEM768_PUBLIC_BYTES:])
    except SealedFormatError as exc:
        raise SealedFormatError("public_key_unusable", exc.detail or exc.reason) from None


@dataclass(frozen=True)
class KemOutput:
    """An encapsulation: the KEM's shared secret and ``enc``."""

    shared_secret: bytes = field(repr=False)
    enc: bytes


def _dhkem_x25519(public: bytes, ephemeral_private: bytes) -> KemOutput:
    ephemeral_public = _x25519_public(ephemeral_private)
    dh = _x25519_exchange(ephemeral_private, public)
    suite_id = kem_suite_id(KEM_X25519)
    prk = labeled_extract(suite_id, b"", b"eae_prk", dh)
    shared = labeled_expand(suite_id, prk, b"shared_secret", ephemeral_public + public, 32)
    return KemOutput(shared, ephemeral_public)


def encapsulate(suite: str, public: bytes) -> KemOutput:
    """An encapsulation to ``public`` with fresh randomness."""
    info = suite_info(suite)
    check_public_key(suite, public)
    if info.kem_id == KEM_X25519:
        return _dhkem_x25519(public, _x25519_generate())
    pk_m, pk_x = public[:_MLKEM768_PUBLIC_BYTES], public[_MLKEM768_PUBLIC_BYTES:]
    ss_m, ct_m = _mlkem_encapsulate(pk_m)
    ephemeral = _x25519_generate()
    ct_x = _x25519_public(ephemeral)
    ss_x = _x25519_exchange(ephemeral, pk_x)
    return KemOutput(_xwing_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x)


def _encapsulate_x25519_with(public: bytes, ikm_e: bytes) -> KemOutput:
    """DHKEM(X25519) whose ephemeral pair is ``DeriveKeyPair(ikm_e)``, the
    convention of the published HPKE vectors. For the shared test vectors
    only; nothing public calls it."""
    check_public_key(SUITE_X25519, public)
    ephemeral, _ = derive_key_pair(SUITE_X25519, ikm_e)
    return _dhkem_x25519(public, ephemeral)


def decapsulate(suite: str, private: bytes, enc: bytes) -> bytes:
    """The KEM's shared secret for ``enc`` under ``private``."""
    info = suite_info(suite)
    require_suite(suite)
    if len(enc) != info.enc_bytes:
        raise SealedFormatError("hpke_open", "enc of another length")
    if info.kem_id == KEM_X25519:
        dh = _x25519_exchange(private, enc)
        suite_id = kem_suite_id(KEM_X25519)
        prk = labeled_extract(suite_id, b"", b"eae_prk", dh)
        return labeled_expand(suite_id, prk, b"shared_secret", enc + _x25519_public(private), 32)
    seed_m, sk_x = _xwing_expand(private)
    ct_m, ct_x = enc[:_MLKEM768_CIPHERTEXT_BYTES], enc[_MLKEM768_CIPHERTEXT_BYTES:]
    ss_m = _mlkem_decapsulate(seed_m, ct_m)
    ss_x = _x25519_exchange(sk_x, ct_x)
    return _xwing_combine(ss_m, ss_x, ct_x, _x25519_public(sk_x))


# --- RFC 9180's key schedule and context ---------------------------------------------------------


@dataclass(frozen=True)
class KeySchedule:
    suite_id: bytes
    key: bytes = field(repr=False)
    base_nonce: bytes = field(repr=False)
    exporter_secret: bytes = field(repr=False)


def key_schedule(kem_id: int, kdf_id: int, aead_id: int, shared_secret: bytes,
                 info: bytes) -> KeySchedule:
    """KeySchedule of RFC 9180, 5.1, in mode_base with the default empty psk.
    ``info`` is used whole, whatever its length."""
    if kdf_id != KDF_HKDF_SHA256 or aead_id not in AEAD_KEY_BYTES:
        raise SealedFormatError("unknown_suite", "KDF or AEAD")
    suite_id = hpke_suite_id(kem_id, kdf_id, aead_id)
    psk_id_hash = labeled_extract(suite_id, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite_id, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(suite_id, shared_secret, b"secret", b"")
    return KeySchedule(
        suite_id=suite_id,
        key=labeled_expand(suite_id, secret, b"key", context, AEAD_KEY_BYTES[aead_id]),
        base_nonce=labeled_expand(suite_id, secret, b"base_nonce", context, 12),
        exporter_secret=labeled_expand(suite_id, secret, b"exp", context, 32),
    )


class HpkeContext:
    """A sender's (seal) or a recipient's (open) base-mode context.

    The sequence number advances on every seal and on every open that
    succeeds, so a message cannot be left out, repeated or moved without the
    next open failing.
    """

    def __init__(self, schedule: KeySchedule, aead_id: int, role: str) -> None:
        self._aead = _aead(aead_id, schedule.key)
        self._base_nonce = schedule.base_nonce
        self._exporter_secret = schedule.exporter_secret
        self._suite_id = schedule.suite_id
        self._role = role
        self._sequence = 0

    def __repr__(self) -> str:
        return f"HpkeContext(role={self._role!r}, sequence={self._sequence})"

    @property
    def sequence(self) -> int:
        return self._sequence

    def _nonce(self) -> bytes:
        if self._sequence >= (1 << 96) - 1:
            raise SealedFormatError("hpke_sequence_overflow")
        sequence = self._sequence.to_bytes(12, "big")
        return bytes(a ^ b for a, b in zip(self._base_nonce, sequence, strict=True))

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        if self._role != "sender":
            raise SealedFormatError("hpke_role", "a recipient context does not seal")
        ciphertext = self._aead.encrypt(self._nonce(), plaintext, aad)
        self._sequence += 1
        return ciphertext

    def open(self, aad: bytes, ciphertext: bytes) -> bytes:
        if self._role != "recipient":
            raise SealedFormatError("hpke_role", "a sender context does not open")
        from cryptography.exceptions import InvalidTag

        try:
            plaintext = self._aead.decrypt(self._nonce(), ciphertext, aad)
        except InvalidTag:
            raise SealedFormatError("hpke_open") from None
        self._sequence += 1
        return plaintext

    def export(self, context: bytes, length: int) -> bytes:
        return labeled_expand(self._suite_id, self._exporter_secret, b"sec", context, length)


def _context(suite: str, shared_secret: bytes, info: bytes, role: str) -> HpkeContext:
    s = suite_info(suite)
    return HpkeContext(key_schedule(s.kem_id, s.kdf_id, s.aead_id, shared_secret, info),
                       s.aead_id, role)


def sender(suite: str, public: bytes, info: bytes) -> tuple[bytes, HpkeContext]:
    """SetupBaseS with fresh randomness: (enc, sender context)."""
    kem = encapsulate(suite, public)
    return kem.enc, _sender_from_kem_output(suite, kem, info)


def _sender_from_kem_output(suite: str, kem: KemOutput, info: bytes) -> HpkeContext:
    """The sender context of a given encapsulation. The public path passes a
    fresh one; the shared test vectors pass theirs."""
    return _context(suite, kem.shared_secret, info, "sender")


class Decapsulator(Protocol):
    """A result key whose private half is kept elsewhere: it gives the KEM's
    shared secret for an ``enc`` and keeps the private half to itself."""

    def decapsulate(self, enc: bytes) -> bytes: ...


def recipient(suite: str, private: bytes | Decapsulator, enc: bytes, info: bytes) -> HpkeContext:
    """SetupBaseR: the recipient context for ``enc``."""
    if not isinstance(private, bytes) and len(enc) != suite_info(suite).enc_bytes:
        raise SealedFormatError("hpke_open", "enc of another length")
    try:
        shared = (decapsulate(suite, private, enc) if isinstance(private, bytes)
                  else private.decapsulate(enc))
    except SealedFormatError as exc:
        if exc.reason in ("hpke_open", "x25519_small_order"):
            raise SealedFormatError("hpke_open", exc.detail) from None
        raise
    return _context(suite, shared, info, "recipient")


def open_single(suite: str, private: bytes | Decapsulator, enc: bytes, info: bytes,
                ciphertext: bytes) -> bytes:
    """One single-shot message with empty additional data."""
    return recipient(suite, private, enc, info).open(b"", ciphertext)

