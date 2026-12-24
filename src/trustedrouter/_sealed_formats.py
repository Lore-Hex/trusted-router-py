"""Byte formats of sealed batches: the bytes a client makes and checks.

The formats are those of the gateway's design (sealed batches, step 3,
Appendix C, with the parts of Appendices A and B it uses) and the shared
test vectors under ``tests/fixtures/sealed-batches/``. This module uses the
standard library only: it builds the header, the batch id, every canonical
message that is signed or used as HPKE ``info``, the JSON objects in their
one spelling, and reads the answers of the API. Everything that needs a key
is in ``trustedrouter._sealed_crypto``.

Two ways of reading JSON are used, and they differ on purpose:

- **One spelling** (Appendix B): the stored bytes of an object, read strictly.
  Fields in their order and no others, no white space, no escape, integers
  in decimal without a sign or a leading zero, hex in lower case, base64
  with its padding. A member given twice is refused.
- **An answer of the API** (Appendix C, "The answers that carry these
  objects"): ordinary JSON as stock parsers read it. The bytes must be valid
  UTF-8 without a byte order mark, checked before parsing; members come in
  any order; of a member given twice the last counts; names are compared
  exactly after escapes are read; numbers are read by their IEEE 754
  binary64 value. Only an object that the client hashes or verifies is
  written again, in its one spelling, and those are the bytes it checks.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import itertools
import json
import math
import re
import struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from trustedrouter._sealed_errors import SealedFormatError

# --- suites (Appendix A) ------------------------------------------------------

SUITE_X25519: Final = "x25519-hkdf-sha256-aes-256-gcm"
SUITE_XWING: Final = "xwing-hkdf-sha256-aes-256-gcm"


@dataclass(frozen=True)
class SuiteInfo:
    name: str
    kem_id: int
    kdf_id: int
    aead_id: int
    enc_bytes: int
    public_bytes: int


SUITES: Final[Mapping[str, SuiteInfo]] = {
    SUITE_X25519: SuiteInfo(SUITE_X25519, 0x0020, 0x0001, 0x0002, 32, 32),
    SUITE_XWING: SuiteInfo(SUITE_XWING, 0x647A, 0x0001, 0x0002, 1120, 1216),
}


def suite_info(name: object) -> SuiteInfo:
    if not isinstance(name, str) or name not in SUITES:
        raise SealedFormatError("unknown_suite", "not a suite of sealed batches")
    return SUITES[name]


# --- labels, limits -----------------------------------------------------------

LABEL_HEADER: Final = "trustedrouter-sealed-v1/batch-header"
LABEL_HEADER_POOL: Final = "trustedrouter-sealed-v1/batch-header-pool"
LABEL_BATCH_ID: Final = "trustedrouter-sealed-v1/batch-id"
LABEL_ITEM: Final = "trustedrouter-sealed-v1/batch-item"
LABEL_RECEIPT: Final = "trustedrouter-sealed-v1/batch-receipt"
LABEL_REFUSAL: Final = "trustedrouter-sealed-v1/batch-refusal"
LABEL_CREATE_ERROR: Final = "trustedrouter-sealed-v1/batch-create-error"
LABEL_CREATE_ERROR_SIG: Final = "trustedrouter-sealed-v1/batch-create-error-sig"
LABEL_ANSWER: Final = "trustedrouter-sealed-v1/batch-answer"
LABEL_ANSWER_SIG: Final = "trustedrouter-sealed-v1/batch-answer-sig"
LABEL_FINAL: Final = "trustedrouter-sealed-v1/batch-final"
LABEL_KEY_ID: Final = "trustedrouter-sealed-v1/key-id"

HEADER_VERSION: Final = 1
MAX_HEADER_BYTES: Final = 4096
MAX_READ_HEADERS_BYTES: Final = 8192
MAX_ENDPOINT_BYTES: Final = 256
MAX_MODEL_BYTES: Final = 1024
MAX_POOL_TEXT_BYTES: Final = 128
MAX_REQUESTS: Final = 50_000
MAX_CREATE_BODY_BYTES: Final = 10 * 1024 * 1024
MAX_SEAL_BLOCK_BYTES: Final = 4096
MAX_API_SEAL_BYTES: Final = 4096
MAX_SIGNED_REFUSAL_BYTES: Final = 4096
MAX_DETAIL_BYTES: Final = 16 * 1024
MAX_DETAIL_PLAINTEXT_BYTES: Final = 8 * 1024
MAX_DETAIL_MESSAGE_BYTES: Final = 4096
MAX_SUMMARY_BYTES: Final = 4 * 1024 * 1024
MAX_RETURNED_ANSWER_BYTES: Final = 256 * 1024 * 1024
MAX_HANDED_ON_BYTES: Final = 4096
# The reply to a create is a batch object without answers, or a handed-on
# receipt (4 KiB); none is longer, and a longer one is refused unread.
MAX_CREATE_REPLY_BYTES: Final = 64 * 1024
MAX_REFUSAL_ANSWER_BYTES: Final = 4096
REFUSAL_ANSWER_CODE: Final = "sealing_key_expired"
REJECTED_ANSWER_CODE: Final = "sealed_request_rejected"
_REJECTED_ENVELOPE: Final = (
    b'{"error":{"code":"' + REJECTED_ANSWER_CODE.encode("ascii") + b'","detail":',
    b"}}",
)
# The body of 400 sealed_request_rejected: the detail's 16 KiB and the 54 bytes
# the gateway writes around it.
MAX_REJECTED_ANSWER_BYTES: Final = MAX_DETAIL_BYTES + sum(len(p) for p in _REJECTED_ENVELOPE)
MIN_SEALED_CIPHERTEXT_BYTES: Final = 17
SIGNATURE_BYTES: Final = 64
MAX_JSON_INT: Final = 1 << 53
INT64_MAX: Final = (1 << 63) - 1

REFUSAL_REASONS: Final = ("seal_window_closed", "hard_end_beyond_epoch")
SUMMARY_STATUSES: Final = ("completed", "expired", "cancelled", "failed")
POOL_FIELDS: Final = ("max_price", "finish_within", "on_deadline", "min_privacy")
POOL_DEFAULTS: Final[Mapping[str, str]] = {"on_deadline": "spot", "min_privacy": "confidential"}

_HEX_RE: Final = {n: re.compile(rf"\A[0-9a-f]{{{n}}}\Z", re.ASCII) for n in (32, 64)}
_BATCH_ID_RE: Final = re.compile(r"\Abatch_(?:pool_)?[0-9a-f]{32}\Z", re.ASCII)
_RULE_RE: Final = re.compile(r"\A[a-z0-9_]{1,64}\Z", re.ASCII)
# A Pool run is "<generation>-<n>": digits only, no sign, no leading zero, n at
# least 1, each part within int64's range (checked by value below).
_RUN_RE: Final = re.compile(r"\A(?:0|[1-9][0-9]{0,18})-[1-9][0-9]{0,18}\Z", re.ASCII)
_ITEMS_PART_RE: Final = re.compile(r"\A(0|[1-9][0-9]{0,15})(?:-(0|[1-9][0-9]{0,15}))?\Z", re.ASCII)

# What a decoder or parser gives back in place of a value it could not read.
# Each refusal of such a value is raised once the decoder's handler has ended,
# so that the refusal carries neither the decoder's exception nor the bytes or
# the text that exception holds (an answer, a request, a job file).
_UNREADABLE: Final = object()


# --- primitives of the formats --------------------------------------------------


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(value: object, what: str) -> bytes:
    """Standard base64 with padding, in its one spelling (no other bytes
    decode to the same value)."""
    if not isinstance(value, str) or not value:
        raise SealedFormatError("invalid_value", f"{what} must be non-empty base64")
    decoded = _b64_value(value)
    if decoded is None:
        raise SealedFormatError("invalid_value", f"{what} is not standard base64")
    if b64encode(decoded) != value:
        raise SealedFormatError("invalid_value", f"{what} is not canonical base64")
    return decoded


def _b64_value(value: str) -> bytes | None:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None


def canonical(label: str, *fields: bytes) -> bytes:
    """ASCII(label) || 0x00 || F(f1) || F(f2) || ..., F(x) = u32be(len(x)) || x."""
    out = bytearray(label.encode("ascii"))
    out.append(0)
    for value in fields:
        if len(value) > 0xFFFFFFFF:
            raise SealedFormatError("invalid_value", "a canonical field is too long")
        out += struct.pack(">I", len(value))
        out += value
    return bytes(out)


def _split_canonical(raw: bytes, label: str, count: int) -> list[bytes]:
    prefix = label.encode("ascii") + b"\x00"
    if not raw.startswith(prefix):
        raise SealedFormatError("invalid_header", "label")
    position = len(prefix)
    fields = []
    for _ in range(count):
        if position + 4 > len(raw):
            raise SealedFormatError("invalid_header", "truncated length")
        (size,) = struct.unpack(">I", raw[position:position + 4])
        position += 4
        if position + size > len(raw):
            raise SealedFormatError("invalid_header", "truncated field")
        fields.append(raw[position:position + size])
        position += size
    if position != len(raw):
        raise SealedFormatError("invalid_header", "trailing bytes")
    return fields


def field_u64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < (1 << 64):
        raise SealedFormatError("invalid_value", "an unsigned 64-bit integer")
    return value.to_bytes(8, "big")


def field_text(value: str) -> bytes:
    if not value.isascii():
        raise SealedFormatError("invalid_value", "a text must be ASCII")
    return value.encode("ascii")


def check_text(value: object, what: str, max_bytes: int, *, allow_empty: bool = False) -> str:
    """A text: printable ASCII other than the quotation mark and the backslash."""
    if not isinstance(value, str):
        raise SealedFormatError("invalid_value", f"{what} must be a string")
    if not value and not allow_empty:
        raise SealedFormatError("invalid_value", f"{what} must not be empty")
    for ch in value:
        if not 0x20 <= ord(ch) <= 0x7E or ch in "\"\\":
            raise SealedFormatError("invalid_value",
                                    f"{what} holds a character a text may not hold")
    if len(value) > max_bytes:
        raise SealedFormatError("invalid_value", f"{what} is longer than {max_bytes} bytes")
    return value


def check_hex(value: object, what: str, digits: int) -> str:
    if not isinstance(value, str) or _HEX_RE[digits].fullmatch(value) is None:
        raise SealedFormatError("invalid_value", f"{what} must be {digits} lowercase hex digits")
    return value


def check_batch_id(value: object, what: str = "batch_id") -> str:
    if not isinstance(value, str) or _BATCH_ID_RE.fullmatch(value) is None:
        raise SealedFormatError("invalid_value", f"{what} is not a well-formed batch id")
    return value


def is_pool_batch(batch_id: str) -> bool:
    return check_batch_id(batch_id).startswith("batch_pool_")


def check_count(value: object, what: str = "count") -> int:
    if type(value) is not int or not 1 <= value <= MAX_REQUESTS:
        raise SealedFormatError("invalid_value", f"{what} must be from 1 to {MAX_REQUESTS}")
    return value


def check_run(value: object, what: str = "run", *, allow_empty: bool) -> str:
    """A Pool run's name, ``<generation>-<n>``; empty only where allowed (a
    managed job's answers)."""
    if value == "" and allow_empty:
        return ""
    if (
        not isinstance(value, str)
        or _RUN_RE.fullmatch(value) is None
        or any(int(part) > INT64_MAX for part in value.split("-"))
    ):
        raise SealedFormatError("invalid_value", f"{what} is not a well-formed run name")
    return value


def parse_kept_items(items: object) -> list[tuple[int, int]]:
    """``items`` of a kept entry: ascending ranges ``a`` or ``a-b`` (a < b), in
    decimal without leading zeros, neither overlapping nor adjacent."""
    if not isinstance(items, str) or not items:
        raise SealedFormatError("invalid_value", "kept items")
    ranges: list[tuple[int, int]] = []
    previous = -2
    for part in items.split(","):
        match = _ITEMS_PART_RE.fullmatch(part)
        if match is None:
            raise SealedFormatError("invalid_value", "kept items")
        first = int(match.group(1))
        last = first if match.group(2) is None else int(match.group(2))
        if match.group(2) is not None and not first < last:
            raise SealedFormatError("invalid_value", "kept items range")
        if first <= previous + 1:
            raise SealedFormatError("invalid_value", "kept items order")
        ranges.append((first, last))
        previous = last
    return ranges


def kept_runs_by_index(kept: Sequence[Mapping[str, object]], count: int) -> list[str]:
    """The run that ``kept`` names for each index 0..count-1, each exactly once."""
    runs: list[str | None] = [None] * count
    for entry in kept:
        run = check_run(entry.get("run"), "kept run", allow_empty=False)
        for first, last in parse_kept_items(entry.get("items")):
            if last >= count:
                raise SealedFormatError("invalid_value", "kept names an index beyond count")
            for index in range(first, last + 1):
                if runs[index] is not None:
                    raise SealedFormatError("invalid_value", "kept names an index twice")
                runs[index] = run
    named = [run for run in runs if run is not None]
    if len(named) != count:
        raise SealedFormatError("invalid_value", "kept does not name every index")
    return named


def owner_hash(api_key: str) -> str:
    """Step 2's owner: the SHA-256, in lower-case hex, of the API key as the
    gateway takes it from the request (the value after ``Bearer ``)."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


# --- the header and the batch id -------------------------------------------------


@dataclass(frozen=True)
class PoolTerms:
    """The four Pool terms the header binds, as the create sends them, with
    ``on_deadline`` and ``min_privacy`` written out when left out."""

    max_price: str
    finish_within: str
    on_deadline: str = "spot"
    min_privacy: str = "confidential"

    def __post_init__(self) -> None:
        for name in POOL_FIELDS:
            check_text(getattr(self, name), f"pool.{name}", MAX_POOL_TEXT_BYTES)

    @classmethod
    def from_create(cls, pool: Mapping[str, object]) -> PoolTerms:
        unknown = [name for name in pool if name not in POOL_FIELDS]
        if unknown:
            raise SealedFormatError("invalid_fields", "pool has an unknown field")
        for name in ("max_price", "finish_within"):
            if name not in pool:
                raise SealedFormatError("invalid_fields", f"pool.{name} is required")
        values: dict[str, object] = dict(POOL_DEFAULTS)
        values.update(pool)
        terms = [check_text(values[name], f"pool.{name}", MAX_POOL_TEXT_BYTES)
                 for name in POOL_FIELDS]
        return cls(*terms)

    def encode(self) -> bytes:
        return canonical(LABEL_HEADER_POOL, *(field_text(getattr(self, n)) for n in POOL_FIELDS))


@dataclass(frozen=True)
class Header:
    """The header of a sealed batch, the ``info`` of the create's HPKE context."""

    suite: str
    key_id: str
    endpoint: str
    model: str
    count: int
    owner: str
    seal_id: bytes
    result_suite: str
    result_public_key: bytes
    pool: PoolTerms | None = None

    def __post_init__(self) -> None:
        suite_info(self.suite)
        check_hex(self.key_id, "key_id", 32)
        check_text(self.endpoint, "endpoint", MAX_ENDPOINT_BYTES)
        check_text(self.model, "model", MAX_MODEL_BYTES)
        check_count(self.count)
        check_hex(self.owner, "owner", 64)
        if len(self.seal_id) != 16:
            raise SealedFormatError("invalid_value", "seal_id must be 16 bytes")
        if len(self.result_public_key) != suite_info(self.result_suite).public_bytes:
            raise SealedFormatError("invalid_value", "the result key has another suite's length")

    def encode(self) -> bytes:
        raw = canonical(
            LABEL_HEADER,
            field_u64(HEADER_VERSION),
            field_text(self.suite),
            field_text(self.key_id),
            field_text(self.endpoint),
            field_text(self.model),
            field_u64(self.count),
            field_text(self.owner),
            bytes(self.seal_id),
            field_text(self.result_suite),
            bytes(self.result_public_key),
            b"" if self.pool is None else self.pool.encode(),
        )
        if len(raw) > MAX_HEADER_BYTES:
            raise SealedFormatError("header_too_large")
        return raw


def _ascii(raw: bytes, what: str) -> str:
    if not raw.isascii():
        raise SealedFormatError("invalid_header", f"{what} is not ASCII")
    return raw.decode("ascii")


def _read_u64(raw: bytes, what: str) -> int:
    if len(raw) != 8:
        raise SealedFormatError("invalid_header", f"{what} must be 8 bytes")
    return int.from_bytes(raw, "big")


def parse_header(raw: bytes) -> Header:
    """The header's canonical bytes back to its fields; any other bytes are refused."""
    if len(raw) > MAX_HEADER_BYTES:
        raise SealedFormatError("header_too_large")
    try:
        fields = _split_canonical(raw, LABEL_HEADER, 11)
        version = _read_u64(fields[0], "v")
        pool = None
        if fields[10]:
            terms = _split_canonical(fields[10], LABEL_HEADER_POOL, 4)
            pool = PoolTerms(*(_ascii(term, "pool term") for term in terms))
        header = Header(
            suite=_ascii(fields[1], "suite"),
            key_id=_ascii(fields[2], "key id"),
            endpoint=_ascii(fields[3], "endpoint"),
            model=_ascii(fields[4], "model"),
            count=_read_u64(fields[5], "count"),
            owner=_ascii(fields[6], "owner"),
            seal_id=fields[7],
            result_suite=_ascii(fields[8], "result suite"),
            result_public_key=fields[9],
            pool=pool,
        )
    except SealedFormatError as exc:
        raise SealedFormatError("invalid_header", exc.detail or exc.reason) from None
    if version != HEADER_VERSION:
        raise SealedFormatError("invalid_header", "v")
    if header.encode() != raw:
        raise SealedFormatError("invalid_header", "not the canonical bytes")
    return header


def header_hash(header: bytes) -> bytes:
    return sha256(header)


def compute_batch_id(header: bytes, enc: bytes) -> str:
    """``batch_`` or ``batch_pool_`` and the first 16 bytes, in hex, of the
    SHA-256 of canonical(batch-id, header, enc)."""
    parsed = parse_header(header)
    if len(enc) != suite_info(parsed.suite).enc_bytes:
        raise SealedFormatError("invalid_value", "enc does not have its suite's length")
    digest = sha256(canonical(LABEL_BATCH_ID, header, enc))[:16].hex()
    return ("batch_pool_" if parsed.pool is not None else "batch_") + digest


def key_id(suite: str, public_key: bytes) -> str:
    """Appendix A's key id: the first 16 bytes of SHA-256(canonical(key-id,
    suite, public key)), in hex."""
    suite_info(suite)
    return sha256(canonical(LABEL_KEY_ID, field_text(suite), public_key))[:16].hex()


# --- canonical messages and infos (Appendix C) --------------------------------------


def _hash32(value: bytes, what: str) -> bytes:
    if len(value) != 32:
        raise SealedFormatError("invalid_value", f"{what} must be 32 bytes")
    return value


def item_aad(index: int) -> bytes:
    return canonical(LABEL_ITEM, field_u64(index))


def receipt_message(batch_id: str, header_hash_: bytes) -> bytes:
    return canonical(LABEL_RECEIPT, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"))


def refusal_message(batch_id: str, header_hash_: bytes, reason: str) -> bytes:
    if reason not in REFUSAL_REASONS:
        raise SealedFormatError("invalid_value", "refusal reason")
    return canonical(LABEL_REFUSAL, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"), field_text(reason))


def create_error_info(batch_id: str, header_hash_: bytes) -> bytes:
    return canonical(LABEL_CREATE_ERROR, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"))


def create_error_message(batch_id: str, header_hash_: bytes, enc: bytes, ciphertext: bytes
                         ) -> bytes:
    return canonical(LABEL_CREATE_ERROR_SIG, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"), sha256(enc), sha256(ciphertext))


def answer_info(batch_id: str, header_hash_: bytes, index: int, count: int, run: str) -> bytes:
    return canonical(LABEL_ANSWER, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"), field_u64(index), field_u64(count),
                     field_text(run))


def answer_message(batch_id: str, header_hash_: bytes, index: int, count: int, run: str,
                   enc: bytes, ciphertext: bytes) -> bytes:
    return canonical(LABEL_ANSWER_SIG, field_text(check_batch_id(batch_id)),
                     _hash32(header_hash_, "header hash"), field_u64(index), field_u64(count),
                     field_text(run), sha256(enc), sha256(ciphertext))


_SIG_MEMBER: Final = b',"sig":'


def summary_unsigned_bytes(summary: bytes) -> bytes:
    """The summary's stored bytes before ``,"sig":``, followed by the closing brace."""
    if summary.count(_SIG_MEMBER) != 1:
        raise SealedFormatError("invalid_value", "the summary's sig field")
    return summary[:summary.index(_SIG_MEMBER)] + b"}"


def summary_message(batch_id: str, summary: bytes) -> bytes:
    return canonical(LABEL_FINAL, field_text(check_batch_id(batch_id)),
                     sha256(summary_unsigned_bytes(summary)))


# --- Appendix B's one spelling ------------------------------------------------------

_Check = Callable[[object, str], object]


@dataclass(frozen=True)
class _Field:
    name: str
    check: _Check
    optional: bool = False
    # For an object, or a list of objects: the fields that order its members
    # when an object of an answer of the API is written again.
    members: tuple[_Field, ...] | None = None


@dataclass(frozen=True)
class _Schema:
    what: str
    limit: int
    fields: tuple[_Field, ...]
    rules: Callable[[dict[str, object]], None] | None = None


def _check_object(value: object, fields: Sequence[_Field], what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise SealedFormatError("invalid_value", f"{what} must be an object")
    names = [f.name for f in fields if not f.optional or f.name in value]
    if list(value) != names:
        raise SealedFormatError("invalid_fields",
                                f"{what} does not have exactly its fields in order")
    return {f.name: f.check(value[f.name], f"{what}.{f.name}") for f in fields if f.name in value}


def _uint(minimum: int = 0) -> _Check:
    def check(value: object, what: str) -> object:
        if type(value) is not int or not minimum <= value <= MAX_JSON_INT:
            raise SealedFormatError("invalid_value",
                                    f"{what} must be an integer from {minimum} to 2^53")
        return value
    return check


def _const(expected: int) -> _Check:
    def check(value: object, what: str) -> object:
        if type(value) is not int or value != expected:
            raise SealedFormatError("invalid_value", f"{what} must be {expected}")
        return value
    return check


def _hex(digits: int) -> _Check:
    def check(value: object, what: str) -> object:
        return check_hex(value, what, digits)
    return check


def _b64(*, sizes: Sequence[int] | None = None, minimum: int | None = None) -> _Check:
    def check(value: object, what: str) -> object:
        decoded = b64decode(value, what)
        if sizes is not None and len(decoded) not in sizes:
            raise SealedFormatError("invalid_value", f"{what} has the wrong length")
        if minimum is not None and len(decoded) < minimum:
            raise SealedFormatError("invalid_value", f"{what} is too short")
        return value
    return check


def _enum(*values: str) -> _Check:
    def check(value: object, what: str) -> object:
        if not isinstance(value, str) or value not in values:
            raise SealedFormatError("invalid_value", f"{what} is not one of its values")
        return value
    return check


def _bool(value: object, what: str) -> object:
    if value is not True and value is not False:
        raise SealedFormatError("invalid_value", f"{what} must be true or false")
    return value


def _batch_id_field(value: object, what: str) -> object:
    return check_batch_id(value, what)


def _run_field(value: object, what: str) -> object:
    return check_run(value, what, allow_empty=True)


def _named_run_field(value: object, what: str) -> object:
    return check_run(value, what, allow_empty=False)


def _items_field(value: object, what: str) -> object:
    check_text(value, what, MAX_JSON_INT)
    parse_kept_items(value)
    return value


def _object(fields: tuple[_Field, ...]) -> _Check:
    def check(value: object, what: str) -> object:
        return _check_object(value, fields, what)
    return check


def _list_of(fields: tuple[_Field, ...], minimum: int = 0) -> _Check:
    def check(value: object, what: str) -> object:
        if not isinstance(value, list) or len(value) < minimum:
            raise SealedFormatError("invalid_value", f"{what} must be a list")
        return [_check_object(element, fields, f"{what}[{i}]") for i, element in enumerate(value)]
    return check


def _encode_json(value: object) -> str:
    """Compact JSON of checked values, which never need an escape."""
    if isinstance(value, dict):
        return "{" + ",".join(f'"{k}":{_encode_json(v)}' for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode_json(v) for v in value) + "]"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        return str(value)
    if isinstance(value, str) and all(0x20 <= ord(c) <= 0x7E and c not in "\"\\" for c in value):
        return f'"{value}"'
    raise SealedFormatError("invalid_value", "a value that has no one spelling")


def _pairs_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise SealedFormatError("duplicate_field", "a member's name appears twice")
        out[key] = value
    return out


def _refuse_constant(value: str) -> object:
    raise SealedFormatError("not_json", f"the constant {value}")


def _refuse_fraction(value: str) -> object:
    raise SealedFormatError("not_one_spelling", "a number with a fraction or an exponent")


def _checked(value: object, schema: _Schema) -> dict[str, object]:
    checked = _check_object(value, schema.fields, schema.what)
    if schema.rules is not None:
        schema.rules(checked)
    return checked


def _one_spelling_json(text: str) -> object:
    try:
        value: object = json.loads(text, object_pairs_hook=_pairs_without_duplicates,
                                   parse_constant=_refuse_constant, parse_float=_refuse_fraction)
    except SealedFormatError:
        raise
    except (ValueError, RecursionError):
        return _UNREADABLE
    return value


def read_one_spelling(raw: bytes, schema: _Schema) -> dict[str, object]:
    """Stored bytes in their one spelling: the size first, then the spelling
    and the values, and nothing else."""
    if len(raw) > schema.limit:
        raise SealedFormatError("too_large", f"{schema.what} exceeds {schema.limit} bytes")
    if not raw.isascii():
        raise SealedFormatError("not_one_spelling", f"{schema.what} holds a byte that is not ASCII")
    value = _one_spelling_json(raw.decode("ascii"))
    if value is _UNREADABLE:
        raise SealedFormatError("not_json", schema.what)
    checked = _checked(value, schema)
    if _encode_json(checked).encode("ascii") != raw:
        raise SealedFormatError("not_one_spelling", schema.what)
    return checked


def write_one_spelling(value: dict[str, object], schema: _Schema) -> bytes:
    raw = _encode_json(_checked(value, schema)).encode("ascii")
    if len(raw) > schema.limit:
        raise SealedFormatError("too_large", f"{schema.what} exceeds {schema.limit} bytes")
    return raw


def _as_binary64(value: object) -> object:
    """A number as every SDK's JSON parser gives it: its IEEE 754 binary64
    value, and a whole one as the integer it is (3.0 and 0e0 are 3 and 0).
    A value that is not whole, or does not fit, is left for its field's check
    to refuse."""
    if type(value) is float:
        return int(value) if math.isfinite(value) and value.is_integer() else value
    if type(value) is int:
        try:
            return int(float(value))
        except OverflowError:
            return value
    return value


def _in_order(value: object, fields: Sequence[_Field]) -> object:
    """An object's members in the order of its one spelling, recursively, its
    numbers by their binary64 value; members the spelling does not know are
    kept, last, for its check to refuse."""
    if isinstance(value, list):
        return [_as_binary64(element) for element in value]
    if not isinstance(value, dict):
        return _as_binary64(value)
    ordered: dict[str, object] = {}
    for field in fields:
        if field.name not in value:
            continue
        member = value[field.name]
        if field.members is not None and isinstance(member, list):
            ordered[field.name] = [_in_order(element, field.members) for element in member]
        elif field.members is not None:
            ordered[field.name] = _in_order(member, field.members)
        else:
            ordered[field.name] = _as_binary64(member)
    for name, member in value.items():
        if name not in ordered:
            ordered[name] = member
    return ordered


def rebuild(value: object, schema: _Schema, *, rules: bool = True) -> bytes:
    """An object taken from an answer of the API, written again in its one
    spelling from its parsed members, and read back strictly.

    With ``rules`` false only the fields are checked: the rules between
    them (and the size) are left to the check that reads the bytes, so that
    the summary of a read is refused by the client's check 1 and not before.
    """
    ordered = _in_order(value, schema.fields)
    if not rules:
        return _encode_json(_check_object(ordered, schema.fields, schema.what)).encode("ascii")
    raw = _encode_json(_checked(ordered, schema)).encode("ascii")
    read_one_spelling(raw, schema)
    return raw


# --- the objects of Appendix C's table ---------------------------------------------------

_SUITE_FIELD = _enum(*SUITES)
_SIG_FIELD = _b64(sizes=(SIGNATURE_BYTES,))
_ENC_FIELD = _b64(sizes=tuple(s.enc_bytes for s in SUITES.values()))


def _seal_block_rules(obj: dict[str, object]) -> None:
    suite = suite_info(obj["suite"])
    if len(b64decode(obj["enc"], "seal.enc")) != suite.enc_bytes:
        raise SealedFormatError("invalid_value", "seal.enc does not have its suite's length")
    result = obj["result_key"]
    if not isinstance(result, dict):  # pragma: no cover - the field check made it a dict
        raise SealedFormatError("invalid_value", "seal.result_key")
    public = b64decode(result["public_key"], "seal.result_key.public_key")
    if len(public) != suite_info(result["suite"]).public_bytes:
        raise SealedFormatError(
            "invalid_value", "seal.result_key.public_key does not have its suite's length")


_RESULT_KEY_FIELDS = (
    _Field("suite", _SUITE_FIELD),
    _Field("public_key", _b64(sizes=tuple(s.public_bytes for s in SUITES.values()))),
)
SEAL_BLOCK = _Schema("seal", MAX_SEAL_BLOCK_BYTES, (
    _Field("v", _const(1)),
    _Field("suite", _SUITE_FIELD),
    _Field("key_id", _hex(32)),
    _Field("enc", _ENC_FIELD),
    _Field("seal_id", _hex(32)),
    _Field("result_key", _object(_RESULT_KEY_FIELDS), members=_RESULT_KEY_FIELDS),
    _Field("count", _uint(1)),
), _seal_block_rules)

API_SEAL = _Schema("seal", MAX_API_SEAL_BYTES, (
    _Field("epoch", _hex(32)),
    _Field("header_hash", _hex(64)),
    _Field("receipt", _SIG_FIELD),
))

SIGNED_REFUSAL = _Schema("signed refusal", MAX_SIGNED_REFUSAL_BYTES, (
    _Field("batch_id", _batch_id_field),
    _Field("epoch", _hex(32)),
    _Field("reason", _enum(*REFUSAL_REASONS)),
    _Field("sig", _SIG_FIELD),
))

SEALED_DETAIL = _Schema("detail", MAX_DETAIL_BYTES, (
    _Field("enc", _ENC_FIELD),
    _Field("ciphertext", _b64(minimum=MIN_SEALED_CIPHERTEXT_BYTES)),
    _Field("sig", _SIG_FIELD),
))

RETURNED_ANSWER = _Schema("answer", MAX_RETURNED_ANSWER_BYTES, (
    _Field("index", _uint()),
    _Field("run", _run_field),
    _Field("enc", _ENC_FIELD),
    _Field("ciphertext", _b64(minimum=MIN_SEALED_CIPHERTEXT_BYTES)),
    _Field("sig", _SIG_FIELD),
))


def _summary_rules(obj: dict[str, object]) -> None:
    ended, finalized = obj["ended_at"], obj["finalized_at"]
    if not isinstance(ended, int) or not isinstance(finalized, int) or ended > finalized:
        raise SealedFormatError("invalid_value", "ended_at is later than finalized_at")
    batch_id = obj["batch_id"]
    if not isinstance(batch_id, str) or is_pool_batch(batch_id) != ("kept" in obj):
        raise SealedFormatError("invalid_value", "kept is present exactly for a Pool job")
    kept = obj.get("kept")
    if isinstance(kept, list):
        entries = [entry for entry in kept if isinstance(entry, dict)]
        runs = [entry["run"] for entry in entries]
        if len(set(runs)) != len(runs):
            raise SealedFormatError("invalid_value", "kept names a run twice")
        # The record's order: by the first index each entry names, ascending.
        firsts = [parse_kept_items(entry["items"])[0][0] for entry in entries]
        if any(a >= b for a, b in itertools.pairwise(firsts)):
            raise SealedFormatError("invalid_value", "kept is not in the order of each first index")


_USAGE_FIELDS = (
    _Field("prompt_tokens", _uint()),
    _Field("completion_tokens", _uint()),
    _Field("cost_microdollars", _uint()),
    _Field("is_byok", _bool),
)
_KEPT_FIELDS = (_Field("run", _named_run_field), _Field("items", _items_field))
FINAL_SUMMARY = _Schema("summary", MAX_SUMMARY_BYTES, (
    _Field("v", _const(1)),
    _Field("batch_id", _batch_id_field),
    _Field("header_hash", _hex(64)),
    _Field("epoch", _hex(32)),
    _Field("status", _enum(*SUMMARY_STATUSES)),
    _Field("count", _uint()),
    _Field("completed", _uint()),
    _Field("failed", _uint()),
    _Field("created_at", _uint()),
    _Field("finalized_at", _uint()),
    _Field("ended_at", _uint()),
    _Field("usage", _object(_USAGE_FIELDS), members=_USAGE_FIELDS),
    _Field("kept", _list_of(_KEPT_FIELDS, minimum=1), optional=True, members=_KEPT_FIELDS),
    _Field("sig", _SIG_FIELD),
), _summary_rules)


@dataclass(frozen=True)
class SealBlock:
    suite: str
    key_id: str
    enc: bytes
    seal_id: bytes
    result_suite: str
    result_public_key: bytes
    count: int


def encode_seal_block(block: SealBlock) -> bytes:
    return write_one_spelling({
        "v": 1, "suite": block.suite, "key_id": block.key_id, "enc": b64encode(block.enc),
        "seal_id": block.seal_id.hex(),
        "result_key": {"suite": block.result_suite,
                       "public_key": b64encode(block.result_public_key)},
        "count": block.count,
    }, SEAL_BLOCK)


def parse_seal_block(raw: bytes) -> SealBlock:
    obj = read_one_spelling(raw, SEAL_BLOCK)
    result = obj["result_key"]
    if not isinstance(result, dict):  # pragma: no cover - the schema checked it
        raise SealedFormatError("invalid_value", "seal.result_key")
    suite, key, seal_id, count = obj["suite"], obj["key_id"], obj["seal_id"], obj["count"]
    result_suite = result["suite"]
    if not (isinstance(suite, str) and isinstance(key, str) and isinstance(seal_id, str)
            and isinstance(count, int) and isinstance(result_suite, str)):
        raise SealedFormatError("invalid_value", "seal")  # pragma: no cover - checked above
    return SealBlock(suite, key, b64decode(obj["enc"], "seal.enc"), bytes.fromhex(seal_id),
                     result_suite, b64decode(result["public_key"], "seal.result_key.public_key"),
                     count)


# --- the answers of the API ----------------------------------------------------------------


def answer_text(raw: bytes, what: str) -> str:
    """The bytes of an answer of the API as text: valid UTF-8 with no byte
    order mark, checked before they are parsed (and never read as utf-8-sig)."""
    text = _utf8(raw)
    if text is None:
        raise SealedFormatError("not_utf8", what)
    if text.startswith("\ufeff"):
        raise SealedFormatError("byte_order_mark", what)
    return text


def _utf8(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _answer_json(text: str) -> object:
    """``text`` read as an answer of the API: ordinary JSON whose numbers are
    read by their binary64 value, with no NaN and no Infinity;
    ``_UNREADABLE`` when it is not JSON."""
    try:
        value: object = json.loads(text, parse_constant=_refuse_constant, parse_int=float,
                                   parse_float=float)
    except SealedFormatError:
        raise
    except (ValueError, RecursionError):
        return _UNREADABLE
    return value


def read_api_answer(raw: bytes, *, limit: int | None, what: str) -> object:
    """An answer of the API: its size first when it has a limit, its bytes as
    UTF-8 without a byte order mark, then ordinary JSON whose numbers are
    read by their binary64 value. NaN and Infinity are not JSON."""
    if limit is not None and len(raw) > limit:
        raise SealedFormatError("too_large", f"{what} exceeds {limit} bytes")
    value = _answer_json(answer_text(raw, what))
    if value is _UNREADABLE:
        raise SealedFormatError("not_json", what)
    return value


def plain_numbers(value: object) -> object:
    """A parsed answer's members for showing: whole numbers as integers."""
    if isinstance(value, dict):
        return {name: plain_numbers(member) for name, member in value.items()}
    if isinstance(value, list):
        return [plain_numbers(element) for element in value]
    return _as_binary64(value)


def _member(document: object, name: str) -> object:
    return document.get(name) if isinstance(document, dict) else None


def error_code(document: object) -> str | None:
    """``error.code`` of an error answer, when it is a string."""
    code = _member(_member(document, "error"), "code")
    return code if isinstance(code, str) else None


def error_param(document: object) -> str | None:
    """``error.param`` of an error answer, when it is a string: the member of
    the request that the answer is about."""
    param = _member(_member(document, "error"), "param")
    return param if isinstance(param, str) else None


def refusal_from_answer(raw: bytes) -> bytes:
    """The signed refusal of a ``409 sealing_key_expired`` body, written in its
    one spelling: the bytes a client checks and keeps in the job file."""
    document = read_api_answer(raw, limit=MAX_REFUSAL_ANSWER_BYTES, what="refusal answer")
    error = _member(document, "error")
    if error_code(document) != REFUSAL_ANSWER_CODE or not isinstance(error, dict) \
            or "refusal" not in error:
        raise SealedFormatError("refusal_answer", "not the body of 409 sealing_key_expired")
    return rebuild(error["refusal"], SIGNED_REFUSAL)


def detail_from_answer(raw: bytes) -> bytes:
    """The sealed detail of a ``400 sealed_request_rejected`` body, written in
    its one spelling: the bytes whose signature a client checks."""
    document = read_api_answer(raw, limit=MAX_REJECTED_ANSWER_BYTES, what="rejected answer")
    error = _member(document, "error")
    if error_code(document) != REJECTED_ANSWER_CODE or not isinstance(error, dict) \
            or "detail" not in error:
        raise SealedFormatError("rejected_answer", "not the body of 400 sealed_request_rejected")
    return rebuild(error["detail"], SEALED_DETAIL)


def seal_from_batch_object(document: object, batch_id: str) -> bytes:
    """The ``seal`` object of a batch object of this batch id (the reply to a
    create, a read of a running job, a stored receipt handed on), written in
    its one spelling. Its id is checked first, then that it says ``sealed``
    is true."""
    if not isinstance(document, dict) or document.get("id") != batch_id:
        raise SealedFormatError("receipt_batch_id", "not an answer about this batch")
    if document.get("sealed") is not True:
        raise SealedFormatError("not_sealed", "the answer does not say that the batch is sealed")
    return rebuild(document.get("seal"), API_SEAL)


def handed_on_seal(raw: bytes, batch_id: str) -> bytes:
    """``{"id":..,"sealed":true,"seal":{..}}`` from an instance without the
    epoch: at most 4 KiB, checked before it is parsed."""
    document = read_api_answer(raw, limit=MAX_HANDED_ON_BYTES, what="handed-on answer")
    return seal_from_batch_object(document, batch_id)


@dataclass(frozen=True)
class FinishedRead:
    """The parts of a read of a finished sealed job, each written back in its
    one spelling: the bytes that the signatures cover."""

    summary: bytes
    answers: tuple[bytes, ...]


def summary_from_read(document: object) -> bytes:
    """The ``final`` summary of a read, written back in its one spelling
    (fields checked; rules and size left to check 1)."""
    if not isinstance(document, dict):
        raise SealedFormatError("read_answer", "not a read of a batch")
    if document.get("sealed") is not True:
        raise SealedFormatError("not_sealed", "the read does not say that the batch is sealed")
    final = document.get("final")
    if not isinstance(final, dict):
        raise SealedFormatError("read_answer", "final")
    return rebuild(final, FINAL_SUMMARY, rules=False)


def finished_read_parts(document: object) -> FinishedRead:
    if not isinstance(document, dict):
        raise SealedFormatError("read_answer", "not a read of a batch")
    if document.get("sealed") is not True:
        raise SealedFormatError("not_sealed", "the read does not say that the batch is sealed")
    final, results = document.get("final"), document.get("results")
    if not isinstance(final, dict) or not isinstance(results, list):
        raise SealedFormatError("read_answer", "final and results")
    summary = rebuild(final, FINAL_SUMMARY, rules=False)
    return FinishedRead(summary, tuple(rebuild(r, RETURNED_ANSWER) for r in results))


def read_response_parts(raw: bytes) -> FinishedRead:
    """The summary and the answers of a read of a finished sealed job."""
    return finished_read_parts(read_api_answer(raw, limit=None, what="read answer"))


# --- the plaintext of a validation error's detail ------------------------------------------------


@dataclass(frozen=True)
class DetailPlaintext:
    index: int
    rule: str
    message: str


def _lone_surrogates_replaced(text: str) -> str:
    """Each lone surrogate that a JSON escape gave read as U+FFFD, as Go's JSON
    parser reads it; a pair of escapes that makes one character was already
    joined by the parser."""
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def _whole_number(value: object) -> int | None:
    if type(value) is float and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def parse_detail_plaintext(raw: bytes, *, count: int) -> DetailPlaintext:
    """JSON in UTF-8 as a JSON parser reads it, not in one spelling. ``index``
    is a number whose binary64 value is a whole number from 0 to count - 1;
    ``rule`` 1 to 64 of a-z, 0-9 and _; ``message`` a string of at most 4096
    bytes in UTF-8. Other members are ignored."""
    if len(raw) > MAX_DETAIL_PLAINTEXT_BYTES:
        raise SealedFormatError("too_large", "detail plaintext")
    text = _utf8(raw)
    if text is None:
        raise SealedFormatError("not_utf8", "detail plaintext")
    if text.startswith("\ufeff"):
        raise SealedFormatError("byte_order_mark", "detail plaintext")
    value = _answer_json(text)
    if value is _UNREADABLE:
        raise SealedFormatError("not_json", "detail plaintext")
    if not isinstance(value, dict):
        raise SealedFormatError("invalid_value", "detail plaintext must be an object")
    for name in ("index", "rule", "message"):
        if name not in value:
            raise SealedFormatError("invalid_fields", f"detail plaintext lacks {name}")
    index, rule, message = _whole_number(value["index"]), value["rule"], value["message"]
    if index is None or not 0 <= index < count:
        raise SealedFormatError("invalid_value", "detail index")
    if not isinstance(rule, str) or _RULE_RE.fullmatch(rule) is None:
        raise SealedFormatError("invalid_value", "detail rule")
    if not isinstance(message, str):
        raise SealedFormatError("invalid_value", "detail message")
    message = _lone_surrogates_replaced(message)
    if len(message.encode("utf-8")) > MAX_DETAIL_MESSAGE_BYTES:
        raise SealedFormatError("invalid_value", "detail message is longer than 4096 bytes")
    return DetailPlaintext(index, rule, message)


# --- the create body ----------------------------------------------------------------------------


def pool_as_sent(pool: Mapping[str, object] | None) -> tuple[tuple[str, str], ...] | None:
    """The create's ``pool`` object, its fields in their order, as given:
    the caller's mapping is read once (each of its fields looked up once),
    and what is checked and sent is that copy."""
    if pool is None:
        return None
    given = dict(pool)
    PoolTerms.from_create(given)
    return tuple((name, check_text(given[name], f"pool.{name}", MAX_POOL_TEXT_BYTES))
                 for name in POOL_FIELDS if name in given)


def create_body_prefix(*, endpoint: str, model: str, seal_block: bytes,
                       pool: tuple[tuple[str, str], ...] | None) -> bytes:
    """``{"endpoint":..,"model":..,"seal":{..}[,"pool":{..}],"requests":[``."""
    out = [b'{"endpoint":"', check_text(endpoint, "endpoint", MAX_ENDPOINT_BYTES).encode("ascii"),
           b'","model":"', check_text(model, "model", MAX_MODEL_BYTES).encode("ascii"),
           b'","seal":', seal_block]
    if pool is not None:
        out += [b',"pool":', _encode_json(dict(pool)).encode("ascii")]
    out.append(b',"requests":[')
    return b"".join(out)


CREATE_BODY_SUFFIX: Final = b"]}"


def sealed_request_bytes(ciphertext: bytes) -> bytes:
    if len(ciphertext) < MIN_SEALED_CIPHERTEXT_BYTES:
        raise SealedFormatError("invalid_value", "a sealed request is at least 17 bytes")
    return b'"' + b64encode(ciphertext).encode("ascii") + b'"'


def sealed_request_size(plaintext_bytes: int) -> int:
    """The bytes one request takes in the body: its base64 string (the
    ciphertext is the plaintext and AES-GCM's 16-byte tag)."""
    return 2 + 4 * ((plaintext_bytes + 16 + 2) // 3)


@dataclass(frozen=True)
class SealedCreateBody:
    endpoint: str
    model: str
    seal: SealBlock
    pool: PoolTerms | None
    requests: tuple[bytes, ...]


def _skip_ws(data: bytes, position: int) -> int:
    while position < len(data) and data[position] in b" \t\n\r":
        position += 1
    return position


def _skip_string(data: bytes, position: int) -> int:
    position += 1
    while data[position] != 0x22:
        position += 2 if data[position] == 0x5C else 1
    return position + 1


def _skip_value(data: bytes, position: int) -> int:
    """The end of the value at ``position`` in a document that is valid JSON."""
    if data[position] == 0x22:
        return _skip_string(data, position)
    if data[position] in b"{[":
        depth = 0
        while True:
            byte = data[position]
            if byte == 0x22:
                position = _skip_string(data, position)
                continue
            if byte in b"{[":
                depth += 1
            elif byte in b"}]":
                depth -= 1
                if depth == 0:
                    return position + 1
            position += 1
    while position < len(data) and data[position] not in b",]} \t\n\r":
        position += 1
    return position


def _member_spans(data: bytes, position: int) -> dict[str, tuple[int, int]]:
    """The members of the object at ``position`` (valid JSON, no duplicates):
    each name with the start and end of its value."""
    position = _skip_ws(data, _skip_ws(data, position) + 1)
    members: dict[str, tuple[int, int]] = {}
    if data[position] == 0x7D:
        return members
    while True:
        start = _skip_ws(data, position)
        end = _skip_string(data, start)
        name: object = json.loads(data[start:end].decode("utf-8"))
        value_start = _skip_ws(data, _skip_ws(data, end) + 1)
        value_end = _skip_value(data, value_start)
        if isinstance(name, str):
            members[name] = (value_start, value_end)
        position = _skip_ws(data, value_end)
        if data[position] == 0x7D:
            return members
        position += 1


def _element_spans(data: bytes, position: int) -> list[tuple[int, int]]:
    position = _skip_ws(data, _skip_ws(data, position) + 1)
    elements: list[tuple[int, int]] = []
    if data[position] == 0x5D:
        return elements
    while True:
        start = _skip_ws(data, position)
        end = _skip_value(data, start)
        elements.append((start, end))
        position = _skip_ws(data, end)
        if data[position] == 0x5D:
            return elements
        position += 1


def _parse_sealed_request(raw: bytes) -> bytes:
    """One element of ``requests``: a JSON string of base64, without escapes."""
    if len(raw) < 2 or raw[:1] != b'"' or raw[-1:] != b'"':
        raise SealedFormatError("invalid_request", "a sealed request is a string")
    inner = raw[1:-1]
    ciphertext = _b64_value(inner.decode("ascii")) if inner and inner.isascii() else None
    if ciphertext is None or b64encode(ciphertext).encode("ascii") != inner:
        raise SealedFormatError("invalid_request", "a sealed request is base64")
    if len(ciphertext) < MIN_SEALED_CIPHERTEXT_BYTES:
        raise SealedFormatError("invalid_request", "a sealed request is at least 17 bytes")
    return ciphertext


def _create_json(body: bytes) -> object:
    try:
        document: object = json.loads(body.decode("utf-8"),
                                      object_pairs_hook=_pairs_without_duplicates,
                                      parse_constant=_refuse_constant)
    except SealedFormatError:
        raise
    except (ValueError, RecursionError):
        return _UNREADABLE
    return document


def parse_sealed_create(body: bytes) -> SealedCreateBody:
    """A create with a ``seal`` block, read as the gateway reads it: the fields
    in their fixed order, the ``seal`` block in its one spelling, every
    request a string. White space between tokens is as today's. Whether the
    result key can be sealed to is a check with a key, made by the caller."""
    if len(body) > MAX_CREATE_BODY_BYTES:
        raise SealedFormatError("create_too_large")
    document = _create_json(body)
    if document is _UNREADABLE:
        raise SealedFormatError("create_not_json")
    if not isinstance(document, dict):
        raise SealedFormatError("create_fields")
    expected = ["endpoint", "model", "seal", *(["pool"] if "pool" in document else []), "requests"]
    if list(document) != expected:
        raise SealedFormatError("create_fields", "endpoint, model, seal, pool if any, requests")
    spans = _member_spans(body, 0)
    endpoint = check_text(document["endpoint"], "endpoint", MAX_ENDPOINT_BYTES)
    model = check_text(document["model"], "model", MAX_MODEL_BYTES)
    seal = parse_seal_block(body[spans["seal"][0]:spans["seal"][1]])
    pool = None
    if "pool" in document:
        raw_pool = document["pool"]
        if not isinstance(raw_pool, dict):
            raise SealedFormatError("invalid_value", "pool must be an object")
        pool = PoolTerms.from_create(raw_pool)
    requests = document["requests"]
    if not isinstance(requests, list):
        raise SealedFormatError("create_fields", "requests")
    if not all(isinstance(element, str) for element in requests):
        raise SealedFormatError("invalid_request", "with a seal block every request is a string")
    ciphertexts = tuple(_parse_sealed_request(body[start:end])
                        for start, end in _element_spans(body, spans["requests"][0]))
    if not 1 <= len(ciphertexts) <= MAX_REQUESTS:
        raise SealedFormatError("invalid_request", "the number of requests")
    if seal.count != len(ciphertexts):
        raise SealedFormatError("count_mismatch")
    return SealedCreateBody(endpoint, model, seal, pool, ciphertexts)
