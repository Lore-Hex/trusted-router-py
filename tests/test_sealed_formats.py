"""Unit rules of the sealed batch formats, checks and crypto beyond the shared vectors."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_formats as formats
from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import SealedFormatError, SealingKeyError

VECTORS = Path(__file__).parent / "fixtures" / "sealed-batches"
ANSWERS = json.loads((VECTORS / "answers.json").read_bytes())["cases"]
SEALING = json.loads((VECTORS / "sealing.json").read_bytes())["cases"]
EPOCHS = json.loads((VECTORS / "epochs.json").read_bytes())["epochs"]
HEADER = base64.b64decode(ANSWERS[0]["header_b64"])
SUMMARY = ANSWERS[0]["summary"]["json"]
POOL_SUMMARY = next(c for c in ANSWERS if c["kind"] == "pool")["summary"]["json"]


def refused(
    call: Callable[..., object], *args: object, reason: str | None = None, **kwargs: object
) -> None:
    with pytest.raises(SealedFormatError) as caught:
        call(*args, **kwargs)
    if reason is not None:
        assert caught.value.reason == reason, str(caught.value)


@pytest.mark.parametrize("value", [None, "", "a", "QQ", "QR==", "\u00e9==="])
def test_base64_in_its_one_spelling(value: object) -> None:
    refused(formats.b64decode, value, "x", reason="invalid_value")


@pytest.mark.parametrize("value", [-1, 1 << 64, True, 1.0])
def test_u64_fields(value: Any) -> None:
    refused(formats.field_u64, value)


def test_texts_and_names() -> None:
    refused(formats.field_text, "\u00e9")
    refused(formats.check_text, 1, "x", 10)
    refused(formats.check_text, "a\x7f", "x", 10)
    refused(formats.check_text, "aaaa", "x", 3)
    assert formats.check_text("", "x", 3, allow_empty=True) == ""
    refused(formats.check_count, 0)
    refused(formats.check_count, True)
    refused(formats.check_batch_id, "batch_" + "A" * 32)
    assert formats.is_pool_batch("batch_pool_" + "a" * 32)


@pytest.mark.parametrize("items", ["", 1, "a", "01", "1-1", "2-1", "0,1", "1,0", "0-2,1", "0,,1"])
def test_kept_items_that_are_refused(items: object) -> None:
    refused(formats.parse_kept_items, items, reason="invalid_value")


def test_kept_items_and_runs() -> None:
    assert formats.parse_kept_items("0-1,3,5-7") == [(0, 1), (3, 3), (5, 7)]
    kept = [{"run": "9-1", "items": "0,2"}, {"run": "10-1", "items": "1"}]
    assert formats.kept_runs_by_index(kept, 3) == ["9-1", "10-1", "9-1"]
    refused(formats.kept_runs_by_index, kept, 2)
    refused(formats.kept_runs_by_index, [*kept, {"run": "11-1", "items": "2"}], 3)
    refused(formats.kept_runs_by_index, kept[:1], 3)
    refused(formats.kept_runs_by_index, [{"run": "0-0", "items": "0"}], 1)


def test_header_bytes() -> None:
    parsed = formats.parse_header(HEADER)
    refused(formats.parse_header, HEADER + b"x" * 4096, reason="header_too_large")
    refused(formats.parse_header, HEADER[:60], reason="invalid_header")
    refused(formats.parse_header, b"x" * 40, reason="invalid_header")
    endpoint = HEADER.index(b"/v1/chat/completions")
    refused(
        formats.parse_header,
        HEADER[:endpoint] + b"\xff" + HEADER[endpoint + 1 :],
        reason="invalid_header",
    )
    version = len(formats.LABEL_HEADER) + 1
    short = (
        HEADER[:version]
        + b"\x00\x00\x00\x07"
        + HEADER[version + 4 : version + 11]
        + HEADER[version + 12 :]
    )
    refused(formats.parse_header, short, reason="invalid_header")
    with pytest.raises(SealedFormatError):
        formats.Header(
            parsed.suite,
            parsed.key_id,
            parsed.endpoint,
            parsed.model,
            parsed.count,
            parsed.owner,
            b"\x00" * 15,
            parsed.result_suite,
            parsed.result_public_key,
        )
    with pytest.raises(SealedFormatError):
        formats.Header(
            parsed.suite,
            parsed.key_id,
            parsed.endpoint,
            parsed.model,
            parsed.count,
            parsed.owner,
            parsed.seal_id,
            parsed.result_suite,
            b"\x00" * 31,
        )
    refused(formats.compute_batch_id, HEADER, b"\x00" * 1120)
    refused(formats.suite_info, "x448-hkdf-sha512-aes-256-gcm", reason="unknown_suite")


def test_canonical_messages_take_32_byte_hashes_and_known_reasons() -> None:
    batch_id = ANSWERS[0]["batch_id"]
    refused(formats.receipt_message, batch_id, b"\x00" * 31)
    refused(formats.refusal_message, batch_id, b"\x00" * 32, "another_reason")
    refused(formats.summary_unsigned_bytes, b'{"v":1}')
    refused(formats.summary_unsigned_bytes, b'{"a":1,"sig":"x","b":2,"sig":"y"}')


def _summary(**changes: object) -> dict[str, object]:
    value: dict[str, object] = json.loads(SUMMARY)
    value.update(changes)
    return value


@pytest.mark.parametrize(
    "change",
    [
        {"v": 2},
        {"count": -1},
        {"count": 1.5},
        {"status": "done"},
        {"epoch": "A" * 32},
        {"sig": base64.b64encode(b"x" * 63).decode()},
        {"ended_at": 1801101801},
        {
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "cost_microdollars": 1,
                "is_byok": "no",
            }
        },
        {"kept": [{"run": "9-1", "items": "0-2"}]},
    ],
    ids=lambda c: next(iter(c)),
)
def test_summary_values_in_their_spelling_are_still_checked(change: dict[str, object]) -> None:
    refused(formats.write_one_spelling, _summary(**change), formats.FINAL_SUMMARY)


def test_pool_summaries_keep_their_runs_once_and_in_order() -> None:
    value: dict[str, object] = json.loads(POOL_SUMMARY)
    kept = value["kept"]
    assert isinstance(kept, list)
    refused(
        formats.write_one_spelling,
        {**value, "kept": [kept[0], dict(kept[0])]},
        formats.FINAL_SUMMARY,
    )
    refused(
        formats.write_one_spelling, {**value, "kept": list(reversed(kept))}, formats.FINAL_SUMMARY
    )
    del value["kept"]
    refused(formats.write_one_spelling, value, formats.FINAL_SUMMARY)
    refused(
        formats.write_one_spelling,
        {**_summary(), "usage": {**json.loads(SUMMARY)["usage"], "is_byok": True}, "x": 1},
        formats.FINAL_SUMMARY,
    )
    assert b'"is_byok":true' in formats.write_one_spelling(
        {**_summary(), "usage": {**json.loads(SUMMARY)["usage"], "is_byok": True}},
        formats.FINAL_SUMMARY,
    )


def test_the_seal_block_lengths_follow_its_suites() -> None:
    block = json.loads(SEALING[0]["seal_block_json"])
    xwing_enc = base64.b64encode(bytes(1120)).decode()
    refused(formats.write_one_spelling, {**block, "enc": xwing_enc}, formats.SEAL_BLOCK)
    result = {"suite": formats.SUITE_XWING, "public_key": block["result_key"]["public_key"]}
    refused(formats.write_one_spelling, {**block, "result_key": result}, formats.SEAL_BLOCK)
    refused(formats.write_one_spelling, {**block, "v": 2}, formats.SEAL_BLOCK)
    big = formats._Schema("x", 8, formats.API_SEAL.fields)
    refused(
        formats.write_one_spelling,
        json.loads(
            '{"epoch":"'
            + "a" * 32
            + '","header_hash":"'
            + "b" * 64
            + '","receipt":"'
            + base64.b64encode(bytes(64)).decode()
            + '"}'
        ),
        big,
        reason="too_large",
    )


def test_answers_of_the_api_as_stock_parsers_read_them() -> None:
    refused(formats.read_api_answer, b'{"a":NaN}', limit=None, what="x", reason="not_json")
    refused(formats.read_api_answer, b"{", limit=None, what="x", reason="not_json")
    refused(formats.read_api_answer, b"{}", limit=1, what="x", reason="too_large")
    assert formats.plain_numbers({"a": [1.0, 2.5, {"b": 3e0}], "c": True}) == {
        "a": [1, 2.5, {"b": 3}],
        "c": True,
    }
    refused(formats.rebuild, None, formats.API_SEAL, reason="invalid_value")
    refused(formats.rebuild, [1], formats.API_SEAL, reason="invalid_value")
    huge = {**json.loads(SUMMARY), "created_at": 10**400}
    refused(formats.rebuild, huge, formats.FINAL_SUMMARY, reason="invalid_value")
    refused(formats.finished_read_parts, {"sealed": False}, reason="not_sealed")
    refused(formats.finished_read_parts, {"final": {}, "results": []}, reason="not_sealed")
    refused(formats.finished_read_parts, [], reason="read_answer")
    refused(formats.finished_read_parts, {"sealed": True, "final": {}}, reason="read_answer")
    refused(formats.refusal_from_answer, b'{"error":{"code":"x"}}', reason="refusal_answer")
    refused(formats.detail_from_answer, b'{"error":{"code":"x"}}', reason="rejected_answer")
    refused(
        formats.handed_on_seal,
        b'{"id":"x","sealed":true}',
        "batch_" + "a" * 32,
        reason="receipt_batch_id",
    )
    refused(formats.parse_detail_plaintext, b"{", count=1, reason="not_json")
    refused(formats.parse_detail_plaintext, b"\xef\xbb\xbf{}", count=1, reason="byte_order_mark")


def test_sealed_creates_read_as_the_gateway_reads_them() -> None:
    body = SEALING[0]["create_body_json"]
    assert formats.MAX_CREATE_BODY_BYTES == 10 * 1024 * 1024
    refused(formats.sealed_request_bytes, b"x" * 16, reason="invalid_value")
    refused(
        formats.parse_sealed_create,
        b"x" * (formats.MAX_CREATE_BODY_BYTES + 1),
        reason="create_too_large",
    )
    # Exact 10 MiB create body with real base64 ciphertext is accepted; one byte over is refused.
    document = json.loads(body)
    single_seal = {**document["seal"], "count": 1}
    base_prefix = (
        json.dumps(
            {"endpoint": document["endpoint"], "model": document["model"], "seal": single_seal},
            separators=(",", ":"),
        )[:-1]
        + ',"requests":["'
    ).encode("ascii")
    suffix = b'"]}'
    pad = (-(len(base_prefix) + len(suffix))) % 4
    exact_prefix = (
        json.dumps(
            {
                "endpoint": document["endpoint"],
                "model": document["model"] + "m" * pad,
                "seal": single_seal,
            },
            separators=(",", ":"),
        )[:-1]
        + ',"requests":["'
    ).encode("ascii")
    b64_len = formats.MAX_CREATE_BODY_BYTES - len(exact_prefix) - len(suffix)
    assert b64_len % 4 == 0
    exact_body = exact_prefix + base64.b64encode(b"x" * ((b64_len // 4) * 3)) + suffix
    assert len(exact_body) == formats.MAX_CREATE_BODY_BYTES
    assert len(formats.parse_sealed_create(exact_body).requests) == 1
    refused(formats.parse_sealed_create, exact_body + b" ", reason="create_too_large")
    refused(formats.parse_sealed_create, b"{", reason="create_not_json")
    refused(formats.parse_sealed_create, b"[]", reason="create_fields")
    compact = {**document, "requests": {}}
    refused(
        formats.parse_sealed_create,
        json.dumps(compact, separators=(",", ":")).encode(),
        reason="create_fields",
    )
    pooled = {
        "endpoint": document["endpoint"],
        "model": document["model"],
        "seal": document["seal"],
        "pool": [1],
        "requests": document["requests"],
    }
    refused(
        formats.parse_sealed_create,
        json.dumps(pooled, separators=(",", ":")).encode(),
        reason="invalid_value",
    )
    short = base64.b64encode(b"x" * 16).decode()
    tiny = body.replace(document["requests"][0], short)
    refused(formats.parse_sealed_create, tiny.encode(), reason="invalid_request")
    spaced = body.replace('"requests":[', '"requests" : [ ').replace("]}", " ] }")
    assert (
        formats.parse_sealed_create(spaced.encode()).requests
        == formats.parse_sealed_create(body.encode()).requests
    )
    empty_pool = {"endpoint": "/e", "model": "m", "seal": {}, "requests": []}
    assert formats._member_spans(json.dumps({}).encode(), 0) == {}
    assert formats._member_spans(json.dumps(empty_pool).encode(), 0)["requests"]
    numbers = b'{"a":[1,-2.5e3,true,null,{"b":"c\\"d"}],"e":1}'
    assert list(formats._member_spans(numbers, 0)) == ["a", "e"]


# --- the client's checks, beyond the vectors -------------------------------------------------


def _view() -> checks.BatchView:
    case = ANSWERS[0]
    return checks.batch_view(
        header=base64.b64decode(case["header_b64"]),
        enc=base64.b64decode(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=base64.b64decode(EPOCHS["epoch"]["result_signing"]["public_b64"]),
    )


def test_a_view_needs_a_32_byte_signing_key() -> None:
    case = ANSWERS[0]
    refused(
        checks.batch_view,
        header=base64.b64decode(case["header_b64"]),
        enc=base64.b64decode(case["enc_b64"]),
        epoch=case["epoch"],
        signing_key=b"x",
    )


def test_a_handed_on_answer_is_read_after_a_size_check() -> None:
    raw = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"][0][
        "stored_receipt"
    ]["handed_on_json"].encode()
    padded = raw[:-1] + b',"x":"' + b"p" * (formats.MAX_HANDED_ON_BYTES - len(raw) - 6) + b'"}'
    assert len(padded) == formats.MAX_HANDED_ON_BYTES + 1
    refused(checks.check_create_reply, padded, _view(), reason="too_large")
    # At its limit it is read, and its receipt verifies.
    at_limit = padded.replace(b'"x":"p', b'"x":"', 1)
    assert len(at_limit) == formats.MAX_HANDED_ON_BYTES
    assert checks.check_create_reply(at_limit, _view())


def test_an_answer_that_does_not_say_sealed_is_true_is_refused() -> None:
    # The receipt in these verifies; only `sealed` tells them apart. The id is
    # checked first, as the gateway's own client checks it.
    case = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"][0]
    view = _view()
    assert view.batch_id == case["this_batch"]["batch_id"]
    handed_on = json.loads(case["stored_receipt"]["handed_on_json"])
    batch_object = {**handed_on, "status": "validating"}
    for document in (handed_on, batch_object):
        assert checks.check_create_reply(json.dumps(document).encode(), view)
        for sealed in (False, "true", 1, None):
            changed = {**document, "sealed": sealed}
            if sealed is None:
                del changed["sealed"]
            raw = json.dumps(changed).encode()
            refused(checks.check_create_reply, raw, view, reason="not_sealed")
        other_id = {**document, "id": "batch_" + "0" * 32, "sealed": False}
        raw = json.dumps(other_id).encode()
        refused(checks.check_create_reply, raw, view, reason="receipt_batch_id")


def test_a_409_body_is_read_after_a_size_check() -> None:
    refusal = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"][0][
        "refusals"
    ][0]
    raw = refusal["answer_409_json"].encode()
    at_limit = raw[:1] + b" " * (formats.MAX_REFUSAL_ANSWER_BYTES - len(raw)) + raw[1:]
    assert len(at_limit) == formats.MAX_REFUSAL_ANSWER_BYTES
    assert formats.refusal_from_answer(at_limit) == refusal["json"].encode()
    refused(formats.refusal_from_answer, b" " + at_limit, reason="too_large")


def test_receipt_and_refusal_epoch_labels_match_saved_epoch_and_verify_signature() -> None:
    case = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"][0]
    view = _view()
    other_epoch = EPOCHS["other-epoch"]["record"]["epoch_id"]
    other_signing_key = base64.b64decode(EPOCHS["other-epoch"]["result_signing"]["public_b64"])
    assert other_epoch != view.epoch

    # Receipt: valid signature with wrong epoch label is refused.
    seal_obj = json.loads(case["api_seal_json"])
    wrong_epoch_seal = formats.write_one_spelling(
        {**seal_obj, "epoch": other_epoch}, formats.API_SEAL
    )
    refused(checks.check_api_seal, wrong_epoch_seal, view, reason="receipt_epoch")

    # A matching epoch still requires a valid receipt signature.
    wrong_key_view = checks.batch_view(
        header=view.header, enc=view.enc, epoch=view.epoch, signing_key=other_signing_key
    )
    refused(
        checks.check_api_seal,
        case["api_seal_json"].encode(),
        wrong_key_view,
        reason="receipt_signature",
    )

    # Refusal: valid signature with wrong epoch label is refused.
    refusal_obj = json.loads(case["refusals"][0]["json"])
    wrong_epoch_refusal = formats.write_one_spelling(
        {**refusal_obj, "epoch": other_epoch}, formats.SIGNED_REFUSAL
    )
    refused(checks.check_refusal, wrong_epoch_refusal, view, reason="refusal_epoch")

    # A matching epoch still requires a valid refusal signature.
    refused(
        checks.check_refusal,
        case["refusals"][0]["json"].encode(),
        wrong_key_view,
        reason="refusal_signature",
    )


def test_partial_answers_take_each_answer_on_its_own() -> None:
    case = ANSWERS[0]
    view = _view()
    returned = [a["returned_json"].encode() for a in case["answers"]]
    assert [a.index for a in checks.check_partial_answers(returned, view)] == [0, 1, 2]
    beyond = json.loads(returned[0])
    beyond["index"] = 7
    with_run = {**json.loads(returned[1]), "run": "9-1"}
    bad_run = {**json.loads(returned[2]), "run": "01-1"}
    invalid = [json.dumps(x, separators=(",", ":")).encode() for x in (beyond, with_run, bad_run)]
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        found = checks.check_partial_answers(invalid, view)
    assert found == [] and recorded == []
    refused(checks.check_partial_answer, invalid[0], view, reason="answer_index")
    refused(checks.check_partial_answer, invalid[1], view, reason="answer_run")
    refused(checks.check_partial_answer, invalid[2], view, reason="answer_spelling")


def test_a_detail_that_does_not_open() -> None:
    detail = json.loads((VECTORS / "receipt-refusal-detail.json").read_bytes())["cases"][0][
        "validation_detail"
    ]["detail_json"].encode()
    other_private = bytes.fromhex(EPOCHS["epoch"]["suites"][formats.SUITE_X25519]["private_hex"])
    refused(checks.open_validation_detail, detail, _view(), other_private, reason="detail_open")


# --- HPKE contexts ----------------------------------------------------------------------------


def test_contexts_keep_to_their_role_and_count() -> None:
    private, public = crypto.derive_key_pair(formats.SUITE_X25519, b"\x01" * 32)
    enc, sender = crypto.sender(formats.SUITE_X25519, public, b"info")
    recipient = crypto.recipient(formats.SUITE_X25519, private, enc, b"info")
    refused(recipient.seal, b"", b"x", reason="hpke_role")
    refused(sender.open, b"", b"x" * 17, reason="hpke_role")
    ciphertexts = [sender.seal(b"", b"one"), sender.seal(b"", b"two")]
    assert sender.sequence == 2 and "sender" in repr(sender) and "sequence=2" in repr(sender)
    refused(recipient.open, b"", ciphertexts[1], reason="hpke_open")
    assert recipient.open(b"", ciphertexts[0]) == b"one"
    sender._sequence = (1 << 96) - 1
    refused(sender.seal, b"", b"x", reason="hpke_sequence_overflow")
    refused(crypto.key_schedule, crypto.KEM_X25519, 2, 2, b"x" * 32, b"", reason="unknown_suite")
    refused(crypto.key_schedule, crypto.KEM_X25519, 1, 9, b"x" * 32, b"", reason="unknown_suite")
    refused(crypto._aead, 9, b"x" * 32, reason="unknown_suite")
    refused(crypto.recipient, formats.SUITE_X25519, private, b"x" * 31, b"", reason="hpke_open")
    refused(crypto.recipient, formats.SUITE_X25519, private, bytes(32), b"", reason="hpke_open")
    refused(crypto.check_public_key, formats.SUITE_X25519, b"x" * 31, reason="public_key_unusable")
    assert crypto.ed25519_verify(b"x" * 31, b"y" * 64, b"m") is False


class _HeldKey:
    def __init__(self, private: bytes) -> None:
        self.private = private

    def decapsulate(self, enc: bytes) -> bytes:
        return crypto.decapsulate(formats.SUITE_X25519, self.private, enc)


def test_a_result_key_kept_elsewhere_opens_through_its_holder() -> None:
    private, public = crypto.derive_key_pair(formats.SUITE_X25519, b"\x02" * 32)
    enc, sender = crypto.sender(formats.SUITE_X25519, public, b"info")
    ciphertext = sender.seal(b"", b"answer")
    assert (
        crypto.open_single(formats.SUITE_X25519, _HeldKey(private), enc, b"info", ciphertext)
        == b"answer"
    )
    refused(
        crypto.open_single,
        formats.SUITE_X25519,
        _HeldKey(private),
        enc[:31],
        b"info",
        ciphertext,
        reason="hpke_open",
    )


# --- X-Wing's composition, over a stand-in for ML-KEM-768 --------------------------------------


class _StandInMlKem:
    """Not ML-KEM: a hash-based stand-in with ML-KEM-768's sizes, so that the
    composition around it (DeriveKeyPair, the SHAKE256 expansion and its split,
    the X25519 half, the SHA3-256 combiner and its order) is checked on any
    cryptography, against an independent computation with hashlib."""

    @staticmethod
    def public(seed: bytes) -> bytes:
        return hashlib.shake_256(b"pk" + seed).digest(1184)

    @classmethod
    def encapsulate(cls, public: bytes) -> tuple[bytes, bytes]:
        m = os.urandom(32)
        return hashlib.sha3_256(b"ss" + public + m).digest(), m + hashlib.shake_256(
            b"ct" + public + m
        ).digest(1056)

    @classmethod
    def decapsulate(cls, seed: bytes, ciphertext: bytes) -> bytes:
        public, m = cls.public(seed), ciphertext[:32]
        assert ciphertext[32:] == hashlib.shake_256(b"ct" + public + m).digest(1056)
        return hashlib.sha3_256(b"ss" + public + m).digest()


@pytest.fixture
def stand_in_mlkem(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "xwing_supported", lambda: True)
    monkeypatch.setattr(crypto, "_mlkem_public_from_seed", _StandInMlKem.public)
    monkeypatch.setattr(crypto, "_mlkem_encapsulate", _StandInMlKem.encapsulate)
    monkeypatch.setattr(crypto, "_mlkem_decapsulate", _StandInMlKem.decapsulate)
    monkeypatch.setattr(crypto, "_mlkem_public", lambda public: object())


@pytest.mark.usefixtures("stand_in_mlkem")
def test_xwing_composition() -> None:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    seed = b"\x03" * 32
    private, public = crypto.derive_key_pair(formats.SUITE_XWING, seed)
    suite_id = b"KEM\x64\x7a"
    expected_private = hashlib.shake_256(
        seed
        + b"HPKE-v1"
        + suite_id
        + (13).to_bytes(2, "big")
        + b"DeriveKeyPair"
        + (32).to_bytes(2, "big")
    ).digest(32)
    assert private == expected_private
    expanded = hashlib.shake_256(private).digest(96)
    sk_x = X25519PrivateKey.from_private_bytes(expanded[64:])
    pk_x = sk_x.public_key().public_bytes_raw()
    assert public == _StandInMlKem.public(expanded[:64]) + pk_x
    assert crypto.public_key_from_private(formats.SUITE_XWING, private) == public
    kem = crypto.encapsulate(formats.SUITE_XWING, public)
    assert len(kem.enc) == 1120
    ct_m, ct_x = kem.enc[:1088], kem.enc[1088:]
    ss_m = _StandInMlKem.decapsulate(expanded[:64], ct_m)
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    combined = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + b"\\.//^\\").digest()
    assert kem.shared_secret == combined
    assert crypto.decapsulate(formats.SUITE_XWING, private, kem.enc) == combined
    enc, sender = crypto.sender(formats.SUITE_XWING, public, b"info")
    assert (
        crypto.open_single(formats.SUITE_XWING, private, enc, b"info", sender.seal(b"", b"x"))
        == b"x"
    )
    crypto.check_public_key(formats.SUITE_XWING, public)
    refused(
        crypto.check_public_key,
        formats.SUITE_XWING,
        public[:1184] + bytes(32),
        reason="public_key_unusable",
    )
    refused(crypto._xwing_expand, b"x" * 31, reason="invalid_value")
    assert crypto.preferred_suites() == (formats.SUITE_XWING, formats.SUITE_X25519)


def test_without_ml_kem_xwing_is_refused_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "xwing_supported", lambda: False)
    with pytest.raises(Exception, match="X-Wing suite needs ML-KEM-768") as caught:
        crypto.require_suite(formats.SUITE_XWING)
    assert getattr(caught.value, "reason", None) == "xwing_unavailable"
    assert crypto.preferred_suites() == (formats.SUITE_X25519,)


# --- the sealing key's document and envelope, beyond test_sealed_trust ----------------------


def _document(**changes: Any) -> bytes:
    record = EPOCHS["epoch"]["record"]
    epoch = {
        "epoch_id": record["epoch_id"],
        "created_at": 1,
        "seal_not_after": 2,
        "open_not_after": 3,
        "rule": "release-list-v1",
        "genesis_digest": "sha256:" + "a" * 64,
        "genesis_list_issued_at": 0,
        "keys": [{"key_id": "a" * 32, "suite": formats.SUITE_X25519, "public_key": "AA=="}],
        "result_signing_key": {
            "alg": "Ed25519",
            "public_key": base64.b64encode(bytes(32)).decode(),
        },
        "preferred": True,
    }
    epoch.update(changes.pop("epoch", {}))
    document = {
        "v": 1,
        "as_of": 1,
        "custody_list": {"issued_at": 1, "sha256": "a" * 64},
        "epochs": [epoch],
    }
    document.update(changes)
    return json.dumps(document).encode()


@pytest.mark.parametrize(
    "raw",
    [
        _document(custody_list=[]),
        _document(epochs=[[]]),
        _document(epoch={"keys": [[]]}),
        _document(epoch={"keys": [{"key_id": "x", "suite": "s", "public_key": "AA=="}]}),
        _document(epoch={"result_signing_key": {"alg": "Ed25519", "public_key": "AA=="}}),
        _document(epoch={"result_signing_key": {"alg": "Ed25519", "public_key": "A"}}),
        _document(epoch={"result_signing_key": {"alg": "Ed25519", "public_key": "QR=="}}),
        _document(epoch={"result_signing_key": {"alg": "Ed25519", "public_key": ""}}),
        b'{"v":1,"x":NaN}',
    ],
)
def test_sealing_key_documents_that_are_refused(raw: bytes) -> None:
    with pytest.raises(SealingKeyError) as caught:
        trust.parse_sealing_key_document(raw)
    assert (caught.value.step, caught.value.reason) == (3, "invalid_document")


def test_two_epochs_with_one_id_are_refused() -> None:
    first = json.loads(_document())["epochs"][0]
    second = {**first, "preferred": False}
    with pytest.raises(SealingKeyError):
        trust.parse_sealing_key_document(_document(epochs=[first, second]))


def test_tokens_are_bounded_and_their_keys_well_formed() -> None:
    with pytest.raises(SealingKeyError) as caught:
        trust.verify_token("a" * (trust.MAX_TOKEN_BYTES + 1), jwks={}, now=1)
    assert caught.value.reason == "token_too_large"
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","kid":"k"}').rstrip(b"=").decode()
    for key_set in ({"keys": [{"kid": "k"}]}, {"keys": "k"}):
        with pytest.raises(SealingKeyError) as caught:
            trust.verify_token(f"{header}.e30.c2ln", jwks=key_set, now=1)
        assert caught.value.reason in ("invalid_jwk", "unknown_kid")
    with pytest.raises(SealingKeyError) as caught:
        trust.verify_token(f"{header}A.e30.c2ln", jwks={}, now=1)
    assert caught.value.reason == "invalid_token_header"


UNREAD_MARKER = "unread-marker"
# Each reader of outside bytes, given what it cannot read: bytes that are not
# UTF-8 or not ASCII, JSON that does not parse, base64 that does not decode.
CANNOT_READ: dict[str, Callable[[], object]] = {
    "base64": lambda: formats.b64decode(UNREAD_MARKER + chr(0xE9), "a value"),
    "one-spelling-not-ascii": lambda: formats.read_one_spelling(
        UNREAD_MARKER.encode() + b"\xff", formats.FINAL_SUMMARY),
    "one-spelling-not-json": lambda: formats.read_one_spelling(
        b'{"' + UNREAD_MARKER.encode(), formats.FINAL_SUMMARY),
    "answer-not-utf8": lambda: formats.read_api_answer(
        UNREAD_MARKER.encode() + b"\xff", limit=None, what="an answer"),
    "answer-not-json": lambda: formats.read_api_answer(
        b'{"' + UNREAD_MARKER.encode(), limit=None, what="an answer"),
    "detail-not-utf8": lambda: formats.parse_detail_plaintext(
        UNREAD_MARKER.encode() + b"\xff", count=1),
    "detail-not-json": lambda: formats.parse_detail_plaintext(
        b'{"' + UNREAD_MARKER.encode(), count=1),
    "create-not-json": lambda: formats.parse_sealed_create(b'{"' + UNREAD_MARKER.encode()),
    "create-request-not-ascii": lambda: formats._parse_sealed_request(
        b'"' + UNREAD_MARKER.encode() + b'\xff"'),
    "header-text-not-ascii": lambda: formats._ascii(UNREAD_MARKER.encode() + b"\xff", "a text"),
    "text-not-ascii": lambda: formats.field_text(UNREAD_MARKER + chr(0xE9)),
}


@pytest.mark.parametrize("name", list(CANNOT_READ))
def test_what_a_reader_cannot_read_is_refused_with_nothing_of_it(name: str) -> None:
    with pytest.raises(SealedFormatError) as caught:
        CANNOT_READ[name]()
    error = caught.value
    # Raised once the decoder's handler has ended: no exception rides along,
    # and with it none of the bytes or the text it holds.
    assert (error.__cause__, error.__context__) == (None, None)
    assert UNREAD_MARKER not in repr(error) + repr(error.args) + repr(vars(error))
