"""A stand-in gateway for the sealed batch client's tests (no network).

Made from the shared vectors' two test epochs: it opens a sealed create with
the epoch's private key, as the enclave does, and signs receipts, refusals,
validation details, answers and summaries with the epoch's result-signing
seed. Tests script what it answers, one answer at a time, to play an
instance without the epoch, a stand-in with the gateway's TLS key, a lost
answer, and so on.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trustedrouter import _sealed_crypto as crypto
from trustedrouter import _sealed_formats as formats
from trustedrouter._sealed_trust import CheckedSealingKey, EpochKey, KeyEvidence, SealingEpoch

VECTORS = Path(__file__).parent / "fixtures" / "sealed-batches"
EPOCHS = json.loads((VECTORS / "epochs.json").read_bytes())["epochs"]
NOW = 1_801_100_000
API_KEY = "tr-test-standin-key"
ROOT = "https://api.trustedrouter.com"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True)
class Epoch:
    name: str
    id: str
    seal_not_after: int
    open_not_after: int
    created_at: int
    keys: dict[str, tuple[bytes, bytes, str]]  # suite: (private, public, key id)
    signing_seed: bytes = field(repr=False)
    rule: str = "release-list-v1"
    genesis_digest: str = "sha256:" + "ab" * 32
    genesis_list_issued_at: int | None = None

    @property
    def signing_public(self) -> bytes:
        return (
            Ed25519PrivateKey.from_private_bytes(self.signing_seed).public_key().public_bytes_raw()
        )

    def sign(self, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.signing_seed).sign(message)

    def checked(self, suites: tuple[str, ...]) -> CheckedSealingKey:
        suite = next(s for s in suites if s in self.keys)
        _, public, key_id = self.keys[suite]
        genesis_list_issued_at = (
            max(0, self.created_at - 3600)
            if self.genesis_list_issued_at is None
            else self.genesis_list_issued_at
        )
        epoch = SealingEpoch(
            self.id,
            self.created_at,
            self.seal_not_after,
            self.open_not_after,
            self.rule,
            self.genesis_digest,
            genesis_list_issued_at,
            tuple(EpochKey(k, s, p) for s, (_, p, k) in self.keys.items()),
            self.signing_public,
            True,
        )
        custody_list_issued_at = NOW - 3600
        custody_list = b'{"schema":"tr.custody-accepted/1"}'
        document = json.dumps(
            {
                "v": 1,
                "as_of": max(epoch.created_at, NOW - 120),
                "custody_list": {
                    "issued_at": custody_list_issued_at,
                    "sha256": hashlib.sha256(custody_list).hexdigest(),
                },
                "epochs": [
                    {
                        "epoch_id": epoch.epoch_id,
                        "created_at": epoch.created_at,
                        "seal_not_after": epoch.seal_not_after,
                        "open_not_after": epoch.open_not_after,
                        "rule": epoch.rule,
                        "genesis_digest": epoch.genesis_digest,
                        "genesis_list_issued_at": epoch.genesis_list_issued_at,
                        "keys": [
                            {"key_id": k.key_id, "suite": k.suite, "public_key": b64(k.public_key)}
                            for k in epoch.keys
                        ],
                        "result_signing_key": {
                            "alg": "Ed25519",
                            "public_key": b64(epoch.result_signing_key),
                        },
                        "preferred": epoch.preferred,
                    }
                ],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return CheckedSealingKey(
            epoch=epoch,
            suite=suite,
            key_id=key_id,
            public_key=public,
            image_digest="sha256:" + "ab" * 32,
            custody_list_issued_at=custody_list_issued_at,
            evidence=KeyEvidence(document, "header.claims.signature", custody_list, b"{}"),
        )


def epoch(name: str) -> Epoch:
    raw = EPOCHS[name]
    record = raw["record"]
    keys = {
        suite: (bytes.fromhex(k["private_hex"]), base64.b64decode(k["public_b64"]), k["id"])
        for suite, k in raw["suites"].items()
    }
    return Epoch(
        name,
        record["epoch_id"],
        record["seal_not_after"],
        record["open_not_after"],
        record["created_at"],
        keys,
        bytes.fromhex(raw["result_signing"]["seed_hex"]),
        record["rule"],
        record["genesis_digest"],
        record["genesis_list_issued_at"],
    )


class Checker:
    """A sealing-key checker that hands out a test epoch (the trust checks
    themselves are tested in test_sealed_trust.py)."""

    def __init__(self, standin: StandIn) -> None:
        self.standin = standin
        self.checks = 0

    def ready(self) -> None:
        return None

    def check(
        self, envelope: bytes, *, now: int, suites: tuple[str, ...] | Any
    ) -> CheckedSealingKey:
        assert envelope == self.standin.envelope
        self.checks += 1
        return self.standin.current.checked(tuple(suites))

    def deciding(self, key: CheckedSealingKey) -> contextlib.AbstractContextManager[None]:
        # No list history here: the final decision applies the seal window
        # alone to a stand-in key, which carries no token or list times.
        return contextlib.nullcontext()


@dataclass
class Job:
    batch_id: str
    header: bytes
    enc: bytes
    parsed: formats.Header
    requests: list[bytes]
    epoch: Epoch
    ended: bool = False
    deleted: bool = False


def json_response(
    status: int, document: object, headers: dict[str, str] | None = None
) -> httpx.Response:
    return httpx.Response(
        status,
        content=json.dumps(document).encode(),
        headers={"content-type": "application/json", **(headers or {})},
    )


def error(
    status: int, code: str, *, param: str | None = None, headers: dict[str, str] | None = None
) -> httpx.Response:
    return json_response(
        status,
        {
            "error": {
                "message": code,
                "type": "invalid_request_error",
                "param": param,
                "code": code,
                "source": "router",
            }
        },
        headers,
    )


Answer = Callable[[httpx.Request], httpx.Response]


class StandIn:
    def __init__(self) -> None:
        self.epochs = {name: epoch(name) for name in EPOCHS}
        self.current = self.epochs["epoch"]
        self.envelope = b'{"document":"stand-in"}'
        self.envelope_status = 200
        self.jobs: dict[str, Job] = {}
        self.seen: list[httpx.Request] = []
        self.create_answers: list[Answer] = []
        self.read_answers: list[Answer] = []
        self.delete_answers: list[Answer] = []
        self.on_create: Callable[[httpx.Request], None] | None = None
        self.answer_plaintexts: Callable[[Job, int], bytes] = self.plaintext
        self.seal_answer_to: dict[int, bytes] = {}
        self.pool_run = "9-1"

    # --- what the enclave does -------------------------------------------------------------

    @staticmethod
    def owner(request: httpx.Request) -> str:
        return formats.owner_hash(request.headers["authorization"].removeprefix("Bearer "))

    def open_create(self, request: httpx.Request) -> Job:
        created = formats.parse_sealed_create(request.content)
        seal = created.seal
        header = formats.Header(
            seal.suite,
            seal.key_id,
            created.endpoint,
            created.model,
            seal.count,
            self.owner(request),
            seal.seal_id,
            seal.result_suite,
            seal.result_public_key,
            created.pool,
        ).encode()
        epoch = next(
            e
            for e in self.epochs.values()
            if seal.suite in e.keys and e.keys[seal.suite][2] == seal.key_id
        )
        context = crypto.recipient(seal.suite, epoch.keys[seal.suite][0], seal.enc, header)
        opened = [context.open(formats.item_aad(i), c) for i, c in enumerate(created.requests)]
        batch_id = formats.compute_batch_id(header, seal.enc)
        return self.jobs.setdefault(
            batch_id, Job(batch_id, header, seal.enc, formats.parse_header(header), opened, epoch)
        )

    def seal_object(self, job: Job, *, sign_with: Epoch | None = None) -> dict[str, Any]:
        signer = sign_with or job.epoch
        receipt = signer.sign(
            formats.receipt_message(job.batch_id, formats.header_hash(job.header))
        )
        return {
            "epoch": job.epoch.id,
            "header_hash": formats.header_hash(job.header).hex(),
            "receipt": b64(receipt),
        }

    def accept(self, request: httpx.Request) -> httpx.Response:
        job = self.open_create(request)
        return json_response(
            202,
            {
                "id": job.batch_id,
                "object": "batch",
                "status": "validating",
                "sealed": True,
                "seal": self.seal_object(job),
            },
        )

    def refusal(
        self, job: Job, reason: str = "seal_window_closed", *, sign_with: Epoch | None = None
    ) -> dict[str, Any]:
        signer = sign_with or job.epoch
        sig = signer.sign(
            formats.refusal_message(job.batch_id, formats.header_hash(job.header), reason)
        )
        return {"batch_id": job.batch_id, "epoch": job.epoch.id, "reason": reason, "sig": b64(sig)}

    def detail(
        self,
        job: Job,
        plaintext: bytes,
        *,
        for_batch: Job | None = None,
        enc_in_place: bytes | None = None,
    ) -> dict[str, Any]:
        """A validation error's sealed detail; ``enc_in_place`` puts other bytes
        where the KEM's ``enc`` goes, signed over all the same."""
        target = for_batch or job
        info = formats.create_error_info(target.batch_id, formats.header_hash(target.header))
        enc, context = crypto.sender(job.parsed.result_suite, job.parsed.result_public_key, info)
        ciphertext = context.seal(b"", plaintext)
        enc = enc if enc_in_place is None else enc_in_place
        sig = job.epoch.sign(
            formats.create_error_message(
                target.batch_id, formats.header_hash(target.header), enc, ciphertext
            )
        )
        return {"enc": b64(enc), "ciphertext": b64(ciphertext), "sig": b64(sig)}

    @staticmethod
    def plaintext(job: Job, index: int) -> bytes:
        request = json.loads(job.requests[index])
        return json.dumps(
            {
                "custom_id": request["custom_id"],
                "response": {"status_code": 200, "body": {"echo": request["body"]}},
                "error": None,
            },
            separators=(",", ":"),
        ).encode()

    def run_of(self, job: Job) -> str:
        return self.pool_run if job.parsed.pool is not None else ""

    def answer(
        self,
        job: Job,
        index: int,
        *,
        sign_with: Epoch | None = None,
        run: str | None = None,
        plaintext: bytes | None = None,
        enc_in_place: bytes | None = None,
    ) -> dict[str, Any]:
        """Answer ``index`` of ``job``, sealed to its result key and signed. The
        keywords make one that no enclave makes: signed by another epoch, under
        another run, of a given plaintext (for an index beyond the count), or
        with other bytes where the KEM's ``enc`` goes, signed over all the same."""
        run = self.run_of(job) if run is None else run
        count = job.parsed.count
        hh = formats.header_hash(job.header)
        info = formats.answer_info(job.batch_id, hh, index, count, run)
        public = self.seal_answer_to.get(index, job.parsed.result_public_key)
        enc, context = crypto.sender(job.parsed.result_suite, public, info)
        ciphertext = context.seal(
            b"", self.answer_plaintexts(job, index) if plaintext is None else plaintext
        )
        enc = enc if enc_in_place is None else enc_in_place
        sig = (sign_with or job.epoch).sign(
            formats.answer_message(job.batch_id, hh, index, count, run, enc, ciphertext)
        )
        return {
            "index": index,
            "run": run,
            "enc": b64(enc),
            "ciphertext": b64(ciphertext),
            "sig": b64(sig),
        }

    def summary(self, job: Job, *, sign_with: Epoch | None = None, **changes: Any) -> bytes:
        count = job.parsed.count
        value: dict[str, object] = {
            "v": 1,
            "batch_id": job.batch_id,
            "header_hash": formats.header_hash(job.header).hex(),
            "epoch": job.epoch.id,
            "status": "completed",
            "count": count,
            "completed": count,
            "failed": 0,
            "created_at": NOW,
            "finalized_at": NOW + 600,
            "ended_at": NOW + 600,
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 20,
                "cost_microdollars": 30,
                "is_byok": False,
            },
        }
        if job.parsed.pool is not None:
            value["kept"] = [
                {"run": self.pool_run, "items": "0" if count == 1 else f"0-{count - 1}"}
            ]
        value.update(changes)
        value["sig"] = b64(bytes(64))
        unsigned = formats.summary_unsigned_bytes(
            formats.write_one_spelling(value, formats.FINAL_SUMMARY)
        )
        value["sig"] = b64(
            (sign_with or job.epoch).sign(
                formats.canonical(
                    formats.LABEL_FINAL, job.batch_id.encode(), formats.sha256(unsigned)
                )
            )
        )
        return formats.write_one_spelling(value, formats.FINAL_SUMMARY)

    def finished_read(
        self, job: Job, *, answers: list[dict[str, Any]] | None = None, summary: bytes | None = None
    ) -> httpx.Response:
        results = (
            answers
            if answers is not None
            else [self.answer(job, i) for i in range(job.parsed.count)]
        )
        return json_response(
            200,
            {
                "id": job.batch_id,
                "object": "batch",
                "status": "completed",
                "sealed": True,
                "final": json.loads(summary or self.summary(job)),
                "results": results,
            },
        )

    # --- the routes ------------------------------------------------------------------------

    def job_for(self, request: httpx.Request, batch_id: str) -> Job | None:
        header, enc = request.headers.get("tr-sealed-header"), request.headers.get("tr-sealed-enc")
        if header is None or enc is None:
            return None
        job = self.jobs.get(batch_id)
        if (
            job is None
            or base64.b64decode(header) != job.header
            or base64.b64decode(enc) != job.enc
        ):
            return None
        if job.parsed.owner != self.owner(request):
            return None
        return job

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path = request.url.path
        if request.method == "GET" and path == "/sealing-key":
            assert "authorization" not in request.headers
            return httpx.Response(self.envelope_status, content=self.envelope)
        if request.method == "POST" and path == "/api/beta/batches":
            if self.on_create is not None:
                self.on_create(request)
            if self.create_answers:
                return self.create_answers.pop(0)(request)
            return self.accept(request)
        if path.startswith("/api/beta/batches/"):
            batch_id = path.rsplit("/", 1)[1]
            answers = self.read_answers if request.method == "GET" else self.delete_answers
            if answers:
                return answers.pop(0)(request)
            job = self.job_for(request, batch_id)
            if job is None:
                return error(404, "not_found")
            if request.method == "DELETE":
                job.deleted = True
                return json_response(200, {"id": job.batch_id, "deleted": True})
            if job.deleted:
                return error(410, "batch_deleted")
            if job.ended:
                return self.finished_read(job)
            return json_response(
                200,
                {
                    "id": job.batch_id,
                    "object": "batch",
                    "status": "in_progress",
                    "sealed": True,
                    "request_counts": {"total": job.parsed.count, "completed": 0, "failed": 0},
                    "seal": self.seal_object(job),
                },
            )
        return error(404, "unknown_route")


# What the gateway says of a sealed create's pool that it does not take, by the
# ``param`` of its answer.
POOL_REFUSALS = {
    "pool": "a sealed create cannot carry a pool block",
    "pool.finish_within": "a sealed pool batch takes a pool.finish_within of 60 seconds to 3 "
    'days, and not "instant"',
    "pool.on_deadline": 'a sealed pool batch needs pool.on_deadline "cancel": left out it '
    'means "spot", which is not available',
    "pool.min_privacy": 'a sealed pool batch takes only "confidential" as pool.min_privacy',
}


def pool_refused(param: str) -> Answer:
    """The gateway's answer, byte for byte, to a sealed create whose pool it
    does not take: ``param`` says which term, or ``pool`` for any."""
    raw = json.dumps(
        {
            "error": {
                "code": "sealed_pool_unavailable",
                "message": POOL_REFUSALS[param],
                "param": param,
                "source": "router",
                "type": "invalid_request_error",
            }
        },
        separators=(",", ":"),
    ).encode()
    return lambda request: httpx.Response(
        400, content=raw, headers={"content-type": "application/json"}
    )


def unknown_field_seal(request: httpx.Request) -> httpx.Response:
    """Today's answer, byte for byte, to a create that carries a ``seal`` block."""
    return httpx.Response(
        400,
        content=(
            b'{"error":{"code":"bad_request","message":"unknown field \\"seal\\"","param":"seal",'
            b'"source":"router","type":"invalid_request_error"}}'
        ),
        headers={"content-type": "application/json"},
    )
