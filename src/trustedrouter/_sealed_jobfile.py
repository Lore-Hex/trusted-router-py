"""The sealed job file (sealed batches, step 4, "The sealed job file").

One JSON file, readable by its owner only, that holds everything needed to
fetch, verify and open a sealed batch's answers: the header, ``enc``, the
result key, the epoch's id and result-signing key, and what the client
verified before it sealed. Nothing on the gateway's side can replace it.

The result key's private half is ``private_seed``: 32 bytes for the suite's
``DeriveKeyPair``, in the clear. It is as secret as the answers. It is never
printed, logged or put into an error; ``repr`` leaves it out. A reader
derives the key pair from the seed and refuses the file when the public key
it gets is not the one the file holds. A result key kept elsewhere is named
by ``external`` instead; a file holds exactly one of the two.

The body file beside it holds the exact bytes of the create's body, so a
create whose outcome is not known can be sent again byte for byte.

Both files are created with mode 0600, readable and writable by their owner
only, where the operating system keeps POSIX modes (Linux, macOS). Windows
does not: there Python can set only the read-only flag, and a file takes the
access rules of the folder it is created in. On Windows, keep job files in a
folder that only you can read, such as one in your user profile.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import secrets
import stat
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import BinaryIO, Final

from trustedrouter import _sealed_checks as checks
from trustedrouter import _sealed_crypto as crypto
from trustedrouter._sealed_errors import (
    SealedFormatError,
    SealedJobFileError,
    SealingKeyError,
)
from trustedrouter._sealed_formats import (
    SIGNED_REFUSAL,
    Header,
    b64decode,
    b64encode,
    check_batch_id,
    check_hex,
    compute_batch_id,
    key_id,
    parse_header,
    read_one_spelling,
    suite_info,
)
from trustedrouter._sealed_trust import KeyEvidence, parse_sealing_key_document

JOB_FILE_VERSION: Final = 1
STATES: Final = ("sealed", "accepted", "refused")
MAX_JOB_FILE_BYTES: Final = 64 * 1024 * 1024
_FILE_MODE: Final = 0o600
# What the parser gives back for a job file it could not read: the refusal is
# raised once the parser's handler has ended, so that it carries neither the
# parser's exception nor the file's text (the private seed among it).
_UNREADABLE: Final = object()


@dataclass(frozen=True)
class ResultKeyRecord:
    suite: str
    public_key: bytes = field(repr=False)
    private_seed: bytes | None = field(default=None, repr=False)
    external: str | None = None


@dataclass(frozen=True)
class EpochRef:
    id: str
    result_signing_key: bytes = field(repr=False)
    seal_not_after: int = 0
    open_not_after: int = 0


@dataclass(frozen=True)
class Replaces:
    """What a job made by sealing the requests of another job again keeps of
    that job: what a read of it and the check of the read's answer need, and
    the name of its file. Nothing of its result key."""

    batch_id: str
    header: bytes = field(repr=False)
    enc: bytes = field(repr=False)
    epoch_id: str = ""
    result_signing_key: bytes = field(default=b"", repr=False)
    job_file: str = ""


@dataclass(frozen=True)
class JobFile:
    batch_id: str
    endpoint: str
    model: str
    count: int
    header: bytes = field(repr=False)
    enc: bytes = field(repr=False)
    result_key: ResultKeyRecord = field(repr=False)
    epoch: EpochRef = field(repr=False)
    key_evidence: KeyEvidence = field(repr=False)
    state: str = "sealed"
    body: str | None = None
    receipt: bytes | None = field(default=None, repr=False)
    refusal: bytes | None = field(default=None, repr=False)
    replaces: Replaces | None = None
    custom_ids: tuple[str, ...] | None = field(default=None, repr=False)

    def accepted(self, receipt: bytes | None) -> JobFile:
        """The job once something the epoch signed for it has verified; the
        body file and any prior refusal are no longer kept."""
        return replace(self, state="accepted", body=None,
                       receipt=receipt if receipt is not None else self.receipt,
                       refusal=None)

    def refused(self, refusal: bytes) -> JobFile:
        return replace(self, state="refused", refusal=refusal)


def body_file_name(job_file: Path) -> str:
    """The body file's name beside the job file: ``x.sealed.json`` gives
    ``x.sealed.body``."""
    name = job_file.name
    return (name[:-5] if name.endswith(".json") else name) + ".body"


def _bare_name(value: object, what: str) -> str:
    if (not isinstance(value, str) or not value or value in (".", "..")
            or "/" in value or "\\" in value or os.sep in value or "\x00" in value):
        raise SealedJobFileError(f"{what} must be a bare file name beside the job file",
                                 reason="job_file_invalid")
    return value


# --- writing -----------------------------------------------------------------------


def encode_job_file(job: JobFile) -> bytes:
    result: dict[str, object] = {"suite": job.result_key.suite,
                                 "public_key": b64encode(job.result_key.public_key)}
    if job.result_key.private_seed is not None:
        result["private_seed"] = b64encode(job.result_key.private_seed)
    if job.result_key.external is not None:
        result["external"] = job.result_key.external
    document: dict[str, object] = {
        "v": JOB_FILE_VERSION,
        "batch_id": job.batch_id, "endpoint": job.endpoint, "model": job.model,
        "count": job.count, "header": b64encode(job.header), "enc": b64encode(job.enc),
        "result_key": result,
        "epoch": {"id": job.epoch.id,
                  "result_signing_key": b64encode(job.epoch.result_signing_key),
                  "seal_not_after": job.epoch.seal_not_after,
                  "open_not_after": job.epoch.open_not_after},
        "key_evidence": {"document": b64encode(job.key_evidence.document),
                         "att": job.key_evidence.att,
                         "custody_list": b64encode(job.key_evidence.custody_list),
                         "custody_bundle": b64encode(job.key_evidence.custody_bundle)},
        "state": job.state,
    }
    if job.body is not None:
        document["body"] = job.body
    if job.receipt is not None:
        document["receipt"] = b64encode(job.receipt)
    if job.refusal is not None:
        document["refusal"] = b64encode(job.refusal)
    if job.replaces is not None:
        r = job.replaces
        document["replaces"] = {
            "batch_id": r.batch_id, "header": b64encode(r.header), "enc": b64encode(r.enc),
            "epoch": {"id": r.epoch_id, "result_signing_key": b64encode(r.result_signing_key)},
            "job_file": r.job_file,
        }
    if job.custom_ids is not None:
        document["custom_ids"] = list(job.custom_ids)
    return json.dumps(document, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def job_file_bytes(job: JobFile) -> bytes:
    """The job file's bytes, read back before they are written: a job that
    would not reopen as itself (a result key kept elsewhere under an empty
    name, say) is refused here, before anything is written or sent."""
    raw = encode_job_file(job)
    try:
        reopened = decode_job_file(raw)
    except SealedJobFileError as exc:
        raise SealedJobFileError(f"the job file would not reopen ({exc}); it is not written",
                                 reason=exc.reason) from None
    if reopened != job:
        raise SealedJobFileError("the job file would not reopen as it was written; it is not "
                                 "written", reason="job_file_invalid")
    return raw


def _temporary_name(path: Path) -> Path:
    return path.parent / f".{path.name}.{secrets.randbits(64):016x}.tmp"


def _write_temporary(directory: Path, name: str, data: bytes) -> Path:
    temporary = _temporary_name(directory / name)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    return temporary


def _sync_directory(directory: Path) -> None:
    with contextlib.suppress(OSError, AttributeError):
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _exists_already(path: Path) -> SealedJobFileError:
    return SealedJobFileError(f"{path.name} exists already; it is not replaced",
                              reason="job_file_exists", path=path)


def _give_name(temporary: Path, path: Path) -> None:
    """Gives the written file its name, which fails if anything is there: a
    hard link, or where the file system has none, the name taken first with
    O_EXCL and the written file then put in its place. Either way a file
    that is there, or appears meanwhile, is never replaced."""
    try:
        os.link(temporary, path)
    except FileExistsError:
        raise _exists_already(path) from None
    except OSError:
        try:
            placeholder = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
        except FileExistsError:
            raise _exists_already(path) from None
        os.close(placeholder)
        try:
            os.replace(temporary, path)
        except BaseException:
            with contextlib.suppress(OSError):
                path.unlink()
            raise


@contextlib.contextmanager
def new_file(path: Path) -> Iterator[BinaryIO]:
    """A file that must not exist yet, written through the handle this
    yields: under a temporary name, synced, then given its name, which fails
    if anything is there. If the block raises, nothing is left at either
    name."""
    temporary = _temporary_name(path)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        _give_name(temporary, path)
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink()
    _sync_directory(path.parent)


def write_new_file(path: Path, data: bytes) -> None:
    """Write a file that must not exist yet (see ``new_file``)."""
    with new_file(path) as handle:
        handle.write(data)


def write_replacing_file(path: Path, data: bytes, *, expected_id: str | None = None) -> None:
    temporary = _write_temporary(path.parent, path.name, data)
    try:
        if expected_id is not None:
            read_job_file(path, expected_id=expected_id)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    _sync_directory(path.parent)


def remove_file(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    _sync_directory(path.parent)


def _same_file(first: os.stat_result, second: os.stat_result) -> bool:
    return (os.path.samestat(first, second) and first.st_size == second.st_size
            and first.st_mtime_ns == second.st_mtime_ns)


def read_regular_file(path: Path, limit: int) -> tuple[bytes, os.stat_result]:
    """Read a bounded regular file. Check both the name and the handle so a
    change between looking it up and opening it cannot select another file."""
    named = path.lstat()
    if not stat.S_ISREG(named.st_mode):
        raise OSError("expected a regular file")
    if named.st_size > limit:
        raise OSError(errno.EFBIG, "the file is too large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not _same_file(named, opened):
            raise OSError("the file changed before it was opened")
        data = handle.read(opened.st_size + 1)
        if len(data) != opened.st_size or not _same_file(opened, path.lstat()):
            raise OSError("the file changed while it was read")
    return data, opened


def remove_checked_file(path: Path, checked: os.stat_result) -> None:
    """Move the checked file to a private name and verify which file moved.
    A new arrival at the original name must survive cleanup. This assumes
    other writers leave private temporary files alone."""
    if not _same_file(checked, path.lstat()):
        return
    temporary = _write_temporary(path.parent, path.name, b"")
    try:
        os.replace(path, temporary)
    except OSError:
        remove_file(temporary)
        raise
    if not _same_file(checked, temporary.lstat()):
        # Restore the entry itself, even if it is a link. Where a hard
        # link is unavailable or a later arrival owns the name, retain
        # the moved entry at its private name and tell the caller.
        try:
            os.link(temporary, path, follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            raise SealedJobFileError(
                f"the stored body changed during cleanup. The moved file is {temporary.name}",
                reason="body_changed", path=temporary) from exc
    remove_file(temporary)


# --- reading -----------------------------------------------------------------------


def _refused(message: str, reason: str = "job_file_invalid") -> SealedJobFileError:
    return SealedJobFileError(message, reason=reason)


def _refuse_constant(value: str) -> object:
    raise _refused(f"the job file holds the constant {value}")


def _object(value: object, what: str, required: Sequence[str], optional: Sequence[str] = ()
            ) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _refused(f"{what} must be an object")
    missing = [name for name in required if name not in value]
    unknown = [name for name in value if name not in required and name not in optional]
    if missing or unknown:
        raise _refused(f"{what} must hold {', '.join(required)}"
                       + (f" and may hold {', '.join(optional)}" if optional else ""))
    return value


def _string(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise _refused(f"{what} must be a non-empty string")
    return value


def _integer(value: object, what: str) -> int:
    if type(value) is not int or value < 0:
        raise _refused(f"{what} must be a whole number")
    return value


def _bytes(value: object, what: str, size: int | None = None) -> bytes:
    try:
        decoded = b64decode(value, what)
    except SealedFormatError:
        raise _refused(f"{what} must be standard base64") from None
    if size is not None and len(decoded) != size:
        raise _refused(f"{what} must be {size} bytes")
    return decoded


def _hex32(value: object, what: str) -> str:
    try:
        return check_hex(value, what, 32)
    except SealedFormatError:
        raise _refused(f"{what} must be 32 lowercase hex digits") from None


def _job_file_json(raw: bytes) -> object:
    try:
        document: object = json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant)
    except SealedJobFileError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        return _UNREADABLE
    return document


def decode_job_file(raw: bytes) -> JobFile:
    """A job file, checked to hold together: the id is the hash of the header
    and ``enc``, the endpoint, model, count and result key are the header's,
    the seed gives the public key, the epoch and header sealing key agree with
    ``key_evidence.document``, the state agrees with ``body``, ``receipt`` and
    ``refusal`` (which verifies), and ``replaces`` names another valid batch."""
    if len(raw) > MAX_JOB_FILE_BYTES:
        raise _refused("the job file is too large")
    document = _job_file_json(raw)
    if document is _UNREADABLE:
        raise _refused("the job file is not JSON")
    if not isinstance(document, dict):
        raise _refused("the job file must be an object")
    if "v" in document:
        version = document["v"]
        if type(version) is not int or version != JOB_FILE_VERSION:
            if type(version) is int and version > JOB_FILE_VERSION:
                raise _refused(
                    f"this job file is version {version}, newer than this SDK's version "
                    f"{JOB_FILE_VERSION}",
                    "job_file_version",
                )
            raise _refused(
                f"this SDK reads job files of version {JOB_FILE_VERSION}",
                "job_file_version",
            )
    top = _object(document, "the job file",
                  ("v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key",
                   "epoch", "key_evidence", "state"),
                  ("body", "receipt", "refusal", "replaces", "custom_ids"))
    header = _bytes(top["header"], "header")
    enc = _bytes(top["enc"], "enc")
    try:
        parsed = parse_header(header)
        batch_id = compute_batch_id(header, enc)
    except SealedFormatError as exc:
        raise _refused(f"the header or enc is not a sealed batch's: {exc.reason}") from None
    if not isinstance(top["batch_id"], str):
        raise _refused("batch_id must be a string")
    if top["batch_id"] != batch_id:
        raise _refused("batch_id is not the hash of the header and enc", "job_file_mismatch")
    if (not isinstance(top["endpoint"], str) or not isinstance(top["model"], str)
            or type(top["count"]) is not int):
        raise _refused("endpoint, model and count must be strings and a whole number")
    if (top["endpoint"], top["model"], top["count"]) != (parsed.endpoint, parsed.model,
                                                         parsed.count):
        raise _refused("the endpoint, model or count is not the header's", "job_file_mismatch")
    result_key = _result_key(top["result_key"])
    if (result_key.suite, result_key.public_key) != (parsed.result_suite, parsed.result_public_key):
        raise _refused("the result key is not the header's", "job_file_mismatch")
    epoch_obj = _object(top["epoch"], "epoch",
                        ("id", "result_signing_key", "seal_not_after", "open_not_after"))
    epoch = EpochRef(_hex32(epoch_obj["id"], "epoch.id"),
                     _bytes(epoch_obj["result_signing_key"], "epoch.result_signing_key", 32),
                     _integer(epoch_obj["seal_not_after"], "epoch.seal_not_after"),
                     _integer(epoch_obj["open_not_after"], "epoch.open_not_after"))
    evidence_obj = _object(top["key_evidence"], "key_evidence",
                           ("document", "att", "custody_list", "custody_bundle"))
    evidence = KeyEvidence(_bytes(evidence_obj["document"], "key_evidence.document"),
                           _string(evidence_obj["att"], "key_evidence.att"),
                           _bytes(evidence_obj["custody_list"], "key_evidence.custody_list"),
                           _bytes(evidence_obj["custody_bundle"], "key_evidence.custody_bundle"))
    _check_epoch_evidence(epoch, parsed, evidence)
    state = top["state"]
    if not isinstance(state, str) or state not in STATES:
        raise _refused("state must be sealed, accepted or refused")
    body = _bare_name(top["body"], "body") if "body" in top else None
    receipt = _bytes(top["receipt"], "receipt", 64) if "receipt" in top else None
    refusal = _bytes(top["refusal"], "refusal") if "refusal" in top else None
    _check_state_and_proofs(state, body=body, receipt=receipt, refusal=refusal,
                            header=header, enc=enc, epoch=epoch)
    custom_ids = None
    if "custom_ids" in top:
        ids = top["custom_ids"]
        if not isinstance(ids, list) or len(ids) != parsed.count \
                or not all(isinstance(i, str) for i in ids):
            raise _refused("custom_ids must be one string for each request")
        custom_ids = tuple(i for i in ids if isinstance(i, str))
    replaces = _replaces(top["replaces"], batch_id) if "replaces" in top else None
    return JobFile(batch_id, parsed.endpoint, parsed.model, parsed.count, header, enc, result_key,
                   epoch, evidence, state, body, receipt, refusal, replaces, custom_ids)


def _check_epoch_evidence(epoch: EpochRef, parsed: Header, evidence: KeyEvidence) -> None:
    try:
        document = parse_sealing_key_document(evidence.document)
    except SealingKeyError:
        raise _refused("key_evidence.document is not a sealing-key document") from None
    doc_epoch = next((item for item in document.epochs if item.epoch_id == epoch.id), None)
    if doc_epoch is None:
        raise _refused("epoch is not named in key_evidence.document", "job_file_mismatch")
    if doc_epoch.result_signing_key != epoch.result_signing_key:
        raise _refused("epoch.result_signing_key is not key_evidence.document's",
                       "job_file_mismatch")
    if (doc_epoch.seal_not_after, doc_epoch.open_not_after) != (
        epoch.seal_not_after, epoch.open_not_after
    ):
        raise _refused("epoch times are not key_evidence.document's", "job_file_mismatch")
    matching_keys = [
        k for k in doc_epoch.keys if k.suite == parsed.suite and k.key_id == parsed.key_id
    ]
    if not matching_keys:
        raise _refused("the header's sealing key is not in the epoch", "job_file_mismatch")
    for key in matching_keys:
        if (len(key.public_key) != suite_info(parsed.suite).public_bytes
                or key_id(parsed.suite, key.public_key) != key.key_id):
            raise _refused("the epoch's sealing key does not match its key_id",
                           "job_file_mismatch")


def _check_state_and_proofs(
    state: str,
    *,
    body: str | None,
    receipt: bytes | None,
    refusal: bytes | None,
    header: bytes,
    enc: bytes,
    epoch: EpochRef,
) -> None:
    if state == "sealed":
        if body is None or receipt is not None or refusal is not None:
            raise _refused("a sealed job file must hold body and neither receipt nor refusal")
        return
    if state == "accepted":
        if body is not None or refusal is not None:
            raise _refused("an accepted job file must not hold body or refusal")
        if receipt is None:
            return
        view = checks.batch_view(header=header, enc=enc, epoch=epoch.id,
                                 signing_key=epoch.result_signing_key)
        try:
            checks.check_receipt(receipt, view)
        except SealedFormatError:
            raise _refused("receipt does not verify") from None
        return
    if body is None or refusal is None or receipt is not None:
        raise _refused("a refused job file must hold body and refusal, and no receipt")
    view = checks.batch_view(header=header, enc=enc, epoch=epoch.id,
                             signing_key=epoch.result_signing_key)
    try:
        refusal_obj = read_one_spelling(refusal, SIGNED_REFUSAL)
    except SealedFormatError:
        raise _refused("refusal is not a signed refusal in its one spelling") from None
    if refusal_obj["epoch"] != epoch.id:
        raise _refused("refusal names another epoch", "job_file_mismatch")
    try:
        checks.check_refusal(refusal, view)
    except SealedFormatError:
        raise _refused("refusal is not a valid signed refusal for this batch") from None


def _result_key(value: object) -> ResultKeyRecord:
    obj = _object(value, "result_key", ("suite", "public_key"), ("private_seed", "external"))
    try:
        suite = suite_info(obj["suite"]).name
    except SealedFormatError:
        raise _refused("result_key.suite is not a suite of sealed batches") from None
    public = _bytes(obj["public_key"], "result_key.public_key", suite_info(suite).public_bytes)
    if ("private_seed" in obj) == ("external" in obj):
        raise _refused("result_key holds exactly one of private_seed and external")
    if "external" in obj:
        return ResultKeyRecord(suite, public, None, _string(obj["external"], "result_key.external"))
    seed = _bytes(obj["private_seed"], "result_key.private_seed", 32)
    _, derived = crypto.derive_key_pair(suite, seed)
    if derived != public:
        raise SealedJobFileError(
            "the job file's private_seed does not give its public_key; the file is refused",
            reason="job_file_seed_mismatch")
    return ResultKeyRecord(suite, public, seed, None)


def _replaces(value: object, current_batch_id: str) -> Replaces:
    obj = _object(value, "replaces", ("batch_id", "header", "enc", "epoch", "job_file"))
    header = _bytes(obj["header"], "replaces.header")
    enc = _bytes(obj["enc"], "replaces.enc")
    try:
        batch_id = compute_batch_id(header, enc)
        check_batch_id(obj["batch_id"])
    except SealedFormatError:
        raise _refused("replaces does not hold a sealed batch's header and enc") from None
    if obj["batch_id"] != batch_id:
        raise _refused("replaces.batch_id is not the hash of its header and enc",
                       "job_file_mismatch")
    if batch_id == current_batch_id:
        raise _refused("replaces must not name this batch itself", "job_file_mismatch")
    epoch = _object(obj["epoch"], "replaces.epoch", ("id", "result_signing_key"))
    return Replaces(batch_id, header, enc, _hex32(epoch["id"], "replaces.epoch.id"),
                    _bytes(epoch["result_signing_key"], "replaces.epoch.result_signing_key", 32),
                    _string(obj["job_file"], "replaces.job_file"))


def check_job_id(path: Path, actual: str, expected: str) -> None:
    if actual != expected:
        raise SealedJobFileError(f"{path.name} now holds another batch",
                                 reason="job_file_changed", path=path)


def read_job_file(path: Path, *, expected_id: str | None = None) -> JobFile:
    try:
        raw, _ = read_regular_file(path, MAX_JOB_FILE_BYTES)
    except FileNotFoundError:
        raise SealedJobFileError(f"no job file at {path.name}", reason="job_file_missing",
                                 path=path) from None
    except OSError as exc:
        reason = ("the job file is too large" if exc.errno == errno.EFBIG else
                  "the job file must be a readable regular file that stays in place")
        raise SealedJobFileError(reason, reason="job_file_invalid", path=path) from None
    try:
        job = decode_job_file(raw)
        if expected_id is not None:
            check_job_id(path, job.batch_id, expected_id)
        if job.body is not None and job.body != body_file_name(path):
            raise _refused("the stored body must have this job file's companion name")
    except SealedJobFileError as exc:
        exc.path = path
        raise
    return job
