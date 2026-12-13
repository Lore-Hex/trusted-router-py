"""Offline CLI handlers for ``trustedrouter batch verify`` and ``inspect``."""

from __future__ import annotations

import errno
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from trustedrouter._sealed_errors import (
        SealedCheckError,
        SealedCryptoUnavailableError,
        SealedFormatError,
        SealedJobFileError,
    )
    from trustedrouter._sealed_jobfile import JobFile

EXIT_SUCCESS: Final = 0
EXIT_FAILURE: Final = 1

_VERIFY_CHECK_MESSAGES: Final[dict[int, str]] = {
    1: "verification failed: check 1 refused the summary",
    2: "verification failed: check 2 refused the answer set",
    3: (
        "verification failed: check 3 refused an answer "
        "(run, encapsulation length, or signature)"
    ),
}

_JOB_ERROR_MESSAGES: Final[dict[str, str]] = {
    "job_file_missing": "job file not found",
    "job_file_version": "unsupported job file version",
    "job_file_seed_mismatch": "job file result key does not match seed",
    "job_file_mismatch": "job file metadata does not match header",
}

_CRYPTO_ERROR_MESSAGES: Final[dict[str, str]] = {
    "cryptography_missing": "required cryptography package is not installed",
    "xwing_unavailable": "required X-Wing cryptographic support is unavailable",
}

_RESPONSE_FORMAT_MESSAGES: Final[dict[str, str]] = {
    "byte_order_mark": "saved response must not start with a byte order mark",
    "not_utf8": "saved response is not valid UTF-8",
    "not_json": "saved response is not valid JSON",
    "not_sealed": "saved response is not a sealed batch read",
}


def _write_compact_ascii_json(payload: dict[str, object]) -> None:
    line = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    sys.stdout.write(line + "\n")


def _write_error(message: str) -> None:
    sys.stderr.write(message + "\n")


def _validated_path(raw_path: str) -> Path | None:
    if not raw_path or "\x00" in raw_path:
        return None
    return Path(raw_path)


def _job_error_detail(exc: SealedJobFileError) -> str:
    return _JOB_ERROR_MESSAGES.get(exc.reason, "invalid or unreadable job file")


def _crypto_error_detail(exc: SealedCryptoUnavailableError) -> str:
    return _CRYPTO_ERROR_MESSAGES.get(
        exc.reason,
        "required cryptographic support is unavailable",
    )


def _response_format_detail(exc: SealedFormatError) -> str:
    return _RESPONSE_FORMAT_MESSAGES.get(
        exc.reason,
        "saved response is not a valid sealed batch read",
    )


def _saved_response_limit(count: int) -> int:
    """Upper bound for a saved finished read: envelope, summary, and ``count`` answers."""
    from trustedrouter._sealed_formats import (
        MAX_CREATE_REPLY_BYTES,
        MAX_RETURNED_ANSWER_BYTES,
        MAX_SUMMARY_BYTES,
    )

    return MAX_CREATE_REPLY_BYTES + MAX_SUMMARY_BYTES + count * MAX_RETURNED_ANSWER_BYTES


def _load_job(job_arg: str) -> JobFile | str:
    from trustedrouter._sealed_errors import (
        SealedCryptoUnavailableError,
        SealedFormatError,
        SealedJobFileError,
    )
    from trustedrouter._sealed_jobfile import read_job_file

    job_path = _validated_path(job_arg)
    if job_path is None:
        return "invalid or unreadable job file"
    try:
        job = read_job_file(job_path)
    except SealedCryptoUnavailableError as exc:
        return _crypto_error_detail(exc)
    except SealedJobFileError as exc:
        return _job_error_detail(exc)
    except SealedFormatError:
        return "invalid or unreadable job file"
    else:
        return job


def _verify_failure(check: int | None, detail: str) -> int:
    _write_compact_ascii_json({"verified": False, "check": check})
    _write_error(detail)
    return EXIT_FAILURE


def _verify_check_failure(exc: SealedCheckError) -> int:
    message = _VERIFY_CHECK_MESSAGES.get(exc.check)
    if message is None:
        return _verify_failure(
            None,
            "verification failed: verification check refused the response",
        )
    return _verify_failure(exc.check, message)


def run_verify(job_arg: str, saved_response_arg: str) -> int:
    """Verify a saved finished batch read response offline using checks 1 to 3."""
    from trustedrouter._sealed_checks import check_answers
    from trustedrouter._sealed_engine import view_of
    from trustedrouter._sealed_errors import (
        SealedCheckError,
        SealedCryptoUnavailableError,
        SealedFormatError,
    )
    from trustedrouter._sealed_formats import read_response_parts
    from trustedrouter._sealed_jobfile import read_regular_file

    loaded = _load_job(job_arg)
    if isinstance(loaded, str):
        return _verify_failure(None, f"verification failed: {loaded}")
    response_path = _validated_path(saved_response_arg)
    if response_path is None:
        return _verify_failure(None, "verification failed: saved response file could not be read")

    try:
        view = view_of(loaded)
    except SealedFormatError:
        return _verify_failure(None, "verification failed: invalid or unreadable job file")

    try:
        raw_response, _ = read_regular_file(
            response_path,
            _saved_response_limit(view.parsed.count),
        )
    except FileNotFoundError:
        return _verify_failure(None, "verification failed: saved response file not found")
    except OSError as exc:
        detail = (
            "saved response file exceeds size limit"
            if exc.errno == errno.EFBIG
            else "saved response file could not be read"
        )
        return _verify_failure(None, f"verification failed: {detail}")

    try:
        parts = read_response_parts(raw_response)
        checked_summary, _ = check_answers(parts.summary, parts.answers, view)
    except SealedCheckError as exc:
        return _verify_check_failure(exc)
    except SealedCryptoUnavailableError as exc:
        return _verify_failure(None, f"verification failed: {_crypto_error_detail(exc)}")
    except SealedFormatError as exc:
        return _verify_failure(None, f"verification failed: {_response_format_detail(exc)}")
    else:
        _write_compact_ascii_json(
            {
                "verified": True,
                "batch_id": view.batch_id,
                "status": checked_summary.status,
                "count": checked_summary.count,
            }
        )
        return EXIT_SUCCESS


def run_inspect(job_arg: str) -> int:
    """Inspect validated public metadata of a sealed job file without secrets."""
    from trustedrouter._sealed_engine import suites_of
    from trustedrouter._sealed_errors import SealedFormatError

    loaded = _load_job(job_arg)
    if isinstance(loaded, str):
        _write_error(f"error: {loaded}")
        return EXIT_FAILURE

    try:
        suite, result_suite = suites_of(loaded)
    except SealedFormatError:
        _write_error("error: invalid or unreadable job file")
        return EXIT_FAILURE
    else:
        _write_compact_ascii_json(
            {
                "batch_id": loaded.batch_id,
                "state": loaded.state,
                "count": loaded.count,
                "suite": suite,
                "result_suite": result_suite,
            }
        )
        return EXIT_SUCCESS
