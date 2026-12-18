"""Whether the X-Wing steps of the sealed batch tests run here.

The X-Wing suite needs ML-KEM-768. Cryptography 47 introduced the Python API.
Backend support varies. Where it is missing, the sealed tests check
each X-Wing step as the SDK's refusal of X-Wing by name, and run every other
step. CI's ``xwing`` job pins cryptography to 50.0.2 (the version the
gateway's CI uses) and sets ``TRUSTEDROUTER_TEST_XWING=required``: there a
missing ML-KEM-768 fails the test instead, so that the X-Wing cases of every
vector file the tests run are checked in CI.
"""

from __future__ import annotations

import os

import pytest

from trustedrouter import _sealed_crypto as crypto

XWING_REQUIRED = os.environ.get("TRUSTEDROUTER_TEST_XWING") == "required"


def xwing_here() -> bool:
    """True where this Python's cryptography has ML-KEM-768. Where it has
    none, False, except under ``TRUSTEDROUTER_TEST_XWING=required``, where
    the test fails."""
    if crypto.xwing_supported():
        return True
    if XWING_REQUIRED:
        import cryptography

        pytest.fail(
            "TRUSTEDROUTER_TEST_XWING=required, and cryptography "
            f"{cryptography.__version__} has no ML-KEM-768 for the X-Wing suite"
        )
    return False
