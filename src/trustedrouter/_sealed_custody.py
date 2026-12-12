"""Offline step 4 for two already obtained, same-host list and bundle pairs.

This internal component does no fetching. A transport must independently
retrieve each pair and the attestation issuer's keys. The client must keep
one verifier across calls, use a fresh document and check the clock again
when sealing. Process-local continuity does not survive a restart.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from threading import Lock
from typing import TYPE_CHECKING, Final

from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import SealingKeyError

if TYPE_CHECKING:
    from sigstore.verify import Verifier

SIGNER: Final = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
    "custody-list-gcp.yml@refs/heads/main"
)
ISSUER: Final = "https://token.actions.githubusercontent.com"
HOSTS: Final = ("https://trust.trustedrouter.com", "https://trust.quill.lorehex.co")
LIST_PATH: Final = "/gcp/custody-accepted.json"
BUNDLE_PATH: Final = LIST_PATH + ".bundle"
_MEDIA: Final = "application/vnd.dev.sigstore.bundle.v0.3+json"


@dataclass(frozen=True, repr=False)
class Pair:
    """The exact responses from one trust host. A failed read supplies no pair."""

    raw: bytes
    bundle: bytes


def _embedded() -> Verifier:
    # The pinned library's offline TUF mode accepts an unverified local cache.
    # For detached checks use only the root shipped in that distribution.
    try:
        from sigstore.models import TrustedRoot
        from sigstore.verify import Verifier
    except ImportError:
        raise trust._refuse(4, "sigstore_missing", "install trustedrouter[sealed]") from None
    try:
        store = resources.files("sigstore._store")
        root = store.joinpath("https%3A%2F%2Ftuf-repo-cdn.sigstore.dev").joinpath(
            "trusted_root.json"
        )
        with resources.as_file(root) as path:
            return Verifier(trusted_root=TrustedRoot.from_file(str(path)))
    except Exception:  # noqa: BLE001 -- No root or parser details cross the SDK boundary.
        raise trust._refuse(
            4, "sigstore_root_unavailable", "the packaged Sigstore root could not be loaded"
        ) from None


def _read_bundle(bundle: bytes) -> tuple[int, bytes]:
    """Inspect the one time the signed inclusion promise must authenticate."""
    obj = trust._strict_object(
        bundle,
        limit=trust.MAX_CUSTODY_BUNDLE_BYTES,
        step=4,
        reason="invalid_custody_bundle",
        what="the custody bundle",
    )
    material = obj.get("verificationMaterial")
    if (
        set(obj) != {"mediaType", "verificationMaterial", "messageSignature"}
        or obj["mediaType"] != _MEDIA
        or not isinstance(obj["messageSignature"], dict)
        or not isinstance(material, dict)
        or set(material) - {"certificate", "tlogEntries", "timestampVerificationData"}
        or not isinstance(material.get("certificate"), dict)
    ):
        raise trust._refuse(4, "invalid_custody_bundle", "expected a v0.3 certificate bundle")
    signature = obj["messageSignature"]
    digest = signature.get("messageDigest")
    if set(signature) - {"messageDigest", "signature"} or (
        digest is not None
        and (not isinstance(digest, dict) or digest.get("algorithm") != "SHA2_256")
    ):
        raise trust._refuse(4, "invalid_custody_bundle", "expected a SHA-256 message signature")
    entries = material.get("tlogEntries")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise trust._refuse(4, "invalid_custody_bundle", "expected one log entry")
    entry = entries[0]
    at = entry.get("integratedTime")
    if type(at) is int and 0 < at <= trust.MAX_SAFE_INT:
        # The reference also accepts a JSON integer. Sigstore 4.5.1 requires
        # its decimal string spelling for protobuf uint64. Only the wrapper
        # is re-encoded. All signed bytes and retained evidence stay exact.
        at = str(at)
        entry["integratedTime"] = at
        bundle = json.dumps(obj, separators=(",", ":")).encode()
    if (
        not isinstance(entry.get("inclusionPromise"), dict)
        or not isinstance(at, str)
        or not re.fullmatch(r"[1-9][0-9]{0,15}", at)
        or int(at) > trust.MAX_SAFE_INT
    ):
        raise trust._refuse(4, "invalid_custody_bundle", "missing signed log time")
    return int(at), bundle


def _verify(verifier: Verifier, pair: Pair) -> int:
    if type(pair.raw) is not bytes or not 0 < len(pair.raw) <= trust.MAX_CUSTODY_LIST_BYTES:
        raise trust._refuse(4, "invalid_custody_list", "the list must fit in 16 KiB")
    if type(pair.bundle) is not bytes:
        raise trust._refuse(4, "invalid_custody_bundle", "expected immutable bytes")
    at, encoded = _read_bundle(pair.bundle)
    try:
        from sigstore.models import Bundle
        from sigstore.verify.policy import Identity

        proof = Bundle.from_json(encoded)
        verifier.verify_artifact(
            input_=pair.raw, bundle=proof, policy=Identity(identity=SIGNER, issuer=ISSUER)
        )
        # Bind the parser's time to the exact model verified by Sigstore.
        # Its v1 Rekor check verifies the signed time only with an inclusion promise.
        serialized = proof.to_json().encode()
    except Exception:  # noqa: BLE001 -- Refuse every library failure without echoing input.
        raise trust._refuse(
            4,
            "custody_signature_invalid",
            "the signed list could not be verified. The packaged Sigstore root may be outdated",
        ) from None
    verified, _ = _read_bundle(serialized)
    if verified != at:
        raise trust._refuse(4, "invalid_custody_bundle", "inconsistent signed log time")
    return at


class OfflineVerifier:
    """Check fresh answers using the packaged root and an in-memory list history."""

    def __init__(self) -> None:
        self._verifier = _embedded()
        self._newest: trust.CustodyList | None = None
        self._lock = Lock()

    def _select(
        self,
        primary: Pair | None,
        mirror: Pair | None,
        document: trust.SealingKeyDocument,
        now: int,
    ) -> tuple[trust.CustodyList, Pair]:
        best: tuple[trust.CustodyList, Pair] | None = None
        failure = trust._refuse(4, "custody_list_unavailable", "neither trust host returned a pair")
        for pair in (primary, mirror):
            if pair is None:
                continue
            try:
                at = _verify(self._verifier, pair)
                candidate = trust.parse_custody_list(pair.raw)
                trust.check_custody_list(candidate, integrated_time=at, now=now, document=document)
            except SealingKeyError as exc:
                failure = exc
                continue
            if best is None or candidate.issued_at > best[0].issued_at:
                best = candidate, pair
            elif candidate.issued_at == best[0].issued_at and pair.raw != best[1].raw:
                raise trust._refuse(4, "custody_list_conflict", "the mirrors disagree at one time")
        if best is None:
            raise failure
        return best

    def check(
        self,
        envelope: bytes,
        *,
        jwks: Mapping[str, object],
        now: int,
        suites: Sequence[str],
        primary: Pair | None,
        mirror: Pair | None,
    ) -> trust.CheckedSealingKey:
        """Check the original bytes again on every call, including any replay."""
        trust._safe_int(now, step=4, reason="invalid_clock", what="the client's time")
        parsed, claims, document = trust._authenticated_document(
            envelope, jwks=jwks, now=now, rules=trust.PRODUCTION_TOKEN_RULES
        )
        chosen, pair = self._select(primary, mirror, document, now)
        # A newer verified list supersedes an older one even when the image
        # has been removed or the epoch is no longer usable.
        with self._lock:
            known = self._newest
            if known is not None:
                if chosen.issued_at < known.issued_at:
                    raise trust._refuse(4, "custody_list_rollback", "a newer list was accepted")
                if chosen.issued_at == known.issued_at and chosen.sha256 != known.sha256:
                    raise trust._refuse(4, "custody_list_conflict", "the accepted list changed")
            self._newest = chosen
            return trust._checked_key(
                parsed, claims, document, chosen, pair.raw, pair.bundle, now=now, suites=suites
            )
