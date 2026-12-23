"""Step 4 for two same-host list and bundle pairs, and the Sigstore roots it uses.

``fetch_pair`` gets one trust host's pair through the production checker's
own transport (``_sealed_trust.trust_client``); ``OfflineVerifier`` checks
two such pairs without fetching anything. The client must keep one verifier
across calls, use a fresh document, and make the final decision to seal
under the verifier's history lock (``deciding``, ``_sealed_trust.decide``).
Process-local continuity does not survive a restart.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from threading import Lock
from typing import TYPE_CHECKING, Final

from trustedrouter import _sealed_trust as trust
from trustedrouter._sealed_errors import SealingKeyError

if TYPE_CHECKING:
    from importlib.abc import Traversable

    import httpx
    from sigstore.models import TrustedRoot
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


def _sigstore_classes() -> tuple[type[TrustedRoot], type[Verifier]] | None:
    try:
        from sigstore.models import TrustedRoot
        from sigstore.verify import Verifier
    except ImportError:
        return None
    return TrustedRoot, Verifier


def _sigstore() -> tuple[type[TrustedRoot], type[Verifier]]:
    # Each refusal of this module is raised once the handler of what failed
    # has ended, so that it carries no library exception (nor its text).
    classes = _sigstore_classes()
    if classes is None:
        raise trust._refuse(4, "sigstore_missing", "install trustedrouter[sealed]")
    return classes


def require_sigstore() -> None:
    """Refuse check 4 (``sigstore_missing``) where the Sigstore verifier is
    not installed. No network."""
    _sigstore()


def _packaged(name: str) -> Traversable:
    """A file of the Sigstore production instance shipped in the sigstore package."""
    return resources.files("sigstore._store").joinpath(
        "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev"
    ).joinpath(name)


def refreshed() -> Verifier:
    """Sigstore's production root, refreshed by sigstore-python's own TUF
    update, which starts from the TUF root shipped in the sigstore package and
    verifies what it fetches. Never its offline mode (see ``_embedded``).
    Without that packaged TUF root the update would start from its local
    cache instead, so its absence is a failed refresh, before any fetch."""
    _, verifier_class = _sigstore()
    if not _packaged("root.json").is_file():
        raise FileNotFoundError("the packaged TUF root of the Sigstore update is missing")
    return verifier_class.production(offline=False)


def _packaged_verifier(root_class: type[TrustedRoot], verifier_class: type[Verifier]
                       ) -> Verifier | None:
    try:
        root = _packaged("trusted_root.json")
        with resources.as_file(root) as path:
            return verifier_class(trusted_root=root_class.from_file(str(path)))
    except Exception:  # noqa: BLE001 -- No root or parser details cross the SDK boundary.
        return None


def _embedded() -> Verifier:
    # The pinned library's offline TUF mode accepts an unverified local cache.
    # For detached checks use only the root shipped in that distribution.
    verifier = _packaged_verifier(*_sigstore())
    if verifier is None:
        raise trust._refuse(
            4, "sigstore_root_unavailable", "the packaged Sigstore root could not be loaded")
    return verifier


def fetch_pair(client: httpx.Client, host: str, clock: Callable[[], float]) -> Pair | None:
    """One trust host's list and bundle, or no pair when either fetch fails.
    Neither host vouches for a list: each pair is checked on its own."""
    try:
        raw = trust._fetch(client, host + LIST_PATH, limit=trust.MAX_CUSTODY_LIST_BYTES,
                           clock=clock)
        bundle = trust._fetch(client, host + BUNDLE_PATH, limit=trust.MAX_CUSTODY_BUNDLE_BYTES,
                              clock=clock)
    except trust._Unanswered:
        return None
    return Pair(raw, bundle)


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


@dataclass(frozen=True)
class _Root:
    """A Sigstore verifier; whether it holds the root packaged with sigstore;
    its generation (one more at each root put in use); and whether the last
    attempt to update it failed."""

    verifier: Verifier
    packaged: bool
    generation: int = 0
    update_failed: bool = False

    def note(self) -> str:
        """What a refusal adds when a signature did not verify under this root
        and it is a fallback: the packaged root, or a refreshed one kept after
        an update that failed. It names no cause."""
        if self.packaged:
            failed = "The Sigstore root could not be updated: the" if self.update_failed else "The"
            return f". {failed} packaged Sigstore root may be outdated"
        if self.update_failed:
            return ". The Sigstore root could not be updated: the root in use may be outdated"
        return ""


def _verified_bundle(root: _Root, raw: bytes, encoded: bytes) -> bytes | None:
    """The bundle as Sigstore verified it for ``raw``, or None."""
    try:
        from sigstore.models import Bundle
        from sigstore.verify.policy import Identity

        proof = Bundle.from_json(encoded)
        root.verifier.verify_artifact(
            input_=raw, bundle=proof, policy=Identity(identity=SIGNER, issuer=ISSUER)
        )
        # Bind the parser's time to the exact model verified by Sigstore.
        # Its v1 Rekor check verifies the signed time only with an inclusion promise.
        return proof.to_json().encode()
    except Exception:  # noqa: BLE001 -- Refuse every library failure without echoing input.
        return None


def _verify(root: _Root, pair: Pair) -> int:
    if type(pair.raw) is not bytes or not 0 < len(pair.raw) <= trust.MAX_CUSTODY_LIST_BYTES:
        raise trust._refuse(4, "invalid_custody_list", "the list must fit in 16 KiB")
    if type(pair.bundle) is not bytes:
        raise trust._refuse(4, "invalid_custody_bundle", "expected immutable bytes")
    at, encoded = _read_bundle(pair.bundle)
    serialized = _verified_bundle(root, pair.raw, encoded)
    if serialized is None:
        raise trust._refuse(4, "custody_signature_invalid", "the signed list could not be verified")
    verified, _ = _read_bundle(serialized)
    if verified != at:
        raise trust._refuse(4, "invalid_custody_bundle", "inconsistent signed log time")
    return at


def _stands(custody: trust.CustodyList, at: int, document: trust.SealingKeyDocument) -> bool:
    """Whether ``custody``, verified at the log time ``at``, passes check 4's
    rules that no reading of the clock changes."""
    try:
        trust.check_list_standing(custody, integrated_time=at, document=document)
    except SealingKeyError:
        return False
    return True


class OfflineVerifier:
    """Check fresh answers with the Sigstore verifier it is given (by default
    the packaged root) and an in-memory list history."""

    def __init__(self, verifier: Verifier | None = None, *, update_failed: bool = False) -> None:
        root = _embedded() if verifier is None else verifier
        self._root = _Root(root, verifier is None, update_failed=update_failed)
        self._newest: trust.CustodyList | None = None
        self._lock = Lock()

    def use(self, verifier: Verifier) -> None:
        """Verify later lists with ``verifier`` (a refreshed root). The list
        history stays; a key whose list an earlier root verified is no longer
        decided on (``deciding``)."""
        with self._lock:
            self._root = _Root(verifier, False, self._root.generation + 1)

    def update_failed(self) -> None:
        """An update of the root failed: the root in use stays, and a refusal
        for a signature that does not verify under it says so."""
        with self._lock:
            self._root = dataclasses.replace(self._root, update_failed=True)

    def reset_after_fork(self) -> None:
        """A new lock in a forked child. The root and the list history stay."""
        self._lock = Lock()

    @contextlib.contextmanager
    def deciding(
        self, key: trust.CheckedSealingKey,
    ) -> Iterator[Callable[[trust.CustodyList | None], None]]:
        """Hold the list history while the final decision to seal with ``key``
        is made, once the root that verified its list is still the one in use
        and its list is still the newest accepted one (issued_at and SHA-256)."""
        fresh = key.freshness
        if fresh is None:
            raise trust._refuse(4, "no_evidence", "the key was not checked by this verifier")
        with self._lock:
            if fresh.root != self._root.generation:
                raise trust._refuse(4, "sigstore_root_changed",
                                    "the Sigstore root changed while the key was checked")

            def remember(other: trust.CustodyList | None) -> None:
                # Even a superseded check may have fetched a candidate
                # newer than the intervening list. Compare it first, never
                # moving history back. A different root was refused above.
                newest = self._newest
                if (other is not None and newest is not None
                        and other.issued_at == newest.issued_at and other.sha256 != newest.sha256):
                    raise trust._refuse(4, "custody_list_conflict", "the accepted list changed")
                if other is not None and (newest is None or other.issued_at > newest.issued_at):
                    self._newest = other
                    return
                if newest is None or (newest.issued_at, newest.sha256) != (
                        fresh.list_issued_at, fresh.list_sha256):
                    raise trust._refuse(4, "custody_list_superseded",
                                        "a newer custody list was accepted during the check")

            yield remember

    def _select(
        self,
        root: _Root,
        primary: Pair | None,
        mirror: Pair | None,
        document: trust.SealingKeyDocument,
        now: int,
    ) -> tuple[trust.CustodyList, Pair, tuple[trust.CustodyList, ...]]:
        """The newest list that verifies under ``root`` and passes every rule
        of check 4 at ``now``, with its pair; and every list that verifies and
        passes the rules that no reading of the clock changes, whatever its
        times at ``now``, for the final decision to choose among again at its
        own reading of the clock."""
        best: tuple[trust.CustodyList, Pair] | None = None
        standing: list[trust.CustodyList] = []
        failure = trust._refuse(4, "custody_list_unavailable", "neither trust host returned a pair")
        unverified = False
        for pair in (primary, mirror):
            if pair is None:
                continue
            try:
                at = _verify(root, pair)
                candidate = trust.parse_custody_list(pair.raw)
            except SealingKeyError as exc:
                failure = exc
                unverified = unverified or exc.reason == "custody_signature_invalid"
                continue
            if _stands(candidate, at, document):
                standing.append(candidate)
            try:
                trust.check_custody_list(candidate, integrated_time=at, now=now, document=document)
            except SealingKeyError as exc:
                failure = exc
                continue
            if best is None or candidate.issued_at > best[0].issued_at:
                best = candidate, pair
            elif candidate.issued_at == best[0].issued_at and pair.raw != best[1].raw:
                raise trust._refuse(4, "custody_list_conflict", "the mirrors disagree at one time")
        if best is None:
            note = self._note(root) if unverified else ""
            if note:
                raise SealingKeyError(str(failure) + note, reason=failure.reason,
                                      step=failure.step)
            raise failure
        return best[0], best[1], tuple(standing)

    def _note(self, root: _Root) -> str:
        """What a refusal adds about ``root``: from its latest record while it
        is still the root in use, so that an update that failed meanwhile is
        named."""
        with self._lock:
            current = self._root
        return (current if current.generation == root.generation else root).note()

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
        """Check the original bytes again on every call, including any replay.
        Both pairs are verified under one root, the one in use when the call
        began; a list is accepted into the history only while that root is
        still the one in use."""
        trust._safe_int(now, step=4, reason="invalid_clock", what="the client's time")
        parsed, claims, document = trust._authenticated_document(
            envelope, jwks=jwks, now=now, rules=trust.PRODUCTION_TOKEN_RULES
        )
        root = self._root
        chosen, pair, standing = self._select(root, primary, mirror, document, now)
        # A newer verified list supersedes an older one even when the image
        # has been removed or the epoch is no longer usable.
        with self._lock:
            known = self._newest
            if known is not None:
                if chosen.issued_at < known.issued_at:
                    raise trust._refuse(4, "custody_list_rollback", "a newer list was accepted")
                if chosen.issued_at == known.issued_at and chosen.sha256 != known.sha256:
                    raise trust._refuse(4, "custody_list_conflict", "the accepted list changed")
            if root.generation == self._root.generation:
                self._newest = chosen
            return trust._checked_key(
                parsed, claims, document, chosen, pair.raw, pair.bundle, now=now, suites=suites,
                root=root.generation, lists=standing,
            )
