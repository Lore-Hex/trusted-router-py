"""A local certificate issuer, CT log and one-leaf Rekor for the SDK tests."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

IDENTITY = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
    "custody-list-gcp.yml@refs/heads/main"
)
ISSUER = "https://token.actions.githubusercontent.com"
MEDIA = "application/vnd.dev.sigstore.bundle.v0.3+json"
NOW = 1_801_100_000
Private = ec.EllipticCurvePrivateKey


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def wire(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def spki(signer: Private) -> bytes:
    return signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def sign(signer: Private, data: bytes) -> bytes:
    return signer.sign(data, ec.ECDSA(hashes.SHA256()))


def prefix(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(True, False, False, False, False, ca, ca, False, False)


def log(signer: Private) -> dict[str, object]:
    return {
        "baseUrl": "https://test.invalid",
        "hashAlgorithm": "SHA2_256",
        "logId": {"keyId": b64(sha(spki(signer)))},
        "publicKey": {"rawBytes": b64(spki(signer)), "keyDetails": "PKIX_ECDSA_P256_SHA_256"},
    }


class Authority:
    def __init__(self) -> None:
        self.ca = ec.generate_private_key(ec.SECP256R1())
        self.ct = ec.generate_private_key(ec.SECP256R1())
        self.rekor = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Unit test")])
        self.root = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.ca.public_key())
            .serial_number(1)
            .not_valid_before(datetime(2000, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2099, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(True, None), critical=True)
            .add_extension(usage(True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca.public_key()), False)
            .sign(self.ca, hashes.SHA256())
        )

    def trust(self) -> bytes:
        ca = {
            "subject": {"organization": "Unit", "commonName": "Unit test"},
            "certChain": {
                "certificates": [{"rawBytes": b64(self.root.public_bytes(Encoding.DER))}]
            },
            "validFor": {"start": "2000-01-01T00:00:00Z"},
        }
        return wire(
            {
                "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "certificateAuthorities": [ca],
                "tlogs": [log(self.rekor)],
                "ctlogs": [log(self.ct)],
            }
        )

    def certificate(
        self, signer: Private, at: int, identity: str, issuer: str, broken_sct: bool
    ) -> x509.Certificate:
        when = datetime.fromtimestamp(at, timezone.utc)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(self.root.subject)
            .public_key(signer.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(when - timedelta(minutes=1))
            .not_valid_after(when + timedelta(minutes=1))
            .add_extension(x509.BasicConstraints(False, None), True)
            .add_extension(usage(False), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca.public_key()), False
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identity)]), True
            )
            .add_extension(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1"), issuer.encode()
                ),
                False,
            )
        )
        # The CT log signs the certificate before the SCT list extension is added.
        tbs = leaf.sign(self.ca, hashes.SHA256()).tbs_certificate_bytes
        timestamp = (at * 1000).to_bytes(8, "big")
        to_sign = (
            b"\x00\x00"
            + timestamp
            + b"\x00\x01"
            + sha(spki(self.ca))
            + len(tbs).to_bytes(3, "big")
            + tbs
            + b"\x00\x00"
        )
        signature = sign(self.ct, to_sign + (b"x" if broken_sct else b""))
        item = b"\x00" + sha(spki(self.ct)) + timestamp + b"\x00\x00\x04\x03" + prefix(signature)
        data = prefix(prefix(item))
        assert len(data) < 128
        sct = x509.UnrecognizedExtension(
            ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS, bytes((4, len(data))) + data
        )
        return leaf.add_extension(sct, False).sign(self.ca, hashes.SHA256())

    def bundle(
        self,
        raw: bytes,
        *,
        at: int = NOW,
        identity: str = IDENTITY,
        issuer: str = ISSUER,
        broken_sct: bool = False,
        broken_signature: bool = False,
        signed_at: int | None = None,
    ) -> dict[str, Any]:
        signer = ec.generate_private_key(ec.SECP256R1())
        cert = self.certificate(
            signer, at if signed_at is None else signed_at, identity, issuer, broken_sct
        )
        message = b64(sign(signer, raw + (b"x" if broken_signature else b"")))
        body = wire(
            {
                "kind": "hashedrekord",
                "apiVersion": "0.0.1",
                "spec": {
                    "signature": {
                        "content": message,
                        "publicKey": {"content": b64(cert.public_bytes(Encoding.PEM))},
                    },
                    "data": {"hash": {"algorithm": "sha256", "value": sha(raw).hex()}},
                },
            }
        )
        log_id = sha(spki(self.rekor))
        root = b64(sha(b"\x00" + body))
        note = f"test.invalid\n1\n{root}\n"
        checkpoint = (
            note + "\n— test.invalid " + b64(log_id[:4] + sign(self.rekor, note.encode())) + "\n"
        )
        record = wire(
            {"body": b64(body), "integratedTime": at, "logID": log_id.hex(), "logIndex": 0}
        )
        entry = {
            "logIndex": "0",
            "logId": {"keyId": b64(log_id)},
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
            "integratedTime": str(at),
            "inclusionPromise": {"signedEntryTimestamp": b64(sign(self.rekor, record))},
            "inclusionProof": {
                "logIndex": "0",
                "rootHash": root,
                "treeSize": "1",
                "hashes": [],
                "checkpoint": {"envelope": checkpoint},
            },
            "canonicalizedBody": b64(body),
        }
        return {
            "mediaType": MEDIA,
            "verificationMaterial": {
                "certificate": {"rawBytes": b64(cert.public_bytes(Encoding.DER))},
                "tlogEntries": [entry],
            },
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": b64(sha(raw))},
                "signature": message,
            },
        }
