"""Cryptographic primitives for FIRMA: SHA3-512 hashing, crypto suites,
Ed25519 and ML-DSA-65 (FIPS 204) signatures.

Spec 2.1 (FIRMA-RFC-001) adds a crypto suite per record:

    firma-classic-v1   SHA3-512, Ed25519               (no crypto_suite field = this one)
    firma-hybrid-v1    SHA3-512, Ed25519 AND ML-DSA-65
    firma-pq-v1        reserved, not for use yet       (ML-DSA-65 only)

FIRMA signs records. It does not encrypt data.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from nacl.encoding import Base64Encoder
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


def _pq_available() -> bool:
    """ML-DSA comes from pyca/cryptography >= 48 (OpenSSL's FIPS 204 implementation)."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    except ImportError:
        return False
    try:
        MLDSA65PrivateKey.generate()  # 47.x ships the module without backend support
    except UnsupportedAlgorithm:
        return False
    return True


# Without ML-DSA, classic records still work and hybrid ones fail loudly.
PQ_AVAILABLE = _pq_available()
if PQ_AVAILABLE:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )

SUITE_CLASSIC = "firma-classic-v1"
SUITE_HYBRID = "firma-hybrid-v1"
SUITE_PQ_RESERVED = "firma-pq-v1"

ALG_ED25519 = "Ed25519"
ALG_MLDSA65 = "ML-DSA-65"

# FIPS 204 context string: a FIRMA ML-DSA signature cannot be replayed in another protocol.
PQ_CONTEXT = b"FIRMA-v2.1"
# Domain tag of the length-prefixed hash input (spec 2.1, hash-chain.md).
HASH_DOMAIN = b"FIRMA-RECORD-HASH-v2.1"

ED25519_PUBLIC_KEY_BYTES = 32
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309

ENC_CONCAT = "concat-v2.0"
ENC_LENGTH_PREFIXED = "lp-v1"


@dataclass(frozen=True)
class Suite:
    suite_id: str
    algorithms: tuple[str, ...]  # every one must verify (AND rule)
    strength: int  # a chain never goes down in strength (ratchet)
    encoding: str  # how the hash input is built
    usable: bool = True


SUITES: dict[str, Suite] = {
    SUITE_CLASSIC: Suite(SUITE_CLASSIC, (ALG_ED25519,), 1, ENC_CONCAT),
    SUITE_HYBRID: Suite(SUITE_HYBRID, (ALG_ED25519, ALG_MLDSA65), 2, ENC_LENGTH_PREFIXED),
    SUITE_PQ_RESERVED: Suite(SUITE_PQ_RESERVED, (ALG_MLDSA65,), 2, ENC_LENGTH_PREFIXED, usable=False),
}


class CryptoSuiteError(ValueError):
    """Unknown, reserved or unavailable crypto suite. Never fall back to another one."""


def get_suite(suite_id: str | None) -> Suite:
    """Suite of a record; None means firma-classic-v1. Fails closed."""
    sid = SUITE_CLASSIC if suite_id is None else suite_id
    suite = SUITES.get(sid)
    if suite is None:
        raise CryptoSuiteError(f"unknown crypto suite {sid!r}")
    if not suite.usable:
        raise CryptoSuiteError(f"crypto suite {sid!r} is reserved and not in use yet")
    if ALG_MLDSA65 in suite.algorithms and not PQ_AVAILABLE:
        raise CryptoSuiteError(f"crypto suite {sid!r} needs ML-DSA: pip install 'cryptography>=48'")
    return suite


def canonical_json(obj: Any) -> str:
    """Canonical JSON of spec §4.1: sorted keys, no whitespace, UTF-8, no NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha3_512_hex(data: str) -> str:
    """Compute SHA3-512 and return the lowercase hex digest (128 chars)."""
    return hashlib.sha3_512(data.encode("utf-8")).hexdigest()


def compute_record_hash(
    firma_id: str,
    record_type: str,
    version: str,
    actor_id: str,
    content: dict,
    timestamp_utc: str,
    predecessor_hash: str | None,
    crypto_suite: str | None = None,
) -> str:
    """Compute the FIRMA record hash (spec §4).

    firma-classic-v1 (no crypto_suite): the v2.0 concatenation, unchanged:

        SHA3-512(firma_id || record_type || version || actor_id ||
                 JSON_canonical(content) || timestamp_utc || predecessor_hash)

    Every other suite (lp-v1): domain tag, then each field as
    uint32_be(byte length) || UTF-8 bytes, suite first:

        SHA3-512("FIRMA-RECORD-HASH-v2.1" || LP(crypto_suite) || LP(firma_id) ||
                 LP(record_type) || LP(version) || LP(actor_id) ||
                 LP(JSON_canonical(content)) || LP(timestamp_utc) || LP(predecessor_hash or ""))
    """
    predecessor = predecessor_hash if predecessor_hash is not None else ""
    content_json = canonical_json(content)
    if crypto_suite is None or crypto_suite == SUITE_CLASSIC:
        return sha3_512_hex(
            firma_id + record_type + version + actor_id + content_json + timestamp_utc + predecessor
        )
    suite = SUITES.get(crypto_suite)
    if suite is None or suite.encoding != ENC_LENGTH_PREFIXED:
        raise CryptoSuiteError(f"unknown crypto suite {crypto_suite!r}")
    h = hashlib.sha3_512(HASH_DOMAIN)
    for field in (crypto_suite, firma_id, record_type, version, actor_id,
                  content_json, timestamp_utc, predecessor):
        data = field.encode("utf-8")
        h.update(len(data).to_bytes(4, "big"))
        h.update(data)
    return h.hexdigest()


def record_version(crypto_suite: str | None) -> str:
    """Spec version to write in a new record of this suite."""
    return "2.0.0" if crypto_suite in (None, SUITE_CLASSIC) else "2.1.0"


def version_tuple(version: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in version.split("."))
    except ValueError:
        return (0,)


# ── Keys ────────────────────────────────────────────────────────────────────


@dataclass
class KeyPair:
    """An actor's signing keys. ``pq`` is None for a classic-only actor."""

    ed25519: SigningKey
    pq: "MLDSA65PrivateKey | None" = None

    def public_keys(self) -> list[dict[str, str]]:
        """Registry entries, as written in a CR ``actors`` list (spec 2.1 §6)."""
        keys = [{"alg": ALG_ED25519, "public_key": _b64(bytes(self.ed25519.verify_key))}]
        if self.pq is not None:
            keys.append({"alg": ALG_MLDSA65, "public_key": _b64(self.pq.public_key().public_bytes_raw())})
        return keys


def generate_keypair() -> tuple[SigningKey, VerifyKey]:
    """Generate a new Ed25519 signing/verification key pair."""
    signing_key = SigningKey.generate()
    return signing_key, signing_key.verify_key


def generate_keys(with_pq: bool = True) -> KeyPair:
    """Generate an actor's keys: Ed25519, plus ML-DSA-65 unless with_pq is False."""
    pq = None
    if with_pq:
        if not PQ_AVAILABLE:
            raise CryptoSuiteError("ML-DSA-65 keys need: pip install 'cryptography>=48'")
        pq = MLDSA65PrivateKey.generate()
    return KeyPair(SigningKey.generate(), pq)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


# ── Signatures ──────────────────────────────────────────────────────────────


def sign_hash(signing_key: SigningKey, record_hash: str) -> str:
    """Sign a record hash with Ed25519, returning base64-encoded signature."""
    signed = signing_key.sign(record_hash.encode("utf-8"), encoder=Base64Encoder)
    return signed.signature.decode("ascii")


def verify_signature(verify_key_bytes: bytes, record_hash: str, signature_b64: str) -> bool:
    """Verify an Ed25519 signature. Returns True if valid, False otherwise."""
    try:
        VerifyKey(verify_key_bytes).verify(record_hash.encode("utf-8"), _b64decode(signature_b64))
        return True
    except (BadSignatureError, binascii.Error, ValueError, TypeError):
        return False


def sign_hash_pq(private_key: "MLDSA65PrivateKey", record_hash: str) -> str:
    """ML-DSA-65 (FIPS 204, pure) over the UTF-8 record hash, context "FIRMA-v2.1"."""
    return _b64(private_key.sign(record_hash.encode("utf-8"), PQ_CONTEXT))


def verify_signature_pq(public_key: bytes, record_hash: str, signature_b64: str) -> bool:
    """Verify an ML-DSA-65 signature with the FIRMA context."""
    if not PQ_AVAILABLE:
        raise CryptoSuiteError("ML-DSA verification needs: pip install 'cryptography>=48'")
    try:
        sig = _b64decode(signature_b64)
        if len(sig) != MLDSA65_SIGNATURE_BYTES:
            return False
        MLDSA65PublicKey.from_public_bytes(public_key).verify(sig, record_hash.encode("utf-8"), PQ_CONTEXT)
        return True
    except (InvalidSignature, binascii.Error, ValueError, TypeError):
        return False


def sign_record_hash(record_hash: str, crypto_suite: str | None, keys: KeyPair) -> dict[str, str | None]:
    """Every signature the suite requires: {"signature", "signature_pq"}."""
    suite = get_suite(crypto_suite)
    out: dict[str, str | None] = {"signature": None, "signature_pq": None}
    if ALG_ED25519 in suite.algorithms:
        out["signature"] = sign_hash(keys.ed25519, record_hash)
    if ALG_MLDSA65 in suite.algorithms:
        if keys.pq is None:
            raise CryptoSuiteError(f"suite {suite.suite_id!r} needs an ML-DSA-65 key")
        out["signature_pq"] = sign_hash_pq(keys.pq, record_hash)
    return out


VERIFIERS = {ALG_ED25519: verify_signature, ALG_MLDSA65: verify_signature_pq}
