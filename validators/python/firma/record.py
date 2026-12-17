"""FIRMA record creation and serialisation."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from .crypto import (
    SUITE_CLASSIC,
    KeyPair,
    SigningKey,
    compute_record_hash,
    get_suite,
    record_version,
    sign_record_hash,
)

VALID_RECORD_TYPES = {"DR", "ER", "AR", "KR", "CPR", "CR", "AUD", "RR"}
SPEC_VERSION = "2.1.0"
CLASSIC_VERSION = "2.0.0"


@dataclass
class FirmaRecord:
    """A single record in a FIRMA append-only ledger chain."""

    firma_id: str
    record_type: str
    version: str
    actor_id: str
    content: dict
    timestamp_utc: str
    predecessor_hash: str | None
    record_hash: str
    signature: str | None
    counterpart_id: str | None = None
    coherence_score: float | None = None
    anchor_ref: str | None = None
    crypto_suite: str | None = None  # absent = firma-classic-v1 (spec 2.1)
    signature_pq: str | None = None  # ML-DSA-65, hybrid suite only

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a dictionary, omitting None optional fields."""
        d = asdict(self)
        return {k: v for k, v in d.items() if v is not None or k in ("predecessor_hash",)}

    @classmethod
    def from_dict(cls, data: dict) -> "FirmaRecord":
        """Deserialise from a dictionary."""
        return cls(
            firma_id=data["firma_id"],
            record_type=data["record_type"],
            version=data["version"],
            actor_id=data["actor_id"],
            content=data["content"],
            timestamp_utc=data["timestamp_utc"],
            predecessor_hash=data.get("predecessor_hash"),
            record_hash=data["record_hash"],
            signature=data.get("signature"),
            counterpart_id=data.get("counterpart_id"),
            coherence_score=data.get("coherence_score"),
            anchor_ref=data.get("anchor_ref"),
            crypto_suite=data.get("crypto_suite"),
            signature_pq=data.get("signature_pq"),
        )


def create_record(
    record_type: str,
    actor_id: str,
    content: dict,
    signing_key: SigningKey | KeyPair,
    predecessor_hash: str | None = None,
    counterpart_id: str | None = None,
    coherence_score: float | None = None,
    crypto_suite: str | None = None,
) -> FirmaRecord:
    """Create a new FIRMA record with computed hash and signature(s).

    Args:
        record_type: One of the valid record type codes (DR, ER, AR, etc.)
        actor_id: UUID of the producing actor
        content: Record-type-specific payload
        signing_key: the actor's Ed25519 SigningKey, or a KeyPair (needed for hybrid)
        predecessor_hash: Hash of the previous record (None for genesis)
        counterpart_id: UUID of the other party (optional)
        coherence_score: Coherence metric (optional)
        crypto_suite: None / "firma-classic-v1" (Ed25519) or "firma-hybrid-v1"

    Raises:
        ValueError: If record_type is not valid.
        CryptoSuiteError: If the suite is unknown, reserved or unavailable.
    """
    if record_type not in VALID_RECORD_TYPES:
        raise ValueError(f"Invalid record type: {record_type}. Must be one of {VALID_RECORD_TYPES}")
    if coherence_score is not None and (isinstance(coherence_score, bool)
                                        or not isinstance(coherence_score, (int, float))
                                        or not 0.0 <= coherence_score <= 1.0):
        raise ValueError(f"coherence_score must be in [0.0, 1.0], got {coherence_score!r}")

    suite = get_suite(crypto_suite)
    # Classic records keep the exact v2.0 form: no crypto_suite field, version 2.0.0.
    suite_field = None if suite.suite_id == SUITE_CLASSIC else suite.suite_id
    version = record_version(suite_field)
    keys = signing_key if isinstance(signing_key, KeyPair) else KeyPair(signing_key)

    firma_id = str(uuid.uuid4())
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    record_hash = compute_record_hash(
        firma_id=firma_id,
        record_type=record_type,
        version=version,
        actor_id=actor_id,
        content=content,
        timestamp_utc=timestamp_utc,
        predecessor_hash=predecessor_hash,
        crypto_suite=suite_field,
    )
    sigs = sign_record_hash(record_hash, suite_field, keys)

    return FirmaRecord(
        firma_id=firma_id,
        record_type=record_type,
        version=version,
        actor_id=actor_id,
        content=content,
        timestamp_utc=timestamp_utc,
        predecessor_hash=predecessor_hash,
        record_hash=record_hash,
        signature=sigs["signature"],
        counterpart_id=counterpart_id,
        coherence_score=coherence_score,
        crypto_suite=suite_field,
        signature_pq=sigs["signature_pq"],
    )
