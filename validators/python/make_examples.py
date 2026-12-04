#!/usr/bin/env python3
"""Rebuild the spec 2.1 example chain and its keys file (examples/).

    examples/hybrid-chain-sample.json   genesis CR (classic, registers keys) + 2 classic DR
                                        + owner CR raising min_suite + 2 hybrid DR
    examples/hybrid-chain-keys.json     the actor's public keys (pinned-keys file format)

Keys come from PUBLIC test seeds: anyone can rebuild them. Never use them for real
records. ML-DSA signing is randomised, so a rebuild gives new ML-DSA signatures;
hashes and Ed25519 signatures depend only on the fixed inputs below.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from nacl.signing import SigningKey

from firma.crypto import SUITE_HYBRID, KeyPair, compute_record_hash, record_version, sign_record_hash
from firma.record import FirmaRecord

EXAMPLES = Path(__file__).resolve().parent.parent.parent / "examples"
ACTOR = "a0000000-0000-4000-8000-000000000001"


def build(keys: KeyPair) -> list[dict]:
    plan = [
        ("CR", None, {"description": "Genesis: chain owner key registry.",
                      "actors": [{"actor_id": ACTOR, "keys": keys.public_keys()}]}),
        ("DR", None, {"decision": "approve", "deal": "A-001", "amount_eur": 125000}),
        ("DR", None, {"decision": "hold", "deal": "A-002", "note": "créé à Bruxelles"}),
        ("CR", SUITE_HYBRID, {"description": "Migration: hybrid signatures from here on.", "min_suite": SUITE_HYBRID}),
        ("DR", SUITE_HYBRID, {"decision": "approve", "deal": "A-003"}),
        ("DR", SUITE_HYBRID, {"decision": "reject", "deal": "A-004", "risk": 0.82}),
    ]
    out, pred = [], None
    for n, (rtype, suite, content) in enumerate(plan, start=1):
        fields = dict(firma_id=f"00000000-0000-4000-8000-{n:012d}", record_type=rtype,
                      version=record_version(suite), actor_id=ACTOR, content=content,
                      timestamp_utc=f"2026-12-04T09:0{n}:00Z", predecessor_hash=pred)
        rhash = compute_record_hash(**fields, crypto_suite=suite)
        sigs = sign_record_hash(rhash, suite, keys)
        rec = FirmaRecord(**fields, record_hash=rhash, signature=sigs["signature"],
                          crypto_suite=suite, signature_pq=sigs["signature_pq"])
        out.append(rec.to_dict())
        pred = rhash
    return out


def main() -> None:
    keys = KeyPair(
        SigningKey(hashlib.sha3_256(b"FIRMA spec 2.1 example Ed25519 key").digest()),
        MLDSA65PrivateKey.from_seed_bytes(hashlib.sha3_256(b"FIRMA spec 2.1 example ML-DSA-65 key").digest()),
    )
    chain = build(keys)
    (EXAMPLES / "hybrid-chain-sample.json").write_text(json.dumps(chain, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (EXAMPLES / "hybrid-chain-keys.json").write_text(
        json.dumps([{"actor_id": ACTOR, "keys": keys.public_keys()}], indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(chain)} records; genesis hash {chain[0]['record_hash']}")


if __name__ == "__main__":
    main()
