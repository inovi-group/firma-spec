"""FIRMA chain verification: integrity of an ordered sequence of records.

Spec 2.1 adds, on top of the v2.0 hash and link checks:

- a crypto suite per record, each record verified per its own suite;
- signature checks against an actor key registry (CR ``actors`` entries,
  optionally pinned by the verifier);
- a ratchet: a chain never goes back to a weaker suite;
- an optional chain policy ``min_suite``, raised (never lowered) by the
  chain owner in a CR record.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Any

from .crypto import (
    ALG_ED25519,
    ALG_MLDSA65,
    ED25519_PUBLIC_KEY_BYTES,
    MLDSA65_PUBLIC_KEY_BYTES,
    SUITE_CLASSIC,
    SUITES,
    VERIFIERS,
    CryptoSuiteError,
    compute_record_hash,
    get_suite,
    version_tuple,
)
from .record import FirmaRecord

KEY_SIZES = {ALG_ED25519: ED25519_PUBLIC_KEY_BYTES, ALG_MLDSA65: MLDSA65_PUBLIC_KEY_BYTES}

# actor_id -> algorithm -> list of raw public keys
Registry = dict[str, dict[str, list[bytes]]]


@dataclass
class VerificationResult:
    """Result of a chain verification."""

    valid: bool
    record_count: int
    errors: list[str]
    warnings: list[str] = field(default_factory=list)
    suites: dict[str, int] = field(default_factory=dict)
    signatures_checked: bool = False
    genesis_hash: str | None = None

    def __str__(self) -> str:
        status = "VALID" if self.valid else "INVALID"
        mix = ", ".join(f"{n} {s.removeprefix('firma-').removesuffix('-v1')}" for s, n in sorted(self.suites.items()))
        lines = [f"Chain verification: {status} ({self.record_count} records{': ' + mix if mix else ''})"]
        lines.append(f"  Signatures: {'checked' if self.signatures_checked else 'NOT checked (no registered keys)'}")
        if self.genesis_hash:
            lines.append(f"  Genesis hash: {self.genesis_hash}")
        for w in self.warnings:
            lines.append(f"  WARNING: {w}")
        for err in self.errors:
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)


# ── Key registry ────────────────────────────────────────────────────────────


def parse_actor_entries(entries: Any) -> Registry:
    """Parse a list of actor registry entries (spec 2.1 §6).

    Accepted forms:
        {"actor_id": "...", "keys": [{"alg": "Ed25519", "public_key": "<b64>"}, ...]}
        {"actor_id": "...", "public_key": "<b64>"}      (v2.0 form: one Ed25519 key)
    Raises ValueError on a malformed entry or an unknown algorithm.
    """
    if not isinstance(entries, list):
        raise ValueError("actors must be a list")
    reg: Registry = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("actor_id"), str):
            raise ValueError("each actor entry needs an actor_id")
        keys = entry.get("keys")
        if keys is None and "public_key" in entry:
            keys = [{"alg": ALG_ED25519, "public_key": entry["public_key"]}]
        if not isinstance(keys, list) or not keys:
            raise ValueError(f"actor {entry['actor_id']}: no keys")
        for k in keys:
            alg = k.get("alg") if isinstance(k, dict) else None
            if alg not in KEY_SIZES:
                raise ValueError(f"actor {entry['actor_id']}: unknown key algorithm {alg!r}")
            try:
                raw = base64.b64decode(k.get("public_key", ""), validate=True)
            except (binascii.Error, ValueError, TypeError):
                raise ValueError(f"actor {entry['actor_id']}: {alg} key is not Base64") from None
            if len(raw) != KEY_SIZES[alg]:
                raise ValueError(f"actor {entry['actor_id']}: {alg} key must be {KEY_SIZES[alg]} bytes")
            reg.setdefault(entry["actor_id"], {}).setdefault(alg, [])
            if raw not in reg[entry["actor_id"]][alg]:
                reg[entry["actor_id"]][alg].append(raw)
    return reg


def _merge(into: Registry, add: Registry) -> None:
    for actor, algs in add.items():
        for alg, keys in algs.items():
            bucket = into.setdefault(actor, {}).setdefault(alg, [])
            bucket.extend(k for k in keys if k not in bucket)


# ── Per-record checks ───────────────────────────────────────────────────────


def verify_record_hash(record: FirmaRecord) -> bool:
    """Recompute the record hash (per the record's suite) and compare."""
    try:
        expected = compute_record_hash(
            firma_id=record.firma_id,
            record_type=record.record_type,
            version=record.version,
            actor_id=record.actor_id,
            content=record.content,
            timestamp_utc=record.timestamp_utc,
            predecessor_hash=record.predecessor_hash,
            crypto_suite=record.crypto_suite,
        )
    except (CryptoSuiteError, ValueError):  # ValueError: NaN or infinity in content
        return False
    return record.record_hash == expected


def _record_problems(record: FirmaRecord, keys: dict[str, list[bytes]] | None) -> list[str]:
    """Suite, version, hash and (if keys is not None) signature problems."""
    try:
        suite = get_suite(record.crypto_suite)
    except CryptoSuiteError as exc:
        return [str(exc)]
    problems = []
    if record.crypto_suite == SUITE_CLASSIC:
        problems.append("firma-classic-v1 must be written as an absent crypto_suite")
    if record.crypto_suite is not None and version_tuple(record.version) < (2, 1, 0):
        problems.append(f"version {record.version} cannot carry crypto_suite (needs 2.1.0+)")
    if version_tuple(record.version)[0] != 2:
        problems.append(f"unsupported major version {record.version}")
    score = record.coherence_score
    if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float))
                              or not 0.0 <= score <= 1.0):
        problems.append(f"coherence_score {score!r} outside [0.0, 1.0]")
    if not verify_record_hash(record):
        problems.append("hash mismatch")
    if ALG_MLDSA65 not in suite.algorithms and record.signature_pq:
        problems.append(f"unexpected signature_pq on a {suite.suite_id} record")
    if keys is None:
        return problems
    # AND rule: every algorithm of the suite must verify; a missing signature fails.
    sigs = {ALG_ED25519: record.signature, ALG_MLDSA65: record.signature_pq}
    for alg in suite.algorithms:
        if not sigs[alg]:
            problems.append(f"{alg} signature missing")
        elif not any(VERIFIERS[alg](k, record.record_hash, sigs[alg]) for k in keys.get(alg, [])):
            problems.append(f"{alg} signature not valid for any registered key of actor {record.actor_id}")
    return problems


# ── Chain ───────────────────────────────────────────────────────────────────


def verify_chain(
    records: list[FirmaRecord],
    trusted_keys: Registry | None = None,
    min_suite: str | None = None,
    genesis_hash: str | None = None,
) -> VerificationResult:
    """Verify the integrity of a FIRMA chain.

    Checks:
    1. Genesis record has predecessor_hash == None (and, if given, the expected hash)
    2. Each subsequent record's predecessor_hash matches the previous record_hash
    3. Each record_hash recomputes, per the record's crypto suite (unknown suites fail closed)
    4. Signatures, per suite (AND rule for hybrid), against the actor key registry:
       keys pinned by the verifier (``trusted_keys``) plus keys registered in CR
       records (genesis ``actors``, then additions by the chain owner)
    5. Ratchet: no record uses a weaker suite than an earlier one
    6. Policy: every record meets the chain's ``min_suite`` (CR) and ``min_suite`` given here

    When no key is registered anywhere (as in v2.0 chains), signatures cannot
    be checked: the result says so, and only the hash chain is verified.

    Args:
        records: Ordered list of FirmaRecord objects.
        trusted_keys: Registry pinned by the verifier, out of band.
        min_suite: Weakest suite the verifier accepts.
        genesis_hash: Expected genesis record_hash (the chain identifier), out of band.
    """
    errors: list[str] = []
    warnings: list[str] = []
    suites: dict[str, int] = {}

    if len(records) == 0:
        return VerificationResult(valid=False, record_count=0, errors=["Empty chain"])

    registry: Registry = {}
    _merge(registry, trusted_keys or {})
    pinned_actors = set(registry)

    genesis = records[0]
    owner = genesis.actor_id
    if genesis.predecessor_hash is not None:
        errors.append(
            f"Record 0 ({genesis.firma_id}): genesis record must have "
            f"predecessor_hash=null, got '{genesis.predecessor_hash}'"
        )
    if genesis_hash is not None and genesis.record_hash != genesis_hash:
        errors.append(f"Record 0 ({genesis.firma_id}): genesis hash differs from the expected chain identifier")

    # Genesis registrations. Actors pinned by the verifier keep only their pinned
    # keys at this point, so a rewritten genesis cannot introduce its own keys.
    genesis_reg: Registry = {}
    if genesis.record_type == "CR" and "actors" in genesis.content:
        try:
            genesis_reg = parse_actor_entries(genesis.content["actors"])
        except ValueError as exc:
            errors.append(f"Record 0 ({genesis.firma_id}): bad actor registry: {exc}")
    _merge(registry, {a: k for a, k in genesis_reg.items() if a not in pinned_actors})
    if registry and owner not in pinned_actors and genesis_reg and genesis_hash is None:
        warnings.append(
            "trust is anchored on the genesis record itself: compare its hash with the "
            "chain identifier obtained out of band (--genesis-hash)"
        )

    check_sigs = bool(registry)
    chain_min_strength = get_suite(min_suite).strength if min_suite else 0
    policy_strength = 0
    high_water = 0

    for i, record in enumerate(records):
        where = f"Record {i} ({record.firma_id})"
        sid = record.crypto_suite or SUITE_CLASSIC
        suites[sid] = suites.get(sid, 0) + 1

        keys = None  # None = signatures not checked for this record
        if check_sigs:
            keys = registry.get(record.actor_id)
            if not keys:
                errors.append(f"{where}: actor {record.actor_id} has no registered key")
        for problem in _record_problems(record, keys):
            errors.append(f"{where}: {problem}")

        known = SUITES.get(sid)
        if known is not None:
            if known.strength < high_water:
                errors.append(f"{where}: downgrade to {sid} after a stronger suite")
            high_water = max(high_water, known.strength)
            if known.strength < max(chain_min_strength, policy_strength):
                errors.append(f"{where}: suite {sid} is below the chain policy")

        if i > 0 and record.predecessor_hash != records[i - 1].record_hash:
            errors.append(f"{where}: chain break. predecessor_hash does not match record {i - 1}'s hash.")

        # Registry and policy changes: CR records from the chain owner, applied
        # after the record itself has been checked (genesis registrations above).
        if record.record_type == "CR":
            if "actors" in record.content and i > 0:
                if record.actor_id != owner:
                    errors.append(f"{where}: only the chain owner may register keys")
                else:
                    try:
                        _merge(registry, parse_actor_entries(record.content["actors"]))
                        if not check_sigs:
                            warnings.append(f"signatures of records 0 to {i} were not checked (no key registered before {where})")
                        check_sigs = True
                    except ValueError as exc:
                        errors.append(f"{where}: bad actor registry: {exc}")
            if "min_suite" in record.content:
                if record.actor_id != owner:
                    errors.append(f"{where}: only the chain owner may set min_suite")
                else:
                    try:
                        new = get_suite(record.content["min_suite"]).strength
                    except CryptoSuiteError as exc:
                        errors.append(f"{where}: min_suite: {exc}")
                    else:
                        if new < policy_strength:
                            errors.append(f"{where}: min_suite cannot be lowered")
                        policy_strength = max(policy_strength, new)

    if not check_sigs:
        warnings.append("no public key registered: signatures were not checked")

    return VerificationResult(
        valid=len(errors) == 0,
        record_count=len(records),
        errors=errors,
        warnings=warnings,
        suites=suites,
        signatures_checked=check_sigs,
        genesis_hash=genesis.record_hash,
    )


def load_chain_from_json(data: list[dict[str, Any]]) -> list[FirmaRecord]:
    """Parse a JSON array into a list of FirmaRecord objects."""
    return [FirmaRecord.from_dict(entry) for entry in data]
