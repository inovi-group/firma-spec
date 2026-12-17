# Changelog

All notable changes to the FIRMA specification and reference implementation.

## [Unreleased]

Clarifications. No hash changes: every existing record and chain stays valid.

### Added
- §4.1 Canonical JSON: the exact serialisation of `content` (key order by code point, string escapes, integers and other numbers, no NaN or infinity). The previous text, "keys sorted, no whitespace", let two implementations compute different hashes, for example `1.0` written as `1` in JavaScript.
- `examples/canonical-json-vectors.json`: test vectors with the expected canonical string and SHA3-512.

- `validators/javascript/firma-verify.mjs`: a second verifier, in JavaScript (Node.js, built-in modules only), written from the specification with an AI model and checked by the tests below.
- `conformance/`: 33 chains with the verdict every verifier must give, and `run.py` to run them against any verifier. The Python reference and the JavaScript verifier pass all of them.

### Changed
- §6.2: the record that sets `min_suite` is checked against the policy in force before it; the new minimum applies to the records after it (as the reference validator already did).
- `coherence_score` outside [0.0, 1.0] is now rejected by the validator, as the schema already required.
- `canonical_json` rejects NaN and infinities instead of writing invalid JSON.
- `anchor_ref`: stated that it is not part of the hash and proves nothing on its own.
- Chain owner: stated that v2.1 defines no ownership transfer.

## [2.1.0] — 2026-12-04

FIRMA-RFC-001: crypto agility and hybrid signatures. Backward compatible: all v2.0 records and chains stay valid with identical hashes.

### Added
- `crypto_suite` field and suite registry: `firma-classic-v1` (absent field, Ed25519), `firma-hybrid-v1` (Ed25519 AND ML-DSA-65, FIPS 204), `firma-pq-v1` (reserved). Unknown suites fail closed.
- `signature_pq`: ML-DSA-65 signature over the record hash, FIPS 204 context `"FIRMA-v2.1"`.
- Length-prefixed hash input `lp-v1` (domain tag, suite first) for non-classic suites: anti-downgrade, and no field-boundary ambiguity.
- Ratchet: a chain never goes back to a weaker suite.
- Actor key registry in CR `actors` (several keys per actor, owner-only additions) and chain policy `min_suite` (raise only).
- Reference validator: signature verification against the registry (pinned keys, genesis-hash pinning), per-suite checks, `verify_chain.py --keys --genesis-hash --require-suite --require-signatures`, `generate_trace.py --suite` (hybrid by default).
- `examples/hybrid-chain-sample.json` and `hybrid-chain-keys.json` (public test keys), `validators/python/make_examples.py`.
- 93 new tests, including NIST ACVP ML-DSA-65 vectors (keyGen, sigVer, sigGen).

### Changed
- Core spec is now [spec/firma-v2.1.md](./spec/firma-v2.1.md); v2.0 text kept as is.
- The validator now reports when signatures could not be checked (no registered key) instead of staying silent.
- `requirements.txt`: `cryptography>=48` for ML-DSA.

## [2.0.0] — 2026-05-25

### Added
- Core specification v2.0 with four pillars (Immutability, Automatic Execution, Reciprocity, Selective Sharing)
- Eight record types: DR, ER, AR, KR, CPR, CR, AUD, RR
- Hash chain integrity model (SHA3-512)
- Ed25519 digital signatures for non-repudiation
- Decision Context Packet (DCP) protocol v2.2
- JSON schemas for record validation
- Python reference implementation with chain generation and verification
- 16 unit tests covering hash computation, record creation, chain integrity, and tamper detection
- Example records: genesis, decision, and 5-record verifiable chain

### Changed
- Upgraded from SHA-256 (v1.x) to SHA3-512 for hash chain
- Replaced placeholder signatures with Ed25519 cryptographic signatures

## [1.0.0] — 2026-04-01

### Added
- Initial FIRMA concept: JSON lines + SHA-256 hash chain
- Basic contradiction scoring
- Prototype trace generation
