# FIRMA v2.1 — Core specification

Version 2.1.0 adds crypto suites and optional hybrid Ed25519 + ML-DSA-65 (FIPS 204) signatures (FIRMA-RFC-001). It is backward compatible: every valid v2.0 record and chain stays valid, with the same hashes. See [Changes from 2.0](#12-changes-from-20). The v2.0 text is kept in [firma-v2.0.md](./firma-v2.0.md).

The key words MUST, MUST NOT, SHOULD and MAY are to be read as described in RFC 2119.

## 1. Overview

FIRMA (from Latin: *firm, steadfast, unalterable*) is a cryptographic audit trail format for recording and verifying coherence in multi-agent decision systems.

A FIRMA ledger is an append-only sequence of records, each cryptographically linked to its predecessor, forming a tamper-evident chain. Every record captures a decision event — who decided what, under which context, with what coherence score — and seals it with the actor's digital signature.

## 2. Design principles

1. **Immutability** — What is written in FIRMA endures. No record may be altered or deleted after commitment.
2. **Automatic execution** — Approved rules execute without human intervention at runtime. Human judgment is deferred to rule design time.
3. **Reciprocity** — Every action has an accountability trace. FIRMA records both sides of every interaction.
4. **Selective sharing** — Transparency is a virtue; confidentiality is a right. Access is meant to be governed by attribute-based encryption (not specified or implemented yet: FIRMA records are signed, not encrypted).

## 3. Record format

Every FIRMA record contains the following fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `firma_id` | UUID v4 | Yes | Unique identifier for this record |
| `record_type` | String (2-3 chars) | Yes | Record type code (see [record-types.md](./record-types.md)) |
| `version` | SemVer string | Yes | FIRMA spec version: `"2.0.0"` for classic records, `"2.1.0"` or higher for records with a `crypto_suite` |
| `actor_id` | UUID v4 | Yes | The agent or human producing this record |
| `counterpart_id` | UUID v4 | No | The other party in the interaction (if applicable) |
| `content` | JSON object | Yes | Record-type-specific payload |
| `coherence_score` | Float [0.0, 1.0] | No | Coherence between declared intent and observed behaviour. Verifiers MUST reject a value outside [0.0, 1.0]. |
| `timestamp_utc` | ISO 8601 | Yes | UTC timestamp of record creation |
| `predecessor_hash` | Hex string (128 chars) | Yes* | SHA3-512 hash of the preceding record. Null for genesis. |
| `record_hash` | Hex string (128 chars) | Yes | SHA3-512 hash of this record (see [hash-chain.md](./hash-chain.md)) |
| `crypto_suite` | String | No | Crypto suite of the record (§5.1). Absent means `firma-classic-v1`. |
| `signature` | Base64 string | Yes | Ed25519 signature over `record_hash` |
| `signature_pq` | Base64 string | If hybrid | ML-DSA-65 signature over `record_hash` (§5.3). Present if and only if the suite requires it. |
| `anchor_ref` | String | No | Reference to an external timestamp (for example RFC 3161). Not part of the hash input; on its own it proves nothing until the timestamp it points to is verified. |

*`predecessor_hash` is `null` only for the genesis record (first record in the chain).

## 4. Hash computation

The hash input depends on the record's crypto suite (§5.1). `JSON_canonical` is defined in §4.1. A genesis record uses the empty string for its null `predecessor_hash`.

**Classic records** (`firma-classic-v1`, no `crypto_suite` field): the v2.0 input, unchanged.

```
record_hash = SHA3-512(
    firma_id || record_type || version || actor_id ||
    JSON_canonical(content) || timestamp_utc || predecessor_hash
)
```

Where `||` denotes concatenation of the UTF-8 strings.

**All other suites** (encoding `lp-v1`): a domain tag, then every field length-prefixed, suite first.

```
record_hash = SHA3-512(
    "FIRMA-RECORD-HASH-v2.1" ||
    LP(crypto_suite) || LP(firma_id) || LP(record_type) || LP(version) ||
    LP(actor_id) || LP(JSON_canonical(content)) || LP(timestamp_utc) ||
    LP(predecessor_hash)
)
LP(x) = uint32_big_endian(byte_length(UTF-8(x))) || UTF-8(x)
```

- The suite ID is inside the hash. A record therefore cannot be relabelled to another suite, or lose a signature, without changing its hash. This prevents downgrades.
- The length prefixes remove a weakness of the v2.0 concatenation, where a character could move across a field boundary without changing the hash (`"CR" || "2.1.0"` = `"C" || "R2.1.0"`).
- The domain tag keeps a FIRMA record hash distinct from any other SHA3-512 use.

`record_hash` is the 128-character lowercase hex digest in both cases.

### 4.1 Canonical JSON

`JSON_canonical(content)` MUST produce exactly the string below, for every suite. Two implementations that differ on one character compute different hashes, and a valid chain then fails verification. This section describes the serialisation that FIRMA has used since v2.0; it changes no hash.

1. **No whitespace.** Members are separated by `,` and keys from values by `:`, with no space, tab or line break outside strings.
2. **Object keys** are sorted by Unicode code point, in ascending order. (Sorting by UTF-16 code unit, the default in some languages, gives a different order for characters above U+FFFF.) Keys MUST be unique.
3. **Strings** are written as UTF-8, not escaped to ASCII. Only these characters are escaped: `"` as `\"`, `\` as `\\`, U+0008 as `\b`, U+0009 as `\t`, U+000A as `\n`, U+000C as `\f`, U+000D as `\r`, and the other characters below U+0020 as `\u00XX` with lowercase hex. Everything else, including `/`, U+007F, U+2028, U+2029 and characters above U+FFFF, is written as is. Strings MUST NOT contain unpaired surrogates.
4. **`true`, `false` and `null`** are written in lowercase.
5. **Integers** (a JSON number with no fraction and no exponent) are written as decimal digits, with a leading `-` if negative, no leading zeros and no `+`.
6. **Other numbers** (a JSON number with a fraction or an exponent) are IEEE 754 binary64 values. They are written in the shortest form that reads back as the same value, with these rules: an integral value keeps `.0` (`1.0`, `-0.0`, `100.0`); exponent notation is used when the decimal exponent is below −4 or at least 16, written `e` then a sign then at least two digits (`1e-05`, `1e+16`, `1.5e+21`); otherwise plain decimal notation (`0.0001`, `123.456`).
7. `NaN` and the infinities MUST NOT appear: a record containing them is invalid.

The type of a number comes from how it is written in the record, not from its value: `1` and `1.0` are different and give different hashes. An implementation whose JSON parser merges them (for example JavaScript `JSON.parse`) MUST keep the original form of each number when it verifies a record.

Writers SHOULD NOT put non-integer numbers in `content`: a string or a scaled integer (for example `1250` for 12.50) is portable. Writers SHOULD keep integers within ±(2^53 − 1), the range that every common JSON parser reads exactly.

Test vectors: [`examples/canonical-json-vectors.json`](../examples/canonical-json-vectors.json). Each vector gives a JSON input, the expected canonical string and its SHA3-512. A conforming implementation reproduces all of them.

The `predecessor_hash` of record N is the `record_hash` of record N-1. This forms the chain.

## 5. Crypto suites and signatures

### 5.1 Suites

| Suite ID | Hash | Hash input | Signatures | Status |
|---|---|---|---|---|
| `firma-classic-v1` | SHA3-512 | v2.0 concatenation | Ed25519 | Registered |
| `firma-hybrid-v1` | SHA3-512 | `lp-v1` | Ed25519 **and** ML-DSA-65 | Registered. RECOMMENDED for new chains. |
| `firma-pq-v1` | SHA3-512 | `lp-v1` | ML-DSA-65 only | Reserved, MUST NOT be used yet |

Rules:

1. A record without `crypto_suite` is `firma-classic-v1`. Writers MUST NOT write `crypto_suite: "firma-classic-v1"` explicitly, and verifiers MUST reject a record that does, so each record has one canonical form.
2. Verifiers MUST reject an unknown or reserved suite (fail closed). They MUST NOT fall back to another algorithm.
3. Suite IDs are append-only: never reused or redefined. A new algorithm or parameter set (for example ML-DSA-44 or ML-DSA-87) gets a new suite ID.
4. A record with a `crypto_suite` MUST have `version` 2.1.0 or higher.
5. Suites can differ between records of one chain. `predecessor_hash` is always the previous `record_hash`, whatever the suite.
6. **Ratchet.** Each suite has a strength: classic 1, hybrid 2. A chain MUST NOT go down in strength. Every record MUST have a suite at least as strong as every earlier record in the chain. Verifiers MUST enforce this without any configuration. Once a chain is hybrid, every actor writing to it therefore needs an ML-DSA-65 key.

### 5.2 Ed25519 signature

Every classic and hybrid record is signed by the producing actor with Ed25519. The signed message is the UTF-8 bytes of the hex `record_hash`.

```
signature = Ed25519_sign(private_key, UTF-8(record_hash))
```

Verification:

```
Ed25519_verify(public_key, UTF-8(record_hash), signature) == true
```

### 5.3 ML-DSA-65 signature (hybrid suite)

ML-DSA-65 is FIPS 204 at security category 3, used in the "pure" mode. Public keys are 1952 bytes and signatures 3309 bytes. The message is the same as for Ed25519. The FIPS 204 context string is `"FIRMA-v2.1"`, so a FIRMA signature cannot be replayed in another protocol.

```
signature_pq = ML-DSA-65.Sign(sk, UTF-8(record_hash), ctx = "FIRMA-v2.1")
```

Implementations MUST use final FIPS 204 ML-DSA. It is not interoperable with the earlier CRYSTALS-Dilithium drafts.

**AND rule.** A hybrid record is valid only if **both** signatures verify. A missing signature is a failure. A record stays protected as long as either algorithm is unbroken.

### 5.4 What signatures do not cover

FIRMA signs records. It does not encrypt them.

Signatures stop forgery by anyone who does not hold the actor's private keys. They do not stop the key holder from re-signing a rewritten chain: for that, compare the genesis hash out of band (§6) and use external anchoring (§8.1).

## 6. Genesis record and key registry

The first record in a FIRMA chain is the genesis record. It has:
- `predecessor_hash`: `null`
- `record_type`: `"CR"` (Constitutional Record)
- `content`: contains the initial governance rules and actor registrations

The genesis record anchors the entire chain. Its `record_hash` serves as the chain identifier. The genesis `actor_id` is the **chain owner**. This version defines no way to transfer ownership: the owner stays the same for the life of the chain. A new owner starts a new chain.

### 6.1 Actor registrations

Actors are registered in a CR `content.actors` list. An actor may have several keys, one per algorithm or more:

```json
"actors": [
  {
    "actor_id": "<uuid>",
    "keys": [
      {"alg": "Ed25519",   "public_key": "<base64, 32 bytes>"},
      {"alg": "ML-DSA-65", "public_key": "<base64, 1952 bytes>"}
    ]
  }
]
```

The v2.0 form `{"actor_id": "<uuid>", "public_key": "<base64>"}` is read as one Ed25519 key.

- **Genesis.** The genesis registrations bootstrap the registry. A chain verified only against its own genesis is self-certified. Verifiers SHOULD compare the genesis `record_hash` with the chain identifier they obtained out of band, or pin the owner's public keys. Pinned keys take precedence: a genesis record cannot add keys for an actor the verifier has pinned.
- **Additions.** Later CR records with `actors` add keys (append-only). Only the chain owner may add them. A registration takes effect after the CR record that carries it. To add an ML-DSA key to an existing actor, the owner appends a CR record; the genesis is never rewritten.
- **Unknown actors.** Once any key is registered, a record from an actor with no registered key is invalid.

### 6.2 Chain policy: `min_suite`

A CR record from the chain owner may set `content.min_suite`. That record is itself checked against the policy in force before it (none for the genesis); the new minimum applies to every record after it, which are invalid if they use a weaker suite. `min_suite` can be raised, never lowered. A chain that is hybrid from its first record SHOULD set `"min_suite": "firma-hybrid-v1"` in its genesis.

## 7. Coherence score

The coherence score quantifies alignment between declared intent and observed behaviour:

- `1.0` = perfect coherence (intent matches reality)
- `0.0` = complete contradiction (intent fully diverges from reality)

The score is computed from weighted sub-signals specific to the record type. For decision records, the default formula is:

```
coherence = 1.0 - contradiction_score

contradiction_score = weighted_average(
    w1 * temporal_contradiction,
    w2 * behavioural_contradiction,
    w3 * quantitative_contradiction,
    w4 * semantic_contradiction
)
```

Default weights: `w1=0.20, w2=0.30, w3=0.25, w4=0.25`.

## 8. Chain verification

A FIRMA chain is valid if and only if:

1. The genesis record has `predecessor_hash == null`, and, if the verifier knows the chain identifier, the genesis `record_hash` equals it.
2. For every subsequent record N, `record.predecessor_hash == records[N-1].record_hash`.
3. Every record's suite is registered and usable (§5.1), and its version allows it.
4. Every `record_hash` can be independently recomputed from the record fields, per its suite (§4).
5. Every signature required by the record's suite validates against one of the actor's registered public keys (§5, §6.1). For hybrid records, both must validate (AND rule).
6. No record has a weaker suite than an earlier record (ratchet, §5.1).
7. Every record meets the chain's `min_suite` (§6.2) and any minimum the verifier requires.

A verifier that has no registered key for a chain (a v2.0 chain with no registrations) cannot check rule 5. It MUST say so in its result rather than report signatures as verified.

### 8.1 External anchoring

RFC 3161 timestamp anchoring (`anchor_ref`) remains optional. The strength of an anchor depends on the timestamp authority's own signatures, which are classical today.

See [hash-chain.md](./hash-chain.md) for the verification algorithm.

## 9. Constitutional rules

Rules inscribed in FIRMA govern automated behaviour. See [record-types.md](./record-types.md) for the Constitutional Record (CR) format.

Absolute Rules (priority 1-10) cannot be suspended or overridden. They require the chain owner's signature to amend.

## 10. Versioning

This specification follows semantic versioning. Breaking changes increment the major version. The current version is **2.1.0**.

Implementations must include `version` in every record and must reject records with an unsupported major version. Classic records keep writing `2.0.0`. Records with a `crypto_suite` write `2.1.0` or higher.

## 11. Security considerations

- **Why hybrid.** A large quantum computer would break Ed25519. FIRMA records are meant to last, so a signature that can be forged in the future could be used to rewrite history. The hybrid suite stays secure as long as either Ed25519 or ML-DSA-65 holds. SHA3-512 hash chaining is not affected and does not change.
- **Older records.** Records written before a chain switched to hybrid stay Ed25519-only. Their protection does not improve. Only the hybrid records that follow them, and the chain linking through them, are protected by both algorithms.
- **Accurate wording.** Describe this as "optional hybrid Ed25519 + ML-DSA signatures (FIPS 204)". Do not call FIRMA "post-quantum", "quantum-proof" or "NSA-compliant".
- **Key loss.** If an actor's key is lost, the signatures made with it can still be checked with its public key, which stays in the registry. Keep private keys backed up and out of databases and images.

## 12. Changes from 2.0

| Area | 2.0 | 2.1 |
|---|---|---|
| Record fields | — | Optional `crypto_suite`, and `signature_pq` |
| Hash | Concatenation | Unchanged for classic. `lp-v1` (domain tag, length prefixes, suite first) for other suites. |
| Signatures | Ed25519 | Ed25519, or Ed25519 AND ML-DSA-65 (hybrid) |
| Key registry | "actor registrations" in genesis | `actors` list with several keys per actor; owner-only additions by CR |
| Policy | — | Ratchet (always on); `min_suite` (raise only) |
| Verification | Hash and links (signatures in principle) | Plus suite, version, signatures per suite, ratchet and policy. Verifiers must say when signatures could not be checked. |

Every v2.0 record and chain remains valid under 2.1, with identical hashes.
