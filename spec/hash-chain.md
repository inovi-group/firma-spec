# FIRMA hash chain integrity model

## Chain structure

A FIRMA chain is an ordered sequence of records `[R₀, R₁, R₂, ..., Rₙ]` where:

- `R₀` is the genesis record (`predecessor_hash = null`)
- For all `i > 0`: `Rᵢ.predecessor_hash = Rᵢ₋₁.record_hash`

This forms a singly-linked hash chain. Any modification to any record breaks all subsequent links.

## Hash computation

Spec 2.1: this is the input for classic records (`firma-classic-v1`, no `crypto_suite` field). Every other suite uses the length-prefixed `lp-v1` input, with a domain tag and the suite ID first: see [firma-v2.1.md §4](./firma-v2.1.md#4-hash-computation).

```
record_hash = SHA3-512(
    firma_id ||
    record_type ||
    version ||
    actor_id ||
    JSON_canonical(content) ||
    timestamp_utc ||
    predecessor_hash
)
```

### Canonical JSON

`JSON_canonical(obj)` produces a deterministic string:
- Keys sorted alphabetically (recursive)
- No whitespace between tokens
- Numbers without trailing zeros
- Strings with minimal escaping (UTF-8)
- `null` values preserved (not omitted)

This ensures the same logical content always produces the same hash regardless of serialisation order.

## Verification algorithm

Simplified. The full rules, including key registry, ratchet and `min_suite`, are in [firma-v2.1.md §8](./firma-v2.1.md#8-chain-verification). The reference implementation is `validators/python/firma/chain.py`.

```python
def verify_chain(records: list[FirmaRecord]) -> bool:
    if len(records) == 0:
        return False
    strongest_so_far = 0

    # Genesis must have null predecessor
    if records[0].predecessor_hash is not None:
        return False

    for i, record in enumerate(records):
        # Unknown or reserved suite: reject (fail closed)
        suite = get_suite(record.crypto_suite)

        # Ratchet: never weaker than an earlier record
        if suite.strength < strongest_so_far:
            return False
        strongest_so_far = max(strongest_so_far, suite.strength)

        # Recompute hash from fields, per suite
        expected_hash = compute_hash(record)
        if record.record_hash != expected_hash:
            return False  # record tampered

        # Verify chain link (skip genesis)
        if i > 0:
            if record.predecessor_hash != records[i - 1].record_hash:
                return False  # chain broken

        # Verify every signature of the suite (hybrid: Ed25519 AND ML-DSA-65)
        if not verify_signatures(record, registry[record.actor_id]):
            return False  # signature invalid or missing

    return True
```

## Threat model

| Threat | Detection |
|---|---|
| Record content modified | `record_hash` recomputation fails |
| Record inserted into chain | `predecessor_hash` mismatch with neighbours |
| Record deleted from chain | `predecessor_hash` of next record has no match |
| Record reordered | `predecessor_hash` chain breaks |
| Timestamp forged | RFC 3161 anchor mismatch (if anchored) |
| Signature forged | Ed25519 verification fails (hybrid: Ed25519 or ML-DSA-65 fails) |
| Signature forged with a future quantum computer | Hybrid records: ML-DSA-65 verification still fails. Classic records: not detected. |
| Hybrid record relabelled as classic (downgrade) | Hash mismatch (suite is in the `lp-v1` input), and the ratchet |
| ML-DSA signature stripped | Missing signature fails the AND rule |
| Whole chain rewritten from a new genesis | Genesis hash differs from the chain identifier known out of band, or pinned keys do not match |
| Field-boundary shift (v2.0 concatenation) | Not detected for classic records; impossible with `lp-v1` |

## External anchoring (optional)

Records can be anchored to an RFC 3161 Timestamp Authority at configurable intervals. The `anchor_ref` field stores the TSA response reference. This provides independent temporal proof that a record existed at a specific time, even if the FIRMA operator is untrusted.

Default anchoring interval: every 100 records or 15 minutes, whichever occurs first.
