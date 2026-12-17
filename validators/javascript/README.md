# FIRMA verifier in JavaScript

A second, independent verifier for FIRMA v2.1 chains: one file, Node.js 26 or later, built-in modules only (`node:crypto` for SHA3-512, Ed25519 and ML-DSA-65). It reads files and prints a verdict; it makes no network access.

```
node firma-verify.mjs verify <chain.json> [--keys <keys.json>] [--genesis-hash <hex>] [--require-suite <suite-id>]
node firma-verify.mjs canonical <file.json>     # JSON_canonical (spec §4.1) and its SHA3-512
```

## How it was written

It was written from the public specification, without the Python reference code, by an AI model (NVIDIA Nemotron). Each version was run against the canonical JSON vectors, the example chains and the [conformance cases](../../conformance/). The failures were sent back to the model until every test passed. Some of that feedback included technical hints, so the two implementations are not fully independent. INOVI reviewed it through these tests, not line by line.

It passes all 10 canonical JSON vectors and all 33 conformance cases, with the same verdict as the Python reference.

## Why it matters

FIRMA's promise is that anyone can verify a chain without INOVI. A second verifier, in another language, written from the specification, that agrees with the reference on every case, is evidence that the specification is complete enough to be implemented by someone else. It also found two places where the text was not precise enough: canonical numbers (§4.1) and when a new `min_suite` takes effect (§6.2).
