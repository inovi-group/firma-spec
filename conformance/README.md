# FIRMA conformance cases

33 chains with the verdict every conforming verifier must give: valid chains, and chains that were tampered with or break a rule of the specification (hash chain, suites, ratchet, `min_suite`, key registry, pinned keys, genesis hash, hybrid AND rule, canonical JSON numbers).

- `cases.json`: for each case, the chain, the verifier options (`--keys`, `--genesis-hash`, `--require-suite`), the expected verdict, and what it tests.
- `chains/`, `keys/`: the chains and the pinned-keys files.
- `run.py`: runs every case against a verifier.

```
python conformance/run.py python validators/python/verify_chain.py
python conformance/run.py node validators/javascript/firma-verify.mjs verify
```

The keys are test keys made for these cases; their private halves were discarded. Never use them for real records.

Together with the canonical JSON vectors (`examples/canonical-json-vectors.json`), these cases let anyone check an implementation without INOVI's code or services.
