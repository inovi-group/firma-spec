#!/usr/bin/env python3
"""Verify the integrity of a FIRMA chain from a JSON file.

Usage:
    python verify_chain.py chain.json
    python verify_chain.py ../../examples/chain-sample.json
    python verify_chain.py chain.json --keys actors.json --genesis-hash <hex>
    python verify_chain.py chain.json --require-suite firma-hybrid-v1 --require-signatures

Options:
    --keys FILE            Actor keys pinned out of band (JSON list of
                           {"actor_id", "keys": [{"alg", "public_key"}]}).
    --genesis-hash HEX     Expected genesis record_hash (the chain identifier).
    --require-suite ID     Reject records weaker than this suite.
    --require-signatures   Fail if no key is registered, so signatures cannot be checked.

Exit code 0 when the chain is valid, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys

from firma.chain import load_chain_from_json, parse_actor_entries, verify_chain
from firma.crypto import SUITES, CryptoSuiteError, get_suite


def _load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        sys.exit(f"Error: file not found: {path}")
    except json.JSONDecodeError as e:
        sys.exit(f"Error: invalid JSON in {path}: {e}")


def main():
    parser = argparse.ArgumentParser(description="Verify a FIRMA chain.")
    parser.add_argument("chain")
    parser.add_argument("--keys")
    parser.add_argument("--genesis-hash")
    parser.add_argument("--require-suite", choices=sorted(SUITES))
    parser.add_argument("--require-signatures", action="store_true")
    args = parser.parse_args()

    data = _load_json(args.chain)
    if not isinstance(data, list):
        sys.exit("Error: expected a JSON array of records.")

    trusted = None
    if args.keys:
        try:
            trusted = parse_actor_entries(_load_json(args.keys))
        except ValueError as e:
            sys.exit(f"Error: bad keys file: {e}")
    if args.require_suite:
        try:
            get_suite(args.require_suite)
        except CryptoSuiteError as e:
            sys.exit(f"Error: {e}")

    try:
        records = load_chain_from_json(data)
    except (KeyError, TypeError) as e:
        sys.exit(f"Error: malformed record: {e}")
    result = verify_chain(records, trusted, args.require_suite, args.genesis_hash)
    print(result)

    ok = result.valid and (result.signatures_checked or not args.require_signatures)
    if result.valid and not ok:
        print("  ERROR: --require-signatures: no key registered, signatures not checked")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
