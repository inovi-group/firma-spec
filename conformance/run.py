#!/usr/bin/env python3
"""Run the FIRMA conformance cases against any verifier.

    python conformance/run.py python validators/python/verify_chain.py
    python conformance/run.py node validators/javascript/firma-verify.mjs verify

The verifier is called as: <command...> <chain.json> [case args], from the
conformance/ folder. Its output must contain VALID or INVALID: the first
line that does gives the verdict. Exit code 0 if every case matches.
"""
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent


def verdict(output: str) -> str:
    for line in output.splitlines():
        if "INVALID" in line:
            return "INVALID"
        if "VALID" in line:
            return "VALID"
    return "NO VERDICT"


def main() -> int:
    cmd = sys.argv[1:]
    if not cmd:
        sys.exit(__doc__)
    cmd = [str(pathlib.Path(c).resolve()) if pathlib.Path(c).exists() else c for c in cmd]
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))["cases"]
    failed = 0
    for c in cases:
        r = subprocess.run([*cmd, c["chain"], *c["args"]], cwd=HERE, capture_output=True, text=True)
        got = verdict(r.stdout + r.stderr)
        ok = got == c["expect"]
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {c['name']:<40} expected {c['expect']:<8} got {got}")
    print(f"{len(cases) - failed}/{len(cases)} cases pass")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
