"""The Python reference passes every conformance case (conformance/cases.json)."""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_reference_passes_all_conformance_cases():
    r = subprocess.run(
        [sys.executable, str(ROOT / "conformance" / "run.py"), sys.executable,
         str(ROOT / "validators" / "python" / "verify_chain.py")],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr
