"""Spec §4.1: canonical JSON vectors, NaN refusal, coherence_score range."""
import json
import math
import pathlib

import pytest

from firma.chain import verify_chain
from firma.crypto import canonical_json, generate_keypair, sha3_512_hex
from firma.record import create_record

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "examples" / "canonical-json-vectors.json").read_text()
)["vectors"]


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_canonical_vectors(v):
    canon = canonical_json(json.loads(v["input"]))
    assert canon == v["canonical"]
    assert sha3_512_hex(canon) == v["sha3_512"]


def test_integer_and_float_differ():
    assert canonical_json(json.loads('{"a":1}')) != canonical_json(json.loads('{"a":1.0}'))


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_nan_and_infinity_refused(bad):
    with pytest.raises(ValueError):
        canonical_json({"x": bad})


@pytest.mark.parametrize("score", [-0.01, 1.5, True, "0.5"])
def test_create_record_rejects_score_out_of_range(score):
    with pytest.raises(ValueError):
        create_record(record_type="DR", actor_id="a", content={}, signing_key=generate_keypair()[0],
                      predecessor_hash=None, coherence_score=score)


def test_verifier_rejects_score_out_of_range():
    rec = create_record(record_type="CR", actor_id="a", content={}, signing_key=generate_keypair()[0],
                        predecessor_hash=None, coherence_score=0.5)
    rec.coherence_score = 1.5  # outside the hash: only the range check catches it
    result = verify_chain([rec])
    assert not result.valid
    assert any("coherence_score" in e for e in result.errors)
