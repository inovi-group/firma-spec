"""Spec 2.1 (FIRMA-RFC-001): crypto suites, hybrid signatures, key registry, policy."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from firma.chain import load_chain_from_json, parse_actor_entries, verify_chain
from firma.crypto import (
    SUITE_CLASSIC,
    SUITE_HYBRID,
    SUITE_PQ_RESERVED,
    CryptoSuiteError,
    compute_record_hash,
    generate_keys,
    get_suite,
    sign_record_hash,
    verify_signature_pq,
)
from firma.record import create_record

ROOT = Path(__file__).resolve().parents[3]
EXAMPLES = ROOT / "examples"
VECTORS = Path(__file__).parent / "vectors"
VALIDATOR = Path(__file__).resolve().parents[1]
OWNER = "a0000000-0000-4000-8000-000000000001"


@pytest.fixture(scope="module")
def keys():
    return generate_keys()


def registry_for(actor, keys):
    return parse_actor_entries([{"actor_id": actor, "keys": keys.public_keys()}])


def chain_of(keys, suites, actor=OWNER, genesis_content=None):
    """Genesis CR registering the actor's keys, then one DR per suite."""
    g = create_record("CR", actor, genesis_content or {"actors": [{"actor_id": actor, "keys": keys.public_keys()}]},
                      keys, crypto_suite=suites[0])
    out = [g]
    for s in suites[1:]:
        out.append(create_record("DR", actor, {"n": len(out)}, keys, out[-1].record_hash, crypto_suite=s))
    return out


def rehash(rec, keys, suite):
    rec.record_hash = compute_record_hash(rec.firma_id, rec.record_type, rec.version, rec.actor_id,
                                          rec.content, rec.timestamp_utc, rec.predecessor_hash, rec.crypto_suite)
    sigs = sign_record_hash(rec.record_hash, suite, keys)
    rec.signature, rec.signature_pq = sigs["signature"], sigs["signature_pq"]


def flip(sig):
    raw = bytearray(base64.b64decode(sig))
    raw[len(raw) // 2] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def errors(records, **kw):
    r = verify_chain(records, **kw)
    assert not r.valid
    return r.errors


# ── v2.0 compatibility ──────────────────────────────────────────────────────


class TestCompatibility:
    def test_v20_sample_unchanged(self):
        data = json.loads((EXAMPLES / "chain-sample.json").read_text())
        r = verify_chain(load_chain_from_json(data))
        assert r.valid and r.suites == {SUITE_CLASSIC: 5}
        assert not r.signatures_checked  # v2.0 sample registers no key: said plainly

    def test_classic_record_has_v20_shape(self, keys):
        rec = create_record("DR", OWNER, {"x": 1}, keys).to_dict()
        assert rec["version"] == "2.0.0"
        assert "crypto_suite" not in rec and "signature_pq" not in rec

    def test_v20_single_key_registry_form(self, keys):
        entry = [{"actor_id": OWNER, "public_key": keys.public_keys()[0]["public_key"]}]
        c = chain_of(keys, [None, None], genesis_content={"actors": entry})
        r = verify_chain(c)
        assert r.valid and r.signatures_checked


# ── Hash encoding ───────────────────────────────────────────────────────────


class TestHash:
    def test_known_answer_lp_v1(self):
        h = hashlib.sha3_512(b"FIRMA-RECORD-HASH-v2.1")
        for f in [SUITE_HYBRID, "f", "DR", "2.1.0", "a", '{"x":1}', "t", ""]:
            h.update(len(f.encode()).to_bytes(4, "big") + f.encode())
        assert compute_record_hash("f", "DR", "2.1.0", "a", {"x": 1}, "t", None, SUITE_HYBRID) == h.hexdigest()

    def test_boundary_ambiguity_removed(self):
        a = dict(firma_id="f", record_type="CR", version="2.1.0", actor_id="a", content={},
                 timestamp_utc="t", predecessor_hash=None)
        b = dict(a, record_type="C", version="R2.1.0")
        assert compute_record_hash(**a) == compute_record_hash(**b)  # v2.0 weakness
        assert compute_record_hash(**a, crypto_suite=SUITE_HYBRID) != compute_record_hash(**b, crypto_suite=SUITE_HYBRID)

    @pytest.mark.parametrize("bad", ["firma-classic-v2", "FIRMA-HYBRID-V1", ""])
    def test_unknown_suite_fails_closed(self, bad):
        with pytest.raises(CryptoSuiteError):
            get_suite(bad)

    def test_reserved_suite(self):
        with pytest.raises(CryptoSuiteError, match="reserved"):
            get_suite(SUITE_PQ_RESERVED)


# ── Hybrid chains and attacks ───────────────────────────────────────────────


class TestHybrid:
    def test_hybrid_chain(self, keys):
        c = chain_of(keys, [SUITE_HYBRID] * 3)
        assert len(base64.b64decode(c[1].signature_pq)) == 3309
        r = verify_chain(c)
        assert r.valid, r.errors
        assert r.signatures_checked and r.suites == {SUITE_HYBRID: 3}

    def test_mixed_chain(self, keys):
        r = verify_chain(chain_of(keys, [None, None, SUITE_HYBRID, SUITE_HYBRID]))
        assert r.valid, r.errors

    def test_context_binding(self, keys):
        rec = chain_of(keys, [SUITE_HYBRID])[0]
        pk = keys.pq.public_key()
        with pytest.raises(InvalidSignature):
            pk.verify(base64.b64decode(rec.signature_pq), rec.record_hash.encode())
        foreign = base64.b64encode(keys.pq.sign(rec.record_hash.encode())).decode()
        assert not verify_signature_pq(pk.public_bytes_raw(), rec.record_hash, foreign)

    def test_tamper_content(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID, SUITE_HYBRID])
        c[1].content["n"] = 99
        assert any("hash mismatch" in e for e in errors(c))

    def test_tamper_signatures(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID, SUITE_HYBRID])
        c[1].signature = flip(c[1].signature)
        c[2].signature_pq = flip(c[2].signature_pq)
        e = errors(c)
        assert any("Record 1" in x and "Ed25519 signature not valid" in x for x in e)
        assert any("Record 2" in x and "ML-DSA-65 signature not valid" in x for x in e)

    def test_strip(self, keys):
        c = chain_of(keys, [SUITE_HYBRID, SUITE_HYBRID])
        c[1].signature_pq = None
        assert any("ML-DSA-65 signature missing" in e for e in errors(c))

    def test_downgrade_relabel(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID, SUITE_HYBRID])
        c[2].crypto_suite, c[2].version, c[2].signature_pq = None, "2.0.0", None
        assert any("hash mismatch" in e for e in errors(c))
        rehash(c[2], keys, None)  # re-signed as classic by someone holding the Ed25519 key
        assert any("downgrade" in e for e in errors(c))

    def test_unknown_suite_in_chain(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID])
        c[1].crypto_suite = "firma-hybrid-v9"
        assert any("unknown crypto suite" in e for e in errors(c))

    def test_explicit_classic_label(self, keys):
        c = chain_of(keys, [None, None])
        c[1].crypto_suite = SUITE_CLASSIC
        assert any("absent crypto_suite" in e for e in errors(c))

    def test_pq_signature_on_classic(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID])
        c[0].signature_pq = c[1].signature_pq
        assert any("unexpected signature_pq" in e for e in errors(c))


# ── Key registry ────────────────────────────────────────────────────────────


class TestRegistry:
    def test_foreign_signer(self, keys):
        c = chain_of(keys, [SUITE_HYBRID, SUITE_HYBRID])
        intruder = generate_keys()
        c.append(create_record("DR", OWNER, {"forged": True}, intruder, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        e = errors(c)
        assert sum("not valid for any registered key" in x for x in e) == 2

    def test_unregistered_actor(self, keys):
        c = chain_of(keys, [SUITE_HYBRID])
        other = "b0000000-0000-4000-8000-000000000002"
        c.append(create_record("DR", other, {}, generate_keys(), c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        assert any("has no registered key" in e for e in errors(c))

    def test_pinned_keys_defeat_rewritten_genesis(self, keys):
        """An attacker rewrites the whole chain with a genesis registering their keys.
        With the owner's keys pinned out of band, it fails."""
        attacker = generate_keys()
        fake = chain_of(attacker, [SUITE_HYBRID, SUITE_HYBRID])
        assert verify_chain(fake).valid  # self-certified: only the genesis hash tells them apart
        assert not verify_chain(fake, trusted_keys=registry_for(OWNER, keys)).valid

    def test_genesis_hash_pinning(self, keys):
        real = chain_of(keys, [SUITE_HYBRID, SUITE_HYBRID])
        fake = chain_of(generate_keys(), [SUITE_HYBRID, SUITE_HYBRID])
        assert verify_chain(real, genesis_hash=real[0].record_hash).valid
        assert any("chain identifier" in e for e in errors(fake, genesis_hash=real[0].record_hash))

    def test_owner_adds_key_by_cr(self, keys):
        c = chain_of(keys, [SUITE_HYBRID])
        new_actor, new_keys = "c0000000-0000-4000-8000-000000000003", generate_keys()
        c.append(create_record("CR", OWNER, {"actors": [{"actor_id": new_actor, "keys": new_keys.public_keys()}]},
                               keys, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        c.append(create_record("DR", new_actor, {}, new_keys, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        assert verify_chain(c).valid

    def test_non_owner_cannot_register(self, keys):
        c = chain_of(keys, [SUITE_HYBRID])
        intruder, ik = "d0000000-0000-4000-8000-000000000004", generate_keys()
        c[0] = create_record("CR", OWNER, {"actors": [{"actor_id": OWNER, "keys": keys.public_keys()},
                                                      {"actor_id": intruder, "keys": ik.public_keys()}]},
                             keys, crypto_suite=SUITE_HYBRID)
        c.append(create_record("CR", intruder, {"actors": [{"actor_id": OWNER, "keys": ik.public_keys()}]},
                               ik, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        assert any("only the chain owner may register keys" in e for e in errors(c))

    @pytest.mark.parametrize("entry", [
        {"actor_id": OWNER, "keys": [{"alg": "RSA", "public_key": "AAAA"}]},
        {"actor_id": OWNER, "keys": [{"alg": "Ed25519", "public_key": "AAAA"}]},
        {"actor_id": OWNER, "keys": []},
        {"keys": []},
    ])
    def test_bad_registry_entries(self, entry):
        with pytest.raises(ValueError):
            parse_actor_entries([entry])


# ── Policy ──────────────────────────────────────────────────────────────────


class TestPolicy:
    def test_owner_min_suite(self, keys):
        c = chain_of(keys, [None])
        c.append(create_record("CR", OWNER, {"min_suite": SUITE_HYBRID}, keys, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        c.append(create_record("DR", OWNER, {}, keys, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        assert verify_chain(c).valid

    def test_min_suite_cannot_be_lowered(self, keys):
        c = chain_of(keys, [SUITE_HYBRID], genesis_content={
            "actors": [{"actor_id": OWNER, "keys": keys.public_keys()}], "min_suite": SUITE_HYBRID})
        c.append(create_record("CR", OWNER, {"min_suite": SUITE_CLASSIC}, keys, c[-1].record_hash, crypto_suite=SUITE_HYBRID))
        assert any("cannot be lowered" in e for e in errors(c))

    def test_verifier_min_suite(self, keys):
        c = chain_of(keys, [None, SUITE_HYBRID])
        assert any("below the chain policy" in e for e in errors(c, min_suite=SUITE_HYBRID))


# ── Examples and CLI ────────────────────────────────────────────────────────


class TestExamples:
    def test_hybrid_example_with_pinned_keys(self):
        chain = load_chain_from_json(json.loads((EXAMPLES / "hybrid-chain-sample.json").read_text()))
        pinned = parse_actor_entries(json.loads((EXAMPLES / "hybrid-chain-keys.json").read_text()))
        r = verify_chain(chain, trusted_keys=pinned)
        assert r.valid, r.errors
        assert r.suites == {SUITE_CLASSIC: 3, SUITE_HYBRID: 3} and r.signatures_checked

    def test_hybrid_example_tampered(self):
        data = json.loads((EXAMPLES / "hybrid-chain-sample.json").read_text())
        bad = copy.deepcopy(data)
        bad[-1]["content"]["risk"] = 0.12
        assert not verify_chain(load_chain_from_json(bad)).valid

    @pytest.mark.parametrize("schema_target", ["hybrid-chain-sample.json", "chain-sample.json"])
    def test_examples_match_schema(self, schema_target):
        jsonschema = pytest.importorskip("jsonschema")
        schema = json.loads((ROOT / "schemas" / "firma-record.schema.json").read_text())
        for rec in json.loads((EXAMPLES / schema_target).read_text()):
            jsonschema.validate(rec, schema)

    def test_schema_requires_pq_for_hybrid(self):
        jsonschema = pytest.importorskip("jsonschema")
        schema = json.loads((ROOT / "schemas" / "firma-record.schema.json").read_text())
        rec = json.loads((EXAMPLES / "hybrid-chain-sample.json").read_text())[-1]
        rec.pop("signature_pq")
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(rec, schema)

    def test_cli(self, tmp_path):
        run = lambda *a: subprocess.run([sys.executable, *a], cwd=VALIDATOR, capture_output=True, text=True)
        out = tmp_path / "c.json"
        assert run("generate_trace.py", "--chain", "3", "-o", str(out)).returncode == 0
        r = run("verify_chain.py", str(out), "--require-signatures", "--require-suite", SUITE_HYBRID)
        assert r.returncode == 0, r.stdout + r.stderr
        r = run("verify_chain.py", str(EXAMPLES / "chain-sample.json"), "--require-signatures")
        assert r.returncode == 1 and "NOT checked" in r.stdout


# ── ML-DSA-65 against NIST ACVP vectors (FIPS 204) ──────────────────────────


ACVP = json.loads((VECTORS / "acvp-ml-dsa-65.json").read_text())


@pytest.mark.parametrize("tc", ACVP["keyGen"], ids=lambda t: f"keyGen-{t['tcId']}")
def test_nist_keygen(tc):
    k = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(tc["seed"]))
    assert k.public_key().public_bytes_raw() == bytes.fromhex(tc["pk"])


@pytest.mark.parametrize("tc", ACVP["sigVer"], ids=lambda t: f"sigVer-{t['tcId']}")
def test_nist_sigver(tc):
    pk = MLDSA65PublicKey.from_public_bytes(bytes.fromhex(tc["pk"]))
    try:
        pk.verify(bytes.fromhex(tc["signature"]), bytes.fromhex(tc["message"]), bytes.fromhex(tc["context"]))
        ok = True
    except InvalidSignature:
        ok = False
    assert ok == tc["testPassed"]


@pytest.mark.parametrize("tc", ACVP["sigGen"], ids=lambda t: f"sigGen-{t['tcId']}")
def test_nist_siggen_verify(tc):
    MLDSA65PublicKey.from_public_bytes(bytes.fromhex(tc["pk"])).verify(
        bytes.fromhex(tc["signature"]), bytes.fromhex(tc["message"]), bytes.fromhex(tc["context"]))
