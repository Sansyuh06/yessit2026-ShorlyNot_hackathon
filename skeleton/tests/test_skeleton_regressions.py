"""Regression tests for packaging, QDS circuit verification, classifier, and API contracts."""

from pathlib import Path
import tomllib

from fastapi.testclient import TestClient

from shorlynot_skeleton.api.app import app
from shorlynot_skeleton.detect.classifier import QstdfClassifier
from shorlynot_skeleton.detect.tau import TauCalculator
from shorlynot_skeleton.models import SignatureBundle, TauPreset, ThreatLabel, VerifyResult
from shorlynot_skeleton.qds.protocol import QdsT1Protocol


def test_pennylane_declared_in_pyproject():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = [d.lower() for d in data["project"]["dependencies"]]
    assert any(d.startswith("pennylane") for d in deps), "pennylane must be declared in skeleton/pyproject.toml"


def test_qds_circuit_verify_mode_accepts_honest_signature():
    proto = QdsT1Protocol(p0=0.02, default_delta=0.01)
    bundle = proto.sign(payload_hash="cd" * 32, key_id="alice-key-1", n_checks=32, L=64)
    res = proto.verify(bundle=bundle, verifier_id="bob", delta=0.01, mode="circuit")
    assert res.candidate_accepted is True, f"Honest circuit verify failed: p_hat={res.mismatch_rate} > tau={res.tau}"


def test_qds_circuit_verify_mode_rejects_flipped_syndromes():
    proto = QdsT1Protocol(p0=0.0, default_delta=0.01)
    bundle = proto.sign(payload_hash="ef" * 32, key_id="alice-key-1", n_checks=32, L=64)
    flipped = [[1 - s[0], 1 - s[1]] for s in bundle.correction_bits]
    res = proto.verify(bundle=bundle, verifier_id="bob", delta=0.01, mode="circuit", override_syndromes=flipped)
    assert res.candidate_accepted is False
    assert res.mismatch_rate > res.tau


def test_classifier_standalone_key_binding_checks_values():
    clf = QstdfClassifier()
    bundle = SignatureBundle(
        payload_hash="aa" * 32,
        key_id="alice-key-1",
        nonce="standalone-key-check-1",
        bases=[0] * 128,
        correction_bits=[[0, 0]] * 64,
        n_checks=64,
        L=128,
    )
    vr = VerifyResult(candidate_accepted=True, mismatch_rate=0.0, mismatches=0, n_checks=64, tau=0.2097)
    res = clf.classify(bundle=bundle, verify_result=vr, claimed_signer=None, verifier_id="bob")
    assert res.label == ThreatLabel.OK


def test_tau_presets_match_hoeffding_formula():
    for preset in (TauPreset.STRICT, TauPreset.NORMAL, TauPreset.LENIENT):
        cfg = TauCalculator.PRESETS[preset]
        calc = TauCalculator.calculate_tau(p0=cfg["p0"], delta=cfg["delta"], n=cfg["n"])
        assert round(calc, 4) == cfg["tau"]


def test_status_pqc_description_and_sign_auth():
    client = TestClient(app)
    status = client.get("/v1/status")
    assert status.status_code == 200
    pqc_desc = status.json()["architecture"]["pqc_support"]
    assert "ML-KEM-768" in pqc_desc and "ML-DSA-44" in pqc_desc

    no_auth = client.post("/v1/sign", json={"payload_hash": "a" * 64, "key_id": "alice-key-1"})
    assert no_auth.status_code == 401
    bad_auth = client.post(
        "/v1/sign",
        headers={"X-API-Key": "wrong-key"},
        json={"payload_hash": "a" * 64, "key_id": "alice-key-1"},
    )
    assert bad_auth.status_code == 403
