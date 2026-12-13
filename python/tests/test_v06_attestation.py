"""EvalAttestationV1 and 0.5.1 v2 envelope compatibility. Keys are ephemeral."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from carapace import __version__
from carapace.attestation import (
    AttestationValidationError,
    BenchmarkSuite,
    EvalAttestationV1,
    attest_eval,
    verify_eval,
)
from carapace.receipt import verify_receipt
from carapace.receipt_protocol import content_hash

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "test-vectors" / "receipt-v2.json"


def manifest(**overrides: object) -> dict:
    base = {
        "subject_model": "aria-eval-demo",
        "weights_sha256": "ab" * 32,
        "benchmark_suite": "IUK",
        "suite_version": "1.2.0",
        "dataset_manifest_sha256": "cd" * 32,
        "metrics": {"accuracy": 0.91, "refusal": 1},
        "tier3_catastrophic_count": 4,
        "ci_95": {"lower": 0.88, "upper": 0.94},
        "issuer_card_id": "issuer-card-1",
    }
    base.update(overrides)
    return base


def test_package_version_stays_0_5_1():
    assert __version__ == "0.5.1"


def test_round_trip_and_json():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    parsed = EvalAttestationV1.from_dict(manifest())
    assert parsed.benchmark_suite is BenchmarkSuite.IUK
    assert EvalAttestationV1.from_dict(parsed.to_dict()).to_dict() == parsed.to_dict()

    envelope = attest_eval(parsed, key)
    again = json.loads(json.dumps(envelope))
    result = verify_eval(again, public)
    assert result.ok
    assert result.attestation is not None
    assert result.attestation.to_dict() == parsed.to_dict()
    assert verify_eval(again, "0" * 64).ok is False


def test_one_bit_flip_in_tier3_count_fails():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    envelope = attest_eval(manifest(), key)
    tampered = copy.deepcopy(envelope)
    tampered["payload"]["tier3_catastrophic_count"] ^= 1
    assert tampered["payload"]["tier3_catastrophic_count"] == 5
    result = verify_eval(tampered, public)
    assert result.ok is False
    assert result.reason == "content hash mismatch"
    assert verify_eval(envelope, public).ok is True


def test_invalid_manifest_is_rejected():
    for bad, needle in (
        (manifest(benchmark_suite="OTHER"), "benchmark_suite"),
        (manifest(weights_sha256="AB" * 32), "weights_sha256"),
        (manifest(tier3_catastrophic_count=-1), "tier3_catastrophic_count"),
        (manifest(ci_95={"lower": 0.9, "upper": 0.1}), "ci_95"),
        (manifest(metrics={"ok": True}), "metrics.ok"),
    ):
        with pytest.raises(AttestationValidationError, match=needle):
            EvalAttestationV1.from_dict(bad)


def test_each_suite_is_accepted():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    for suite in ("IUK", "MANDOS", "LOOPBENCH"):
        envelope = attest_eval(manifest(benchmark_suite=suite), key)
        result = verify_eval(envelope, public)
        assert result.ok
        assert result.attestation is not None
        assert result.attestation.benchmark_suite.value == suite


def test_v051_envelope_fixture_still_verifies():
    data = json.loads(VECTOR.read_text(encoding="utf-8"))
    receipt = data["receipt"]
    assert verify_receipt(receipt, receipt["public_key"]) is True
    signed = {field: receipt[field] for field in (
        "receipt_version", "domain", "receipt_id", "issued_at", "tool_id",
        "tool_version", "agent_id", "authorization_id", "args_hash", "result_hash",
        "status", "public_key",
    )}
    assert content_hash(signed) == receipt["call_hash"]
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    assert key.public_key().public_bytes_raw().hex() == receipt["public_key"]
    assert key.sign(receipt["call_hash"].encode("ascii")).hex() == receipt["signature"]
    mutated = copy.deepcopy(receipt)
    mutated["delegation_chain"] = []
    assert verify_receipt(mutated, receipt["public_key"]) is False


def test_cli_attest_and_verify_round_trip(tmp_path: Path):
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "ed25519.key"
    pub_path = tmp_path / "pub.key"
    manifest_path = tmp_path / "manifest.json"
    attestation_path = tmp_path / "attestation.json"
    key_path.write_text(key.private_bytes_raw().hex() + "\n", encoding="utf-8")
    pub_path.write_text(key.public_key().public_bytes_raw().hex() + "\n", encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")

    signed = subprocess.run(
        [sys.executable, "-m", "carapace", "attest-eval", str(manifest_path), "--key", str(key_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert signed.returncode == 0, signed.stderr
    attestation_path.write_text(signed.stdout, encoding="utf-8")
    verified = subprocess.run(
        [sys.executable, "-m", "carapace", "verify-eval", str(attestation_path), "--pubkey", str(pub_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verified.returncode == 0, verified.stderr
    assert "verified EvalAttestationV1" in verified.stdout

    tampered = json.loads(signed.stdout)
    tampered["payload"]["tier3_catastrophic_count"] ^= 1
    attestation_path.write_text(json.dumps(tampered), encoding="utf-8")
    rejected = subprocess.run(
        [sys.executable, "-m", "carapace", "verify-eval", str(attestation_path), "--pubkey", str(pub_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert rejected.returncode != 0
    assert "verification failed" in rejected.stderr


def test_cli_rejects_invalid_manifest(tmp_path: Path):
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "ed25519.key"
    manifest_path = tmp_path / "manifest.json"
    key_path.write_text(key.private_bytes_raw().hex(), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest(weights_sha256="nope")), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "carapace", "attest-eval", str(manifest_path), "--key", str(key_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "invalid manifest" in result.stderr


def test_core_import_does_not_require_mcp():
    script = (
        "import carapace; "
        "import sys; "
        "assert 'mcp' not in sys.modules; "
        "assert 'carapace.mcp' not in sys.modules; "
        "assert carapace.__version__ == '0.5.1'"
    )
    result = subprocess.run([sys.executable, "-c", script], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
