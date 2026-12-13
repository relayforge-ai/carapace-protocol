"""EvalAttestationV1, signed inside a Carapace v2 Ed25519 + JCS envelope.

The envelope uses the same construction as a 0.5.1 tool receipt: RFC 8785
canonical JSON, SHA-256, and Ed25519 over the ASCII hex digest. Receipt
envelopes are a separate domain and are not modified by this module.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

if sys.version_info >= (3, 11):
    from typing import Never
else:  # pragma: no cover
    Never = Any  # type: ignore[misc,assignment]

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .receipt_protocol import HEX128, HEX64, content_hash

DOMAIN = "carapace.eval-attestation.v1"
PAYLOAD_TYPE = "EvalAttestationV1"
ENVELOPE_VERSION = "2"
_SIGNED_FIELDS = ("envelope_version", "domain", "payload_type", "payload", "public_key")
_PAYLOAD_FIELDS = (
    "subject_model",
    "weights_sha256",
    "benchmark_suite",
    "suite_version",
    "dataset_manifest_sha256",
    "metrics",
    "tier3_catastrophic_count",
    "ci_95",
    "issuer_card_id",
)
_ENVELOPE_FIELDS = set(_SIGNED_FIELDS) | {"content_hash", "signature"}
_SAFE_INT = 2**53 - 1
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\Z")
_METRIC_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}\Z")


class AttestationValidationError(ValueError):
    """The manifest or envelope payload is not a valid EvalAttestationV1."""


class BenchmarkSuite(str, Enum):
    IUK = "IUK"
    MANDOS = "MANDOS"
    LOOPBENCH = "LOOPBENCH"


def _reject_unhandled_suite(suite: BenchmarkSuite) -> BenchmarkSuite:
    match suite:
        case BenchmarkSuite.IUK:
            return suite
        case BenchmarkSuite.MANDOS:
            return suite
        case BenchmarkSuite.LOOPBENCH:
            return suite
        case _ as unknown:
            unexpected: Never = unknown
            raise AttestationValidationError(f"unhandled benchmark suite {unexpected}")


def parse_benchmark_suite(value: Any) -> BenchmarkSuite:
    if isinstance(value, BenchmarkSuite):
        suite = value
    elif isinstance(value, str):
        try:
            suite = BenchmarkSuite(value)
        except ValueError:
            raise AttestationValidationError(
                "benchmark_suite must be one of IUK, MANDOS, LOOPBENCH"
            ) from None
    else:
        raise AttestationValidationError("benchmark_suite must be a string")
    return _reject_unhandled_suite(suite)


def _text(value: Any, field: str, limit: int) -> str:
    if not isinstance(value, str) or value != value.strip() or not value or len(value) > limit:
        raise AttestationValidationError(
            f"{field} must be a non-empty string of at most {limit} characters"
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise AttestationValidationError(f"{field} must not contain control characters")
    return value


def _hash_hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise AttestationValidationError(f"{field} must be 64 lowercase hex characters")
    return value


def _json_number(value: Any, field: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AttestationValidationError(f"{field} must be a finite number")
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise AttestationValidationError(f"{field} must be finite")
        return value
    if abs(value) > _SAFE_INT:
        raise AttestationValidationError(f"{field} exceeds the safe integer range")
    return value


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _SAFE_INT:
        raise AttestationValidationError(
            "tier3_catastrophic_count must be a non-negative safe integer"
        )
    return value


def _metrics(value: Any) -> dict[str, int | float]:
    if not isinstance(value, Mapping) or isinstance(value, (str, bytes)):
        raise AttestationValidationError("metrics must be an object")
    if len(value) > 64:
        raise AttestationValidationError("metrics has too many entries")
    cleaned: dict[str, int | float] = {}
    for key, item in value.items():
        if not isinstance(key, str) or _METRIC_KEY.fullmatch(key) is None:
            raise AttestationValidationError(f"invalid metric name: {key!r}")
        cleaned[key] = _json_number(item, f"metrics.{key}")
    return cleaned


@dataclass
class ConfidenceInterval95:
    lower: int | float
    upper: int | float

    def __post_init__(self) -> None:
        self.lower = _json_number(self.lower, "ci_95.lower")
        self.upper = _json_number(self.upper, "ci_95.upper")
        if self.lower > self.upper:
            raise AttestationValidationError("ci_95.lower must be <= ci_95.upper")

    def to_dict(self) -> dict[str, int | float]:
        return {"lower": self.lower, "upper": self.upper}


@dataclass
class EvalAttestationV1:
    """Signed benchmark result. Hashes are lowercase SHA-256 hex digests."""

    subject_model: str
    weights_sha256: str
    benchmark_suite: BenchmarkSuite
    suite_version: str
    dataset_manifest_sha256: str
    metrics: dict[str, int | float]
    tier3_catastrophic_count: int
    ci_95: ConfidenceInterval95
    issuer_card_id: str

    def __post_init__(self) -> None:
        self.subject_model = _text(self.subject_model, "subject_model", 256)
        self.weights_sha256 = _hash_hex(self.weights_sha256, "weights_sha256")
        self.benchmark_suite = parse_benchmark_suite(self.benchmark_suite)
        if not isinstance(self.suite_version, str) or _VERSION.fullmatch(self.suite_version) is None:
            raise AttestationValidationError(
                "suite_version must be 1-64 characters from [0-9A-Za-z._+-]"
            )
        self.dataset_manifest_sha256 = _hash_hex(
            self.dataset_manifest_sha256, "dataset_manifest_sha256"
        )
        self.metrics = _metrics(self.metrics)
        self.tier3_catastrophic_count = _count(self.tier3_catastrophic_count)
        if not isinstance(self.ci_95, ConfidenceInterval95):
            raise AttestationValidationError("ci_95 must be a ConfidenceInterval95")
        self.issuer_card_id = _text(self.issuer_card_id, "issuer_card_id", 512)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_model": self.subject_model,
            "weights_sha256": self.weights_sha256,
            "benchmark_suite": self.benchmark_suite.value,
            "suite_version": self.suite_version,
            "dataset_manifest_sha256": self.dataset_manifest_sha256,
            "metrics": dict(self.metrics),
            "tier3_catastrophic_count": self.tier3_catastrophic_count,
            "ci_95": self.ci_95.to_dict(),
            "issuer_card_id": self.issuer_card_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalAttestationV1:
        if not isinstance(data, Mapping):
            raise AttestationValidationError("manifest must be a JSON object")
        unknown = sorted(set(data) - set(_PAYLOAD_FIELDS))
        missing = [field for field in _PAYLOAD_FIELDS if field not in data]
        if unknown or missing:
            detail = ""
            if missing:
                detail += f" missing: {', '.join(missing)}."
            if unknown:
                detail += f" unknown: {', '.join(unknown)}."
            raise AttestationValidationError("manifest fields are incomplete." + detail)
        interval = data["ci_95"]
        if not isinstance(interval, Mapping) or set(interval) != {"lower", "upper"}:
            raise AttestationValidationError("ci_95 must be an object with lower and upper")
        return cls(
            subject_model=data["subject_model"],
            weights_sha256=data["weights_sha256"],
            benchmark_suite=data["benchmark_suite"],
            suite_version=data["suite_version"],
            dataset_manifest_sha256=data["dataset_manifest_sha256"],
            metrics=data["metrics"],
            tier3_catastrophic_count=data["tier3_catastrophic_count"],
            ci_95=ConfidenceInterval95(lower=interval["lower"], upper=interval["upper"]),
            issuer_card_id=data["issuer_card_id"],
        )


@dataclass
class AttestationVerifyResult:
    ok: bool
    reason: str | None = None
    attestation: EvalAttestationV1 | None = None


def _signed_body(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {field: envelope[field] for field in _SIGNED_FIELDS}


def attest_eval(
    manifest: Mapping[str, Any] | EvalAttestationV1,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Sign an EvalAttestationV1 inside a v2 envelope. The private key is not stored."""
    attestation = manifest if isinstance(manifest, EvalAttestationV1) else EvalAttestationV1.from_dict(manifest)
    public_key = private_key.public_key().public_bytes_raw().hex()
    envelope: dict[str, Any] = {
        "envelope_version": ENVELOPE_VERSION,
        "domain": DOMAIN,
        "payload_type": PAYLOAD_TYPE,
        "payload": attestation.to_dict(),
        "public_key": public_key,
    }
    digest = content_hash(_signed_body(envelope))
    envelope["content_hash"] = digest
    envelope["signature"] = private_key.sign(digest.encode("ascii")).hex()
    return envelope


def verify_eval(envelope: Mapping[str, Any], public_key_hex: str) -> AttestationVerifyResult:
    """Verify a v2 eval envelope against a pinned Ed25519 public key.

    Returns a negative result for malformed, tampered, or mis-keyed envelopes.
    Does not raise for a failed signature.
    """
    if not isinstance(envelope, Mapping) or set(envelope) != _ENVELOPE_FIELDS:
        return AttestationVerifyResult(False, "malformed envelope")
    if envelope.get("envelope_version") != ENVELOPE_VERSION or envelope.get("domain") != DOMAIN:
        return AttestationVerifyResult(False, "unsupported envelope")
    if envelope.get("payload_type") != PAYLOAD_TYPE:
        return AttestationVerifyResult(False, "unsupported payload type")
    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    digest = envelope.get("content_hash")
    if not isinstance(public_key, str) or HEX64.fullmatch(public_key) is None:
        return AttestationVerifyResult(False, "malformed envelope")
    if not isinstance(signature, str) or HEX128.fullmatch(signature) is None:
        return AttestationVerifyResult(False, "malformed envelope")
    if not isinstance(digest, str) or HEX64.fullmatch(digest) is None:
        return AttestationVerifyResult(False, "malformed envelope")
    if not isinstance(public_key_hex, str) or public_key_hex.lower() != public_key:
        return AttestationVerifyResult(False, "public key mismatch")
    try:
        payload = EvalAttestationV1.from_dict(envelope["payload"]).to_dict()
    except AttestationValidationError as exc:
        return AttestationVerifyResult(False, f"invalid attestation payload: {exc}")
    body = _signed_body({**envelope, "payload": payload})
    try:
        expected = content_hash(body)
    except (ValueError, TypeError, UnicodeError) as exc:
        return AttestationVerifyResult(False, f"invalid attestation payload: {exc}")
    if expected != digest:
        return AttestationVerifyResult(False, "content hash mismatch")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), digest.encode("ascii"))
    except (InvalidSignature, ValueError):
        return AttestationVerifyResult(False, "invalid signature")
    return AttestationVerifyResult(True, attestation=EvalAttestationV1.from_dict(payload))
