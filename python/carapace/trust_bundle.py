"""OfflineTrustBundleV1 for air-gapped Purdue L2/L3 verification.

Trusted issuer public keys, pinned agent cards, and a timestamped signed
revocation snapshot. Verification performs zero network I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .attestation import DOMAIN as ATTESTATION_DOMAIN
from .attestation import PAYLOAD_TYPE as ATTESTATION_PAYLOAD
from .attestation import verify_eval
from .receipt import verify_receipt
from .receipt_protocol import DOMAIN as RECEIPT_DOMAIN
from .receipt_protocol import HEX128, HEX64, content_hash, json_snapshot
from .wimse import DOMAIN as WIMSE_DOMAIN
from .wimse import (
    MAX_CLOCK_SKEW_SECONDS,
    leaf_aliases,
    parse_rfc3339,
    verify_delegation_chain_envelope,
)

DOMAIN = "carapace.offline-trust-bundle.v1"
PAYLOAD_TYPE = "OfflineTrustBundleV1"
ENVELOPE_VERSION = "2"

_SIGNED_FIELDS = ("envelope_version", "domain", "payload_type", "payload", "public_key")
_ENVELOPE_FIELDS = set(_SIGNED_FIELDS) | {"content_hash", "signature"}
_PAYLOAD_FIELDS = (
    "issuer_public_keys",
    "pinned_cards",
    "revocation_snapshot",
    "issued_at",
    "valid_until",
)
_REVOCATION_FIELDS = (
    "revocation_epoch",
    "revoked_card_ids",
    "revoked_attestation_ids",
    "valid_until",
)
_SAFE_INT = 2**53 - 1
_ID = re.compile(r"[A-Za-z0-9_.:/-]{1,512}\Z")


class TrustBundleValidationError(ValueError):
    """OfflineTrustBundleV1 payload or envelope is malformed."""


@dataclass
class OfflineVerifyResult:
    ok: bool
    reason: str | None = None
    kind: str | None = None
    revocation_checked: bool = False
    network_used: bool = False


def _iso(value: Any, field: str) -> str:
    _parse_time(value, field)
    return value


def _parse_time(value: Any, field: str = "timestamp") -> datetime:
    parsed = parse_rfc3339(value)
    if parsed is None:
        raise TrustBundleValidationError(f"{field} must be an RFC 3339 timestamp with timezone")
    return parsed


def _revocable_id(value: Any, field: str) -> str:
    """Accept every hop identifier a chain can carry, so each one can be revoked.

    The previous ``[A-Za-z0-9_.:/-]`` set rejected percent-encoded WIMSE ids,
    query strings, and other URIs ``parse_hop`` allows. Those hops then could
    not appear on the revocation list.
    """
    if not isinstance(value, str) or value != value.strip() or not value or len(value) > 512:
        raise TrustBundleValidationError(f"{field} entries must be non-empty identifiers")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise TrustBundleValidationError(f"{field} entries must be non-empty identifiers")
    return value


def _id_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list):
        raise TrustBundleValidationError(f"{field} must be an array")
    if len(value) > 10_000:
        raise TrustBundleValidationError(f"{field} has too many entries")
    return [_revocable_id(item, field) for item in value]


def _public_keys(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise TrustBundleValidationError("issuer_public_keys must be a non-empty array")
    if len(value) > 64:
        raise TrustBundleValidationError("issuer_public_keys has too many entries")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str) or HEX64.fullmatch(item) is None:
            raise TrustBundleValidationError("issuer_public_keys must be 64 lowercase hex characters")
        cleaned.append(item)
    return cleaned


def _pinned_cards(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise TrustBundleValidationError("pinned_cards must be an array")
    if len(value) > 10_000:
        raise TrustBundleValidationError("pinned_cards has too many entries")
    cards: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise TrustBundleValidationError("pinned_cards entries must be objects")
        card_id = item.get("id")
        if not isinstance(card_id, str) or _ID.fullmatch(card_id) is None:
            raise TrustBundleValidationError("pinned card id is required")
        owner = item.get("owner")
        if not isinstance(owner, Mapping) or not isinstance(owner.get("public_key"), str):
            raise TrustBundleValidationError("pinned card owner.public_key is required")
        if HEX64.fullmatch(owner["public_key"].lower()) is None:
            raise TrustBundleValidationError("pinned card owner.public_key must be 64 hex characters")
        # Preserve the card dict as provided (caller may include signature for local checks).
        cards.append(dict(item))
    return cards


def parse_revocation_snapshot(data: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(data, Mapping) or set(data) != set(_REVOCATION_FIELDS):
        raise TrustBundleValidationError("revocation_snapshot fields are incomplete or unknown")
    epoch = data["revocation_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0 or epoch > _SAFE_INT:
        raise TrustBundleValidationError("revocation_epoch must be a non-negative safe integer")
    return {
        "revocation_epoch": epoch,
        "revoked_card_ids": _id_list(data["revoked_card_ids"], "revoked_card_ids"),
        "revoked_attestation_ids": _id_list(
            data["revoked_attestation_ids"], "revoked_attestation_ids"
        ),
        "valid_until": _iso(data["valid_until"], "valid_until"),
    }


def parse_trust_bundle_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise TrustBundleValidationError("payload must be a JSON object")
    unknown = sorted(set(data) - set(_PAYLOAD_FIELDS))
    missing = [field for field in _PAYLOAD_FIELDS if field not in data]
    if unknown or missing:
        detail = ""
        if missing:
            detail += f" missing: {', '.join(missing)}."
        if unknown:
            detail += f" unknown: {', '.join(unknown)}."
        raise TrustBundleValidationError("payload fields are incomplete." + detail)
    snapshot = data["revocation_snapshot"]
    if not isinstance(snapshot, Mapping):
        raise TrustBundleValidationError("revocation_snapshot must be an object")
    issued_at = _iso(data["issued_at"], "issued_at")
    valid_until = _iso(data["valid_until"], "valid_until")
    if _parse_time(valid_until) <= _parse_time(issued_at):
        raise TrustBundleValidationError("valid_until must be after issued_at")
    parsed_snapshot = parse_revocation_snapshot(snapshot)
    if parsed_snapshot["valid_until"] != valid_until:
        raise TrustBundleValidationError(
            "revocation_snapshot.valid_until must equal bundle valid_until"
        )
    return {
        "issuer_public_keys": _public_keys(data["issuer_public_keys"]),
        "pinned_cards": _pinned_cards(data["pinned_cards"]),
        "revocation_snapshot": parsed_snapshot,
        "issued_at": issued_at,
        "valid_until": valid_until,
    }


def _signed_body(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {field: envelope[field] for field in _SIGNED_FIELDS}


def create_offline_trust_bundle(
    *,
    issuer_public_keys: Sequence[str],
    pinned_cards: Sequence[Mapping[str, Any]],
    revoked_card_ids: Sequence[str] | None = None,
    revoked_attestation_ids: Sequence[str] | None = None,
    revocation_epoch: int = 1,
    valid_hours: float = 24.0,
    private_key: Ed25519PrivateKey,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Create a deterministic signed OfflineTrustBundleV1. Private key is not stored."""
    if valid_hours <= 0 or valid_hours > 24 * 30:
        raise TrustBundleValidationError("valid_hours must be in (0, 720]")
    now = datetime.now(timezone.utc)
    issued = issued_at or now.isoformat().replace("+00:00", "Z")
    valid_until = (_parse_time(issued, "issued_at") + timedelta(hours=valid_hours)).isoformat().replace(
        "+00:00", "Z"
    )
    payload = parse_trust_bundle_payload(
        {
            "issuer_public_keys": [key.lower() for key in issuer_public_keys],
            "pinned_cards": [dict(card) for card in pinned_cards],
            "revocation_snapshot": {
                "revocation_epoch": revocation_epoch,
                "revoked_card_ids": list(revoked_card_ids or ()),
                "revoked_attestation_ids": list(revoked_attestation_ids or ()),
                "valid_until": valid_until,
            },
            "issued_at": issued,
            "valid_until": valid_until,
        }
    )
    public_key = private_key.public_key().public_bytes_raw().hex()
    if public_key not in payload["issuer_public_keys"]:
        # Signing key must be one of the trusted issuers listed in the bundle.
        payload["issuer_public_keys"] = sorted({*payload["issuer_public_keys"], public_key})
    envelope: dict[str, Any] = {
        "envelope_version": ENVELOPE_VERSION,
        "domain": DOMAIN,
        "payload_type": PAYLOAD_TYPE,
        "payload": payload,
        "public_key": public_key,
    }
    digest = content_hash(_signed_body(envelope))
    envelope["content_hash"] = digest
    envelope["signature"] = private_key.sign(digest.encode("ascii")).hex()
    return envelope


def verify_offline_trust_bundle(
    envelope: Mapping[str, Any],
    *,
    public_key_hex: str,
    now: datetime | None = None,
) -> OfflineVerifyResult:
    """Verify bundle signature and validity window under a pinned signer key. No network I/O."""
    if not isinstance(public_key_hex, str) or re.fullmatch(r"[0-9a-fA-F]{64}", public_key_hex) is None:
        return OfflineVerifyResult(False, "pinned public key is required", kind="bundle")
    envelope = json_snapshot(envelope)
    if not isinstance(envelope, Mapping) or set(envelope) != _ENVELOPE_FIELDS:
        return OfflineVerifyResult(False, "malformed envelope", kind="bundle")
    if envelope.get("envelope_version") != ENVELOPE_VERSION or envelope.get("domain") != DOMAIN:
        return OfflineVerifyResult(False, "unsupported envelope", kind="bundle")
    if envelope.get("payload_type") != PAYLOAD_TYPE:
        return OfflineVerifyResult(False, "unsupported payload type", kind="bundle")

    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    digest = envelope.get("content_hash")
    if not isinstance(public_key, str) or HEX64.fullmatch(public_key) is None:
        return OfflineVerifyResult(False, "malformed envelope", kind="bundle")
    if not isinstance(signature, str) or HEX128.fullmatch(signature) is None:
        return OfflineVerifyResult(False, "malformed envelope", kind="bundle")
    if not isinstance(digest, str) or HEX64.fullmatch(digest) is None:
        return OfflineVerifyResult(False, "malformed envelope", kind="bundle")
    if public_key_hex.lower() != public_key:
        return OfflineVerifyResult(False, "public key mismatch", kind="bundle")

    try:
        payload = parse_trust_bundle_payload(envelope["payload"])
    except TrustBundleValidationError as exc:
        return OfflineVerifyResult(False, f"invalid bundle payload: {exc}", kind="bundle")

    if public_key not in payload["issuer_public_keys"]:
        return OfflineVerifyResult(False, "signing key not in issuer_public_keys", kind="bundle")

    body = _signed_body({**envelope, "payload": payload})
    try:
        expected = content_hash(body)
    except (ValueError, TypeError, UnicodeError) as exc:
        return OfflineVerifyResult(False, f"invalid bundle payload: {exc}", kind="bundle")
    if expected != digest:
        return OfflineVerifyResult(False, "content hash mismatch", kind="bundle")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), digest.encode("ascii"))
    except (InvalidSignature, ValueError):
        return OfflineVerifyResult(False, "invalid signature", kind="bundle")

    clock = now or datetime.now(timezone.utc)
    if clock + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS) < _parse_time(payload["issued_at"]):
        return OfflineVerifyResult(False, "trust bundle not yet valid", kind="bundle")
    if clock >= _parse_time(payload["valid_until"]):
        return OfflineVerifyResult(False, "trust bundle expired", kind="bundle")
    return OfflineVerifyResult(True, kind="bundle", revocation_checked=True)


def _card_lookup(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {card["id"]: card for card in payload["pinned_cards"] if isinstance(card.get("id"), str)}


def verify_offline(
    document: Mapping[str, Any],
    bundle: Mapping[str, Any],
    *,
    trusted_bundle_keys: Sequence[str],
    now: datetime | None = None,
) -> OfflineVerifyResult:
    """Verify a receipt, eval attestation, or WIMSE chain against a trust bundle.

    ``trusted_bundle_keys`` pins the hex Ed25519 keys allowed to sign the
    bundle. A bundle lists its own signer as trusted, so without this pin any
    self-made bundle would verify. Performs zero network calls. Rejects
    expired bundles, revoked ids, and one-bit-tampered bundles/documents.
    """
    if isinstance(trusted_bundle_keys, (str, bytes)) or not isinstance(trusted_bundle_keys, Sequence):
        raise TypeError("trusted_bundle_keys must be a sequence of hex public keys")
    # Freeze first. A mapping can return the pinned key on one read and the
    # attacker's key on the next; the signature would then verify the attacker.
    bundle = json_snapshot(bundle)
    document = json_snapshot(document)
    pinned = {key.lower() for key in trusted_bundle_keys if isinstance(key, str)}
    signer = bundle.get("public_key") if isinstance(bundle, Mapping) else None
    if not isinstance(signer, str) or signer.lower() not in pinned:
        return OfflineVerifyResult(False, "bundle signer is not a pinned trust anchor", kind="bundle")
    bundle_result = verify_offline_trust_bundle(bundle, public_key_hex=signer.lower(), now=now)
    if not bundle_result.ok:
        return OfflineVerifyResult(False, bundle_result.reason, kind="bundle", network_used=False)

    assert isinstance(bundle, Mapping)
    payload = parse_trust_bundle_payload(bundle["payload"])
    revoked_cards = set(payload["revocation_snapshot"]["revoked_card_ids"])
    revoked_attestations = set(payload["revocation_snapshot"]["revoked_attestation_ids"])
    trusted_keys = set(payload["issuer_public_keys"])
    cards = _card_lookup(payload)

    domain = document.get("domain") if isinstance(document, Mapping) else None

    if domain == RECEIPT_DOMAIN or (
        isinstance(document, Mapping) and document.get("receipt_version") == "2"
    ):
        agent_id = document.get("agent_id")
        if isinstance(agent_id, str) and agent_id in revoked_cards:
            return OfflineVerifyResult(
                False, "revoked card", kind="receipt", revocation_checked=True
            )
        public_key = document.get("public_key")
        if not isinstance(public_key, str) or public_key not in trusted_keys:
            # Accept receipts signed by a pinned card owner key as well.
            pinned = cards.get(agent_id) if isinstance(agent_id, str) else None
            owner = pinned.get("owner") if isinstance(pinned, Mapping) else None
            owner_key = owner.get("public_key") if isinstance(owner, Mapping) else None
            if not (
                isinstance(owner_key, str)
                and isinstance(public_key, str)
                and owner_key.lower() == public_key
            ):
                if public_key not in trusted_keys:
                    return OfflineVerifyResult(
                        False,
                        "receipt signer not in trust bundle",
                        kind="receipt",
                        revocation_checked=True,
                    )
        if not verify_receipt(dict(document), public_key if isinstance(public_key, str) else None):
            return OfflineVerifyResult(
                False, "receipt verification failed", kind="receipt", revocation_checked=True
            )
        return OfflineVerifyResult(True, kind="receipt", revocation_checked=True)

    if domain == ATTESTATION_DOMAIN or document.get("payload_type") == ATTESTATION_PAYLOAD:
        issuer = None
        payload_obj = document.get("payload")
        if isinstance(payload_obj, Mapping):
            issuer = payload_obj.get("issuer_card_id")
        if isinstance(issuer, str) and issuer in revoked_cards:
            return OfflineVerifyResult(
                False, "revoked card", kind="attestation", revocation_checked=True
            )
        attestation_id = None
        if isinstance(payload_obj, Mapping):
            attestation_id = payload_obj.get("dataset_manifest_sha256")
        # Also allow content_hash as attestation id for revocation lists.
        content_hash_value = document.get("content_hash")
        for candidate in (attestation_id, content_hash_value):
            if isinstance(candidate, str) and candidate in revoked_attestations:
                return OfflineVerifyResult(
                    False,
                    "revoked attestation",
                    kind="attestation",
                    revocation_checked=True,
                )
        public_key = document.get("public_key")
        if not isinstance(public_key, str) or public_key not in trusted_keys:
            return OfflineVerifyResult(
                False,
                "attestation signer not in trust bundle",
                kind="attestation",
                revocation_checked=True,
            )
        result = verify_eval(document, public_key)
        if not result.ok:
            return OfflineVerifyResult(
                False,
                result.reason or "attestation verification failed",
                kind="attestation",
                revocation_checked=True,
            )
        return OfflineVerifyResult(True, kind="attestation", revocation_checked=True)

    if domain == WIMSE_DOMAIN or document.get("payload_type") == "DelegationChainV1":
        chain_payload = document.get("payload")
        workload = chain_payload.get("workload_id") if isinstance(chain_payload, Mapping) else None
        hops = chain_payload.get("hops") if isinstance(chain_payload, Mapping) else None
        # A card can bind a hop by card_id or wimse_id, so both are revocable ids.
        hop_ids = {
            value
            for hop in (hops if isinstance(hops, list) else [])
            if isinstance(hop, Mapping)
            for value in (hop.get("card_id"), hop.get("wimse_id"))
            if isinstance(value, str)
        }
        if (isinstance(workload, str) and workload in revoked_cards) or hop_ids & revoked_cards:
            return OfflineVerifyResult(
                False, "revoked card", kind="delegation_chain", revocation_checked=True
            )
        public_key = document.get("public_key")
        if not isinstance(public_key, str) or public_key not in trusted_keys:
            return OfflineVerifyResult(
                False,
                "chain signer not in trust bundle",
                kind="delegation_chain",
                revocation_checked=True,
            )
        clock = now or datetime.now(timezone.utc)
        result = verify_delegation_chain_envelope(document, public_key_hex=public_key, now=clock)
        if not result.ok or result.chain is None:
            return OfflineVerifyResult(
                False,
                result.reason or "chain verification failed",
                kind="delegation_chain",
                revocation_checked=True,
            )
        # Every pinned card the leaf can be bound to must bind it. With none,
        # nothing ties the chain to an agent the bundle vouches for.
        bound_cards = {
            alias: cards[alias] for alias in leaf_aliases(result.chain) if alias in cards
        }
        if not bound_cards:
            return OfflineVerifyResult(
                False,
                "delegation chain leaf has no pinned card",
                kind="delegation_chain",
                revocation_checked=True,
            )
        for card in bound_cards.values():
            bound = verify_delegation_chain_envelope(
                document, public_key_hex=public_key, agent_card=card, now=clock
            )
            if not bound.ok:
                return OfflineVerifyResult(
                    False,
                    bound.reason or "chain verification failed",
                    kind="delegation_chain",
                    revocation_checked=True,
                )
        return OfflineVerifyResult(True, kind="delegation_chain", revocation_checked=True)

    return OfflineVerifyResult(False, "unsupported document type", network_used=False)
