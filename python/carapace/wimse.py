"""WIMSE-AIMS DelegationChainV1 (RFC 0002) with human-principal binding.

Sibling v2 envelope (``carapace.delegation-chain.v1``). Does not add fields to
``carapace.tool-receipt.v2``. Human grants + hop attenuation share one signed
object so a verifier can enforce the intersection rule without network calls.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .delegation import CapabilityEscalation, validate_capability_subset
from .enforce import _extract_capability_ids
from .receipt_protocol import HEX128, HEX64, content_hash, json_snapshot

DOMAIN = "carapace.delegation-chain.v1"
PAYLOAD_TYPE = "DelegationChainV1"
ENVELOPE_VERSION = "2"
DEFAULT_MAX_TTL_MINUTES = 60
DEFAULT_MAX_DEPTH = 5
MAX_CLOCK_SKEW_SECONDS = 60

_SIGNED_FIELDS = ("envelope_version", "domain", "payload_type", "payload", "public_key")
_ENVELOPE_FIELDS = set(_SIGNED_FIELDS) | {"content_hash", "signature"}
_PAYLOAD_FIELDS = (
    "principal_wimse_id",
    "human_principal",
    "authority_role",
    "granted_scopes",
    "issued_at",
    "expires_at",
    "workload_id",
    "hops",
)
_HOP_FIELDS = (
    "index",
    "wimse_id",
    "card_id",
    "public_key",
    "scopes",
    "expires_at",
    "parent_content_hash",
    "audience",
)
_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?"
    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))\Z"
)
_OWNER_KEY = re.compile(r"[0-9a-fA-F]{64}\Z")
_SAFE_INT = 2**53 - 1
_ROLE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z")
_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/*-]{0,127}\Z")
# Union of what Python str.strip() and JS String.prototype.trim() remove. Spelled
# out so both SDKs accept and reject exactly the same identifiers.
_EDGE_SPACE = frozenset(
    "\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


class WimseValidationError(ValueError):
    """DelegationChainV1 payload or envelope is malformed."""


@dataclass
class ChainVerifyResult:
    ok: bool
    reason: str | None = None
    chain: dict[str, Any] | None = None
    human_principal: str | None = None
    workload_id: str | None = None
    card_bound: bool = False


def parse_rfc3339(value: Any) -> datetime | None:
    """Strict RFC 3339 date-time with a mandatory offset, or None.

    Calendar-invalid dates (2027-02-30), hour 24, leap seconds, and offsets
    outside 00:00-23:59 are rejected rather than rolled over. Fractions are
    truncated to microseconds.
    """
    if not isinstance(value, str):
        return None
    match = _RFC3339.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = match.group(7) or ""
    microsecond = int((fraction + "000000")[:6])
    offset = timedelta(0)
    if match.group(8) is not None:
        offset_hours, offset_minutes = int(match.group(9)), int(match.group(10))
        if offset_hours > 23 or offset_minutes > 59:
            return None
        offset = timedelta(hours=offset_hours, minutes=offset_minutes)
        if match.group(8) == "-":
            offset = -offset
    try:
        return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=timezone(offset))
    except ValueError:
        return None


def identifier_defect(value: Any, limit: int) -> str | None:
    """``"shape"`` or ``"control"`` when ``value`` is not an identifier string, else None.

    Shared by hop ids and revocation entries, so every id a chain can carry can
    also be revoked. Control means C0, DEL, C1, or a lone UTF-16 surrogate.
    """
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or value[0] in _EDGE_SPACE
        or value[-1] in _EDGE_SPACE
    ):
        return "shape"
    for char in value:
        point = ord(char)
        if point < 32 or 127 <= point <= 159 or 0xD800 <= point <= 0xDFFF:
            return "control"
    return None


def _text(value: Any, field: str, limit: int) -> str:
    defect = identifier_defect(value, limit)
    if defect == "shape":
        raise WimseValidationError(f"{field} must be a non-empty string of at most {limit} characters")
    if defect == "control":
        raise WimseValidationError(f"{field} must not contain control characters")
    return value


def _absolute_uri(value: Any, field: str) -> str:
    text = _text(value, field, 512)
    parsed = urlparse(text)
    if parsed.scheme not in ("spiffe", "https", "http", "carapace") or not parsed.netloc:
        raise WimseValidationError(f"{field} must be an absolute URI (spiffe/https/http/carapace)")
    return text


def _iso_timestamp(value: Any, field: str) -> str:
    if parse_rfc3339(value) is None:
        raise WimseValidationError(f"{field} must be an RFC 3339 timestamp with timezone")
    return value


def _parse_time(value: Any, field: str = "timestamp") -> datetime:
    parsed = parse_rfc3339(value)
    if parsed is None:
        raise WimseValidationError(f"{field} must be an RFC 3339 timestamp with timezone")
    return parsed


def _scopes(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise WimseValidationError(f"{field} must be a non-empty array of scope strings")
    if len(value) > 64:
        raise WimseValidationError(f"{field} has too many entries")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str) or _SCOPE.fullmatch(item) is None:
            raise WimseValidationError(f"{field} entries must be capability scope strings")
        cleaned.append(item)
    return cleaned


def _audience(value: Any) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise WimseValidationError("audience must be an array or null")
    if len(value) > 64:
        raise WimseValidationError("audience has too many entries")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 256:
            raise WimseValidationError("audience entries must be non-empty strings")
        cleaned.append(item)
    return cleaned


def _hex_key(value: Any, field: str) -> str:
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise WimseValidationError(f"{field} must be 64 lowercase hex characters")
    return value


def _parent_hash(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise WimseValidationError("parent_content_hash must be 64 lowercase hex characters or null")
    return value


def _card_id(value: Any) -> str | None:
    if value is None:
        return None
    return _text(value, "card_id", 512)


def hop_content_hash(hop: Mapping[str, Any]) -> str:
    """SHA-256 of the RFC 8785 encoding of one hop object alone."""
    body = {field: hop[field] for field in _HOP_FIELDS}
    return content_hash(body)


def parse_hop(data: Mapping[str, Any], *, expected_index: int) -> dict[str, Any]:
    if not isinstance(data, Mapping) or set(data) != set(_HOP_FIELDS):
        raise WimseValidationError("hop fields are incomplete or unknown")
    index = data["index"]
    if isinstance(index, bool) or not isinstance(index, int) or index != expected_index or index > _SAFE_INT:
        raise WimseValidationError("hop index must equal its array position")
    return {
        "index": index,
        "wimse_id": _absolute_uri(data["wimse_id"], "wimse_id"),
        "card_id": _card_id(data["card_id"]),
        "public_key": _hex_key(data["public_key"], "public_key"),
        "scopes": _scopes(data["scopes"], "scopes"),
        "expires_at": _iso_timestamp(data["expires_at"], "expires_at"),
        "parent_content_hash": _parent_hash(data["parent_content_hash"]),
        "audience": _audience(data["audience"]),
    }


def parse_delegation_chain_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise WimseValidationError("payload must be a JSON object")
    unknown = sorted(set(data) - set(_PAYLOAD_FIELDS))
    missing = [field for field in _PAYLOAD_FIELDS if field not in data]
    if unknown or missing:
        detail = ""
        if missing:
            detail += f" missing: {', '.join(missing)}."
        if unknown:
            detail += f" unknown: {', '.join(unknown)}."
        raise WimseValidationError("payload fields are incomplete." + detail)

    principal = _absolute_uri(data["principal_wimse_id"], "principal_wimse_id")
    human = _absolute_uri(data["human_principal"], "human_principal")
    if human != principal:
        raise WimseValidationError("human_principal must equal principal_wimse_id")
    role = data["authority_role"]
    if not isinstance(role, str) or _ROLE.fullmatch(role) is None:
        raise WimseValidationError("authority_role must be 1-128 characters from [A-Za-z0-9_.:-]")
    granted = _scopes(data["granted_scopes"], "granted_scopes")
    issued_at = _iso_timestamp(data["issued_at"], "issued_at")
    expires_at = _iso_timestamp(data["expires_at"], "expires_at")
    if _parse_time(expires_at) <= _parse_time(issued_at):
        raise WimseValidationError("expires_at must be after issued_at")
    workload_id = _text(data["workload_id"], "workload_id", 512)

    hops_raw = data["hops"]
    if not isinstance(hops_raw, list) or not hops_raw:
        raise WimseValidationError("hops must be a non-empty array")
    hops = [parse_hop(hop, expected_index=index) for index, hop in enumerate(hops_raw)]
    return {
        "principal_wimse_id": principal,
        "human_principal": human,
        "authority_role": role,
        "granted_scopes": granted,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "workload_id": workload_id,
        "hops": hops,
    }


def _signed_body(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {field: envelope[field] for field in _SIGNED_FIELDS}


def create_delegation_chain(
    *,
    human_principal: str,
    authority_role: str,
    granted_scopes: Sequence[str],
    workload_id: str,
    hops: Sequence[Mapping[str, Any]],
    private_key: Ed25519PrivateKey,
    issued_at: str | None = None,
    expires_at: str | None = None,
    ttl_minutes: int | None = None,
    max_ttl_minutes: int = DEFAULT_MAX_TTL_MINUTES,
) -> dict[str, Any]:
    """Sign a DelegationChainV1 envelope. The private key is not stored."""
    now = datetime.now(timezone.utc)
    issued = issued_at or now.isoformat().replace("+00:00", "Z")
    if expires_at is None:
        minutes = DEFAULT_MAX_TTL_MINUTES if ttl_minutes is None else ttl_minutes
        if minutes <= 0 or minutes > max_ttl_minutes:
            raise WimseValidationError(
                f"ttl_minutes must be in (0, {max_ttl_minutes}] for high-risk human delegation"
            )
        expires = (now + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")
    else:
        expires = expires_at
        span = _parse_time(expires) - _parse_time(issued)
        if span.total_seconds() <= 0:
            raise WimseValidationError("expires_at must be after issued_at")
        if span > timedelta(minutes=max_ttl_minutes):
            raise WimseValidationError(
                f"human delegation TTL exceeds configured cap of {max_ttl_minutes} minutes"
            )

    payload = parse_delegation_chain_payload(
        {
            "principal_wimse_id": human_principal,
            "human_principal": human_principal,
            "authority_role": authority_role,
            "granted_scopes": list(granted_scopes),
            "issued_at": issued,
            "expires_at": expires,
            "workload_id": workload_id,
            "hops": list(hops),
        }
    )
    public_key = private_key.public_key().public_bytes_raw().hex()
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


def scopes_are_subset(requested: Sequence[str], available: Sequence[str]) -> bool:
    """True when every requested scope is covered by available (wildcard-aware)."""
    try:
        validate_capability_subset(list(requested), list(available))
        return True
    except CapabilityEscalation:
        return False


def intersection_allows(
    requested: Sequence[str],
    *,
    card: Mapping[str, Any] | Any,
    granted_scopes: Sequence[str],
) -> bool:
    """Requested scopes must be a subset of BOTH card OwnerBlock caps and human grants."""
    card_caps = _extract_capability_ids(card)
    if not scopes_are_subset(requested, card_caps):
        return False
    if not scopes_are_subset(requested, granted_scopes):
        return False
    return True


def verify_delegation_chain_envelope(
    envelope: Mapping[str, Any],
    *,
    public_key_hex: str,
    agent_card: Mapping[str, Any] | None = None,
    required_scopes: Sequence[str] | None = None,
    now: datetime | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_ttl_minutes: int = DEFAULT_MAX_TTL_MINUTES,
) -> ChainVerifyResult:
    """Verify a sibling DelegationChainV1 envelope. Fail-closed on first miss.

    ``public_key_hex`` pins the human signer; an envelope verifies only under
    a key the caller already trusts. When ``agent_card`` is given, the card's
    id and owner key must both bind the leaf hop. Without a card the result
    covers signature, expiry and attenuation only: ``card_bound`` is False and
    ``required_scopes`` is refused.
    """
    if not isinstance(public_key_hex, str) or _OWNER_KEY.fullmatch(public_key_hex) is None:
        return ChainVerifyResult(False, "pinned public key is required")
    # One copy: the key that is pinned, hashed, and verified is the same string.
    envelope = json_snapshot(envelope)
    if not isinstance(envelope, Mapping) or set(envelope) != _ENVELOPE_FIELDS:
        return ChainVerifyResult(False, "malformed envelope")
    if envelope.get("envelope_version") != ENVELOPE_VERSION or envelope.get("domain") != DOMAIN:
        return ChainVerifyResult(False, "unsupported envelope")
    if envelope.get("payload_type") != PAYLOAD_TYPE:
        return ChainVerifyResult(False, "unsupported payload type")

    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    digest = envelope.get("content_hash")
    if not isinstance(public_key, str) or HEX64.fullmatch(public_key) is None:
        return ChainVerifyResult(False, "malformed envelope")
    if not isinstance(signature, str) or HEX128.fullmatch(signature) is None:
        return ChainVerifyResult(False, "malformed envelope")
    if not isinstance(digest, str) or HEX64.fullmatch(digest) is None:
        return ChainVerifyResult(False, "malformed envelope")
    if public_key_hex.lower() != public_key:
        return ChainVerifyResult(False, "public key mismatch")

    try:
        payload = parse_delegation_chain_payload(envelope["payload"])
    except WimseValidationError as exc:
        return ChainVerifyResult(False, f"invalid chain payload: {exc}")

    body = _signed_body({**envelope, "payload": payload})
    try:
        expected = content_hash(body)
    except (ValueError, TypeError, UnicodeError) as exc:
        return ChainVerifyResult(False, f"invalid chain payload: {exc}")
    if expected != digest:
        return ChainVerifyResult(False, "content hash mismatch")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), digest.encode("ascii"))
    except (InvalidSignature, ValueError):
        return ChainVerifyResult(False, "invalid signature")

    clock = now or datetime.now(timezone.utc)
    chain_expires = _parse_time(payload["expires_at"])
    # Without this, a chain pre-minted with a future issued_at stays usable from
    # now until expires_at, bypassing the TTL cap.
    if clock + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS) < _parse_time(payload["issued_at"]):
        return ChainVerifyResult(False, "human delegation not yet valid")
    if clock >= chain_expires:
        return ChainVerifyResult(False, "human delegation expired")
    span = chain_expires - _parse_time(payload["issued_at"])
    if span > timedelta(minutes=max_ttl_minutes):
        return ChainVerifyResult(False, "human delegation TTL exceeds configured cap")

    hops = payload["hops"]
    if len(hops) > max_depth:
        return ChainVerifyResult(False, "delegation chain depth exceeded")

    seen_ids: set[str] = set()
    for index, hop in enumerate(hops):
        if hop["wimse_id"] in seen_ids:
            return ChainVerifyResult(False, "duplicate hop wimse_id")
        seen_ids.add(hop["wimse_id"])
        if clock >= _parse_time(hop["expires_at"]):
            return ChainVerifyResult(False, f"hop {index} expired")
        if index == 0:
            if hop["parent_content_hash"] is not None:
                return ChainVerifyResult(False, "hop 0 parent_content_hash must be null")
        else:
            parent = hops[index - 1]
            if hop["parent_content_hash"] != hop_content_hash(parent):
                return ChainVerifyResult(False, f"hop {index} parent commitment mismatch")
            if not scopes_are_subset(hop["scopes"], parent["scopes"]):
                return ChainVerifyResult(False, f"hop {index} scope escalation")
            if _parse_time(hop["expires_at"]) > _parse_time(parent["expires_at"]):
                return ChainVerifyResult(False, f"hop {index} expiry widens parent")
            parent_audience = parent["audience"]
            child_audience = hop["audience"]
            if parent_audience is not None:
                if child_audience is None or not set(child_audience).issubset(set(parent_audience)):
                    return ChainVerifyResult(False, f"hop {index} audience escalation")

    if not scopes_are_subset(hops[0]["scopes"], payload["granted_scopes"]):
        return ChainVerifyResult(False, "hop 0 exceeds human granted_scopes")
    if _parse_time(hops[0]["expires_at"]) > chain_expires:
        return ChainVerifyResult(False, "hop 0 expiry exceeds human delegation expiry")

    if agent_card is not None:
        reason = _card_binding_failure(agent_card, payload)
        if reason is not None:
            return ChainVerifyResult(False, reason)

    if required_scopes:
        if agent_card is None:
            return ChainVerifyResult(False, "agent card required for scope intersection check")
        if not intersection_allows(
            required_scopes,
            card=agent_card,
            granted_scopes=payload["granted_scopes"],
        ):
            return ChainVerifyResult(False, "requested scope exceeds human∩card intersection")
        leaf_scopes = hops[-1]["scopes"]
        if not scopes_are_subset(required_scopes, leaf_scopes):
            return ChainVerifyResult(False, "requested scope exceeds leaf hop scopes")

    return ChainVerifyResult(
        True,
        chain=payload,
        human_principal=payload["human_principal"],
        workload_id=payload["workload_id"],
        card_bound=agent_card is not None,
    )


def leaf_aliases(payload: Mapping[str, Any]) -> list[str]:
    """Identifiers an agent card may use to bind the leaf hop of a parsed chain."""
    last_hop = payload["hops"][-1]
    aliases = [payload["workload_id"], last_hop["wimse_id"]]
    if last_hop["card_id"] is not None:
        aliases.append(last_hop["card_id"])
    return aliases


def _card_binding_failure(agent_card: Any, payload: Mapping[str, Any]) -> str | None:
    """Every check runs whenever a card is presented; a missing field fails."""
    if not isinstance(agent_card, Mapping):
        return "agent card must be a JSON object"
    card_id = agent_card.get("id")
    if not isinstance(card_id, str) or not card_id:
        return "agent card id is required to bind the chain"
    owner = agent_card.get("owner")
    owner_key = owner.get("public_key") if isinstance(owner, Mapping) else None
    if not isinstance(owner_key, str) or _OWNER_KEY.fullmatch(owner_key) is None:
        return "agent card owner public_key is required to bind the chain"
    last_hop = payload["hops"][-1]
    if last_hop["card_id"] is not None and last_hop["card_id"] != card_id:
        return "leaf hop card_id does not match the agent card"
    if card_id not in leaf_aliases(payload):
        return "workload_id does not bind the agent card"
    if owner_key.lower() != last_hop["public_key"]:
        return "hop public_key does not match agent card owner key"
    return None


def build_hop(
    *,
    index: int,
    wimse_id: str,
    public_key: str,
    scopes: Sequence[str],
    expires_at: str,
    card_id: str | None = None,
    parent: Mapping[str, Any] | None = None,
    audience: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Helper to construct a hop with the frozen null-vs-omit schema."""
    hop = {
        "index": index,
        "wimse_id": wimse_id,
        "card_id": card_id,
        "public_key": public_key,
        "scopes": list(scopes),
        "expires_at": expires_at,
        "parent_content_hash": hop_content_hash(parent) if parent is not None else None,
        "audience": list(audience) if audience is not None else None,
    }
    return parse_hop(hop, expected_index=index)
