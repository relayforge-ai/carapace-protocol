"""0.6.1 release fixes: WIMSE card binding, strict RFC 3339, offline chain binding."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from carapace.attestation import AttestationValidationError, attest_eval
from carapace.mcp import CarapaceGuardError, carapace_guarded_tool, sign_agent_card
from carapace.receipt import create_receipt
from carapace.receipt_protocol import FIELDS as RECEIPT_FIELDS
from carapace.receipt_protocol import content_hash
from carapace.trust_bundle import (
    TrustBundleValidationError,
    create_offline_trust_bundle,
    verify_offline,
    verify_offline_trust_bundle,
)
from carapace.wimse import (
    WimseValidationError,
    build_hop,
    create_delegation_chain,
    parse_rfc3339,
    verify_delegation_chain_envelope,
)

SCOPE = "carapace:read:plc"

# Shared with typescript/test/v061_release_fixes.test.js.
RFC3339_ACCEPT = [
    "2027-02-28T00:00:00Z",
    "2028-02-29T00:00:00Z",
    "2000-02-29T12:30:45Z",
    "2027-01-01T00:00:00+23:59",
    "2027-01-01T00:00:00-00:00",
    "2027-01-01T00:00:00.1Z",
    "2027-01-01T00:00:00.123456789Z",
    "0001-01-01T00:00:00Z",
    "9999-12-31T23:59:59Z",
]
RFC3339_REJECT = [
    "2027-02-30T00:00:00Z",
    "2027-02-29T00:00:00Z",
    "1900-02-29T00:00:00Z",
    "2027-04-31T00:00:00Z",
    "2027-13-01T00:00:00Z",
    "2027-00-10T00:00:00Z",
    "2027-01-00T00:00:00Z",
    "2027-01-01T24:00:00Z",
    "2027-01-01T23:60:00Z",
    "2027-01-01T23:59:60Z",
    "2027-01-01T00:00:00+24:00",
    "2027-01-01T00:00:00+05:60",
    "0000-01-01T00:00:00Z",
    "2027-01-01T00:00:00",
    "2027-01-01 00:00:00Z",
    "2027-01-01T00:00:00.Z",
    "2027-01-01t00:00:00z",
    "not a date",
    "",
    "\u0662\u0660\u0662\u0667-01-01T00:00:00Z",
]


def _hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def _seed(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _future(minutes: int = 30) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def _card(owner: Ed25519PrivateKey, card_id: str = "agent-caller") -> dict:
    return sign_agent_card(
        {
            "id": card_id,
            "capabilities": [{"id": SCOPE}],
            "owner": {"public_key": _hex(owner)},
            "expires_at": _future(120),
        },
        owner,
    )


def _chain(
    human: Ed25519PrivateKey,
    leaf_key: Ed25519PrivateKey,
    *,
    card_id: str | None,
    workload_id: str = "agent-caller",
    wimse_id: str = "spiffe://plant/agent/dawes-12b",
) -> dict:
    expires = _future(30)
    hop = build_hop(
        index=0,
        wimse_id=wimse_id,
        card_id=card_id,
        public_key=_hex(leaf_key),
        scopes=[SCOPE],
        expires_at=expires,
    )
    return create_delegation_chain(
        human_principal="spiffe://plant/user/alice",
        authority_role="plant_operator",
        granted_scopes=[SCOPE],
        workload_id=workload_id,
        hops=[hop],
        private_key=human,
        expires_at=expires,
    )


def _verify(chain: dict, card=None, **kwargs):
    return verify_delegation_chain_envelope(
        chain, public_key_hex=chain["public_key"], agent_card=card, **kwargs
    )


# ── WIMSE card binding ────────────────────────────────────────────────────────


def test_owner_key_checked_when_card_bound_by_workload_without_hop_card_id():
    human, caller, attacker = (Ed25519PrivateKey.generate() for _ in range(3))
    chain = _chain(human, attacker, card_id=None)
    result = _verify(chain, _card(caller), required_scopes=[SCOPE])
    assert result.ok is False
    assert result.reason == "hop public_key does not match agent card owner key"


def test_owner_key_checked_when_card_bound_by_leaf_wimse_id():
    human, caller, attacker = (Ed25519PrivateKey.generate() for _ in range(3))
    wimse_id = "spiffe://plant/agent/dawes-12b"
    chain = _chain(human, attacker, card_id=None, workload_id="other-workload", wimse_id=wimse_id)
    result = _verify(chain, _card(caller, card_id=wimse_id))
    assert result.ok is False
    assert result.reason == "hop public_key does not match agent card owner key"


def test_leaf_card_id_naming_another_card_is_rejected():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id="some-other-card")
    result = _verify(chain, _card(caller))
    assert result.ok is False
    assert result.reason == "leaf hop card_id does not match the agent card"


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda card: card.pop("owner"), "agent card owner public_key is required to bind the chain"),
        (lambda card: card["owner"].pop("public_key"), "agent card owner public_key is required to bind the chain"),
        (lambda card: card["owner"].update(public_key="zz" * 32), "agent card owner public_key is required to bind the chain"),
        (lambda card: card.pop("id"), "agent card id is required to bind the chain"),
        (lambda card: card.update(id=""), "agent card id is required to bind the chain"),
    ],
)
def test_card_missing_binding_fields_fails_closed(mutate, reason):
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None)
    card = json.loads(json.dumps(_card(caller)))
    mutate(card)
    result = _verify(chain, card)
    assert result.ok is False
    assert result.reason == reason


def test_non_mapping_card_fails_closed():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None)
    result = _verify(chain, ["agent-caller"])
    assert result.ok is False
    assert result.reason == "agent card must be a JSON object"


def test_bound_card_accepts_with_and_without_hop_card_id():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    card = _card(caller)
    for card_id in (None, "agent-caller"):
        result = _verify(_chain(human, caller, card_id=card_id), card, required_scopes=[SCOPE])
        assert result.ok is True, result.reason
        assert result.card_bound is True


def test_owner_key_compare_is_case_insensitive():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    card = {"id": "agent-caller", "capabilities": [{"id": SCOPE}], "owner": {"public_key": _hex(caller).upper()}}
    assert _verify(_chain(human, caller, card_id=None), card).ok is True


def test_no_card_verifies_integrity_only_and_refuses_scopes():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None)
    integrity = _verify(chain)
    assert integrity.ok is True
    assert integrity.card_bound is False
    scoped = _verify(chain, required_scopes=[SCOPE])
    assert scoped.ok is False
    assert scoped.reason == "agent card required for scope intersection check"


def test_chain_verification_requires_a_pinned_key():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None)
    with pytest.raises(TypeError):
        verify_delegation_chain_envelope(chain)  # type: ignore[call-arg]
    for pin in (None, "", "not-hex"):
        result = verify_delegation_chain_envelope(chain, public_key_hex=pin)  # type: ignore[arg-type]
        assert result.ok is False
        assert result.reason == "pinned public key is required"


def test_mcp_guard_rejects_chain_delegated_to_a_different_key():
    human, caller, attacker = (Ed25519PrivateKey.generate() for _ in range(3))
    chain = _chain(human, attacker, card_id=None)

    @carapace_guarded_tool(
        [SCOPE],
        signing_key=_seed(Ed25519PrivateKey.generate()),
        require_human_delegation=True,
        trusted_human_keys=[_hex(human)],
    )
    def read(tag: str) -> str:
        return tag

    with pytest.raises(CarapaceGuardError) as error:
        read(tag="TIC-101", agent_card=_card(caller), delegation_chain=chain)
    assert error.value.reason == "delegation"
    assert read.last_human_principal is None


# ── Offline chain binding ─────────────────────────────────────────────────────


def _bundle(issuer: Ed25519PrivateKey, cards: list[dict], revoked: list[str] | None = None) -> dict:
    return create_offline_trust_bundle(
        issuer_public_keys=[_hex(issuer)],
        pinned_cards=cards,
        revoked_card_ids=revoked or [],
        private_key=issuer,
    )


def test_offline_checks_owner_key_of_card_pinned_under_workload():
    human, caller, attacker = (Ed25519PrivateKey.generate() for _ in range(3))
    chain = _chain(human, attacker, card_id=None)
    result = verify_offline(chain, _bundle(human, [_card(caller)]), trusted_bundle_keys=[_hex(human)])
    assert result.ok is False
    assert result.reason == "hop public_key does not match agent card owner key"


def test_offline_resolves_card_pinned_under_leaf_card_id():
    human, caller, attacker = (Ed25519PrivateKey.generate() for _ in range(3))
    chain = _chain(human, attacker, card_id="leaf-card", workload_id="unpinned-workload")
    bundle = _bundle(human, [_card(caller, card_id="leaf-card")])
    result = verify_offline(chain, bundle, trusted_bundle_keys=[_hex(human)])
    assert result.ok is False
    assert result.reason == "hop public_key does not match agent card owner key"


def test_offline_chain_without_pinned_card_is_rejected():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None)
    result = verify_offline(chain, _bundle(human, []), trusted_bundle_keys=[_hex(human)])
    assert result.ok is False
    assert result.reason == "delegation chain leaf has no pinned card"


def test_offline_chain_bound_to_pinned_card_verifies():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    for card_id in (None, "agent-caller"):
        chain = _chain(human, caller, card_id=card_id)
        result = verify_offline(chain, _bundle(human, [_card(caller)]), trusted_bundle_keys=[_hex(human)])
        assert result.ok is True, result.reason
        assert result.kind == "delegation_chain"


def test_offline_revocation_covers_hop_wimse_id():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    wimse_id = "spiffe://plant/agent/dawes-12b"
    chain = _chain(human, caller, card_id=None, workload_id="w-1", wimse_id=wimse_id)
    bundle = _bundle(human, [_card(caller, card_id=wimse_id)], revoked=[wimse_id])
    result = verify_offline(chain, bundle, trusted_bundle_keys=[_hex(human)])
    assert result.ok is False
    assert result.reason == "revoked card"


@pytest.mark.parametrize(
    "wimse_id",
    [
        "spiffe://plant/agent/dawes%2d12b",
        "spiffe://plant/agent/dawes~12b",
        "spiffe://user:secret@plant/agent/dawes",
        "spiffe://plant/agent/dawes?revoked=1",
    ],
)
def test_offline_revocation_covers_wimse_id_outside_the_legacy_charset(wimse_id):
    """The old [A-Za-z0-9_.:/-] revocation set could not name these hop ids."""
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None, workload_id="agent-caller", wimse_id=wimse_id)
    bundle = _bundle(human, [_card(caller)], revoked=[wimse_id])
    result = verify_offline(chain, bundle, trusted_bundle_keys=[_hex(human)])
    assert result.ok is False
    assert result.reason == "revoked card"
    for banned in ("", "   ", "spiffe://plant/agent/dawes\n"):
        with pytest.raises(TrustBundleValidationError):
            _bundle(human, [_card(caller)], revoked=[banned])


# Shared with typescript/test/v061_release_fixes.test.js. Python strip() and JS
# trim() disagree on U+0085, U+001C-U+001F and U+FEFF; lone surrogates only
# failed later, in hashing, with language-specific messages.
IDENTIFIER_CASES = [
    ("spiffe://plant/agent/dawes%2d12b", "ok"),
    ("spiffe://plant/agent/caf\u00e9", "ok"),
    ("spiffe://plant/agent/cafe\u0301", "ok"),
    ("spiffe://plant/agent/a b", "ok"),
    ("spiffe://plant/agent/a\u200bb", "ok"),
    ("spiffe://plant/agent/a\ufeffb", "ok"),
    ("spiffe://plant/agent/\U0001f600", "ok"),
    ("x" * 512, "ok"),
    ("\U0001f600" * 512, "ok"),
    ("", "shape"),
    ("x" * 513, "shape"),
    ("\U0001f600" * 513, "shape"),
    (" spiffe://plant/agent/a", "shape"),
    ("spiffe://plant/agent/a\u00a0", "shape"),
    ("spiffe://plant/agent/a\u2028", "shape"),
    ("spiffe://plant/agent/a\u3000", "shape"),
    ("spiffe://plant/agent/a\x85", "shape"),
    ("spiffe://plant/agent/a\x1c", "shape"),
    ("spiffe://plant/agent/a\ufeff", "shape"),
    ("\ufeffspiffe://plant/agent/a", "shape"),
    ("spiffe://plant/agent/a\x1fb", "control"),
    ("spiffe://plant/agent/a\x7fb", "control"),
    ("spiffe://plant/agent/a\x80b", "control"),
    ("spiffe://plant/agent/a\x85b", "control"),
    ("spiffe://plant/agent/a\x9fb", "control"),
    ("spiffe://plant/agent/a\ud800b", "control"),
    ("spiffe://plant/agent/a\udc00", "control"),
]


@pytest.mark.parametrize(("value", "expected"), IDENTIFIER_CASES)
def test_revocation_entries_and_hop_ids_share_one_identifier_rule(value, expected):
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    hop_kwargs = dict(index=0, wimse_id="spiffe://plant/agent/x", public_key=_hex(caller), scopes=[SCOPE])
    if expected == "ok":
        build_hop(card_id=value, expires_at=_future(), **hop_kwargs)
        bundle = _bundle(human, [], revoked=[value])
        assert bundle["payload"]["revocation_snapshot"]["revoked_card_ids"] == [value]
        return
    message = {
        "shape": "card_id must be a non-empty string of at most 512 characters",
        "control": "card_id must not contain control characters",
    }[expected]
    with pytest.raises(WimseValidationError) as hop_error:
        build_hop(card_id=value, expires_at=_future(), **hop_kwargs)
    assert str(hop_error.value) == message
    with pytest.raises(TrustBundleValidationError) as bundle_error:
        _bundle(human, [], revoked=[value])
    assert str(bundle_error.value) == "revoked_card_ids entries must be non-empty identifiers"


_IDENTIFIER_MESSAGES = {
    "shape": "{field} must be a non-empty string of at most 512 characters",
    "control": "{field} must not contain control characters",
}

# Shared with typescript/test/v061_release_fixes.test.js. Forgeable ids (they
# hash): C1, U+0085 inside and at an edge, and an edge BOM.
FORGED_IDS = [
    ("agent\x80caller", "control"),
    ("agent\x9fcaller", "control"),
    ("agent\x85caller", "control"),
    ("agent-caller\x85", "shape"),
    ("\ufeffagent-caller", "shape"),
    ("agent-caller\ufeff", "shape"),
]


def _manifest(issuer_card_id: str) -> dict:
    return {
        "subject_model": "aria-eval-demo",
        "weights_sha256": "ab" * 32,
        "benchmark_suite": "IUK",
        "suite_version": "1.2.0",
        "dataset_manifest_sha256": "cd" * 32,
        "metrics": {"accuracy": 0.91},
        "tier3_catastrophic_count": 0,
        "ci_95": {"lower": 0.88, "upper": 0.94},
        "issuer_card_id": issuer_card_id,
    }


def _accepts(build) -> bool:
    try:
        build()
    except (ValueError, TypeError):
        return False
    return True


@pytest.mark.parametrize(("value", "expected"), IDENTIFIER_CASES)
def test_every_credential_id_is_revocable_and_every_revocable_id_is_issuable(value, expected):
    """Invariant: a credential accepts an id iff the revocation list accepts it."""
    issuer = Ed25519PrivateKey.generate()
    revocable = _accepts(lambda: _bundle(issuer, [], revoked=[value]))
    receipt_ok = _accepts(lambda: create_receipt("t", {}, agent_id=value, private_key_bytes=_seed(issuer)))
    attestation_ok = _accepts(lambda: attest_eval(_manifest(value), issuer))
    assert receipt_ok == attestation_ok == revocable == (expected == "ok")
    if expected == "ok":
        return
    with pytest.raises(ValueError) as receipt_error:
        create_receipt("t", {}, agent_id=value, private_key_bytes=_seed(issuer))
    assert str(receipt_error.value) == "Invalid agent_id"
    with pytest.raises(AttestationValidationError) as attestation_error:
        attest_eval(_manifest(value), issuer)
    assert str(attestation_error.value) == _IDENTIFIER_MESSAGES[expected].format(field="issuer_card_id")


@pytest.mark.parametrize("value", [value for value, expected in IDENTIFIER_CASES if expected == "ok"])
def test_valid_receipt_and_attestation_ids_are_revoked_offline(value):
    issuer = Ed25519PrivateKey.generate()
    trusted = [_hex(issuer)]
    receipt = create_receipt("t", {}, agent_id=value, private_key_bytes=_seed(issuer))
    attestation = attest_eval(_manifest(value), issuer)
    clean, revoked = _bundle(issuer, []), _bundle(issuer, [], revoked=[value])
    for document in (receipt, attestation):
        assert verify_offline(document, clean, trusted_bundle_keys=trusted).ok is True
        result = verify_offline(document, revoked, trusted_bundle_keys=trusted)
        assert (result.ok, result.reason) == (False, "revoked card")


def _forge_receipt(issuer: Ed25519PrivateKey, agent_id: str) -> dict:
    receipt = create_receipt("t", {}, agent_id="agent-caller", private_key_bytes=_seed(issuer))
    receipt["agent_id"] = agent_id
    receipt["call_hash"] = content_hash({field: receipt[field] for field in RECEIPT_FIELDS})
    receipt["signature"] = issuer.sign(receipt["call_hash"].encode("ascii")).hex()
    return receipt


def _forge_attestation(issuer: Ed25519PrivateKey, issuer_card_id: str) -> dict:
    envelope = attest_eval(_manifest("agent-caller"), issuer)
    envelope["payload"]["issuer_card_id"] = issuer_card_id
    body = {field: envelope[field] for field in ("envelope_version", "domain", "payload_type", "payload", "public_key")}
    envelope["content_hash"] = content_hash(body)
    envelope["signature"] = issuer.sign(envelope["content_hash"].encode("ascii")).hex()
    return envelope


@pytest.mark.parametrize(("value", "expected"), FORGED_IDS)
def test_signed_credentials_with_unrevocable_ids_fail_offline(value, expected):
    """A signed receipt or attestation whose id no revocation list can name must not verify."""
    issuer = Ed25519PrivateKey.generate()
    trusted = [_hex(issuer)]
    with pytest.raises(TrustBundleValidationError):
        _bundle(issuer, [], revoked=[value])
    bundle = _bundle(issuer, [])
    receipt = verify_offline(_forge_receipt(issuer, value), bundle, trusted_bundle_keys=trusted)
    assert (receipt.ok, receipt.reason) == (False, "receipt verification failed")
    attestation = verify_offline(_forge_attestation(issuer, value), bundle, trusted_bundle_keys=trusted)
    reason = "invalid attestation payload: " + _IDENTIFIER_MESSAGES[expected].format(field="issuer_card_id")
    assert (attestation.ok, attestation.reason) == (False, reason)


@pytest.mark.parametrize(
    ("revoked", "carried"),
    [
        ("spiffe://plant/agent/dawes-12b", "spiffe://plant/agent/dawes%2d12b"),
        ("spiffe://plant/agent/dawes%2d12b", "spiffe://plant/agent/dawes-12b"),
        ("spiffe://plant/agent/caf\u00e9", "spiffe://plant/agent/cafe\u0301"),
    ],
)
def test_revocation_matches_hop_ids_as_exact_strings(revoked, carried):
    """No decoding or normalization: revocation and card binding compare the same raw string."""
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    chain = _chain(human, caller, card_id=None, workload_id="agent-caller", wimse_id=carried)
    trusted = [_hex(human)]
    assert verify_offline(chain, _bundle(human, [_card(caller)], revoked=[revoked]), trusted_bundle_keys=trusted).ok
    exact = verify_offline(chain, _bundle(human, [_card(caller)], revoked=[carried]), trusted_bundle_keys=trusted)
    assert (exact.ok, exact.reason) == (False, "revoked card")


def test_bundle_verification_requires_a_pinned_key():
    issuer = Ed25519PrivateKey.generate()
    bundle = _bundle(issuer, [])
    with pytest.raises(TypeError):
        verify_offline_trust_bundle(bundle)  # type: ignore[call-arg]
    result = verify_offline_trust_bundle(bundle, public_key_hex=None)  # type: ignore[arg-type]
    assert result.ok is False
    assert result.reason == "pinned public key is required"
    assert verify_offline_trust_bundle(bundle, public_key_hex=_hex(issuer)).ok is True


# ── Strict RFC 3339 ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("value", RFC3339_ACCEPT)
def test_rfc3339_accepts(value):
    assert parse_rfc3339(value) is not None


@pytest.mark.parametrize("value", RFC3339_REJECT)
def test_rfc3339_rejects(value):
    assert parse_rfc3339(value) is None


def test_rfc3339_offset_and_fraction():
    assert parse_rfc3339("2027-01-01T05:30:00+05:30") == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert parse_rfc3339("2027-01-01T00:00:00.1234567Z").microsecond == 123456


def test_calendar_invalid_hop_expiry_raises_validation_error():
    with pytest.raises(WimseValidationError):
        build_hop(
            index=0,
            wimse_id="spiffe://plant/agent/a",
            public_key="ab" * 32,
            scopes=[SCOPE],
            expires_at="2027-02-30T00:00:00Z",
        )


def test_calendar_invalid_chain_timestamps_fail_closed_without_raising():
    human, caller = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    for field in ("issued_at", "expires_at"):
        chain = json.loads(json.dumps(_chain(human, caller, card_id=None)))
        chain["payload"][field] = "2027-02-30T00:00:00Z"
        result = _verify(chain, _card(caller))
        assert result.ok is False
        assert (result.reason or "").startswith("invalid chain payload")
    with pytest.raises(WimseValidationError):
        create_delegation_chain(
            human_principal="spiffe://plant/user/alice",
            authority_role="plant_operator",
            granted_scopes=[SCOPE],
            workload_id="agent-caller",
            hops=[],
            private_key=human,
            issued_at="2027-02-30T00:00:00Z",
            expires_at="2027-03-01T00:30:00Z",
        )


@pytest.mark.parametrize("value", ["2027-02-30T00:00:00Z", "2027-01-01T24:00:00Z", "garbage"])
def test_calendar_invalid_bundle_timestamps_fail_closed_without_raising(value):
    issuer = Ed25519PrivateKey.generate()
    bundle = _bundle(issuer, [])
    for path in (("valid_until",), ("issued_at",), ("revocation_snapshot", "valid_until")):
        tampered = json.loads(json.dumps(bundle))
        target = tampered["payload"]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        result = verify_offline_trust_bundle(tampered, public_key_hex=_hex(issuer))
        assert result.ok is False
        assert (result.reason or "").startswith("invalid bundle payload")


def test_create_bundle_rejects_calendar_invalid_issued_at():
    with pytest.raises(TrustBundleValidationError):
        create_offline_trust_bundle(
            issuer_public_keys=[],
            pinned_cards=[],
            private_key=Ed25519PrivateKey.generate(),
            issued_at="2027-02-30T00:00:00Z",
        )
