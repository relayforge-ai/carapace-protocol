"""WO-CA-003: WIMSE human-delegation, MCP guard hardening, offline trust bundles."""
from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from carapace.attestation import attest_eval
from carapace.cli import main as cli_main
from carapace.mcp import CarapaceGuardError, carapace_guarded_tool, sign_agent_card
from carapace.receipt import create_receipt, verify_receipt
from carapace.trust_bundle import (
    create_offline_trust_bundle,
    verify_offline,
    verify_offline_trust_bundle,
)
from carapace.wimse import (
    build_hop,
    create_delegation_chain,
    verify_delegation_chain_envelope,
)


def _seed(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _future(minutes: int = 30) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat().replace(
        "+00:00", "Z"
    )


def _past(minutes: int = 5) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat().replace(
        "+00:00", "Z"
    )


def _card(key: Ed25519PrivateKey, *, scopes: list[str], expires_at: str | None, card_id: str = "agent-caller"):
    unsigned = {
        "id": card_id,
        "capabilities": [{"id": scope} for scope in scopes],
        "owner": {"public_key": key.public_key().public_bytes_raw().hex()},
    }
    if expires_at is not None:
        unsigned["expires_at"] = expires_at
    return sign_agent_card(unsigned, key)


def _chain(
    human_key: Ed25519PrivateKey,
    agent_key: Ed25519PrivateKey,
    *,
    granted: list[str],
    hop_scopes: list[str] | None = None,
    expires_at: str | None = None,
    issued_at: str | None = None,
    workload_id: str = "agent-caller",
    card_id: str = "agent-caller",
):
    expires = expires_at or _future(30)
    hop = build_hop(
        index=0,
        wimse_id="spiffe://plant/agent/dawes-12b",
        card_id=card_id,
        public_key=agent_key.public_key().public_bytes_raw().hex(),
        scopes=hop_scopes if hop_scopes is not None else granted,
        expires_at=expires,
        audience=["tool:replace_component"],
    )
    return create_delegation_chain(
        human_principal="spiffe://plant/user/alice",
        authority_role="plant_operator",
        granted_scopes=granted,
        workload_id=workload_id,
        hops=[hop],
        private_key=human_key,
        issued_at=issued_at,
        expires_at=expires,
        max_ttl_minutes=60,
    )


# ── WIMSE chain ───────────────────────────────────────────────────────────────


def test_scope_escalation_human_readonly_agent_write_rejected():
    human = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    card = _card(agent, scopes=["carapace:write:plc"], expires_at=_future(120))
    chain = _chain(human, agent, granted=["carapace:read:plc"], hop_scopes=["carapace:read:plc"])
    result = verify_delegation_chain_envelope(
        chain,
        public_key_hex=chain["public_key"],
        agent_card=card,
        required_scopes=["carapace:write:plc"],
    )
    assert result.ok is False
    assert "intersection" in (result.reason or "") or "exceeds" in (result.reason or "")


def test_expired_human_delegation_rejected_while_card_valid():
    human = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    card = _card(agent, scopes=["carapace:read:plc"], expires_at=_future(120))
    chain = _chain(
        human,
        agent,
        granted=["carapace:read:plc"],
        issued_at=_past(20),
        expires_at=_past(1),
    )
    result = verify_delegation_chain_envelope(
        chain,
        public_key_hex=chain["public_key"],
        agent_card=card,
        required_scopes=["carapace:read:plc"],
    )
    assert result.ok is False
    assert "expired" in (result.reason or "")


def test_valid_human_delegation_and_intersection_accepts():
    human = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    card = _card(
        agent,
        scopes=["carapace:read:plc", "carapace:write:plc"],
        expires_at=_future(120),
    )
    chain = _chain(human, agent, granted=["carapace:read:plc"])
    result = verify_delegation_chain_envelope(
        chain,
        public_key_hex=chain["public_key"],
        agent_card=card,
        required_scopes=["carapace:read:plc"],
    )
    assert result.ok is True
    assert result.human_principal == "spiffe://plant/user/alice"
    assert result.workload_id == "agent-caller"


def test_one_bit_tamper_rejects_chain():
    human = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    chain = _chain(human, agent, granted=["carapace:read:plc"])
    tampered = json.loads(json.dumps(chain))
    flipped = "0" if tampered["signature"][0] != "0" else "1"
    tampered["signature"] = flipped + tampered["signature"][1:]
    result = verify_delegation_chain_envelope(tampered, public_key_hex=chain["public_key"])
    assert result.ok is False


# ── MCP guard hardening ───────────────────────────────────────────────────────


def test_require_expiry_rejects_immortal_card_default_allows():
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    immortal = _card(caller, scopes=["bench:read"], expires_at=None)

    @carapace_guarded_tool(
        ["bench:read"],
        verify_aria=False,
        signing_key=_seed(server),
        require_expiry=False,
    )
    def allowed(name: str) -> str:
        return name

    assert allowed(name="x", agent_card=immortal) == "x"

    @carapace_guarded_tool(
        ["bench:read"],
        verify_aria=False,
        signing_key=_seed(server),
        require_expiry=True,
    )
    def strict(name: str) -> str:
        return name

    with pytest.raises(CarapaceGuardError) as error:
        strict(name="x", agent_card=immortal)
    assert error.value.reason == "expiry_required"


def test_require_human_delegation_logs_two_facts():
    human = Ed25519PrivateKey.generate()
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    card = _card(caller, scopes=["plant:replace_component"], expires_at=_future(120))
    chain = _chain(
        human,
        caller,
        granted=["plant:replace_component"],
        hop_scopes=["plant:replace_component"],
    )

    @carapace_guarded_tool(
        ["plant:replace_component"],
        verify_aria=False,
        signing_key=_seed(server),
        require_human_delegation=True,
    )
    def replace_component(tag: str) -> str:
        return tag

    with pytest.raises(CarapaceGuardError):
        replace_component(tag="TIC-101")

    assert replace_component(tag="TIC-101", agent_card=card, delegation_chain=chain) == "TIC-101"
    receipt = replace_component.last_receipt
    assert verify_receipt(receipt, server.public_key().public_bytes_raw().hex())
    assert receipt["agent_id"] == "agent-caller"
    assert receipt["authorization_id"] == chain["content_hash"]
    assert replace_component.last_workload_id == "agent-caller"
    assert replace_component.last_human_principal == "spiffe://plant/user/alice"
    facts = replace_component.last_execution_facts
    assert facts["workload_id"] == "agent-caller"
    assert facts["human_principal"] == "spiffe://plant/user/alice"


def test_mcp_rejects_expired_delegation_even_with_valid_card():
    human = Ed25519PrivateKey.generate()
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    card = _card(caller, scopes=["plant:moc_approve"], expires_at=_future(120))
    chain = _chain(
        human,
        caller,
        granted=["plant:moc_approve"],
        hop_scopes=["plant:moc_approve"],
        issued_at=_past(20),
        expires_at=_past(1),
    )

    @carapace_guarded_tool(
        ["plant:moc_approve"],
        verify_aria=False,
        signing_key=_seed(server),
        require_human_delegation=True,
    )
    def approve(_: str) -> str:
        return "ok"

    with pytest.raises(CarapaceGuardError) as error:
        approve("MOC-1", agent_card=card, delegation_chain=chain)
    assert error.value.reason == "delegation_expired"


# ── Offline trust bundle ──────────────────────────────────────────────────────


def _manifest() -> dict:
    return {
        "subject_model": "aria-eval-demo",
        "weights_sha256": "ab" * 32,
        "benchmark_suite": "IUK",
        "suite_version": "1.2.0",
        "dataset_manifest_sha256": "cd" * 32,
        "metrics": {"accuracy": 0.91},
        "tier3_catastrophic_count": 0,
        "ci_95": {"lower": 0.88, "upper": 0.94},
        "issuer_card_id": "issuer-card-1",
    }


def test_offline_verification_zero_network_and_rejects_revoked_or_expired(monkeypatch):
    issuer = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    card = _card(agent, scopes=["bench:read"], expires_at=_future(120), card_id="agent-1")
    receipt = create_receipt(
        "read",
        {"x": 1},
        "ok",
        agent_id="agent-1",
        private_key_bytes=_seed(issuer),
    )
    attestation = attest_eval(_manifest(), issuer)

    bundle = create_offline_trust_bundle(
        issuer_public_keys=[issuer.public_key().public_bytes_raw().hex()],
        pinned_cards=[card],
        revoked_card_ids=[],
        revoked_attestation_ids=[],
        valid_hours=24,
        private_key=issuer,
    )

    opened = {"n": 0}
    real_socket = socket.socket

    class GuardedSocket(real_socket):
        def connect(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            opened["n"] += 1
            raise AssertionError("network socket connect during offline verify")

        def connect_ex(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            opened["n"] += 1
            raise AssertionError("network socket connect_ex during offline verify")

    monkeypatch.setattr(socket, "socket", GuardedSocket)

    ok = verify_offline(receipt, bundle)
    assert ok.ok is True
    assert ok.kind == "receipt"
    assert opened["n"] == 0

    ok_att = verify_offline(attestation, bundle)
    assert ok_att.ok is True
    assert opened["n"] == 0

    revoked = create_offline_trust_bundle(
        issuer_public_keys=[issuer.public_key().public_bytes_raw().hex()],
        pinned_cards=[card],
        revoked_card_ids=["agent-1"],
        valid_hours=24,
        private_key=issuer,
    )
    denied = verify_offline(receipt, revoked)
    assert denied.ok is False
    assert denied.reason == "revoked card"

    expired_bundle = create_offline_trust_bundle(
        issuer_public_keys=[issuer.public_key().public_bytes_raw().hex()],
        pinned_cards=[card],
        valid_hours=1,
        private_key=issuer,
        issued_at=_past(120),
    )
    expired = verify_offline_trust_bundle(expired_bundle)
    assert expired.ok is False
    assert expired.reason == "trust bundle expired"

    tampered = json.loads(json.dumps(bundle))
    flipped = "0" if tampered["signature"][0] != "0" else "1"
    tampered["signature"] = flipped + tampered["signature"][1:]
    bad = verify_offline(receipt, tampered)
    assert bad.ok is False
    assert opened["n"] == 0


def test_cli_bundle_create_and_verify_offline(tmp_path: Path):
    issuer = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    card = _card(agent, scopes=["bench:read"], expires_at=_future(120), card_id="agent-1")
    key_path = tmp_path / "issuer.key"
    key_path.write_text(issuer.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex())
    card_path = tmp_path / "card.json"
    card_path.write_text(json.dumps(card))
    rev_path = tmp_path / "rev.json"
    rev_path.write_text(json.dumps({"revoked_card_ids": [], "revoked_attestation_ids": [], "revocation_epoch": 1}))
    out = tmp_path / "trust_bundle.json"
    assert (
        cli_main(
            [
                "bundle-create",
                "--cards",
                str(card_path),
                "--revocations",
                str(rev_path),
                "--valid-hours",
                "24",
                "--key",
                str(key_path),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    receipt = create_receipt(
        "read",
        {"x": 1},
        "ok",
        agent_id="agent-1",
        private_key_bytes=_seed(issuer),
    )
    doc = tmp_path / "receipt.json"
    doc.write_text(json.dumps(receipt))
    assert cli_main(["verify-offline", str(doc), "--bundle", str(out)]) == 0

    revoked_out = tmp_path / "revoked_bundle.json"
    rev_path.write_text(
        json.dumps({"revoked_card_ids": ["agent-1"], "revoked_attestation_ids": [], "revocation_epoch": 2})
    )
    assert (
        cli_main(
            [
                "bundle-create",
                "--cards",
                str(card_path),
                "--revocations",
                str(rev_path),
                "--valid-hours",
                "24",
                "--key",
                str(key_path),
                "--out",
                str(revoked_out),
            ]
        )
        == 0
    )
    assert cli_main(["verify-offline", str(doc), "--bundle", str(revoked_out)]) == 1


def test_receipt_vector_still_rejects_delegation_chain_field():
    vector = json.loads(
        (Path(__file__).resolve().parents[1] / "test-vectors" / "receipt-v2.json").read_text()
    )
    receipt = vector["receipt"]
    assert verify_receipt(receipt, receipt["public_key"]) is True
    mutated = dict(receipt)
    mutated["delegation_chain"] = []
    assert verify_receipt(mutated, receipt["public_key"]) is False
