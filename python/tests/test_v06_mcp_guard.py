"""MCP tool guard. Cards and signing keys are generated in the test and never stored."""
from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server.mcpserver import Context, MCPServer
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from carapace.mcp import (
    AGENT_CARD_META_KEY,
    CarapaceGuardError,
    carapace_guarded_tool,
    default_aria_verifier,
    describe_mcp_runtime,
    sign_agent_card,
)
from carapace.receipt import verify_receipt


def _seed(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _card(key: Ed25519PrivateKey, *, scopes: list[str], expires_at: str) -> dict:
    unsigned = {
        "id": "agent-caller",
        "capabilities": [{"id": scope} for scope in scopes],
        "expires_at": expires_at,
        "owner": {"public_key": key.public_key().public_bytes_raw().hex()},
    }
    return sign_agent_card(unsigned, key)


def _guard(server_key: Ed25519PrivateKey, *, scopes: list[str] | None = None, verify_aria: bool = True, verifier=None):
    return carapace_guarded_tool(
        scopes if scopes is not None else ["bench:read"],
        verify_aria=verify_aria,
        aria_verifier=verifier if verifier is not None else (lambda _card: True),
        signing_key=_seed(server_key),
    )


def test_runtime_targets_mcpserver_on_current_sdk():
    info = describe_mcp_runtime()
    assert info["server_class"] == "MCPServer"
    assert info["sdk_major"] == 2
    assert info["mcpserver_importable"] is True
    assert info["fastmcp_importable"] is False


def test_rejects_expired_wrong_scope_and_bad_signature_and_accepts_valid():
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    public = server.public_key().public_bytes_raw().hex()
    valid = _card(caller, scopes=["bench:read"], expires_at="2099-01-01T00:00:00Z")
    expired = _card(caller, scopes=["bench:read"], expires_at="2000-01-01T00:00:00Z")
    wrong_scope = _card(caller, scopes=["bench:write"], expires_at="2099-01-01T00:00:00Z")
    bad_sig = dict(valid)
    flipped = "0" if valid["signature"][0] != "0" else "1"
    bad_sig["signature"] = flipped + valid["signature"][1:]
    calls = {"n": 0}

    @_guard(server)
    def read_metric(name: str) -> str:
        calls["n"] += 1
        return name

    with pytest.raises(CarapaceGuardError) as expired_error:
        read_metric(name="accuracy", agent_card=expired)
    assert expired_error.value.reason == "expired"
    assert calls["n"] == 0

    with pytest.raises(CarapaceGuardError) as scope_error:
        read_metric(name="accuracy", agent_card=wrong_scope)
    assert scope_error.value.reason == "scope"
    assert "bench:read" in str(scope_error.value)

    with pytest.raises(CarapaceGuardError) as signature_error:
        read_metric(name="accuracy", agent_card=bad_sig)
    assert signature_error.value.reason == "bad_signature"
    assert calls["n"] == 0
    assert read_metric.last_receipt is None

    with pytest.raises(CarapaceGuardError) as missing:
        read_metric(name="accuracy")
    assert missing.value.reason == "missing_card"

    assert read_metric(name="accuracy", agent_card=valid) == "accuracy"
    receipt = read_metric.last_receipt
    assert verify_receipt(receipt, public) is True
    assert receipt["agent_id"] == "agent-caller"
    assert receipt["tool_id"] == "read_metric"
    assert receipt["status"] == "ok"


def test_aria_rejection_and_offline_skip(monkeypatch):
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    card = _card(caller, scopes=["bench:read"], expires_at="2099-01-01T00:00:00Z")

    def explode(*_args, **_kwargs):
        raise AssertionError("network")

    monkeypatch.setattr("carapace.mcp.httpx.get", explode)
    seen = {"n": 0}

    def reject(_card):
        seen["n"] += 1
        return False

    denied = _guard(server, verifier=reject)(lambda name: name)
    with pytest.raises(CarapaceGuardError) as error:
        denied(name="x", agent_card=card)
    assert error.value.reason == "aria_rejected"
    assert seen["n"] == 1

    skipped = {"n": 0}

    def should_not_run(_card):
        skipped["n"] += 1
        return False

    allowed = _guard(server, verify_aria=False, verifier=should_not_run)(lambda name: name)
    assert allowed(name="x", agent_card=card) == "x"
    assert skipped["n"] == 0
    assert verify_receipt(allowed.last_receipt, server.public_key().public_bytes_raw().hex())


def test_v1_style_context_meta_is_accepted():
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    card = _card(caller, scopes=["bench:read"], expires_at="2099-01-01T00:00:00Z")

    class V1Meta:
        def model_dump(self):
            return {AGENT_CARD_META_KEY: card}

    class V1Context:
        fastmcp = object()
        request_context = type("RC", (), {"meta": V1Meta()})()

    @_guard(server)
    def read_metric(name: str, ctx: object) -> str:
        assert isinstance(ctx, V1Context)
        return name

    assert read_metric(name="accuracy", ctx=V1Context()) == "accuracy"
    assert verify_receipt(read_metric.last_receipt, server.public_key().public_bytes_raw().hex())


def test_default_aria_verifier_is_offline_and_fail_closed(monkeypatch):
    card = {"id": "agent-1", "owner": {"public_key": "ab" * 32}}

    class Response:
        status_code = 200

        def json(self):
            return {"verified": True, "agent": {"owner": {"public_key": "AB" * 32}}}

    monkeypatch.setattr("carapace.mcp.httpx.get", lambda *args, **kwargs: Response())
    assert default_aria_verifier(card) is True

    class Revoked(Response):
        def json(self):
            return {"verified": False, "reason": "card_revoked"}

    monkeypatch.setattr("carapace.mcp.httpx.get", lambda *args, **kwargs: Revoked())
    assert default_aria_verifier(card) is False

    def offline(*_args, **_kwargs):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr("carapace.mcp.httpx.get", offline)
    assert default_aria_verifier(card) is False


@pytest.mark.asyncio
async def test_async_tool_emits_a_verifiable_receipt():
    caller = Ed25519PrivateKey.generate()
    server = Ed25519PrivateKey.generate()
    card = _card(caller, scopes=["bench:read"], expires_at="2099-01-01T00:00:00Z")

    @_guard(server)
    async def read_metric(name: str) -> str:
        return name

    assert await read_metric(name="accuracy", agent_card=card) == "accuracy"
    assert verify_receipt(read_metric.last_receipt, server.public_key().public_bytes_raw().hex())


@pytest.mark.asyncio
async def test_mcpserver_tool_accepts_meta_card_and_rejects_expired():
    caller = Ed25519PrivateKey.generate()
    server_key = Ed25519PrivateKey.generate()
    valid = _card(caller, scopes=["bench:read"], expires_at="2099-01-01T00:00:00Z")
    expired = _card(caller, scopes=["bench:read"], expires_at="2000-01-01T00:00:00Z")
    calls = {"n": 0}
    server = MCPServer("carapace-guard-test")

    @server.tool()
    @_guard(server_key)
    def read_metric(name: str, ctx: Context) -> str:
        calls["n"] += 1
        return name

    def context_for(card: dict) -> Context:
        request_context = type("RC", (), {"meta": {AGENT_CARD_META_KEY: card}})()
        return Context(request_context=request_context, mcp_server=server)

    result = await server.call_tool("read_metric", {"name": "accuracy"}, context_for(valid))
    assert result.is_error is False
    assert result.content[0].text == "accuracy"
    assert calls["n"] == 1
    assert verify_receipt(read_metric.last_receipt, server_key.public_key().public_bytes_raw().hex())

    tools = await server.list_tools()
    assert "agent_card" not in tools[0].input_schema.get("properties", {})

    with pytest.raises(Exception) as error:
        await server.call_tool("read_metric", {"name": "accuracy"}, context_for(expired))
    assert calls["n"] == 1
    assert "expired" in str(error.value).lower() or (
        error.value.__cause__ is not None and getattr(error.value.__cause__, "reason", None) == "expired"
    )
