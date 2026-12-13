"""Optional MCP tool guard. Importing ``carapace`` does not import this module.

``pip install carapace-sdk[mcp]`` installs the official ``mcp`` package. As of
mcp 2.3.0 the server class is ``MCPServer`` (``mcp.server.mcpserver``). mcp 1.x
exposed the same decorator style as ``FastMCP``; that import path was removed
in 2.x. This guard wraps the tool callable, so either server can register it.

The calling agent card is read from, in order:

1. the ``agent_card`` keyword (removed before the tool runs unless the tool
   declares that parameter)
2. request ``_meta['io.carapace/agent_card']`` on an MCP ``Context``

ARIA checks are offline when ``aria_verifier`` is supplied. The default
verifier performs an HTTP GET and is not used by the test suite.
"""
from __future__ import annotations

import functools
import inspect
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any, Callable

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .enforce import CapabilityDenied, CardExpired, enforce_all
from .receipt import create_receipt
from .receipt_protocol import canonical_bytes

# Optional SDK imports stay at module level so a missing extra is a caught
# ImportError rather than a hard dependency of ``import carapace``.
try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
    from mcp.server.mcpserver.exceptions import ToolError as _McpToolError
except ImportError:  # mcp 1.x, or the extra is not installed
    _MCPServer = None
    _McpToolError = None

try:
    from mcp.server.fastmcp import FastMCP as _FastMCP
    from mcp.server.fastmcp.exceptions import ToolError as _FastToolError
except ImportError:  # mcp 2.x removed this path
    _FastMCP = None
    _FastToolError = None

_ToolErrorBase = _McpToolError or _FastToolError or Exception

AGENT_CARD_META_KEY = "io.carapace/agent_card"
_CARD_META_KEYS = (AGENT_CARD_META_KEY, "carapace_agent_card")
_AGENT_ID = re.compile(r"[A-Za-z0-9_.:-]{1,512}\Z")
_ARIA_DEFAULT = "https://api.relayforge.tools"


class CarapaceGuardError(_ToolErrorBase):
    """The caller is not allowed to run the guarded tool."""

    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        super().__init__(message)


def describe_mcp_runtime() -> dict[str, Any]:
    """Which official server class this environment can import."""
    if _MCPServer is None and _FastMCP is None:
        raise ImportError("MCP SDK is not installed. Install it with: pip install 'carapace-sdk[mcp]'")
    if _MCPServer is not None:
        server_class = "MCPServer"
        sdk_major = 2
    else:
        server_class = "FastMCP"
        sdk_major = 1
    return {
        "server_class": server_class,
        "sdk_major": sdk_major,
        "mcpserver_importable": _MCPServer is not None,
        "fastmcp_importable": _FastMCP is not None,
    }


def sign_agent_card(card: Mapping[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Sign a card over its JCS bytes, excluding ``signature``.

    This is the agent-card rule from the implementer's guide (Ed25519 over the
    canonical bytes). It is not the v2 receipt envelope, which signs a hex digest.
    """
    body = {key: value for key, value in card.items() if key != "signature"}
    owner = body.get("owner")
    if not isinstance(owner, dict) or not isinstance(owner.get("public_key"), str):
        raise ValueError("agent card owner.public_key is required")
    expected = private_key.public_key().public_bytes_raw().hex()
    if owner["public_key"].lower() != expected:
        raise ValueError("agent card owner.public_key does not match the signing key")
    signed = dict(body)
    signed["signature"] = private_key.sign(canonical_bytes(body)).hex()
    return signed


def verify_agent_card(card: Mapping[str, Any]) -> None:
    """Raise CarapaceGuardError when the card signature does not verify."""
    if not isinstance(card, Mapping):
        raise CarapaceGuardError("bad_signature", "calling agent card signature is invalid")
    owner = card.get("owner")
    public_key = owner.get("public_key") if isinstance(owner, dict) else None
    signature = card.get("signature")
    if (
        not isinstance(public_key, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", public_key)
        or not isinstance(signature, str)
        or not re.fullmatch(r"[0-9a-fA-F]{128}", signature)
    ):
        raise CarapaceGuardError("bad_signature", "calling agent card signature is invalid")
    body = {key: value for key, value in card.items() if key != "signature"}
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), canonical_bytes(body))
    except (InvalidSignature, ValueError, TypeError):
        raise CarapaceGuardError("bad_signature", "calling agent card signature is invalid") from None


def default_aria_verifier(
    card: Mapping[str, Any],
    *,
    aria_url: str | None = None,
    timeout: float = 3.0,
) -> bool:
    """Fail closed against ``GET /aria/v1/agents/{id}/verify``.

    A true result requires ``verified: true`` and the registered owner key to
    match the presented card. Network and HTTP failures return False.
    """
    agent_id = card.get("id")
    if not isinstance(agent_id, str) or _AGENT_ID.fullmatch(agent_id) is None:
        return False
    base = (aria_url or os.environ.get("CARAPACE_ARIA_URL") or _ARIA_DEFAULT).rstrip("/")
    presented = _owner_key(card)
    try:
        response = httpx.get(f"{base}/aria/v1/agents/{agent_id}/verify", timeout=timeout)
        body = response.json() if response.status_code == 200 else None
    except (httpx.HTTPError, ValueError, TypeError):
        return False
    if not isinstance(body, dict) or body.get("verified") is not True:
        return False
    agent = body.get("agent")
    if not isinstance(agent, dict) or not presented:
        return False
    return _owner_key(agent) == presented.lower()


def _owner_key(card: Mapping[str, Any]) -> str | None:
    owner = card.get("owner")
    if not isinstance(owner, dict):
        return None
    public_key = owner.get("public_key")
    if not isinstance(public_key, str):
        return None
    return public_key.lower()


def _mapping_get(meta: Any, key: str) -> Any:
    if meta is None:
        return None
    if isinstance(meta, Mapping):
        return meta.get(key)
    extra = getattr(meta, "model_extra", None)
    if isinstance(extra, Mapping) and key in extra:
        return extra[key]
    dump = getattr(meta, "model_dump", None)
    if callable(dump):
        dumped = dump()
        if isinstance(dumped, Mapping) and key in dumped:
            return dumped[key]
    return None


def _card_from_context(value: Any) -> Any:
    if not _is_context(value):
        return None
    try:
        request_context = value.request_context
    except (AttributeError, ValueError):
        request_context = getattr(value, "_request_context", None)
    if request_context is None:
        return None
    meta = getattr(request_context, "meta", None)
    for key in _CARD_META_KEYS:
        found = _mapping_get(meta, key)
        if found is not None:
            return found
    return None


def _is_context(value: Any) -> bool:
    if type(value).__name__ == "Context":
        return True
    return hasattr(value, "fastmcp") or hasattr(value, "mcp_server")


def _validate_scopes(required_scopes: Sequence[str]) -> tuple[str, ...]:
    if isinstance(required_scopes, (str, bytes)) or not isinstance(required_scopes, Sequence):
        raise TypeError("required_scopes must be a sequence of scope strings")
    scopes: list[str] = []
    for scope in required_scopes:
        if not isinstance(scope, str) or not scope or any(ord(char) < 32 for char in scope):
            raise ValueError("required_scopes entries must be non-empty strings")
        scopes.append(scope)
    return tuple(scopes)


def _coerce_card(value: Any) -> Mapping[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        raise CarapaceGuardError("bad_signature", "calling agent card signature is invalid")
    if isinstance(value, Mapping):
        return value
    raise CarapaceGuardError("bad_signature", "calling agent card signature is invalid")


def _authorize(
    card: Mapping[str, Any] | None,
    scopes: Sequence[str],
    *,
    verify_aria: bool,
    aria_verifier: Callable[[Mapping[str, Any]], bool] | None,
    aria_url: str | None,
) -> Mapping[str, Any]:
    if card is None:
        raise CarapaceGuardError("missing_card", "calling agent card is missing")
    verify_agent_card(card)
    if not isinstance(card.get("id"), str) or not card.get("id"):
        raise CarapaceGuardError("bad_signature", "calling agent card is missing id")
    try:
        enforce_all(card, scopes, check_expiry=True)
    except CardExpired as exc:
        raise CarapaceGuardError("expired", "calling agent card is expired") from exc
    except CapabilityDenied as exc:
        raise CarapaceGuardError("scope", f"calling agent card is missing required scope '{exc.required}'") from exc
    if verify_aria:
        verifier = aria_verifier or (lambda presented: default_aria_verifier(presented, aria_url=aria_url))
        try:
            accepted = bool(verifier(card))
        except Exception as exc:
            raise CarapaceGuardError("aria_rejected", "ARIA rejected the calling agent card") from exc
        if not accepted:
            raise CarapaceGuardError("aria_rejected", "ARIA rejected the calling agent card")
    return card


def carapace_guarded_tool(
    required_scopes: Sequence[str],
    *,
    verify_aria: bool = False,
    aria_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
    signing_key: bytes | None = None,
    tool_id: str | None = None,
    aria_url: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Wrap an MCP tool so only a valid agent card can run it.

    Place this under the server's ``@tool()`` decorator. On success and on a
    tool exception, the wrapper stores a signed v2 receipt on
    ``function.last_receipt``. Rejections happen before the tool runs and do
    not replace a previous receipt.

    ``signing_key`` is the 32-byte Ed25519 seed that signs the receipt. It is
    not written to the receipt. ``aria_verifier`` replaces the network check
    when ``verify_aria`` is true.
    """
    scopes = _validate_scopes(required_scopes)
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) != 32:
        raise ValueError("signing_key must be the 32-byte Ed25519 seed used to sign tool receipts")
    seed = bytes(signing_key)
    Ed25519PrivateKey.from_private_bytes(seed)

    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_tool_id = tool_id or getattr(fn, "__name__", "tool")
        parameters = inspect.signature(fn).parameters
        accepts_card = "agent_card" in parameters
        box: dict[str, Any] = {"fn": None}

        def split(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Mapping[str, Any], tuple[Any, ...], dict[str, Any], dict[str, Any]]:
            working = dict(kwargs)
            presented = _coerce_card(working.pop("agent_card", None))
            if presented is None:
                for value in list(args) + list(working.values()):
                    found = _card_from_context(value)
                    if found is not None:
                        presented = _coerce_card(found)
                        break
            card = _authorize(
                presented,
                scopes,
                verify_aria=verify_aria,
                aria_verifier=aria_verifier,
                aria_url=aria_url,
            )
            call_kwargs = dict(working)
            if accepts_card:
                call_kwargs["agent_card"] = card
            receipt_kwargs = {
                key: value
                for key, value in working.items()
                if not _is_context(value)
            }
            receipt_args = [value for value in args if not _is_context(value)]
            return card, args, call_kwargs, {"args": receipt_args, "kwargs": receipt_kwargs}

        def emit(card: Mapping[str, Any], receipt_args: dict[str, Any], result: Any, status: str) -> None:
            agent_id = card.get("id")
            receipt = create_receipt(
                resolved_tool_id,
                receipt_args,
                result,
                agent_id=agent_id if isinstance(agent_id, str) else None,
                status=status,
                private_key_bytes=seed,
            )
            box["fn"].last_receipt = receipt

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                card, call_args, call_kwargs, receipt_args = split(args, kwargs)
                try:
                    result = await fn(*call_args, **call_kwargs)
                except Exception:
                    try:
                        emit(card, receipt_args, None, "error")
                    except (ValueError, TypeError):
                        pass
                    raise
                emit(card, receipt_args, result, "ok")
                return result
        else:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                card, call_args, call_kwargs, receipt_args = split(args, kwargs)
                try:
                    result = fn(*call_args, **call_kwargs)
                except Exception:
                    try:
                        emit(card, receipt_args, None, "error")
                    except (ValueError, TypeError):
                        pass
                    raise
                emit(card, receipt_args, result, "ok")
                return result

        box["fn"] = wrapper
        wrapper.last_receipt = None  # type: ignore[attr-defined]
        return wrapper

    return decorate
