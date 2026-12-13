"""Carapace command line. Eval attestation commands are additive."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from .attestation import AttestationValidationError, attest_eval, verify_eval


def _fail(message: str, stream: TextIO | None = None) -> int:
    print(message, file=stream or sys.stderr)
    return 1


def _load_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror}") from exc


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 seed from hex, 32 raw bytes, or an unencrypted PEM file."""
    data = _load_bytes(path)
    if data.startswith(b"-----"):
        try:
            key = load_pem_private_key(data, password=None)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"{path} is not an unencrypted Ed25519 private key") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    text = data.strip().decode("utf-8", errors="ignore")
    compact = "".join(text.split())
    if compact.startswith("0x") or compact.startswith("0X"):
        compact = compact[2:]
    if len(compact) in (64, 128) and all(char in "0123456789abcdefABCDEF" for char in compact):
        raw = bytes.fromhex(compact)
        return Ed25519PrivateKey.from_private_bytes(raw[:32])
    if len(data) == 32:
        return Ed25519PrivateKey.from_private_bytes(data)
    raise ValueError(f"{path} must be a 32-byte Ed25519 seed (hex or raw) or an unencrypted PEM key")


def load_public_key(path: Path) -> str:
    """Return the lowercase hex Ed25519 public key from hex, raw, or PEM."""
    data = _load_bytes(path)
    if data.startswith(b"-----"):
        try:
            key = load_pem_public_key(data)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"{path} is not an Ed25519 public key") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(f"{path} is not an Ed25519 public key")
        return key.public_bytes_raw().hex()
    text = data.strip().decode("utf-8", errors="ignore")
    compact = "".join(text.split())
    if compact.startswith("0x") or compact.startswith("0X"):
        compact = compact[2:]
    if len(compact) == 64 and all(char in "0123456789abcdefABCDEF" for char in compact):
        return compact.lower()
    if len(data) == 32:
        return data.hex()
    raise ValueError(f"{path} must be a 32-byte Ed25519 public key (hex or raw) or a PEM key")


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc.msg}") from exc


def attest_command(manifest_path: Path, key_path: Path) -> int:
    try:
        manifest = _read_json(manifest_path)
        if not isinstance(manifest, dict):
            return _fail(f"{manifest_path} must contain a JSON object")
        private_key = load_private_key(key_path)
        envelope = attest_eval(manifest, private_key)
    except AttestationValidationError as exc:
        return _fail(f"invalid manifest: {exc}")
    except ValueError as exc:
        return _fail(str(exc))
    json.dump(envelope, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def verify_command(attestation_path: Path, pubkey_path: Path) -> int:
    try:
        envelope = _read_json(attestation_path)
        if not isinstance(envelope, dict):
            return _fail(f"{attestation_path} must contain a JSON object")
        public_key = load_public_key(pubkey_path)
    except ValueError as exc:
        return _fail(str(exc))
    result = verify_eval(envelope, public_key)
    if not result.ok:
        return _fail(f"verification failed: {result.reason}")
    print("verified EvalAttestationV1")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="carapace", description="Carapace protocol tools")
    commands = parser.add_subparsers(dest="command", required=True)

    attest = commands.add_parser("attest-eval", help="Sign an EvalAttestationV1 manifest")
    attest.add_argument("manifest", type=Path, help="JSON manifest to sign")
    attest.add_argument("--key", required=True, type=Path, help="Ed25519 private key file")

    verify = commands.add_parser("verify-eval", help="Verify a signed EvalAttestationV1 envelope")
    verify.add_argument("attestation", type=Path, help="Signed attestation JSON")
    verify.add_argument("--pubkey", required=True, type=Path, help="Ed25519 public key file")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "attest-eval":
        return attest_command(args.manifest, args.key)
    if args.command == "verify-eval":
        return verify_command(args.attestation, args.pubkey)
    return _fail(f"unknown command: {args.command}")
