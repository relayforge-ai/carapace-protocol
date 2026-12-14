"""Carapace command line. Eval attestation and offline trust-bundle commands."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from .attestation import AttestationValidationError, attest_eval, verify_eval
from .trust_bundle import (
    TrustBundleValidationError,
    create_offline_trust_bundle,
    verify_offline,
    verify_offline_trust_bundle,
)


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


def _load_cards(paths: list[Path]) -> list[dict[str, Any]]:
    cards: list[dict[str, Any]] = []
    for path in paths:
        raw = _read_json(path)
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, dict):
                    raise ValueError(f"{path} card list entries must be objects")
                cards.append(item)
        elif isinstance(raw, dict):
            cards.append(raw)
        else:
            raise ValueError(f"{path} must contain a card object or array")
    return cards


def _load_revocations(path: Path | None) -> tuple[list[str], list[str], int]:
    if path is None:
        return [], [], 1
    raw = _read_json(path)
    if not isinstance(raw, dict):
        raise ValueError(f"{path} must contain a JSON object")
    cards = raw.get("revoked_card_ids", [])
    attestations = raw.get("revoked_attestation_ids", [])
    epoch = raw.get("revocation_epoch", 1)
    if not isinstance(cards, list) or not isinstance(attestations, list):
        raise ValueError("revocation lists must be arrays")
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        raise ValueError("revocation_epoch must be an integer")
    return [str(item) for item in cards], [str(item) for item in attestations], epoch


def bundle_create_command(
    card_paths: list[Path],
    key_path: Path,
    out_path: Path,
    *,
    revocations_path: Path | None,
    valid_hours: float,
    issuer_keys: list[str] | None,
) -> int:
    try:
        private_key = load_private_key(key_path)
        cards = _load_cards(card_paths)
        revoked_cards, revoked_attestations, epoch = _load_revocations(revocations_path)
        signer = private_key.public_key().public_bytes_raw().hex()
        keys = list(issuer_keys or [])
        if signer not in keys:
            keys.append(signer)
        bundle = create_offline_trust_bundle(
            issuer_public_keys=keys,
            pinned_cards=cards,
            revoked_card_ids=revoked_cards,
            revoked_attestation_ids=revoked_attestations,
            revocation_epoch=epoch,
            valid_hours=valid_hours,
            private_key=private_key,
        )
        out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (TrustBundleValidationError, ValueError, OSError) as exc:
        return _fail(str(exc))
    print(f"wrote OfflineTrustBundleV1 to {out_path}")
    return 0


def verify_offline_command(document_path: Path, bundle_path: Path, bundle_pubkey_path: Path) -> int:
    try:
        document = _read_json(document_path)
        bundle = _read_json(bundle_path)
        if not isinstance(document, dict) or not isinstance(bundle, dict):
            return _fail("document and bundle must be JSON objects")
        bundle_key = load_public_key(bundle_pubkey_path)
    except ValueError as exc:
        return _fail(str(exc))
    # Explicitly verify the bundle first so CLI failures name the cause.
    bundle_check = verify_offline_trust_bundle(bundle, public_key_hex=bundle_key)
    if not bundle_check.ok:
        return _fail(f"bundle verification failed: {bundle_check.reason}")
    result = verify_offline(document, bundle, trusted_bundle_keys=[bundle_key])
    if not result.ok:
        return _fail(f"offline verification failed: {result.reason}")
    print(f"verified offline ({result.kind})")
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

    bundle = commands.add_parser(
        "bundle-create",
        help="Create a signed OfflineTrustBundleV1 for air-gapped verification",
    )
    bundle.add_argument(
        "--cards",
        nargs="+",
        required=True,
        type=Path,
        help="Pinned agent card JSON file(s)",
    )
    bundle.add_argument(
        "--revocations",
        type=Path,
        default=None,
        help="JSON with revoked_card_ids / revoked_attestation_ids / revocation_epoch",
    )
    bundle.add_argument("--valid-hours", type=float, default=24.0, help="Bundle validity window")
    bundle.add_argument("--key", required=True, type=Path, help="Issuer Ed25519 private key")
    bundle.add_argument("--out", required=True, type=Path, help="Output trust_bundle.json path")
    bundle.add_argument(
        "--issuer-key",
        action="append",
        default=[],
        help="Additional trusted issuer public key hex (repeatable)",
    )

    offline = commands.add_parser(
        "verify-offline",
        help="Verify a receipt or attestation against an OfflineTrustBundleV1 (no network)",
    )
    offline.add_argument("document", type=Path, help="Receipt, attestation, or chain JSON")
    offline.add_argument("--bundle", required=True, type=Path, help="Signed trust bundle JSON")
    offline.add_argument(
        "--bundle-pubkey",
        required=True,
        type=Path,
        help="Pinned Ed25519 public key of the bundle issuer",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "attest-eval":
        return attest_command(args.manifest, args.key)
    if args.command == "verify-eval":
        return verify_command(args.attestation, args.pubkey)
    if args.command == "bundle-create":
        return bundle_create_command(
            args.cards,
            args.key,
            args.out,
            revocations_path=args.revocations,
            valid_hours=args.valid_hours,
            issuer_keys=args.issuer_key,
        )
    if args.command == "verify-offline":
        return verify_offline_command(args.document, args.bundle, args.bundle_pubkey)
    return _fail(f"unknown command: {args.command}")
