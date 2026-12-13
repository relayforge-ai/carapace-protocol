# WO-CA-001 report

Carapace 0.6.0-dev work landed on `feat/v0.6-attestation-mcp` as an additive layer. Package versions stay **0.5.1** on PyPI and npm. Nothing was merged, tagged, or published.

## What was built

- `EvalAttestationV1` dataclass in `python/carapace/attestation.py` (same style as the rest of the SDK) and mirrored TypeScript types plus sign/verify in `typescript/src/attestation.ts`.
- The payload is signed inside a v2 envelope: RFC 8785 canonical JSON, SHA-256, Ed25519 over the ASCII hex digest. Domain is `carapace.eval-attestation.v1`. Receipt domain `carapace.tool-receipt.v2` is untouched.
- Fields: `subject_model`, `weights_sha256`, `benchmark_suite` (`IUK` | `MANDOS` | `LOOPBENCH`), `suite_version`, `dataset_manifest_sha256`, `metrics`, `tier3_catastrophic_count`, `ci_95` as `{lower, upper}`, `issuer_card_id`. Hashes are 64 lowercase hex characters. Counts are non-negative safe integers.
- CLI: `carapace attest-eval <manifest.json> --key <ed25519.key>` and `carapace verify-eval <attestation.json> --pubkey <pub.key>`. Failure exits non-zero and prints the reason. Entry point: `python -m carapace` and the `carapace` script.
- Optional extra `carapace-sdk[mcp]` (MIT `mcp>=1.19,<3`). `@carapace_guarded_tool(required_scopes=[...], verify_aria=True)` checks the caller card's Ed25519 signature, expiry, and scopes, then stores a signed v2 tool receipt on `function.last_receipt`. `import carapace` does not import `mcp`.
- Draft only: `docs/rfcs/0002-wimse-delegation-chain.md` for a 0.6.1 WIMSE-AIMS `delegation_chain`. No chain code.

## Tests

| Suite | Before | Added | Result |
| --- | --- | --- | --- |
| `python/tests` (published package) | 368 | 16 | 384 passed |
| repo-root `tests/` | 325 | 0 | 325 passed |
| `typescript` `npm test` | 49 | 3 | 52 passed |

New coverage: attestation round-trip, one-bit flip of `tier3_catastrophic_count` (4 → 5) fails verification, CLI attest/verify round-trip, MCP guard rejects expired cards, wrong scopes, and bad signatures, accepts a valid card and a verifiable receipt, async tool receipt, `MCPServer.call_tool` with the card in `_meta`, and the 0.5.1 receipt vector.

## Backward compatibility

`python/test-vectors/receipt-v2.json` still verifies with `verify_receipt`. Re-signing that `call_hash` with seed bytes `0..31` reproduces the fixture public key and signature. Adding `delegation_chain` to that receipt still fails, which is why the RFC uses a sibling envelope instead of a new receipt field. `receipt.py` and `receipt_protocol.py` were not edited. `__version__` is still `0.5.1`.

## Deviations

- **No version bump.** `.github/workflows/publish.yml` runs on `release: published` and `workflow_dispatch` only, not on push or pull request. It also requires the tag to equal the package version. This branch has no tag and still says 0.5.1, so that job cannot publish it.
- **Dataclass, not Pydantic.** Existing SDK models are dataclasses. Validation is explicit.
- **`ci_95` shape** was not specified. It is an object `{lower, upper}` with `lower <= upper`.
- **MCP SDK.** `pip install mcp` is 2.3.0. `FastMCP` was renamed to `MCPServer` (`mcp.server.mcpserver`); `mcp.server.fastmcp` raises `ModuleNotFoundError`. The guard wraps the tool function, so either `@server.tool()` decorator can sit above it. Tests run on `MCPServer`. A duck-typed v1 context (`fastmcp` + `model_dump()` meta) is tested; mcp 1.x is not installed here because the resolver selects 2.x.
- **Card signatures** follow the implementer guide (Ed25519 over JCS bytes). Eval attestations and receipts keep the v2 hex-digest envelope. Those two rules were not merged.
- **Missing card expiry** is still allowed, matching `enforce()` in 0.5.1. Expired cards are rejected. ARIA is fail-closed when `verify_aria=True`. Tests inject `aria_verifier` or monkeypatch `httpx`; they do not open sockets.
- **`signing_key`** is an extra keyword on the decorator. It is the 32-byte seed for the tool receipt and is not written into the receipt or the repo.
- **Published tree only.** New Python modules are in `python/carapace`. The root `carapace/` mirror was left unchanged so the 0.5.1 security modules stay byte-identical for the root suite.

No secrets were committed. Test keys are generated in process or under pytest `tmp_path`.
