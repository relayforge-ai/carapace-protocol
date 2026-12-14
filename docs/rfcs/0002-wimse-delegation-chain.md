# RFC 0002 — WIMSE-AIMS `delegation_chain` (draft)

Status: **Implemented in 0.6.1 (WO-CA-003).**
Target: Carapace Protocol 0.6.1
Depends on: Carapace v2 Ed25519 + JCS envelopes (0.5.1 receipts), existing 0.3 delegation tokens
Related work outside this repository: ARIA revocation-latency harness

This document specifies an optional `delegation_chain` sibling envelope so a verifier can check, without inventing a second signature algorithm, that a chain of agents attenuated a caller's authority — including a cryptographically signed human principal binding. It does not change the 0.5.1 receipt field set.

## Motivation

Carapace 0.3 delegation tokens already express one hop: a delegator signs a capability subset, an expiry, a nonce, and an optional parent id. That is enough for a single grant. It does not give a verifier one object that proves every hop narrowed the previous hop, that every hop is the same accountable principal, and that the hop was signed by the key the previous hop named.

[draft-ietf-wimse-aims-00](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-00) (15 September 2026) defines an Agent Identity Management System as a conceptual stack, not a wire protocol. Agents are WIMSE workloads. Each agent has exactly one stable WIMSE identifier (a URI; a SPIFFE ID is the common instance). Credentials bind that identifier to a key. AIMS-00 does not specify a multi-hop A→B→C chain across trust domains; the working group is tracking that gap separately.

Two individual drafts describe the missing check:

- [draft-asor-wimse-agent-delegation-chain-04](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/) — attenuated OAuth JWT chains, offline verification, monotonic scope, monotonic expiry, bounded depth, principal invariance, parent byte-commitment.
- [draft-nandakumar-wimse-delegator-bound-chains-01](https://datatracker.ietf.org/doc/draft-nandakumar-wimse-delegator-bound-chains/) — each child is signed by the key the parent confirmed, so a verifier does not accept a child signed by an unrelated key.

0.6.1 should carry that check in a Carapace envelope, using the identifiers AIMS already requires, without replacing 0.3 tokens until both verify side by side.

## Non-goals

- No new cryptography. Ed25519 and RFC 8785 only, the same pair 0.5.1 receipts use.
- No change to `carapace.tool-receipt.v2` field membership.
- No ARIA schema migration in this draft.
- No requirement that a verifier contact an authorization server for the attenuation check. Revocation remains a separate, explicit online check.

## Envelope field shape

`delegation_chain` is **not** an extra key on a tool receipt. A 0.5.1 verifier rejects unknown receipt fields, so adding the key there would make new receipts fail closed on old verifiers and would also change the signed bytes of any receipt that carried it.

The chain is a sibling v2 envelope:

```json
{
  "envelope_version": "2",
  "domain": "carapace.delegation-chain.v1",
  "payload_type": "DelegationChainV1",
  "payload": {
    "principal_wimse_id": "spiffe://example.org/user/alice",
    "human_principal": "spiffe://example.org/user/alice",
    "authority_role": "plant_operator",
    "granted_scopes": ["carapace:read:email"],
    "issued_at": "2026-12-13T00:00:00Z",
    "expires_at": "2026-12-13T00:30:00Z",
    "workload_id": "spiffe://plant/agent/dawes-12b",
    "hops": [
      {
        "index": 0,
        "wimse_id": "spiffe://example.org/agent/planner",
        "card_id": "card-uuid",
        "public_key": "lowercase-hex-64",
        "scopes": ["carapace:read:email"],
        "expires_at": "2026-12-13T00:30:00Z",
        "parent_content_hash": null,
        "audience": ["tool:inbox"]
      }
    ]
  },
  "public_key": "lowercase-hex-64",
  "content_hash": "lowercase-hex-64",
  "signature": "lowercase-hex-128"
}
```

Human-binding fields (`human_principal`, `authority_role`, `granted_scopes`, `issued_at`, `expires_at`, `workload_id`) are required on the payload. `human_principal` must equal `principal_wimse_id`. High-risk scopes use a configurable short TTL cap (default ≤ 60 minutes). Verifiers enforce that requested tool scopes are a subset of **both** the agent card OwnerBlock capabilities and `granted_scopes` (intersection rule).

Digest and signature match 0.5.1 receipts:

1. `content_hash` is SHA-256 of the RFC 8785 canonical JSON of every field except `content_hash` and `signature`.
2. `signature` is Ed25519 over the ASCII lowercase hex `content_hash`.
3. `public_key` is inside the hashed body, so a swapped key fails verification.
4. Optional JSON values are null, not omitted, inside `hops` objects once the object schema is frozen. `parent_content_hash` is null only on hop 0.

Hop objects are proposed as follows.

| Field | Meaning |
| --- | --- |
| `index` | Zero-based position. Must equal the array index. |
| `wimse_id` | Stable WIMSE identifier URI for the agent acting at this hop. |
| `card_id` | Carapace card id for that agent, when one exists. |
| `public_key` | Ed25519 public key this hop confirms for the next signature. |
| `scopes` | Capability ids granted at this hop. Must be a subset of the previous hop. |
| `expires_at` | RFC 3339 timestamp with a timezone. Must be no later than the previous hop. |
| `parent_content_hash` | SHA-256 of the canonical previous hop object, or null at hop 0. |
| `audience` | Resource identifiers this hop may call. Must be a subset of the previous audience when the parent set one. |

`principal_wimse_id` is the accountable principal and is the same on every hop. It is not the acting agent. The acting agent is `hops[i].wimse_id`.

A tool receipt may *name* a chain by putting that envelope's `content_hash` in the existing optional `authorization_id` string. That does not add a field to the receipt and does not bind the chain cryptographically by itself. Binding the hash inside a future receipt domain is an open question below.

## Verification rules

A verifier that does not implement this draft ignores sibling chain envelopes and continues to verify 0.5.1 receipts exactly as it does today. A verifier that implements the draft applies the following rules in order and fails closed on the first miss. It does not infer missing hops.

1. **Envelope.** `envelope_version` is `"2"`, `domain` is `carapace.delegation-chain.v1`, `payload_type` is `DelegationChainV1`, and the field set is exactly the seven envelope keys above. Recompute `content_hash`. On mismatch, reject. Verify `signature` with the embedded `public_key`. The caller must pin a trust-anchor key, and it must equal the embedded key; an unpinned envelope is rejected. Hop signatures, if added under the open question below, are checked separately.
2. **Hop 0.** `index` is 0, `parent_content_hash` is null, `wimse_id` and `principal_wimse_id` are absolute URIs, `public_key` is 64 lowercase hex characters, `scopes` is a non-empty array of strings, and `expires_at` is in the future. Hop 0's `public_key` is a key the verifier already trusts, or hop 0's `card_id` resolves to a card whose owner key matches and whose card signature verifies. This draft does not choose which of those two anchors is mandatory.
3. **Attenuation.** For each later hop, `scopes` is a subset of the previous hop's scopes (wildcard prefix rules match `carapace.enforce.has_capability`: a hop may narrow `carapace:read:*` to `carapace:read:email` and may not widen it). `audience`, when present on the parent, must contain the child's audience.
4. **Expiry.** `expires_at` parses as a strict RFC 3339 timestamp with a timezone and is less than or equal to the parent's `expires_at`. Calendar-invalid dates (`2027-02-30`), hour 24, leap seconds, and offsets outside `00:00`–`23:59` are rejected, never normalized. A hop with no `expires_at` is invalid. Chains do not inherit the "absent expiry is allowed" card rule.
5. **Parent commitment.** `parent_content_hash` equals the SHA-256 of the RFC 8785 encoding of the previous hop object alone (not the whole envelope).
6. **Principal.** `principal_wimse_id` is identical on the payload for the whole chain. A hop whose `wimse_id` repeats an earlier hop is rejected.
7. **Depth.** Reject when `len(hops)` exceeds the profile cap. The cap is not chosen in this draft; 0.3 tokens default `max_redelegation_depth` to a small integer and the chain cap should not silently exceed what the root hop allows.
8. **Delegator binding (planned, not wired).** For hop `i > 0`, the signature that authorizes hop `i` must verify under hop `i-1`'s `public_key`, and the issuer of hop `i` must be hop `i-1`'s `card_id` or `wimse_id`. A chain that verifies under this rule was signed by each acting agent, not by an unrelated key the verifier happens to accept. This is the property in Nandakumar & Jennings, expressed with Ed25519 instead of a JWS `cnf` claim.
9. **Revocation.** Attenuation does not imply the root is still enrolled. An online ARIA check, when the caller asked for one, is an additional fail-closed step. Offline verification must say so in its result and must not be reported as "revocation clear".
10. **Card binding.** When the verifier is given an agent card, every check below runs and a missing field fails: the card has a non-empty `id` and a 64-hex `owner.public_key`; if the leaf hop sets `card_id` it equals the card `id`; the card `id` is one of `workload_id`, the leaf `wimse_id`, or the leaf `card_id`; and the card owner key equals the leaf hop `public_key`. Without a card, a passing chain proves signature, expiry and attenuation only, is reported as not card-bound, and cannot satisfy a scope request. Offline verification resolves the leaf against the trust bundle's pinned cards by the same three identifiers, requires at least one match, and requires every match to bind.
11. **Absence.** A tool receipt, card, or 0.3 `DelegationToken` with no chain envelope is valid under its existing rules. Lack of a chain is not a failure.

Existing 0.3 `DelegationToken` objects remain valid under `verify_delegation`. This draft does not reinterpret their `signature` field and does not require them to grow `wimse_id`.

## Backward compatibility

- 0.5.1 v2 receipts keep the domain `carapace.tool-receipt.v2` and the same signed field list. Their test vector still verifies byte-for-byte. Verifiers continue to reject an unknown key such as `delegation_chain` on that object, which is why the chain is a sibling envelope.
- Unsigned and legacy receipts stay unverified, as in 0.5.1.
- Cards without `expires_at` stay acceptable to `enforce`. Chain hops do not gain that exemption, because a chain without an end time cannot attenuate in time.
- `authorization_id` stays an optional opaque string. Writers may place a chain content hash there. Readers that do not understand chains treat it as an identifier, which is already the 0.5.1 rule.
- No package version in this 0.6.0-dev revision advertises 0.6.1, and this document does not add a field a live ARIA 0.5.1 deployment must store.

## Open questions

1. **JWT versus native envelope.** The WIMSE drafts use JWT / SD-JWT so existing OAuth resource servers can verify chains. Carapace verifiers already implement JCS + Ed25519. Embedding a JWT would introduce a second canonicalization. Embedding the hop list in the envelope above keeps one verifier and loses drop-in OAuth compatibility. 0.6.1 needs to pick one, or define a lossless mapping.
2. **Where hop signatures live.** Option A: one signature over the whole envelope, plus per-hop signatures inside each hop (the envelope key is the root). Option B: each hop is its own v2 envelope and the chain is an ordered list of those envelopes. Option B matches delegator binding more closely and makes partial storage easier. Option A is one blob.
3. **Anchor.** Trust hop 0 because its key is pinned, because ARIA serves that card, or either. Pinning works offline. ARIA works when cards rotate. Doing both needs a clear precedence so a pinned key cannot override a revoked card when the caller asked for an online check.
4. **Receipt binding.** Putting the chain hash in `authorization_id` is compatible and weak. A new receipt domain that includes `chain_hash` as a signed field would bind them, and old verifiers would not accept those receipts. That is acceptable if the domain string changes.
5. **Scope language.** Carapace capability ids versus RFC 9396 Rich Authorization Requests. The attenuation rule should be defined on one list so a wildcard cannot be compared to an unrelated RAR object.
6. **Depth and audience defaults.** Whether a missing `audience` means "any audience the parent allowed" or "no audience". Fail-closed ("no audience") is safer and may break 0.3 tokens that have no audience concept when they are mapped in.
7. **Revocation latency.** An offline chain can outlive a revocation until `expires_at`. The acceptable window is an ARIA policy question, measured by the revocation-latency harness in the `aria-registry` repository, not by this draft.
8. **Mapping from `DelegationToken`.** A mechanical mapping (card ids, scopes, expiry, parent hash) is possible. `nonce` and replay registries do not appear in the hop object above. Whether every chain presentation consumes a nonce is unresolved; reusing a chain envelope as a bearer token without a nonce is a replay risk.
9. **Identifier form.** AIMS requires one WIMSE identifier per agent. Carapace cards today are keyed by card id and owner public key. Whether `wimse_id` is a new card field or an external alias is unresolved. This draft does not add it to the card schema.

## References

- Carapace 0.5.1 receipt envelope: `docs/RECEIPTS_V2.md`
- Carapace 0.3 delegation tokens: `docs/DELEGATION_DESIGN.md`
- draft-ietf-wimse-aims-00, AI Identity Management System, 15 September 2026
- draft-asor-wimse-agent-delegation-chain-04, 7 October 2026
- draft-nandakumar-wimse-delegator-bound-chains-01, 3 December 2026
