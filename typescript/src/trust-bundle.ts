/**
 * OfflineTrustBundleV1 for air-gapped Purdue L2/L3 verification.
 * Zero network I/O during verifyOffline.
 */
import { contentHash, jsonSnapshot } from './receipt-protocol';
import { verifyReceipt } from './receipt';
import { verifyEval } from './attestation';
import {
  WIMSE_CHAIN_DOMAIN,
  WIMSE_CHAIN_PAYLOAD_TYPE,
  MAX_CLOCK_SKEW_SECONDS,
  leafAliases,
  parseRfc3339,
  verifyDelegationChainEnvelope,
} from './wimse';

export const OFFLINE_TRUST_BUNDLE_DOMAIN = 'carapace.offline-trust-bundle.v1';
export const OFFLINE_TRUST_BUNDLE_PAYLOAD_TYPE = 'OfflineTrustBundleV1';
export const RECEIPT_DOMAIN = 'carapace.tool-receipt.v2';
export const ATTESTATION_DOMAIN = 'carapace.eval-attestation.v1';

const PAYLOAD_FIELDS = [
  'issuer_public_keys',
  'pinned_cards',
  'revocation_snapshot',
  'issued_at',
  'valid_until',
] as const;

const REVOCATION_FIELDS = [
  'revocation_epoch',
  'revoked_card_ids',
  'revoked_attestation_ids',
  'valid_until',
] as const;

const SIGNED_FIELDS = ['envelope_version', 'domain', 'payload_type', 'payload', 'public_key'] as const;
const ENVELOPE_FIELDS = [...SIGNED_FIELDS, 'content_hash', 'signature'] as const;
const HASH = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const PIN = /^[0-9a-fA-F]{64}$/;
const ID = /^[A-Za-z0-9_.:/-]{1,512}$/;
const SAFE_INT = 2 ** 53 - 1;

export interface RevocationSnapshot {
  revocation_epoch: number;
  revoked_card_ids: string[];
  revoked_attestation_ids: string[];
  valid_until: string;
}

export interface OfflineTrustBundleV1 {
  issuer_public_keys: string[];
  pinned_cards: Array<Record<string, unknown>>;
  revocation_snapshot: RevocationSnapshot;
  issued_at: string;
  valid_until: string;
}

export interface OfflineTrustBundleEnvelope {
  envelope_version: '2';
  domain: typeof OFFLINE_TRUST_BUNDLE_DOMAIN;
  payload_type: typeof OFFLINE_TRUST_BUNDLE_PAYLOAD_TYPE;
  payload: OfflineTrustBundleV1;
  public_key: string;
  content_hash: string;
  signature: string;
}

export interface OfflineVerifyResult {
  ok: boolean;
  reason?: string;
  kind?: string;
  revocation_checked?: boolean;
  network_used?: boolean;
}

export class TrustBundleValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TrustBundleValidationError';
  }
}

function exactKeys(value: object, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

function timeOf(value: unknown, field = 'timestamp'): number {
  const millis = parseRfc3339(value);
  if (millis === null) {
    throw new TrustBundleValidationError(`${field} must be an RFC 3339 timestamp with timezone`);
  }
  return millis;
}

function iso(value: unknown, field: string): string {
  timeOf(value, field);
  return value as string;
}

function revocableId(value: unknown, field: string): string {
  // Same strings a hop wimse_id or card_id can carry. The previous
  // [A-Za-z0-9_.:/-] set could not name a percent-encoded WIMSE id, so that
  // hop could not be revoked.
  if (typeof value !== 'string' || value !== value.trim() || value.length === 0 || Array.from(value).length > 512) {
    throw new TrustBundleValidationError(`${field} entries must be non-empty identifiers`);
  }
  for (const char of value) {
    const point = char.codePointAt(0)!;
    if (point < 32 || point === 127) {
      throw new TrustBundleValidationError(`${field} entries must be non-empty identifiers`);
    }
  }
  return value;
}

function idList(value: unknown, field: string): string[] {
  if (!Array.isArray(value)) throw new TrustBundleValidationError(`${field} must be an array`);
  if (value.length > 10_000) throw new TrustBundleValidationError(`${field} has too many entries`);
  return value.map((item) => revocableId(item, field));
}

function publicKeys(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TrustBundleValidationError('issuer_public_keys must be a non-empty array');
  }
  if (value.length > 64) throw new TrustBundleValidationError('issuer_public_keys has too many entries');
  return value.map((item) => {
    if (typeof item !== 'string' || !HASH.test(item)) {
      throw new TrustBundleValidationError('issuer_public_keys must be 64 lowercase hex characters');
    }
    return item;
  });
}

function pinnedCards(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) throw new TrustBundleValidationError('pinned_cards must be an array');
  if (value.length > 10_000) throw new TrustBundleValidationError('pinned_cards has too many entries');
  return value.map((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new TrustBundleValidationError('pinned_cards entries must be objects');
    }
    const card = item as Record<string, unknown>;
    if (typeof card.id !== 'string' || !ID.test(card.id)) {
      throw new TrustBundleValidationError('pinned card id is required');
    }
    const owner = card.owner;
    if (!owner || typeof owner !== 'object' || Array.isArray(owner)) {
      throw new TrustBundleValidationError('pinned card owner.public_key is required');
    }
    const key = (owner as Record<string, unknown>).public_key;
    if (typeof key !== 'string' || !HASH.test(key.toLowerCase())) {
      throw new TrustBundleValidationError('pinned card owner.public_key must be 64 hex characters');
    }
    return { ...card };
  });
}

export function parseRevocationSnapshot(data: unknown): RevocationSnapshot {
  if (!data || typeof data !== 'object' || Array.isArray(data) || !exactKeys(data, REVOCATION_FIELDS)) {
    throw new TrustBundleValidationError('revocation_snapshot fields are incomplete or unknown');
  }
  const record = data as Record<string, unknown>;
  const epoch = record.revocation_epoch;
  if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 0 || epoch > SAFE_INT) {
    throw new TrustBundleValidationError('revocation_epoch must be a non-negative safe integer');
  }
  return {
    revocation_epoch: epoch,
    revoked_card_ids: idList(record.revoked_card_ids, 'revoked_card_ids'),
    revoked_attestation_ids: idList(record.revoked_attestation_ids, 'revoked_attestation_ids'),
    valid_until: iso(record.valid_until, 'valid_until'),
  };
}

export function parseTrustBundlePayload(data: unknown): OfflineTrustBundleV1 {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new TrustBundleValidationError('payload must be a JSON object');
  }
  const record = data as Record<string, unknown>;
  const missing = PAYLOAD_FIELDS.filter((field) => !Object.prototype.hasOwnProperty.call(record, field));
  const unknown = Object.keys(record).filter((key) => !PAYLOAD_FIELDS.includes(key as (typeof PAYLOAD_FIELDS)[number]));
  if (missing.length || unknown.length) {
    throw new TrustBundleValidationError(
      `payload fields are incomplete.${missing.length ? ` missing: ${missing.join(', ')}.` : ''}${unknown.length ? ` unknown: ${unknown.join(', ')}.` : ''}`,
    );
  }
  const issuedAt = iso(record.issued_at, 'issued_at');
  const validUntil = iso(record.valid_until, 'valid_until');
  if (timeOf(validUntil) <= timeOf(issuedAt)) {
    throw new TrustBundleValidationError('valid_until must be after issued_at');
  }
  const snapshot = parseRevocationSnapshot(record.revocation_snapshot);
  if (snapshot.valid_until !== validUntil) {
    throw new TrustBundleValidationError('revocation_snapshot.valid_until must equal bundle valid_until');
  }
  return {
    issuer_public_keys: publicKeys(record.issuer_public_keys),
    pinned_cards: pinnedCards(record.pinned_cards),
    revocation_snapshot: snapshot,
    issued_at: issuedAt,
    valid_until: validUntil,
  };
}

function hexOf(bytes: ArrayBuffer | Uint8Array): string {
  return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

function bytesOf(hex: string): Uint8Array<ArrayBuffer> {
  const pairs = hex.match(/.{2}/g);
  if (!pairs) throw new TrustBundleValidationError('invalid hex');
  const buffer = new ArrayBuffer(pairs.length);
  const bytes = new Uint8Array(buffer);
  pairs.forEach((pair, index) => {
    bytes[index] = parseInt(pair, 16);
  });
  return bytes;
}

function signedBody(payload: OfflineTrustBundleV1, publicKey: string): Record<string, unknown> {
  return {
    envelope_version: '2',
    domain: OFFLINE_TRUST_BUNDLE_DOMAIN,
    payload_type: OFFLINE_TRUST_BUNDLE_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
  };
}

export async function createOfflineTrustBundle(opts: {
  issuerPublicKeys: string[];
  pinnedCards: Array<Record<string, unknown>>;
  revokedCardIds?: string[];
  revokedAttestationIds?: string[];
  revocationEpoch?: number;
  validHours?: number;
  keyPair: CryptoKeyPair;
  issuedAt?: string;
}): Promise<OfflineTrustBundleEnvelope> {
  const validHours = opts.validHours ?? 24;
  if (validHours <= 0 || validHours > 24 * 30) {
    throw new TrustBundleValidationError('valid_hours must be in (0, 720]');
  }
  const issued = opts.issuedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const validUntil = new Date(timeOf(issued, 'issued_at') + validHours * 3_600_000)
    .toISOString()
    .replace(/\.\d{3}Z$/, 'Z');
  const publicKey = hexOf(await crypto.subtle.exportKey('raw', opts.keyPair.publicKey));
  const keys = new Set(opts.issuerPublicKeys.map((key) => key.toLowerCase()));
  keys.add(publicKey);
  const payload = parseTrustBundlePayload({
    issuer_public_keys: [...keys].sort(),
    pinned_cards: opts.pinnedCards,
    revocation_snapshot: {
      revocation_epoch: opts.revocationEpoch ?? 1,
      revoked_card_ids: opts.revokedCardIds ?? [],
      revoked_attestation_ids: opts.revokedAttestationIds ?? [],
      valid_until: validUntil,
    },
    issued_at: issued,
    valid_until: validUntil,
  });
  const body = signedBody(payload, publicKey);
  const digest = await contentHash(body);
  const signature = hexOf(
    await crypto.subtle.sign('Ed25519', opts.keyPair.privateKey, new TextEncoder().encode(digest)),
  );
  return {
    envelope_version: '2',
    domain: OFFLINE_TRUST_BUNDLE_DOMAIN,
    payload_type: OFFLINE_TRUST_BUNDLE_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
    content_hash: digest,
    signature,
  };
}

export async function verifyOfflineTrustBundle(
  envelope: unknown,
  opts: { publicKeyHex: string; now?: Date },
): Promise<OfflineVerifyResult> {
  if (typeof opts?.publicKeyHex !== 'string' || !PIN.test(opts.publicKeyHex)) {
    return { ok: false, reason: 'pinned public key is required', kind: 'bundle' };
  }
  envelope = jsonSnapshot(envelope);
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || !exactKeys(envelope, ENVELOPE_FIELDS)) {
    return { ok: false, reason: 'malformed envelope', kind: 'bundle' };
  }
  const record = envelope as Record<string, unknown>;
  if (record.envelope_version !== '2' || record.domain !== OFFLINE_TRUST_BUNDLE_DOMAIN) {
    return { ok: false, reason: 'unsupported envelope', kind: 'bundle' };
  }
  if (record.payload_type !== OFFLINE_TRUST_BUNDLE_PAYLOAD_TYPE) {
    return { ok: false, reason: 'unsupported payload type', kind: 'bundle' };
  }
  if (typeof record.public_key !== 'string' || !HASH.test(record.public_key)) {
    return { ok: false, reason: 'malformed envelope', kind: 'bundle' };
  }
  if (typeof record.signature !== 'string' || !SIG.test(record.signature)) {
    return { ok: false, reason: 'malformed envelope', kind: 'bundle' };
  }
  if (typeof record.content_hash !== 'string' || !HASH.test(record.content_hash)) {
    return { ok: false, reason: 'malformed envelope', kind: 'bundle' };
  }
  if (opts.publicKeyHex.toLowerCase() !== record.public_key) {
    return { ok: false, reason: 'public key mismatch', kind: 'bundle' };
  }

  let payload: OfflineTrustBundleV1;
  try {
    payload = parseTrustBundlePayload(record.payload);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid bundle payload: ${message}`, kind: 'bundle' };
  }
  if (!payload.issuer_public_keys.includes(record.public_key)) {
    return { ok: false, reason: 'signing key not in issuer_public_keys', kind: 'bundle' };
  }

  let digest: string;
  try {
    digest = await contentHash(signedBody(payload, record.public_key));
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid bundle payload: ${message}`, kind: 'bundle' };
  }
  if (digest !== record.content_hash) return { ok: false, reason: 'content hash mismatch', kind: 'bundle' };

  try {
    const key = await crypto.subtle.importKey('raw', bytesOf(record.public_key), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify(
      'Ed25519',
      key,
      bytesOf(record.signature),
      new TextEncoder().encode(digest),
    );
    if (!ok) return { ok: false, reason: 'invalid signature', kind: 'bundle' };
  } catch {
    return { ok: false, reason: 'invalid signature', kind: 'bundle' };
  }

  const clock = opts.now ?? new Date();
  if (clock.getTime() + MAX_CLOCK_SKEW_SECONDS * 1000 < timeOf(payload.issued_at)) {
    return { ok: false, reason: 'trust bundle not yet valid', kind: 'bundle' };
  }
  if (clock.getTime() >= timeOf(payload.valid_until)) {
    return { ok: false, reason: 'trust bundle expired', kind: 'bundle' };
  }
  return { ok: true, kind: 'bundle', revocation_checked: true, network_used: false };
}

export async function verifyOffline(
  document: Record<string, unknown>,
  bundle: unknown,
  opts: { trustedBundleKeys: string[]; now?: Date },
): Promise<OfflineVerifyResult> {
  // A bundle lists its own signer as trusted, so without this pin any
  // self-made bundle would verify. Freeze first: a proxy can return the pinned
  // key on one read and the attacker's key on the next.
  if (!Array.isArray(opts?.trustedBundleKeys)) {
    throw new TypeError('trustedBundleKeys must be an array of hex public keys');
  }
  document = jsonSnapshot(document) as Record<string, unknown>;
  bundle = jsonSnapshot(bundle);
  const pinned = new Set(opts.trustedBundleKeys.filter((key) => typeof key === 'string').map((key) => key.toLowerCase()));
  const signer = bundle && typeof bundle === 'object' ? (bundle as Record<string, unknown>).public_key : undefined;
  if (typeof signer !== 'string' || !pinned.has(signer.toLowerCase())) {
    return { ok: false, reason: 'bundle signer is not a pinned trust anchor', kind: 'bundle', network_used: false };
  }
  const bundleResult = await verifyOfflineTrustBundle(bundle, { now: opts.now, publicKeyHex: signer.toLowerCase() });
  if (!bundleResult.ok) {
    return { ok: false, reason: bundleResult.reason, kind: 'bundle', network_used: false };
  }
  const payload = parseTrustBundlePayload((bundle as OfflineTrustBundleEnvelope).payload);
  const revokedCards = new Set(payload.revocation_snapshot.revoked_card_ids);
  const revokedAttestations = new Set(payload.revocation_snapshot.revoked_attestation_ids);
  const trustedKeys = new Set(payload.issuer_public_keys);
  const cards = new Map(
    payload.pinned_cards
      .filter((card) => typeof card.id === 'string')
      .map((card) => [card.id as string, card]),
  );

  const domain = document.domain;

  if (domain === RECEIPT_DOMAIN || document.receipt_version === '2') {
    const agentId = document.agent_id;
    if (typeof agentId === 'string' && revokedCards.has(agentId)) {
      return { ok: false, reason: 'revoked card', kind: 'receipt', revocation_checked: true };
    }
    const publicKey = document.public_key;
    let trusted = typeof publicKey === 'string' && trustedKeys.has(publicKey);
    if (!trusted && typeof agentId === 'string' && typeof publicKey === 'string') {
      const pinned = cards.get(agentId);
      const owner = pinned?.owner as { public_key?: string } | undefined;
      trusted = !!owner?.public_key && owner.public_key.toLowerCase() === publicKey;
    }
    if (!trusted) {
      return { ok: false, reason: 'receipt signer not in trust bundle', kind: 'receipt', revocation_checked: true };
    }
    if (!(await verifyReceipt(document as never, typeof publicKey === 'string' ? publicKey : undefined))) {
      return { ok: false, reason: 'receipt verification failed', kind: 'receipt', revocation_checked: true };
    }
    return { ok: true, kind: 'receipt', revocation_checked: true, network_used: false };
  }

  if (domain === ATTESTATION_DOMAIN || document.payload_type === 'EvalAttestationV1') {
    const inner = document.payload as Record<string, unknown> | undefined;
    const issuer = inner?.issuer_card_id;
    if (typeof issuer === 'string' && revokedCards.has(issuer)) {
      return { ok: false, reason: 'revoked card', kind: 'attestation', revocation_checked: true };
    }
    for (const candidate of [inner?.dataset_manifest_sha256, document.content_hash]) {
      if (typeof candidate === 'string' && revokedAttestations.has(candidate)) {
        return { ok: false, reason: 'revoked attestation', kind: 'attestation', revocation_checked: true };
      }
    }
    const publicKey = document.public_key;
    if (typeof publicKey !== 'string' || !trustedKeys.has(publicKey)) {
      return {
        ok: false,
        reason: 'attestation signer not in trust bundle',
        kind: 'attestation',
        revocation_checked: true,
      };
    }
    const result = await verifyEval(document, publicKey);
    if (!result.ok) {
      return {
        ok: false,
        reason: result.reason ?? 'attestation verification failed',
        kind: 'attestation',
        revocation_checked: true,
      };
    }
    return { ok: true, kind: 'attestation', revocation_checked: true, network_used: false };
  }

  if (domain === WIMSE_CHAIN_DOMAIN || document.payload_type === WIMSE_CHAIN_PAYLOAD_TYPE) {
    const inner = document.payload as Record<string, unknown> | undefined;
    const workload = inner?.workload_id;
    const hops = Array.isArray(inner?.hops) ? (inner.hops as Array<Record<string, unknown> | null>) : [];
    // A card can bind a hop by card_id or wimse_id, so both are revocable ids.
    const revokedHop = hops.some((hop) =>
      [hop?.card_id, hop?.wimse_id].some((id) => typeof id === 'string' && revokedCards.has(id)),
    );
    if ((typeof workload === 'string' && revokedCards.has(workload)) || revokedHop) {
      return { ok: false, reason: 'revoked card', kind: 'delegation_chain', revocation_checked: true };
    }
    const publicKey = document.public_key;
    if (typeof publicKey !== 'string' || !trustedKeys.has(publicKey)) {
      return {
        ok: false,
        reason: 'chain signer not in trust bundle',
        kind: 'delegation_chain',
        revocation_checked: true,
      };
    }
    const now = opts.now ?? new Date();
    const result = await verifyDelegationChainEnvelope(document, { publicKeyHex: publicKey, now });
    if (!result.ok || !result.chain) {
      return {
        ok: false,
        reason: result.reason ?? 'chain verification failed',
        kind: 'delegation_chain',
        revocation_checked: true,
      };
    }
    // Every pinned card the leaf can be bound to must bind it. With none,
    // nothing ties the chain to an agent the bundle vouches for.
    const boundCards = new Map<string, Record<string, unknown>>();
    for (const alias of leafAliases(result.chain)) {
      const pinnedCard = cards.get(alias);
      if (pinnedCard) boundCards.set(alias, pinnedCard);
    }
    if (boundCards.size === 0) {
      return {
        ok: false,
        reason: 'delegation chain leaf has no pinned card',
        kind: 'delegation_chain',
        revocation_checked: true,
      };
    }
    for (const pinnedCard of boundCards.values()) {
      const bound = await verifyDelegationChainEnvelope(document, { publicKeyHex: publicKey, agentCard: pinnedCard, now });
      if (!bound.ok) {
        return {
          ok: false,
          reason: bound.reason ?? 'chain verification failed',
          kind: 'delegation_chain',
          revocation_checked: true,
        };
      }
    }
    return { ok: true, kind: 'delegation_chain', revocation_checked: true, network_used: false };
  }

  return { ok: false, reason: 'unsupported document type', network_used: false };
}
