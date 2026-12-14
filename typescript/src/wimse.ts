/**
 * WIMSE-AIMS DelegationChainV1 (RFC 0002) with human-principal binding.
 * Sibling v2 envelope — does not modify carapace.tool-receipt.v2.
 */
import { contentHash, jsonSnapshot } from './receipt-protocol';
import { extractCapabilityIds } from './enforce';
import { validateCapabilitySubset, CapabilityEscalation } from './delegation';

export const WIMSE_CHAIN_DOMAIN = 'carapace.delegation-chain.v1';
export const WIMSE_CHAIN_PAYLOAD_TYPE = 'DelegationChainV1';
export const DEFAULT_MAX_TTL_MINUTES = 60;
export const DEFAULT_MAX_DEPTH = 5;
export const MAX_CLOCK_SKEW_SECONDS = 60;

const PAYLOAD_FIELDS = [
  'principal_wimse_id',
  'human_principal',
  'authority_role',
  'granted_scopes',
  'issued_at',
  'expires_at',
  'workload_id',
  'hops',
] as const;

const HOP_FIELDS = [
  'index',
  'wimse_id',
  'card_id',
  'public_key',
  'scopes',
  'expires_at',
  'parent_content_hash',
  'audience',
] as const;

const SIGNED_FIELDS = ['envelope_version', 'domain', 'payload_type', 'payload', 'public_key'] as const;
const ENVELOPE_FIELDS = [...SIGNED_FIELDS, 'content_hash', 'signature'] as const;
const HASH = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const RFC3339 = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$/;
const OWNER_KEY = /^[0-9a-fA-F]{64}$/;
const ROLE = /^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/;
const SCOPE = /^[A-Za-z0-9][A-Za-z0-9_.:/*-]{0,127}$/;
// Union of what Python str.strip() and JS String.prototype.trim() remove. Spelled
// out so both SDKs accept and reject exactly the same identifiers.
const EDGE_SPACE = new Set(
  '\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005' +
    '\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff',
);
const SAFE_INT = 2 ** 53 - 1;

export interface DelegationHop {
  index: number;
  wimse_id: string;
  card_id: string | null;
  public_key: string;
  scopes: string[];
  expires_at: string;
  parent_content_hash: string | null;
  audience: string[] | null;
}

export interface DelegationChainV1 {
  principal_wimse_id: string;
  human_principal: string;
  authority_role: string;
  granted_scopes: string[];
  issued_at: string;
  expires_at: string;
  workload_id: string;
  hops: DelegationHop[];
}

export interface DelegationChainEnvelope {
  envelope_version: '2';
  domain: typeof WIMSE_CHAIN_DOMAIN;
  payload_type: typeof WIMSE_CHAIN_PAYLOAD_TYPE;
  payload: DelegationChainV1;
  public_key: string;
  content_hash: string;
  signature: string;
}

export interface ChainVerifyResult {
  ok: boolean;
  reason?: string;
  chain?: DelegationChainV1;
  human_principal?: string;
  workload_id?: string;
  card_bound?: boolean;
}

export interface WimseAgentCard {
  id?: unknown;
  owner?: { public_key?: unknown } | null;
  capabilities?: unknown;
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

/**
 * Strict RFC 3339 date-time with a mandatory offset, as epoch milliseconds, or null.
 * Matches the Python verifier: calendar-invalid dates (2027-02-30), hour 24,
 * leap seconds, and offsets outside 00:00-23:59 are rejected, never rolled over.
 */
export function parseRfc3339(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const match = RFC3339.exec(value);
  if (!match) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  let offsetMinutes = 0;
  if (match[8] !== undefined) {
    const offsetHours = Number(match[9]);
    const offsetMins = Number(match[10]);
    if (offsetHours > 23 || offsetMins > 59) return null;
    offsetMinutes = (match[8] === '-' ? -1 : 1) * (offsetHours * 60 + offsetMins);
  }
  const millis = Number(((match[7] ?? '') + '000').slice(0, 3));
  // Date.UTC maps years 0-99 to 1900-1999; setUTCFullYear does not.
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, millis);
  return date.getTime() - offsetMinutes * 60_000;
}

function timeOf(value: string): number {
  const millis = parseRfc3339(value);
  if (millis === null) throw new WimseValidationError('timestamp must be an RFC 3339 timestamp with timezone');
  return millis;
}

export class WimseValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WimseValidationError';
  }
}

/**
 * 'shape' or 'control' when `value` is not an identifier string, else null.
 * Shared by hop ids and revocation entries, so every id a chain can carry can
 * also be revoked. Control means C0, DEL, C1, or a lone UTF-16 surrogate.
 */
export function identifierDefect(value: unknown, limit: number): 'shape' | 'control' | null {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    Array.from(value).length > limit ||
    EDGE_SPACE.has(value[0]) ||
    EDGE_SPACE.has(value[value.length - 1])
  ) {
    return 'shape';
  }
  for (const char of value) {
    const point = char.codePointAt(0)!;
    if (point < 32 || (point >= 127 && point <= 159) || (point >= 0xd800 && point <= 0xdfff)) return 'control';
  }
  return null;
}

function text(value: unknown, field: string, limit: number): string {
  const defect = identifierDefect(value, limit);
  if (defect === 'shape') {
    throw new WimseValidationError(`${field} must be a non-empty string of at most ${limit} characters`);
  }
  if (defect === 'control') throw new WimseValidationError(`${field} must not contain control characters`);
  return value as string;
}

function absoluteUri(value: unknown, field: string): string {
  const uri = text(value, field, 512);
  try {
    const parsed = new URL(uri);
    if (!['spiffe:', 'https:', 'http:', 'carapace:'].includes(parsed.protocol)) {
      throw new Error('bad scheme');
    }
  } catch {
    throw new WimseValidationError(`${field} must be an absolute URI (spiffe/https/http/carapace)`);
  }
  return uri;
}

function isoTimestamp(value: unknown, field: string): string {
  if (typeof value !== 'string' || parseRfc3339(value) === null) {
    throw new WimseValidationError(`${field} must be an RFC 3339 timestamp with timezone`);
  }
  return value;
}

function scopesOf(value: unknown, field: string): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new WimseValidationError(`${field} must be a non-empty array of scope strings`);
  }
  if (value.length > 64) throw new WimseValidationError(`${field} has too many entries`);
  return value.map((item) => {
    if (typeof item !== 'string' || !SCOPE.test(item)) {
      throw new WimseValidationError(`${field} entries must be capability scope strings`);
    }
    return item;
  });
}

function audienceOf(value: unknown): string[] | null {
  if (value === null) return null;
  if (!Array.isArray(value)) throw new WimseValidationError('audience must be an array or null');
  if (value.length > 64) throw new WimseValidationError('audience has too many entries');
  return value.map((item) => {
    if (typeof item !== 'string' || item.length === 0 || item.length > 256) {
      throw new WimseValidationError('audience entries must be non-empty strings');
    }
    return item;
  });
}

function hexKey(value: unknown, field: string): string {
  if (typeof value !== 'string' || !HASH.test(value)) {
    throw new WimseValidationError(`${field} must be 64 lowercase hex characters`);
  }
  return value;
}

function exactKeys(value: object, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

export function hopContentHash(hop: DelegationHop): Promise<string> {
  const body: Record<string, unknown> = {};
  for (const field of HOP_FIELDS) body[field] = hop[field];
  return contentHash(body);
}

export function parseHop(data: unknown, expectedIndex: number): DelegationHop {
  if (!data || typeof data !== 'object' || Array.isArray(data) || !exactKeys(data, HOP_FIELDS)) {
    throw new WimseValidationError('hop fields are incomplete or unknown');
  }
  const record = data as Record<string, unknown>;
  const index = record.index;
  if (typeof index !== 'number' || !Number.isInteger(index) || index !== expectedIndex || index > SAFE_INT) {
    throw new WimseValidationError('hop index must equal its array position');
  }
  const parent = record.parent_content_hash;
  if (parent !== null && (typeof parent !== 'string' || !HASH.test(parent))) {
    throw new WimseValidationError('parent_content_hash must be 64 lowercase hex characters or null');
  }
  const cardId = record.card_id;
  return {
    index,
    wimse_id: absoluteUri(record.wimse_id, 'wimse_id'),
    card_id: cardId === null ? null : text(cardId, 'card_id', 512),
    public_key: hexKey(record.public_key, 'public_key'),
    scopes: scopesOf(record.scopes, 'scopes'),
    expires_at: isoTimestamp(record.expires_at, 'expires_at'),
    parent_content_hash: parent as string | null,
    audience: audienceOf(record.audience),
  };
}

export function parseDelegationChainPayload(data: unknown): DelegationChainV1 {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new WimseValidationError('payload must be a JSON object');
  }
  const record = data as Record<string, unknown>;
  const missing = PAYLOAD_FIELDS.filter((field) => !Object.prototype.hasOwnProperty.call(record, field));
  const unknown = Object.keys(record).filter((key) => !PAYLOAD_FIELDS.includes(key as (typeof PAYLOAD_FIELDS)[number]));
  if (missing.length || unknown.length) {
    throw new WimseValidationError(
      `payload fields are incomplete.${missing.length ? ` missing: ${missing.join(', ')}.` : ''}${unknown.length ? ` unknown: ${unknown.join(', ')}.` : ''}`,
    );
  }
  const principal = absoluteUri(record.principal_wimse_id, 'principal_wimse_id');
  const human = absoluteUri(record.human_principal, 'human_principal');
  if (human !== principal) throw new WimseValidationError('human_principal must equal principal_wimse_id');
  if (typeof record.authority_role !== 'string' || !ROLE.test(record.authority_role)) {
    throw new WimseValidationError('authority_role must be 1-128 characters from [A-Za-z0-9_.:-]');
  }
  const issuedAt = isoTimestamp(record.issued_at, 'issued_at');
  const expiresAt = isoTimestamp(record.expires_at, 'expires_at');
  if (timeOf(expiresAt) <= timeOf(issuedAt)) {
    throw new WimseValidationError('expires_at must be after issued_at');
  }
  if (!Array.isArray(record.hops) || record.hops.length === 0) {
    throw new WimseValidationError('hops must be a non-empty array');
  }
  return {
    principal_wimse_id: principal,
    human_principal: human,
    authority_role: record.authority_role,
    granted_scopes: scopesOf(record.granted_scopes, 'granted_scopes'),
    issued_at: issuedAt,
    expires_at: expiresAt,
    workload_id: text(record.workload_id, 'workload_id', 512),
    hops: record.hops.map((hop, index) => parseHop(hop, index)),
  };
}

function hexOf(bytes: ArrayBuffer | Uint8Array): string {
  return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

function bytesOf(hex: string): Uint8Array<ArrayBuffer> {
  const pairs = hex.match(/.{2}/g);
  if (!pairs) throw new WimseValidationError('invalid hex');
  const buffer = new ArrayBuffer(pairs.length);
  const bytes = new Uint8Array(buffer);
  pairs.forEach((pair, index) => {
    bytes[index] = parseInt(pair, 16);
  });
  return bytes;
}

function signedBody(payload: DelegationChainV1, publicKey: string): Record<string, unknown> {
  return {
    envelope_version: '2',
    domain: WIMSE_CHAIN_DOMAIN,
    payload_type: WIMSE_CHAIN_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
  };
}

export function scopesAreSubset(requested: string[], available: string[]): boolean {
  try {
    validateCapabilitySubset(requested, available);
    return true;
  } catch (error) {
    if (error instanceof CapabilityEscalation) return false;
    throw error;
  }
}

export function intersectionAllows(
  requested: string[],
  card: { capabilities?: unknown },
  grantedScopes: string[],
): boolean {
  const cardCaps = extractCapabilityIds(card as { capabilities?: never });
  return scopesAreSubset(requested, cardCaps) && scopesAreSubset(requested, grantedScopes);
}

export async function buildHop(opts: {
  index: number;
  wimse_id: string;
  public_key: string;
  scopes: string[];
  expires_at: string;
  card_id?: string | null;
  parent?: DelegationHop | null;
  audience?: string[] | null;
}): Promise<DelegationHop> {
  const parentHash = opts.parent ? await hopContentHash(opts.parent) : null;
  return parseHop(
    {
      index: opts.index,
      wimse_id: opts.wimse_id,
      card_id: opts.card_id ?? null,
      public_key: opts.public_key,
      scopes: opts.scopes,
      expires_at: opts.expires_at,
      parent_content_hash: parentHash,
      audience: opts.audience ?? null,
    },
    opts.index,
  );
}

export async function createDelegationChain(opts: {
  human_principal: string;
  authority_role: string;
  granted_scopes: string[];
  workload_id: string;
  hops: DelegationHop[];
  keyPair: CryptoKeyPair;
  issued_at?: string;
  expires_at?: string;
  ttl_minutes?: number;
  max_ttl_minutes?: number;
}): Promise<DelegationChainEnvelope> {
  const maxTtl = opts.max_ttl_minutes ?? DEFAULT_MAX_TTL_MINUTES;
  const now = new Date();
  const issued = opts.issued_at ?? now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  let expires = opts.expires_at;
  if (!expires) {
    const minutes = opts.ttl_minutes ?? DEFAULT_MAX_TTL_MINUTES;
    if (minutes <= 0 || minutes > maxTtl) {
      throw new WimseValidationError(`ttl_minutes must be in (0, ${maxTtl}] for high-risk human delegation`);
    }
    expires = new Date(timeOf(issued) + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  } else {
    const span = timeOf(expires) - timeOf(issued);
    if (span <= 0) throw new WimseValidationError('expires_at must be after issued_at');
    if (span > maxTtl * 60_000) {
      throw new WimseValidationError(`human delegation TTL exceeds configured cap of ${maxTtl} minutes`);
    }
  }
  const payload = parseDelegationChainPayload({
    principal_wimse_id: opts.human_principal,
    human_principal: opts.human_principal,
    authority_role: opts.authority_role,
    granted_scopes: opts.granted_scopes,
    issued_at: issued,
    expires_at: expires,
    workload_id: opts.workload_id,
    hops: opts.hops,
  });
  const publicKey = hexOf(await crypto.subtle.exportKey('raw', opts.keyPair.publicKey));
  const body = signedBody(payload, publicKey);
  const digest = await contentHash(body);
  const signature = hexOf(
    await crypto.subtle.sign('Ed25519', opts.keyPair.privateKey, new TextEncoder().encode(digest)),
  );
  return {
    envelope_version: '2',
    domain: WIMSE_CHAIN_DOMAIN,
    payload_type: WIMSE_CHAIN_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
    content_hash: digest,
    signature,
  };
}

/**
 * Verify a sibling DelegationChainV1 envelope. Fail-closed on first miss.
 *
 * `publicKeyHex` pins the human signer. When `agentCard` is given, the card's
 * id and owner key must both bind the leaf hop. Without a card the result
 * covers signature, expiry and attenuation only: `card_bound` is false and
 * `requiredScopes` is refused.
 */
export async function verifyDelegationChainEnvelope(
  envelope: unknown,
  opts: {
    publicKeyHex: string;
    agentCard?: WimseAgentCard | null;
    requiredScopes?: string[];
    now?: Date;
    maxDepth?: number;
    maxTtlMinutes?: number;
  },
): Promise<ChainVerifyResult> {
  if (typeof opts?.publicKeyHex !== 'string' || !OWNER_KEY.test(opts.publicKeyHex)) {
    return { ok: false, reason: 'pinned public key is required' };
  }
  // One copy: the key that is pinned, hashed, and verified is the same string.
  envelope = jsonSnapshot(envelope);
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || !exactKeys(envelope, ENVELOPE_FIELDS)) {
    return { ok: false, reason: 'malformed envelope' };
  }
  const record = envelope as Record<string, unknown>;
  if (record.envelope_version !== '2' || record.domain !== WIMSE_CHAIN_DOMAIN) {
    return { ok: false, reason: 'unsupported envelope' };
  }
  if (record.payload_type !== WIMSE_CHAIN_PAYLOAD_TYPE) return { ok: false, reason: 'unsupported payload type' };
  if (typeof record.public_key !== 'string' || !HASH.test(record.public_key)) return { ok: false, reason: 'malformed envelope' };
  if (typeof record.signature !== 'string' || !SIG.test(record.signature)) return { ok: false, reason: 'malformed envelope' };
  if (typeof record.content_hash !== 'string' || !HASH.test(record.content_hash)) return { ok: false, reason: 'malformed envelope' };
  if (opts.publicKeyHex.toLowerCase() !== record.public_key) {
    return { ok: false, reason: 'public key mismatch' };
  }

  let payload: DelegationChainV1;
  try {
    payload = parseDelegationChainPayload(record.payload);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid chain payload: ${message}` };
  }

  let digest: string;
  try {
    digest = await contentHash(signedBody(payload, record.public_key));
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid chain payload: ${message}` };
  }
  if (digest !== record.content_hash) return { ok: false, reason: 'content hash mismatch' };

  try {
    const key = await crypto.subtle.importKey('raw', bytesOf(record.public_key), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify(
      'Ed25519',
      key,
      bytesOf(record.signature),
      new TextEncoder().encode(digest),
    );
    if (!ok) return { ok: false, reason: 'invalid signature' };
  } catch {
    return { ok: false, reason: 'invalid signature' };
  }

  const clock = opts.now ?? new Date();
  const maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxTtl = opts.maxTtlMinutes ?? DEFAULT_MAX_TTL_MINUTES;
  // Without this, a chain pre-minted with a future issued_at stays usable from
  // now until expires_at, bypassing the TTL cap.
  if (clock.getTime() + MAX_CLOCK_SKEW_SECONDS * 1000 < timeOf(payload.issued_at)) {
    return { ok: false, reason: 'human delegation not yet valid' };
  }
  if (clock.getTime() >= timeOf(payload.expires_at)) {
    return { ok: false, reason: 'human delegation expired' };
  }
  if (timeOf(payload.expires_at) - timeOf(payload.issued_at) > maxTtl * 60_000) {
    return { ok: false, reason: 'human delegation TTL exceeds configured cap' };
  }
  if (payload.hops.length > maxDepth) return { ok: false, reason: 'delegation chain depth exceeded' };

  const seen = new Set<string>();
  for (let index = 0; index < payload.hops.length; index += 1) {
    const hop = payload.hops[index];
    if (seen.has(hop.wimse_id)) return { ok: false, reason: 'duplicate hop wimse_id' };
    seen.add(hop.wimse_id);
    if (clock.getTime() >= timeOf(hop.expires_at)) return { ok: false, reason: `hop ${index} expired` };
    if (index === 0) {
      if (hop.parent_content_hash !== null) return { ok: false, reason: 'hop 0 parent_content_hash must be null' };
    } else {
      const parent = payload.hops[index - 1];
      const expectedParent = await hopContentHash(parent);
      if (hop.parent_content_hash !== expectedParent) {
        return { ok: false, reason: `hop ${index} parent commitment mismatch` };
      }
      if (!scopesAreSubset(hop.scopes, parent.scopes)) {
        return { ok: false, reason: `hop ${index} scope escalation` };
      }
      if (timeOf(hop.expires_at) > timeOf(parent.expires_at)) {
        return { ok: false, reason: `hop ${index} expiry widens parent` };
      }
      if (parent.audience !== null) {
        if (hop.audience === null || !hop.audience.every((item) => parent.audience!.includes(item))) {
          return { ok: false, reason: `hop ${index} audience escalation` };
        }
      }
    }
  }

  if (!scopesAreSubset(payload.hops[0].scopes, payload.granted_scopes)) {
    return { ok: false, reason: 'hop 0 exceeds human granted_scopes' };
  }
  if (timeOf(payload.hops[0].expires_at) > timeOf(payload.expires_at)) {
    return { ok: false, reason: 'hop 0 expiry exceeds human delegation expiry' };
  }

  const card = opts.agentCard ?? null;
  if (card !== null) {
    const reason = cardBindingFailure(card, payload);
    if (reason !== null) return { ok: false, reason };
  }

  if (opts.requiredScopes && opts.requiredScopes.length > 0) {
    if (card === null) return { ok: false, reason: 'agent card required for scope intersection check' };
    if (!intersectionAllows(opts.requiredScopes, card, payload.granted_scopes)) {
      return { ok: false, reason: 'requested scope exceeds human∩card intersection' };
    }
    const leaf = payload.hops[payload.hops.length - 1];
    if (!scopesAreSubset(opts.requiredScopes, leaf.scopes)) {
      return { ok: false, reason: 'requested scope exceeds leaf hop scopes' };
    }
  }

  return {
    ok: true,
    chain: payload,
    human_principal: payload.human_principal,
    workload_id: payload.workload_id,
    card_bound: card !== null,
  };
}

/** Identifiers an agent card may use to bind the leaf hop of a parsed chain. */
export function leafAliases(payload: DelegationChainV1): string[] {
  const lastHop = payload.hops[payload.hops.length - 1];
  const aliases = [payload.workload_id, lastHop.wimse_id];
  if (lastHop.card_id !== null) aliases.push(lastHop.card_id);
  return aliases;
}

/** Every check runs whenever a card is presented; a missing field fails. */
function cardBindingFailure(card: unknown, payload: DelegationChainV1): string | null {
  if (!card || typeof card !== 'object' || Array.isArray(card)) return 'agent card must be a JSON object';
  const record = card as Record<string, unknown>;
  const cardId = record.id;
  if (typeof cardId !== 'string' || cardId.length === 0) return 'agent card id is required to bind the chain';
  const owner = record.owner;
  const ownerKey =
    owner && typeof owner === 'object' && !Array.isArray(owner) ? (owner as Record<string, unknown>).public_key : undefined;
  if (typeof ownerKey !== 'string' || !OWNER_KEY.test(ownerKey)) {
    return 'agent card owner public_key is required to bind the chain';
  }
  const lastHop = payload.hops[payload.hops.length - 1];
  if (lastHop.card_id !== null && lastHop.card_id !== cardId) return 'leaf hop card_id does not match the agent card';
  if (!leafAliases(payload).includes(cardId)) return 'workload_id does not bind the agent card';
  if (ownerKey.toLowerCase() !== lastHop.public_key) return 'hop public_key does not match agent card owner key';
  return null;
}
