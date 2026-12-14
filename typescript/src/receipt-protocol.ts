import canonicalize from 'canonicalize';

export const DOMAIN = 'carapace.tool-receipt.v2';
export const FIELDS = [
  'receipt_version', 'domain', 'receipt_id', 'issued_at', 'tool_id',
  'tool_version', 'agent_id', 'authorization_id', 'args_hash', 'result_hash',
  'status', 'public_key',
] as const;
// Union of what Python str.strip() and JS String.prototype.trim() remove. Spelled
// out so both SDKs accept and reject exactly the same identifiers.
const EDGE_SPACE = new Set(
  '\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005' +
    '\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff',
);

/**
 * 'shape' or 'control' when `value` is not an identifier string, else null.
 * The one rule for every id verifyOffline compares to a revocation list
 * (receipt agent_id, attestation issuer_card_id, chain workload/hop ids) and
 * for the revocation entries themselves, so every id a credential can carry
 * can also be revoked. Control means C0, DEL, C1, or a lone UTF-16 surrogate.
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

function jsonValue(value: unknown): void {
  if (value === null || typeof value === 'boolean') return;
  if (typeof value === 'string') {
    // Reject isolated UTF-16 surrogates; UTF-8 replacement would change the data.
    for (const character of value) {
      const point = character.codePointAt(0)!;
      if (point >= 0xd800 && point <= 0xdfff) throw new Error('Invalid Unicode');
    }
    return;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) {
      throw new Error('Receipt JSON numbers must be finite and integers must be safe');
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) jsonValue(item);
    return;
  }
  if (typeof value === 'object' && value !== null &&
      (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    for (const [key, item] of Object.entries(value)) { jsonValue(key); jsonValue(item); }
    return;
  }
  throw new Error('Receipt content must be JSON');
}

export async function contentHash(value: unknown): Promise<string> {
  jsonValue(value);
  const text = canonicalize(value);
  if (text === undefined) throw new Error('Invalid JSON');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

export function timestampMillis(value: unknown): number {
  if (typeof value !== 'string') throw new Error('Invalid timestamp');
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(value);
  if (!match) throw new Error('Timestamp requires timezone');
  const [, year, month, day, hour, minute, second] = match.map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const result = Date.parse(value);
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days[month - 1] ||
      hour > 23 || minute > 59 || second > 59 || !Number.isFinite(result)) throw new Error('Invalid timestamp');
  return result;
}

export function receiptPayload(receipt: Record<string, unknown>): Record<string, unknown> {
  const expected = [...FIELDS, 'call_hash', 'signature'];
  // The envelope must contain exactly the enumerable own fields that JSON
  // transports. Inherited claims cannot stand in for missing signed fields.
  if (Object.keys(receipt).length !== expected.length ||
      expected.some(k => !Object.prototype.propertyIsEnumerable.call(receipt, k))) {
    throw new Error('Incomplete or unknown receipt fields');
  }
  if (receipt.receipt_version !== '2' || receipt.domain !== DOMAIN) throw new Error('Unsupported receipt');
  for (const field of ['receipt_id', 'issued_at', 'tool_id']) {
    const value = receipt[field];
    if (typeof value !== 'string' || !value || Array.from(value).length > 512) throw new Error(`Invalid ${field}`);
  }
  for (const field of ['tool_version', 'authorization_id']) {
    const value = receipt[field];
    if (value !== null && (typeof value !== 'string' || !value || Array.from(value).length > 512)) throw new Error(`Invalid ${field}`);
  }
  if (receipt.agent_id !== null && identifierDefect(receipt.agent_id, 512) !== null) throw new Error('Invalid agent_id');
  timestampMillis(receipt.issued_at);
  if (receipt.status !== 'ok' && receipt.status !== 'error') throw new Error('Invalid status');
  for (const field of ['args_hash', 'call_hash', 'result_hash', 'public_key']) {
    const value = receipt[field];
    if (value === null && (field === 'result_hash' || field === 'public_key')) continue;
    if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) throw new Error(`Invalid ${field}`);
  }
  if (receipt.signature !== null && (typeof receipt.signature !== 'string' || !/^[0-9a-f]{128}$/.test(receipt.signature))) throw new Error('Invalid signature');
  if ((receipt.signature === null) !== (receipt.public_key === null)) throw new Error('Incomplete signature');
  return Object.fromEntries(FIELDS.map(field => [field, receipt[field]]));
}

/** Copy one JSON value so a later read cannot substitute another signer. */
export function jsonSnapshot(value: unknown): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number') {
    return value;
  }
  if (Array.isArray(value)) return value.map((item) => jsonSnapshot(item));
  if (typeof value === 'object') {
    const copy: Record<string, unknown> = {};
    for (const key of Object.keys(value)) copy[key] = jsonSnapshot((value as Record<string, unknown>)[key]);
    return copy;
  }
  return value;
}
