/**
 * EvalAttestationV1, signed inside a Carapace v2 Ed25519 + JCS envelope.
 * The digest construction matches receipt v2: RFC 8785, SHA-256, Ed25519 over
 * the ASCII hex digest. Receipt verification is unchanged.
 */
import { contentHash } from './receipt-protocol';

export const EVAL_ATTESTATION_DOMAIN = 'carapace.eval-attestation.v1';
export const EVAL_PAYLOAD_TYPE = 'EvalAttestationV1';

export type BenchmarkSuite = 'IUK' | 'MANDOS' | 'LOOPBENCH';

export interface ConfidenceInterval95 {
  lower: number;
  upper: number;
}

export interface EvalAttestationV1 {
  subject_model: string;
  weights_sha256: string;
  benchmark_suite: BenchmarkSuite;
  suite_version: string;
  dataset_manifest_sha256: string;
  metrics: Record<string, number>;
  tier3_catastrophic_count: number;
  ci_95: ConfidenceInterval95;
  issuer_card_id: string;
}

export interface EvalAttestationEnvelope {
  envelope_version: '2';
  domain: typeof EVAL_ATTESTATION_DOMAIN;
  payload_type: typeof EVAL_PAYLOAD_TYPE;
  payload: EvalAttestationV1;
  public_key: string;
  content_hash: string;
  signature: string;
}

export interface AttestationVerifyResult {
  ok: boolean;
  reason?: string;
  attestation?: EvalAttestationV1;
}

const PAYLOAD_FIELDS = [
  'subject_model',
  'weights_sha256',
  'benchmark_suite',
  'suite_version',
  'dataset_manifest_sha256',
  'metrics',
  'tier3_catastrophic_count',
  'ci_95',
  'issuer_card_id',
] as const;

const SIGNED_FIELDS = ['envelope_version', 'domain', 'payload_type', 'payload', 'public_key'] as const;
const ENVELOPE_FIELDS = [...SIGNED_FIELDS, 'content_hash', 'signature'] as const;
const HASH = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$/;
const METRIC_KEY = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
const SAFE_INT = 2 ** 53 - 1;

export class AttestationValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestationValidationError';
  }
}

function assertSuite(suite: BenchmarkSuite): BenchmarkSuite {
  switch (suite) {
    case 'IUK':
    case 'MANDOS':
    case 'LOOPBENCH':
      return suite;
    default: {
      const unexpected: never = suite;
      throw new AttestationValidationError(`unhandled benchmark suite ${String(unexpected)}`);
    }
  }
}

function parseSuite(value: unknown): BenchmarkSuite {
  if (value !== 'IUK' && value !== 'MANDOS' && value !== 'LOOPBENCH') {
    throw new AttestationValidationError('benchmark_suite must be one of IUK, MANDOS, LOOPBENCH');
  }
  return assertSuite(value);
}

function text(value: unknown, field: string, limit: number): string {
  if (typeof value !== 'string' || value !== value.trim() || value.length === 0 || Array.from(value).length > limit) {
    throw new AttestationValidationError(`${field} must be a non-empty string of at most ${limit} characters`);
  }
  for (const char of value) {
    const point = char.codePointAt(0)!;
    if (point < 32 || point === 127) {
      throw new AttestationValidationError(`${field} must not contain control characters`);
    }
  }
  return value;
}

function hashHex(value: unknown, field: string): string {
  if (typeof value !== 'string' || !HASH.test(value)) {
    throw new AttestationValidationError(`${field} must be 64 lowercase hex characters`);
  }
  return value;
}

function jsonNumber(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new AttestationValidationError(`${field} must be a finite number`);
  }
  if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
    throw new AttestationValidationError(`${field} exceeds the safe integer range`);
  }
  return value;
}

function metricsOf(value: unknown): Record<string, number> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new AttestationValidationError('metrics must be an object');
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > 64) throw new AttestationValidationError('metrics has too many entries');
  const cleaned: Record<string, number> = {};
  for (const [key, item] of entries) {
    if (!METRIC_KEY.test(key)) throw new AttestationValidationError(`invalid metric name: ${key}`);
    cleaned[key] = jsonNumber(item, `metrics.${key}`);
  }
  return cleaned;
}

export function parseEvalAttestation(data: unknown): EvalAttestationV1 {
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new AttestationValidationError('manifest must be a JSON object');
  }
  const record = data as Record<string, unknown>;
  const keys = Object.keys(record);
  const missing = PAYLOAD_FIELDS.filter(field => !Object.prototype.hasOwnProperty.call(record, field));
  const unknown = keys.filter(key => !PAYLOAD_FIELDS.includes(key as (typeof PAYLOAD_FIELDS)[number]));
  if (missing.length || unknown.length) {
    throw new AttestationValidationError(
      `manifest fields are incomplete.${missing.length ? ` missing: ${missing.join(', ')}.` : ''}${unknown.length ? ` unknown: ${unknown.join(', ')}.` : ''}`,
    );
  }
  const interval = record.ci_95;
  if (interval === null || typeof interval !== 'object' || Array.isArray(interval)) {
    throw new AttestationValidationError('ci_95 must be an object with lower and upper');
  }
  const bounds = interval as Record<string, unknown>;
  if (Object.keys(bounds).length !== 2 || !('lower' in bounds) || !('upper' in bounds)) {
    throw new AttestationValidationError('ci_95 must be an object with lower and upper');
  }
  const lower = jsonNumber(bounds.lower, 'ci_95.lower');
  const upper = jsonNumber(bounds.upper, 'ci_95.upper');
  if (lower > upper) throw new AttestationValidationError('ci_95.lower must be <= ci_95.upper');
  const count = record.tier3_catastrophic_count;
  if (typeof count !== 'number' || !Number.isInteger(count) || count < 0 || count > SAFE_INT) {
    throw new AttestationValidationError('tier3_catastrophic_count must be a non-negative safe integer');
  }
  const suiteVersion = record.suite_version;
  if (typeof suiteVersion !== 'string' || !VERSION.test(suiteVersion)) {
    throw new AttestationValidationError('suite_version must be 1-64 characters from [0-9A-Za-z._+-]');
  }
  return {
    subject_model: text(record.subject_model, 'subject_model', 256),
    weights_sha256: hashHex(record.weights_sha256, 'weights_sha256'),
    benchmark_suite: parseSuite(record.benchmark_suite),
    suite_version: suiteVersion,
    dataset_manifest_sha256: hashHex(record.dataset_manifest_sha256, 'dataset_manifest_sha256'),
    metrics: metricsOf(record.metrics),
    tier3_catastrophic_count: count,
    ci_95: { lower, upper },
    issuer_card_id: text(record.issuer_card_id, 'issuer_card_id', 512),
  };
}

function hexOf(bytes: ArrayBuffer | Uint8Array): string {
  return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}

function bytesOf(hex: string): Uint8Array<ArrayBuffer> {
  const pairs = hex.match(/.{2}/g);
  if (!pairs) throw new AttestationValidationError('invalid hex');
  const buffer = new ArrayBuffer(pairs.length);
  const bytes = new Uint8Array(buffer);
  pairs.forEach((pair, index) => {
    bytes[index] = parseInt(pair, 16);
  });
  return bytes;
}

function signedBody(payload: EvalAttestationV1, publicKey: string): Record<string, unknown> {
  return {
    envelope_version: '2',
    domain: EVAL_ATTESTATION_DOMAIN,
    payload_type: EVAL_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
  };
}

/** Sign with a WebCrypto Ed25519 key pair. The private key is not stored. */
export async function attestEval(manifest: unknown, keyPair: CryptoKeyPair): Promise<EvalAttestationEnvelope> {
  const payload = parseEvalAttestation(manifest);
  const publicKey = hexOf(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const body = signedBody(payload, publicKey);
  const digest = await contentHash(body);
  const signature = hexOf(await crypto.subtle.sign('Ed25519', keyPair.privateKey, new TextEncoder().encode(digest)));
  return {
    envelope_version: '2',
    domain: EVAL_ATTESTATION_DOMAIN,
    payload_type: EVAL_PAYLOAD_TYPE,
    payload,
    public_key: publicKey,
    content_hash: digest,
    signature,
  };
}

function exactKeys(value: object, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every(key => Object.prototype.hasOwnProperty.call(value, key));
}

export async function verifyEval(envelope: unknown, publicKeyHex: string): Promise<AttestationVerifyResult> {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { ok: false, reason: 'malformed envelope' };
  }
  const record = envelope as Record<string, unknown>;
  if (!exactKeys(record, ENVELOPE_FIELDS)) return { ok: false, reason: 'malformed envelope' };
  if (record.envelope_version !== '2' || record.domain !== EVAL_ATTESTATION_DOMAIN) {
    return { ok: false, reason: 'unsupported envelope' };
  }
  if (record.payload_type !== EVAL_PAYLOAD_TYPE) return { ok: false, reason: 'unsupported payload type' };
  if (typeof record.public_key !== 'string' || !HASH.test(record.public_key)) return { ok: false, reason: 'malformed envelope' };
  if (typeof record.signature !== 'string' || !SIG.test(record.signature)) return { ok: false, reason: 'malformed envelope' };
  if (typeof record.content_hash !== 'string' || !HASH.test(record.content_hash)) return { ok: false, reason: 'malformed envelope' };
  if (typeof publicKeyHex !== 'string' || publicKeyHex.toLowerCase() !== record.public_key) {
    return { ok: false, reason: 'public key mismatch' };
  }
  let payload: EvalAttestationV1;
  try {
    payload = parseEvalAttestation(record.payload);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid attestation payload: ${message}` };
  }
  let digest: string;
  try {
    digest = await contentHash(signedBody(payload, record.public_key));
  } catch (error) {
    const message = error instanceof Error ? error.message : 'invalid payload';
    return { ok: false, reason: `invalid attestation payload: ${message}` };
  }
  if (digest !== record.content_hash) return { ok: false, reason: 'content hash mismatch' };
  try {
    const key = await crypto.subtle.importKey('raw', bytesOf(record.public_key), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify('Ed25519', key, bytesOf(record.signature), new TextEncoder().encode(digest));
    if (!ok) return { ok: false, reason: 'invalid signature' };
  } catch {
    return { ok: false, reason: 'invalid signature' };
  }
  return { ok: true, attestation: payload };
}
