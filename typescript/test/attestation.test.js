const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const { attestEval, parseEvalAttestation, verifyEval } = require('../dist/attestation.js');
const { verifyReceipt } = require('../dist/receipt.js');
const sdk = require('../dist/index.js');

function manifest(overrides = {}) {
  return {
    subject_model: 'aria-eval-demo',
    weights_sha256: 'ab'.repeat(32),
    benchmark_suite: 'IUK',
    suite_version: '1.2.0',
    dataset_manifest_sha256: 'cd'.repeat(32),
    metrics: { accuracy: 0.91, refusal: 1 },
    tier3_catastrophic_count: 4,
    ci_95: { lower: 0.88, upper: 0.94 },
    issuer_card_id: 'issuer-card-1',
    ...overrides,
  };
}

async function keyPair() {
  return crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

test('EvalAttestationV1 is exported', () => {
  assert.equal(typeof sdk.attestEval, 'function');
  assert.equal(typeof sdk.verifyEval, 'function');
  assert.equal(sdk.EVAL_ATTESTATION_DOMAIN, 'carapace.eval-attestation.v1');
});

test('round trip and one-bit tier3 tamper', async () => {
  const keys = await keyPair();
  const envelope = await attestEval(manifest(), keys);
  const parsed = parseEvalAttestation(envelope.payload);
  assert.equal(parsed.benchmark_suite, 'IUK');
  assert.equal(parsed.tier3_catastrophic_count, 4);
  const ok = await verifyEval(envelope, envelope.public_key);
  assert.equal(ok.ok, true);
  assert.equal(ok.attestation.issuer_card_id, 'issuer-card-1');

  const tampered = structuredClone(envelope);
  tampered.payload.tier3_catastrophic_count ^= 1;
  assert.equal(tampered.payload.tier3_catastrophic_count, 5);
  const rejected = await verifyEval(tampered, envelope.public_key);
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'content hash mismatch');
});

test('0.5.1 receipt fixture still verifies', async () => {
  const vectorPath = path.join(__dirname, '..', '..', 'test-vectors', 'receipt-v2.json');
  const vector = JSON.parse(fs.readFileSync(vectorPath, 'utf8'));
  assert.equal(await verifyReceipt(vector.receipt, vector.receipt.public_key), true);
  const extra = { ...vector.receipt, delegation_chain: [] };
  assert.equal(await verifyReceipt(extra, vector.receipt.public_key), false);
});
