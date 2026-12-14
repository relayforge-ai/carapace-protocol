const assert = require('node:assert/strict');
const test = require('node:test');

const {
  buildHop,
  createDelegationChain,
  verifyDelegationChainEnvelope,
  WIMSE_CHAIN_DOMAIN,
} = require('../dist/wimse.js');
const {
  createOfflineTrustBundle,
  verifyOffline,
  verifyOfflineTrustBundle,
} = require('../dist/trust-bundle.js');
const { createReceipt, verifyReceipt } = require('../dist/receipt.js');
const sdk = require('../dist/index.js');

async function keyPair() {
  return crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

function hexOf(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');
}

function future(minutes = 30) {
  return new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function past(minutes = 5) {
  return new Date(Date.now() - minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

async function chainFor(humanKeys, agentKeys, opts = {}) {
  const agentPub = hexOf(await crypto.subtle.exportKey('raw', agentKeys.publicKey));
  const expires = opts.expires_at || future(30);
  const hop = await buildHop({
    index: 0,
    wimse_id: 'spiffe://plant/agent/dawes-12b',
    card_id: opts.card_id || 'agent-caller',
    public_key: agentPub,
    scopes: opts.hop_scopes || opts.granted || ['carapace:read:plc'],
    expires_at: expires,
    audience: ['tool:replace_component'],
  });
  return createDelegationChain({
    human_principal: 'spiffe://plant/user/alice',
    authority_role: 'plant_operator',
    granted_scopes: opts.granted || ['carapace:read:plc'],
    workload_id: opts.workload_id || 'agent-caller',
    hops: [hop],
    keyPair: humanKeys,
    issued_at: opts.issued_at,
    expires_at: expires,
    max_ttl_minutes: 60,
  });
}

test('WIMSE and offline APIs are exported', () => {
  assert.equal(typeof sdk.createDelegationChain, 'function');
  assert.equal(typeof sdk.verifyDelegationChainEnvelope, 'function');
  assert.equal(typeof sdk.createOfflineTrustBundle, 'function');
  assert.equal(typeof sdk.verifyOffline, 'function');
  assert.equal(sdk.WIMSE_CHAIN_DOMAIN, WIMSE_CHAIN_DOMAIN);
});

test('scope escalation human read-only vs write request is rejected', async () => {
  const human = await keyPair();
  const agent = await keyPair();
  const agentPub = hexOf(await crypto.subtle.exportKey('raw', agent.publicKey));
  const card = {
    id: 'agent-caller',
    capabilities: [{ id: 'carapace:write:plc' }],
    owner: { public_key: agentPub },
  };
  const chain = await chainFor(human, agent, {
    granted: ['carapace:read:plc'],
    hop_scopes: ['carapace:read:plc'],
  });
  const result = await verifyDelegationChainEnvelope(chain, {
    publicKeyHex: chain.public_key,
    agentCard: card,
    requiredScopes: ['carapace:write:plc'],
  });
  assert.equal(result.ok, false);
  assert.match(result.reason || '', /intersection|exceeds/);
});

test('expired human delegation is rejected while card remains valid', async () => {
  const human = await keyPair();
  const agent = await keyPair();
  const agentPub = hexOf(await crypto.subtle.exportKey('raw', agent.publicKey));
  const card = {
    id: 'agent-caller',
    capabilities: [{ id: 'carapace:read:plc' }],
    owner: { public_key: agentPub },
  };
  const chain = await chainFor(human, agent, {
    granted: ['carapace:read:plc'],
    issued_at: past(20),
    expires_at: past(1),
  });
  const result = await verifyDelegationChainEnvelope(chain, {
    publicKeyHex: chain.public_key,
    agentCard: card,
    requiredScopes: ['carapace:read:plc'],
  });
  assert.equal(result.ok, false);
  assert.match(result.reason || '', /expired/);
});

test('offline verification rejects revoked card and expired bundle', async () => {
  const issuer = await keyPair();
  const issuerPub = hexOf(await crypto.subtle.exportKey('raw', issuer.publicKey));
  const card = {
    id: 'agent-1',
    capabilities: [{ id: 'bench:read' }],
    owner: { public_key: issuerPub },
  };
  const receipt = await createReceipt('read', { x: 1 }, 'ok', {
    agentId: 'agent-1',
    keyPair: issuer,
  });
  assert.equal(await verifyReceipt(receipt, issuerPub), true);

  const bundle = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [card],
    keyPair: issuer,
    validHours: 24,
  });
  const ok = await verifyOffline(receipt, bundle);
  assert.equal(ok.ok, true);
  assert.equal(ok.kind, 'receipt');
  assert.equal(ok.network_used, false);

  const revoked = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [card],
    revokedCardIds: ['agent-1'],
    keyPair: issuer,
    validHours: 24,
  });
  const denied = await verifyOffline(receipt, revoked);
  assert.equal(denied.ok, false);
  assert.equal(denied.reason, 'revoked card');

  const expired = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [card],
    keyPair: issuer,
    validHours: 1,
    issuedAt: past(120),
  });
  const expiredCheck = await verifyOfflineTrustBundle(expired);
  assert.equal(expiredCheck.ok, false);
  assert.equal(expiredCheck.reason, 'trust bundle expired');
});
