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
const dns = require('node:dns');
const net = require('node:net');

async function withNetworkTrapped(run) {
  const calls = [];
  const saved = [globalThis.fetch, net.Socket.prototype.connect, dns.lookup];
  globalThis.fetch = (...args) => { calls.push('fetch'); throw new Error('network during offline verify'); };
  net.Socket.prototype.connect = function () { calls.push('connect'); throw new Error('network during offline verify'); };
  dns.lookup = () => { calls.push('dns'); throw new Error('network during offline verify'); };
  try {
    return await run();
  } finally {
    [globalThis.fetch, net.Socket.prototype.connect, dns.lookup] = saved;
    assert.deepEqual(calls, []);
  }
}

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
    card_id: 'card_id' in opts ? opts.card_id : 'agent-caller',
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
  const ok = await withNetworkTrapped(() => verifyOffline(receipt, bundle, { trustedBundleKeys: [issuerPub] }));
  assert.equal(ok.ok, true);
  assert.equal(ok.kind, 'receipt');

  const revoked = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [card],
    revokedCardIds: ['agent-1'],
    keyPair: issuer,
    validHours: 24,
  });
  const denied = await verifyOffline(receipt, revoked, { trustedBundleKeys: [issuerPub] });
  assert.equal(denied.ok, false);
  assert.equal(denied.reason, 'revoked card');

  const expired = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [card],
    keyPair: issuer,
    validHours: 1,
    issuedAt: past(120),
  });
  const expiredCheck = await verifyOfflineTrustBundle(expired, { publicKeyHex: issuerPub });
  assert.equal(expiredCheck.ok, false);
  assert.equal(expiredCheck.reason, 'trust bundle expired');
});

test('network trap fails when verification touches the network', async () => {
  await assert.rejects(withNetworkTrapped(() => fetch('http://127.0.0.1:9/')));
});

test('chain with future issued_at is not yet valid', async () => {
  const human = await keyPair();
  const agent = await keyPair();
  const agentPub = hexOf(await crypto.subtle.exportKey('raw', agent.publicKey));
  const card = { id: 'agent-caller', capabilities: [{ id: 'carapace:read:plc' }], owner: { public_key: agentPub } };
  const start = Date.now() + 30 * 24 * 3_600_000;
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const chain = await chainFor(human, agent, {
    granted: ['carapace:read:plc'],
    issued_at: iso(start),
    expires_at: iso(start + 60 * 60_000),
  });
  const early = await verifyDelegationChainEnvelope(chain, {
    publicKeyHex: chain.public_key,
    agentCard: card,
    requiredScopes: ['carapace:read:plc'],
  });
  assert.equal(early.ok, false);
  assert.equal(early.reason, 'human delegation not yet valid');
  const onTime = await verifyDelegationChainEnvelope(chain, {
    publicKeyHex: chain.public_key,
    agentCard: card,
    requiredScopes: ['carapace:read:plc'],
    now: new Date(start + 60_000),
  });
  assert.equal(onTime.ok, true);
});

test('self-signed rogue bundle is rejected without a pinned trust anchor', async () => {
  const issuer = await keyPair();
  const rogue = await keyPair();
  const issuerPub = hexOf(await crypto.subtle.exportKey('raw', issuer.publicKey));
  const roguePub = hexOf(await crypto.subtle.exportKey('raw', rogue.publicKey));
  const bundle = await createOfflineTrustBundle({ issuerPublicKeys: [roguePub], pinnedCards: [], keyPair: rogue });
  const receipt = await createReceipt('plc.write', {}, { ok: 1 }, { agentId: 'x', keyPair: rogue });
  const result = await verifyOffline(receipt, bundle, { trustedBundleKeys: [issuerPub] });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'bundle signer is not a pinned trust anchor');
  assert.equal((await verifyOffline(receipt, bundle, { trustedBundleKeys: [roguePub] })).ok, true);
  await assert.rejects(verifyOffline(receipt, bundle));
});

test('bundle with future issued_at is not yet valid', async () => {
  const issuer = await keyPair();
  const issuerPub = hexOf(await crypto.subtle.exportKey('raw', issuer.publicKey));
  const bundle = await createOfflineTrustBundle({
    issuerPublicKeys: [issuerPub],
    pinnedCards: [],
    keyPair: issuer,
    validHours: 1,
    issuedAt: future(60 * 24 * 30),
  });
  const result = await verifyOfflineTrustBundle(bundle, { publicKeyHex: issuerPub });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'trust bundle not yet valid');
});

test('revoked intermediate hop card rejects the chain offline', async () => {
  const human = await keyPair();
  const orchestrator = await keyPair();
  const leaf = await keyPair();
  const humanPub = hexOf(await crypto.subtle.exportKey('raw', human.publicKey));
  const leafPub = hexOf(await crypto.subtle.exportKey('raw', leaf.publicKey));
  const leafCard = { id: 'agent-leaf', capabilities: [{ id: 'carapace:read:plc' }], owner: { public_key: leafPub } };
  const expires = future(30);
  const hop0 = await buildHop({
    index: 0,
    wimse_id: 'spiffe://plant/agent/orchestrator',
    card_id: 'revoked-orchestrator',
    public_key: hexOf(await crypto.subtle.exportKey('raw', orchestrator.publicKey)),
    scopes: ['carapace:read:plc'],
    expires_at: expires,
  });
  const hop1 = await buildHop({
    index: 1,
    wimse_id: 'spiffe://plant/agent/leaf',
    card_id: 'agent-leaf',
    public_key: leafPub,
    scopes: ['carapace:read:plc'],
    expires_at: expires,
    parent: hop0,
  });
  const chain = await createDelegationChain({
    human_principal: 'spiffe://plant/user/alice',
    authority_role: 'plant_operator',
    granted_scopes: ['carapace:read:plc'],
    workload_id: 'agent-leaf',
    hops: [hop0, hop1],
    keyPair: human,
    expires_at: expires,
  });
  const clean = await createOfflineTrustBundle({ issuerPublicKeys: [humanPub], pinnedCards: [leafCard], keyPair: human });
  assert.equal((await verifyOffline(chain, clean, { trustedBundleKeys: [humanPub] })).ok, true);
  const revoked = await createOfflineTrustBundle({
    issuerPublicKeys: [humanPub],
    pinnedCards: [leafCard],
    revokedCardIds: ['revoked-orchestrator'],
    keyPair: human,
  });
  const result = await verifyOffline(chain, revoked, { trustedBundleKeys: [humanPub] });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'revoked card');
});

test('bundle pin is the key that verifies, not a different later read', async () => {
  const issuer = await keyPair();
  const rogue = await keyPair();
  const issuerPub = hexOf(await crypto.subtle.exportKey('raw', issuer.publicKey));
  const roguePub = hexOf(await crypto.subtle.exportKey('raw', rogue.publicKey));
  const bundle = await createOfflineTrustBundle({ issuerPublicKeys: [roguePub], pinnedCards: [], keyPair: rogue });
  const receipt = await createReceipt('plc.write', {}, { ok: 1 }, { agentId: 'x', keyPair: rogue });
  let reads = 0;
  const flipping = new Proxy(bundle, {
    get(target, prop, receiver) {
      if (prop === 'public_key') {
        reads += 1;
        return reads === 1 ? issuerPub : roguePub;
      }
      return Reflect.get(target, prop, receiver);
    },
  });
  const result = await verifyOffline(receipt, flipping, { trustedBundleKeys: [issuerPub] });
  assert.equal(result.ok, false);
  assert.ok(reads >= 1);
});
