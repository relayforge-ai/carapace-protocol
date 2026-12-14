const assert = require('node:assert/strict');
const test = require('node:test');

const { buildHop, createDelegationChain, parseRfc3339, verifyDelegationChainEnvelope } = require('../dist/wimse.js');
const {
  createOfflineTrustBundle,
  parseTrustBundlePayload,
  verifyOffline,
  verifyOfflineTrustBundle,
} = require('../dist/trust-bundle.js');

const SCOPE = 'carapace:read:plc';

// Shared with python/tests/test_v061_release_fixes.py.
const RFC3339_ACCEPT = [
  '2027-02-28T00:00:00Z',
  '2028-02-29T00:00:00Z',
  '2000-02-29T12:30:45Z',
  '2027-01-01T00:00:00+23:59',
  '2027-01-01T00:00:00-00:00',
  '2027-01-01T00:00:00.1Z',
  '2027-01-01T00:00:00.123456789Z',
  '0001-01-01T00:00:00Z',
  '9999-12-31T23:59:59Z',
];
const RFC3339_REJECT = [
  '2027-02-30T00:00:00Z',
  '2027-02-29T00:00:00Z',
  '1900-02-29T00:00:00Z',
  '2027-04-31T00:00:00Z',
  '2027-13-01T00:00:00Z',
  '2027-00-10T00:00:00Z',
  '2027-01-00T00:00:00Z',
  '2027-01-01T24:00:00Z',
  '2027-01-01T23:60:00Z',
  '2027-01-01T23:59:60Z',
  '2027-01-01T00:00:00+24:00',
  '2027-01-01T00:00:00+05:60',
  '0000-01-01T00:00:00Z',
  '2027-01-01T00:00:00',
  '2027-01-01 00:00:00Z',
  '2027-01-01T00:00:00.Z',
  '2027-01-01t00:00:00z',
  'not a date',
  '',
  '\u0662\u0660\u0662\u0667-01-01T00:00:00Z',
];

async function keyPair() {
  return crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

async function pubHex(keys) {
  return Array.from(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
}

function future(minutes = 30) {
  return new Date(Date.now() + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

async function card(ownerKeys, id = 'agent-caller') {
  return { id, capabilities: [{ id: SCOPE }], owner: { public_key: await pubHex(ownerKeys) } };
}

async function chain(human, leafKeys, opts) {
  const expires = future(30);
  const hop = await buildHop({
    index: 0,
    wimse_id: opts.wimse_id ?? 'spiffe://plant/agent/dawes-12b',
    card_id: opts.card_id,
    public_key: await pubHex(leafKeys),
    scopes: [SCOPE],
    expires_at: expires,
  });
  return createDelegationChain({
    human_principal: 'spiffe://plant/user/alice',
    authority_role: 'plant_operator',
    granted_scopes: [SCOPE],
    workload_id: opts.workload_id ?? 'agent-caller',
    hops: [hop],
    keyPair: human,
    expires_at: expires,
  });
}

function verify(envelope, agentCard, extra = {}) {
  return verifyDelegationChainEnvelope(envelope, { publicKeyHex: envelope.public_key, agentCard, ...extra });
}

const clone = (value) => JSON.parse(JSON.stringify(value));

// ── WIMSE card binding ──────────────────────────────────────────────────────

test('owner key is checked when the card binds by workload and the hop has no card_id', async () => {
  const [human, caller, attacker] = await Promise.all([keyPair(), keyPair(), keyPair()]);
  const envelope = await chain(human, attacker, { card_id: null });
  const result = await verify(envelope, await card(caller), { requiredScopes: [SCOPE] });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'hop public_key does not match agent card owner key');
});

test('owner key is checked when the card binds by the leaf wimse_id', async () => {
  const [human, caller, attacker] = await Promise.all([keyPair(), keyPair(), keyPair()]);
  const wimseId = 'spiffe://plant/agent/dawes-12b';
  const envelope = await chain(human, attacker, { card_id: null, workload_id: 'other-workload', wimse_id: wimseId });
  const result = await verify(envelope, await card(caller, wimseId));
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'hop public_key does not match agent card owner key');
});

test('leaf card_id naming another card is rejected', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const envelope = await chain(human, caller, { card_id: 'some-other-card' });
  const result = await verify(envelope, await card(caller));
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'leaf hop card_id does not match the agent card');
});

test('card missing id or owner key fails closed', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const envelope = await chain(human, caller, { card_id: null });
  const base = await card(caller);
  const ownerReason = 'agent card owner public_key is required to bind the chain';
  const idReason = 'agent card id is required to bind the chain';
  const cases = [
    [(c) => delete c.owner, ownerReason],
    [(c) => delete c.owner.public_key, ownerReason],
    [(c) => (c.owner.public_key = 'zz'.repeat(32)), ownerReason],
    [(c) => (c.owner.public_key = 42), ownerReason],
    [(c) => delete c.id, idReason],
    [(c) => (c.id = ''), idReason],
    [(c) => (c.id = null), idReason],
  ];
  for (const [mutate, reason] of cases) {
    const mutated = clone(base);
    mutate(mutated);
    const result = await verify(envelope, mutated);
    assert.equal(result.ok, false);
    assert.equal(result.reason, reason);
  }
  const notObject = await verify(envelope, ['agent-caller']);
  assert.equal(notObject.reason, 'agent card must be a JSON object');
});

test('bound card accepts with and without a hop card_id', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const agentCard = await card(caller);
  for (const cardId of [null, 'agent-caller']) {
    const result = await verify(await chain(human, caller, { card_id: cardId }), agentCard, { requiredScopes: [SCOPE] });
    assert.equal(result.ok, true, result.reason);
    assert.equal(result.card_bound, true);
  }
  const upper = { ...agentCard, owner: { public_key: agentCard.owner.public_key.toUpperCase() } };
  assert.equal((await verify(await chain(human, caller, { card_id: null }), upper)).ok, true);
});

test('no card verifies integrity only and refuses scopes', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const envelope = await chain(human, caller, { card_id: null });
  const integrity = await verify(envelope, undefined);
  assert.equal(integrity.ok, true);
  assert.equal(integrity.card_bound, false);
  const scoped = await verify(envelope, null, { requiredScopes: [SCOPE] });
  assert.equal(scoped.ok, false);
  assert.equal(scoped.reason, 'agent card required for scope intersection check');
});

test('chain verification requires a pinned key', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const envelope = await chain(human, caller, { card_id: null });
  for (const opts of [undefined, {}, { publicKeyHex: null }, { publicKeyHex: '' }, { publicKeyHex: 'not-hex' }]) {
    const result = await verifyDelegationChainEnvelope(envelope, opts);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'pinned public key is required');
  }
});

// ── Offline chain binding ───────────────────────────────────────────────────

async function bundle(issuer, pinnedCards, revokedCardIds = []) {
  return createOfflineTrustBundle({ issuerPublicKeys: [await pubHex(issuer)], pinnedCards, revokedCardIds, keyPair: issuer });
}

test('offline checks the owner key of a card pinned under the workload', async () => {
  const [human, caller, attacker] = await Promise.all([keyPair(), keyPair(), keyPair()]);
  const envelope = await chain(human, attacker, { card_id: null });
  const result = await verifyOffline(envelope, await bundle(human, [await card(caller)]), {
    trustedBundleKeys: [await pubHex(human)],
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'hop public_key does not match agent card owner key');
});

test('offline resolves a card pinned under the leaf card_id', async () => {
  const [human, caller, attacker] = await Promise.all([keyPair(), keyPair(), keyPair()]);
  const envelope = await chain(human, attacker, { card_id: 'leaf-card', workload_id: 'unpinned-workload' });
  const result = await verifyOffline(envelope, await bundle(human, [await card(caller, 'leaf-card')]), {
    trustedBundleKeys: [await pubHex(human)],
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'hop public_key does not match agent card owner key');
});

test('offline chain without a pinned card is rejected', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const envelope = await chain(human, caller, { card_id: null });
  const result = await verifyOffline(envelope, await bundle(human, []), { trustedBundleKeys: [await pubHex(human)] });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'delegation chain leaf has no pinned card');
});

test('offline chain bound to its pinned card verifies', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  for (const cardId of [null, 'agent-caller']) {
    const envelope = await chain(human, caller, { card_id: cardId });
    const result = await verifyOffline(envelope, await bundle(human, [await card(caller)]), {
      trustedBundleKeys: [await pubHex(human)],
    });
    assert.equal(result.ok, true, result.reason);
    assert.equal(result.kind, 'delegation_chain');
  }
});

test('offline revocation covers the hop wimse_id', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const wimseId = 'spiffe://plant/agent/dawes-12b';
  const envelope = await chain(human, caller, { card_id: null, workload_id: 'w-1', wimse_id: wimseId });
  const result = await verifyOffline(envelope, await bundle(human, [await card(caller, wimseId)], [wimseId]), {
    trustedBundleKeys: [await pubHex(human)],
  });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'revoked card');
});

test('offline revocation covers a wimse_id outside the legacy identifier charset', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const oddIds = [
    'spiffe://plant/agent/dawes%2d12b',
    'spiffe://plant/agent/dawes~12b',
    'spiffe://user:secret@plant/agent/dawes',
    'spiffe://plant/agent/dawes?revoked=1',
  ];
  for (const wimseId of oddIds) {
    const envelope = await chain(human, caller, { card_id: null, workload_id: 'agent-caller', wimse_id: wimseId });
    const result = await verifyOffline(envelope, await bundle(human, [await card(caller)], [wimseId]), {
      trustedBundleKeys: [await pubHex(human)],
    });
    assert.equal(result.ok, false, wimseId);
    assert.equal(result.reason, 'revoked card');
  }
  const pinned = await card(caller);
  for (const banned of ['', '   ', 'spiffe://plant/agent/dawes\n']) {
    await assert.rejects(() => bundle(human, [pinned], [banned]), /non-empty identifiers/);
  }
});

// Shared with python/tests/test_v061_release_fixes.py. Python strip() and JS
// trim() disagree on U+0085, U+001C-U+001F and U+FEFF; lone surrogates only
// failed later, in hashing, with language-specific messages.
const IDENTIFIER_CASES = [
  ['spiffe://plant/agent/dawes%2d12b', 'ok'],
  ['spiffe://plant/agent/caf\u00e9', 'ok'],
  ['spiffe://plant/agent/cafe\u0301', 'ok'],
  ['spiffe://plant/agent/a b', 'ok'],
  ['spiffe://plant/agent/a\u200bb', 'ok'],
  ['spiffe://plant/agent/a\ufeffb', 'ok'],
  ['spiffe://plant/agent/\u{1f600}', 'ok'],
  ['x'.repeat(512), 'ok'],
  ['\u{1f600}'.repeat(512), 'ok'],
  ['', 'shape'],
  ['x'.repeat(513), 'shape'],
  ['\u{1f600}'.repeat(513), 'shape'],
  [' spiffe://plant/agent/a', 'shape'],
  ['spiffe://plant/agent/a\u00a0', 'shape'],
  ['spiffe://plant/agent/a\u2028', 'shape'],
  ['spiffe://plant/agent/a\u3000', 'shape'],
  ['spiffe://plant/agent/a\x85', 'shape'],
  ['spiffe://plant/agent/a\x1c', 'shape'],
  ['spiffe://plant/agent/a\ufeff', 'shape'],
  ['\ufeffspiffe://plant/agent/a', 'shape'],
  ['spiffe://plant/agent/a\x1fb', 'control'],
  ['spiffe://plant/agent/a\x7fb', 'control'],
  ['spiffe://plant/agent/a\x80b', 'control'],
  ['spiffe://plant/agent/a\x85b', 'control'],
  ['spiffe://plant/agent/a\x9fb', 'control'],
  ['spiffe://plant/agent/a\ud800b', 'control'],
  ['spiffe://plant/agent/a\udc00', 'control'],
];

test('revocation entries and hop ids share one identifier rule', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const hopOpts = { index: 0, wimse_id: 'spiffe://plant/agent/x', public_key: await pubHex(caller), scopes: [SCOPE] };
  const messages = {
    shape: 'card_id must be a non-empty string of at most 512 characters',
    control: 'card_id must not contain control characters',
  };
  for (const [value, expected] of IDENTIFIER_CASES) {
    const label = JSON.stringify(value).slice(0, 60);
    const hop = () => buildHop({ ...hopOpts, card_id: value, expires_at: future() });
    const signed = () => bundle(human, [], [value]);
    if (expected === 'ok') {
      await hop();
      assert.deepEqual((await signed()).payload.revocation_snapshot.revoked_card_ids, [value], label);
      continue;
    }
    await assert.rejects(hop, (err) => err.name === 'WimseValidationError' && err.message === messages[expected], label);
    await assert.rejects(
      signed,
      (err) => err.name === 'TrustBundleValidationError' && err.message === 'revoked_card_ids entries must be non-empty identifiers',
      label,
    );
  }
});

test('revocation matches hop ids as exact strings', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  const trustedBundleKeys = [await pubHex(human)];
  const pairs = [
    ['spiffe://plant/agent/dawes-12b', 'spiffe://plant/agent/dawes%2d12b'],
    ['spiffe://plant/agent/dawes%2d12b', 'spiffe://plant/agent/dawes-12b'],
    ['spiffe://plant/agent/caf\u00e9', 'spiffe://plant/agent/cafe\u0301'],
  ];
  for (const [revoked, carried] of pairs) {
    const envelope = await chain(human, caller, { card_id: null, workload_id: 'agent-caller', wimse_id: carried });
    const other = await verifyOffline(envelope, await bundle(human, [await card(caller)], [revoked]), { trustedBundleKeys });
    assert.equal(other.ok, true, carried);
    const exact = await verifyOffline(envelope, await bundle(human, [await card(caller)], [carried]), { trustedBundleKeys });
    assert.deepEqual([exact.ok, exact.reason], [false, 'revoked card'], carried);
  }
});

test('bundle verification requires a pinned key', async () => {
  const issuer = await keyPair();
  const signed = await bundle(issuer, []);
  for (const opts of [undefined, {}, { publicKeyHex: null }]) {
    const result = await verifyOfflineTrustBundle(signed, opts);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'pinned public key is required');
  }
  assert.equal((await verifyOfflineTrustBundle(signed, { publicKeyHex: await pubHex(issuer) })).ok, true);
});

// ── Strict RFC 3339 ─────────────────────────────────────────────────────────

test('RFC 3339 parser accepts and rejects the shared vectors', () => {
  for (const value of RFC3339_ACCEPT) assert.notEqual(parseRfc3339(value), null, value);
  for (const value of RFC3339_REJECT) assert.equal(parseRfc3339(value), null, value);
  for (const value of [undefined, null, 1798761600000, new Date()]) assert.equal(parseRfc3339(value), null);
});

test('RFC 3339 parser applies offsets and handles years below 100', () => {
  assert.equal(parseRfc3339('2027-01-01T05:30:00+05:30'), Date.UTC(2027, 0, 1));
  assert.equal(parseRfc3339('2027-01-01T00:00:00-01:00'), Date.UTC(2027, 0, 1, 1));
  assert.equal(parseRfc3339('2027-01-01T00:00:00.1239Z'), Date.UTC(2027, 0, 1, 0, 0, 0, 123));
  assert.equal(new Date(parseRfc3339('0050-03-01T00:00:00Z')).getUTCFullYear(), 50);
});

function bundlePayload(overrides = {}) {
  const validUntil = overrides.valid_until ?? '2027-03-02T00:00:00Z';
  return {
    issuer_public_keys: ['ab'.repeat(32)],
    pinned_cards: [],
    revocation_snapshot: {
      revocation_epoch: 1,
      revoked_card_ids: [],
      revoked_attestation_ids: [],
      valid_until: overrides.snapshot_valid_until ?? validUntil,
    },
    issued_at: overrides.issued_at ?? '2027-03-01T00:00:00Z',
    valid_until: validUntil,
  };
}

test('trust bundle payload rejects calendar-invalid and unparseable dates', () => {
  assert.doesNotThrow(() => parseTrustBundlePayload(bundlePayload()));
  for (const value of ['2027-02-30T00:00:00Z', '2027-02-29T00:00:00Z', '2027-01-01T24:00:00Z', 'garbage', '2027-13-45T99:99:99Z']) {
    assert.throws(() => parseTrustBundlePayload(bundlePayload({ issued_at: value })), /issued_at must be an RFC 3339/);
    assert.throws(() => parseTrustBundlePayload(bundlePayload({ valid_until: value })), /valid_until must be an RFC 3339/);
  }
});

test('tampered bundle with a calendar-invalid date fails closed', async () => {
  const issuer = await keyPair();
  const signed = await bundle(issuer, []);
  for (const value of ['2027-02-30T00:00:00Z', 'garbage']) {
    for (const path of [['valid_until'], ['issued_at'], ['revocation_snapshot', 'valid_until']]) {
      const tampered = clone(signed);
      let target = tampered.payload;
      for (const key of path.slice(0, -1)) target = target[key];
      target[path[path.length - 1]] = value;
      const result = await verifyOfflineTrustBundle(tampered, { publicKeyHex: await pubHex(issuer) });
      assert.equal(result.ok, false);
      assert.match(result.reason, /^invalid bundle payload/);
    }
  }
});

test('createOfflineTrustBundle rejects a calendar-invalid issuedAt instead of rolling it over', async () => {
  const issuer = await keyPair();
  for (const issuedAt of ['2027-02-30T00:00:00Z', 'garbage']) {
    await assert.rejects(
      createOfflineTrustBundle({ issuerPublicKeys: [], pinnedCards: [], keyPair: issuer, issuedAt }),
      /issued_at must be an RFC 3339/,
    );
  }
});

test('chain timestamps reject calendar-invalid dates', async () => {
  const [human, caller] = await Promise.all([keyPair(), keyPair()]);
  await assert.rejects(
    buildHop({ index: 0, wimse_id: 'spiffe://plant/agent/a', public_key: 'ab'.repeat(32), scopes: [SCOPE], expires_at: '2027-02-30T00:00:00Z' }),
    /expires_at must be an RFC 3339/,
  );
  const envelope = await chain(human, caller, { card_id: null });
  for (const field of ['issued_at', 'expires_at']) {
    const tampered = clone(envelope);
    tampered.payload[field] = '2027-02-30T00:00:00Z';
    const result = await verify(tampered, await card(caller));
    assert.equal(result.ok, false);
    assert.match(result.reason, /^invalid chain payload/);
  }
});
