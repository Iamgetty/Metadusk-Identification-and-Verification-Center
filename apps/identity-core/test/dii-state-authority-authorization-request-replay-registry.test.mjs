import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityAuthorizationRequestReplayRegistry } from '../src/dii-state-authority-authorization-request-replay-registry.mjs';

const tenantId = 'tenant-first-party';
function fixture(overrides = {}) {
  const calls = [];
  const authority = {
    async consumeAuthorizationReplay(input) {
      calls.push(['consume', input]);
      return { consumed: true, reason: 'consumed' };
    },
    async pruneAuthorizationReplay(input) {
      calls.push(['prune', input]);
      return { pruned: 3 };
    },
    async healthCheck() {
      return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } };
    },
    ...overrides,
  };
  return { registry: new DiiStateAuthorityAuthorizationRequestReplayRegistry({ authority, tenantId }), calls };
}

test('consumes replay identity from exact verified raw bytes and signature window', async () => {
  const { registry, calls } = fixture();
  assert.equal(await registry.consume({
    keyId: 'mas-key-2026-01', correlationId: 'correlation-000000000001',
    signatureCreated: 1798450000, signatureExpires: 1798450030,
    rawBody: new TextEncoder().encode('{"tenant":"a"}'),
  }), true);
  assert.match(calls[0][1].requestBodySha256, /^[a-f0-9]{64}$/);
  assert.equal(calls[0][1].tenantId, tenantId);
  assert.equal(await registry.healthCheck(), true);
});

test('prunes only through an explicit safe-before boundary', async () => {
  const { registry, calls } = fixture();
  assert.equal(await registry.pruneExpired({ safeBefore: new Date('2026-12-28T12:00:00Z') }), 3);
  assert.equal(calls[0][1].safeBefore, 1798459200);
});

test('rejects malformed replay windows and missing exact request bytes', async () => {
  const { registry } = fixture();
  await assert.rejects(() => registry.consume({
    keyId: 'key', correlationId: 'correlation-000000000001',
    signatureCreated: 20, signatureExpires: 10, rawBody: new Uint8Array(),
  }), /expiry/);
  await assert.rejects(() => registry.consume({
    keyId: 'key', correlationId: 'correlation-000000000001',
    signatureCreated: 10, signatureExpires: 20, rawBody: 'not-bytes',
  }), /raw request body bytes/);
});

test('replay pruning refuses a future retention boundary', async () => {
  const { registry } = fixture();
  await assert.rejects(() => registry.pruneExpired({
    safeBefore: new Date(Date.now() + 60_000),
  }), /safeBefore Date/);
});
