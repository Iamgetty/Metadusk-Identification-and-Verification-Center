import test from 'node:test';
import assert from 'node:assert/strict';
import { qualifyAuditWitness } from '../scripts/qualify-first-party-production.mjs';

const token = 'audit-witness-test-token-' + 'x'.repeat(32);
const tenantId = 'dii.production.qualification';
const env = {
  DII_AUDIT_WITNESS_URL: 'https://audit-witness.example.test/',
  DII_AUDIT_WITNESS_TOKEN: token,
  DII_AUDIT_WITNESS_QUALIFICATION_TENANT_ID: tenantId,
};
const ready = {
  status: 'ready', tenantId, atomicCompareAndSet: true, tenantIsolation: true,
  durable: true, immutableArchive: true, encryptedArchive: true,
  pointInTimeRecovery: true, encryptedTable: true, archiveConsistent: true,
};

test('audit witness qualification authenticates a non-mutating health probe and verifies every durability guarantee', async () => {
  let request;
  const passed = await qualifyAuditWitness({
    env,
    fetchImpl: async (url, init) => {
      request = { url: String(url), init };
      return Response.json({ ok: true, result: ready });
    },
  });
  assert.equal(passed, true);
  assert.equal(request.url, 'https://audit-witness.example.test/v1/dii/audit-witness/health');
  assert.equal(request.init.method, 'POST');
  assert.equal(request.init.headers.authorization, 'Bearer ' + token);
  assert.equal(request.init.headers['cache-control'], 'no-store');
  assert.deepEqual(JSON.parse(request.init.body), { tenantId });
  assert.equal(request.init.redirect, 'manual');
  assert.ok(request.init.signal);
});

test('audit witness qualification fails closed when URL, token, or tenant is missing or unsafe', async () => {
  let calls = 0;
  for (const invalid of [
    { ...env, DII_AUDIT_WITNESS_URL: '' },
    { ...env, DII_AUDIT_WITNESS_URL: 'http://audit-witness.example.test' },
    { ...env, DII_AUDIT_WITNESS_URL: 'https://user:pass@audit-witness.example.test' },
    { ...env, DII_AUDIT_WITNESS_TOKEN: 'short' },
    { ...env, DII_AUDIT_WITNESS_QUALIFICATION_TENANT_ID: '../other-tenant' },
    { DII_AUDIT_WITNESS_URL: env.DII_AUDIT_WITNESS_URL },
  ]) {
    assert.equal(await qualifyAuditWitness({
      env: invalid,
      fetchImpl: async () => { calls += 1; throw new Error('unexpected network call'); },
    }), false);
  }
  assert.equal(calls, 0);
});

test('audit witness qualification rejects unavailable, malformed, oversized, or misconfigured responses', async () => {
  assert.equal(await qualifyAuditWitness({
    env, fetchImpl: async () => new Response('unavailable', { status: 503 }),
  }), false);
  assert.equal(await qualifyAuditWitness({
    env, fetchImpl: async () => new Response('{not-json', { status: 200 }),
  }), false);
  assert.equal(await qualifyAuditWitness({
    env, fetchImpl: async () => new Response(' '.repeat(8193), { status: 200 }),
  }), false);

  for (const [field, value] of Object.entries({
    status: 'degraded', tenantId: 'another-tenant', atomicCompareAndSet: false,
    tenantIsolation: false, durable: false, immutableArchive: false,
    encryptedArchive: false, pointInTimeRecovery: false, encryptedTable: false,
    archiveConsistent: false,
  })) {
    assert.equal(await qualifyAuditWitness({
      env,
      fetchImpl: async () => Response.json({ ok: true, result: { ...ready, [field]: value } }),
    }), false, field);
  }
  assert.equal(await qualifyAuditWitness({
    env, fetchImpl: async () => Response.json({ ok: false, result: ready }),
  }), false);
});

test('audit witness qualification suppresses transport failures without exposing credentials', async () => {
  assert.equal(await qualifyAuditWitness({
    env, fetchImpl: async () => { throw new Error('token=' + token); },
  }), false);
});
