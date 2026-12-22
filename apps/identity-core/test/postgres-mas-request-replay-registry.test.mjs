import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresMasRequestReplayRegistry } from '../src/postgres-mas-request-replay-registry.mjs';

const body = new TextEncoder().encode('{"decision":"allow"}');
const request = {
  keyId: 'mas-key-2026-01',
  correlationId: 'corr-unique-0001',
  signatureCreated: 1797768000,
  signatureExpires: 1797768120,
  rawBody: body,
};

function poolFor() {
  const seen = new Set();
  const calls = [];
  return {
    calls,
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (sql.startsWith('SELECT 1 FROM mas_request_replay_markers')) return { rows: [] };
      if (sql.startsWith('INSERT INTO mas_request_replay_markers')) {
        const key = values.slice(0, 3).join('|');
        if (seen.has(key)) return { rows: [] };
        seen.add(key);
        return { rows: [{ correlation_id: values[2] }] };
      }
      if (sql.startsWith('DELETE FROM mas_request_replay_markers')) return { rowCount: 3 };
      throw new Error('Unexpected query: ' + sql);
    },
  };
}

test('requires an explicit configured MAS authority', () => {
  assert.throws(() => new PostgresMasRequestReplayRegistry(poolFor()), /authorityId/);
});

test('atomically consumes an authority/key/correlation tuple with exact raw-body digest', async () => {
  const pool = poolFor();
  const registry = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-prod-authority' });
  assert.equal(await registry.consume(request), true);
  assert.equal(await registry.consume(request), false);
  const call = pool.calls.find(item => item.sql.startsWith('INSERT'));
  assert.match(call.sql, /ON CONFLICT ON CONSTRAINT mas_request_replay_once DO NOTHING/);
  assert.equal(call.values[0], 'mas-prod-authority');
  assert.equal(call.values[1], request.keyId);
  assert.equal(call.values[2], request.correlationId);
  assert.equal(call.values[5].length, 32);
});

test('isolates correlation identifiers by trusted authority and key identifier', async () => {
  const pool = poolFor();
  const first = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-prod-authority' });
  const second = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-other-authority' });
  assert.equal(await first.consume(request), true);
  assert.equal(await second.consume(request), true);
  assert.equal(await first.consume({ ...request, keyId: 'mas-key-rotated' }), true);
});

test('rejects malformed, unverified or unordered replay inputs', async () => {
  const registry = new PostgresMasRequestReplayRegistry(poolFor(), { authorityId: 'mas-prod-authority' });
  await assert.rejects(registry.consume({ ...request, rawBody: 'not bytes' }), /raw request body bytes/);
  await assert.rejects(registry.consume({ ...request, signatureExpires: request.signatureCreated }), /later than signature creation/);
  await assert.rejects(registry.consume({ ...request, correlationId: ' corr ' }), /canonical string/);
  await assert.rejects(registry.consume({ ...request, signatureCreated: 1.5 }), /Unix epoch seconds/);
});

test('pruning requires an explicit policy-approved cutoff and deletes only older expiries', async () => {
  const pool = poolFor();
  const registry = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-prod-authority' });
  await assert.rejects(registry.pruneExpired(), /safeBefore Date is required/);
  const cutoff = new Date('2026-12-20T12:00:00.000Z');
  assert.equal(await registry.pruneExpired({ safeBefore: cutoff }), 3);
  const call = pool.calls.find(item => item.sql.startsWith('DELETE'));
  assert.match(call.sql, /signature_expires_at < \$1/);
  assert.equal(call.values[0], cutoff);
});

test('health check verifies the durable PostgreSQL replay table', async () => {
  const registry = new PostgresMasRequestReplayRegistry(poolFor(), { authorityId: 'mas-prod-authority' });
  assert.equal(await registry.healthCheck(), true);
});


test('rejects the same authority/key/correlation when the raw body differs', async () => {
  const pool = poolFor();
  const registry = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-prod-authority' });
  assert.equal(await registry.consume(request), true);
  assert.equal(await registry.consume({
    ...request,
    rawBody: new TextEncoder().encode('{"decision":"deny"}'),
  }), false);
  assert.equal(pool.calls.filter(item => item.sql.startsWith('INSERT')).length, 2);
});
