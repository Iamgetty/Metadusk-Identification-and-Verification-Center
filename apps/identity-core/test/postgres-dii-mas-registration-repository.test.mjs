import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresDiiMasRegistrationRepository } from '../src/postgres-dii-mas-registration-repository.mjs';

function poolFor() {
  const rows = new Map();
  const calls = [];
  const pool = {
    calls,
    async query(sql) {
      calls.push({ sql });
      if (sql.startsWith('SELECT 1 FROM dii_mas_registration_requests')) return { rows: [] };
      throw new Error('Unexpected pool query: ' + sql);
    },
    async connect() {
      const client = {
        released: false,
        async query(sql, values = []) {
          calls.push({ sql, values });
          if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] };
          if (sql.startsWith('INSERT INTO dii_mas_registration_requests')) {
            const key = values.slice(0, 4).join('|');
            if (rows.has(key)) return { rows: [] };
            rows.set(key, { request_fingerprint: values[4], status: 'processing' });
            return { rows: [{ registration_request_ref: values[3] }] };
          }
          if (sql.startsWith('SELECT request_fingerprint,status')) {
            const key = values.join('|');
            const row = rows.get(key);
            return { rows: row ? [row] : [] };
          }
          if (sql.startsWith('UPDATE dii_mas_registration_requests')) {
            const key = values.slice(0, 4).join('|');
            Object.assign(rows.get(key), {
              status: 'complete', principal_ref: values[4], subject_ref: values[5],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith('INSERT INTO identity_audit_events')) return { rowCount: 1, rows: [] };
          throw new Error('Unexpected client query: ' + sql);
        },
        release() { this.released = true; },
      };
      return client;
    },
  };
  return pool;
}

const input = Object.freeze({
  tenantId: 'tenant-contract',
  clientId: 'mas-client-contract',
  registrationRequestRef: 'registration-contract-001',
  principalType: 'person',
  identity: Object.freeze({ email: 'person@example.invalid', displayName: 'Contract Person' }),
});

test('PostgreSQL MAS registration commits principal, idempotency result and audit event together', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiMasRegistrationRepository(pool, {
    authorityId: 'mas-authority-test',
    async createPrincipal({ client, input: request }) {
      assert.equal(request, input);
      assert.ok(pool.calls.some(call => call.sql === 'BEGIN'));
      assert.ok(client);
      return { principalRef: 'mdi_0123456789abcdef0123456789abcdef', subjectRef: 'mas-subject-001' };
    },
  });
  const result = await repository.registerOrRecover(input);
  assert.deepEqual(result, {
    tenantId: input.tenantId, clientId: input.clientId,
    registrationRequestRef: input.registrationRequestRef, status: 'created',
    principalRef: 'mdi_0123456789abcdef0123456789abcdef', subjectRef: 'mas-subject-001',
  });
  assert.ok(pool.calls.some(call => call.sql.startsWith('UPDATE dii_mas_registration_requests')));
  assert.ok(pool.calls.some(call => call.sql.startsWith('INSERT INTO identity_audit_events')));
  assert.equal(pool.calls.at(-1).sql, 'COMMIT');
});

test('same request recovers durable principal and subject references without recreating identity', async () => {
  const pool = poolFor();
  let creates = 0;
  const repository = new PostgresDiiMasRegistrationRepository(pool, {
    authorityId: 'mas-authority-test',
    async createPrincipal() {
      creates += 1;
      return { principalRef: 'mdi_0123456789abcdef0123456789abcdef', subjectRef: 'mas-subject-001' };
    },
  });
  const created = await repository.registerOrRecover(input);
  const recovered = await repository.registerOrRecover(input);
  assert.equal(created.status, 'created');
  assert.equal(recovered.status, 'already_processed');
  assert.equal(recovered.principalRef, created.principalRef);
  assert.equal(recovered.subjectRef, created.subjectRef);
  assert.equal(creates, 1);
});

test('changed payload under the same tenant/client/request key returns conflict', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiMasRegistrationRepository(pool, {
    authorityId: 'mas-authority-test',
    async createPrincipal() {
      return { principalRef: 'mdi_0123456789abcdef0123456789abcdef', subjectRef: 'mas-subject-001' };
    },
  });
  await repository.registerOrRecover(input);
  const result = await repository.registerOrRecover({
    ...input, identity: { ...input.identity, displayName: 'Changed Person' },
  });
  assert.equal(result.status, 'conflict');
  assert.equal(result.principalRef, undefined);
});

test('principal creation failure rolls back the registration transaction and releases the connection', async () => {
  const pool = poolFor();
  let connection;
  const originalConnect = pool.connect;
  pool.connect = async () => { connection = await originalConnect(); return connection; };
  const repository = new PostgresDiiMasRegistrationRepository(pool, {
    authorityId: 'mas-authority-test',
    async createPrincipal() { throw new Error('principal persistence failed'); },
  });
  await assert.rejects(repository.registerOrRecover(input), /principal persistence failed/);
  assert.ok(pool.calls.some(call => call.sql === 'ROLLBACK'));
  assert.equal(connection.released, true);
});

test('requires an authority and transaction-scoped principal creator', () => {
  const pool = poolFor();
  assert.throws(() => new PostgresDiiMasRegistrationRepository(pool), /authorityId/);
  assert.throws(() => new PostgresDiiMasRegistrationRepository(pool, { authorityId: 'authority' }), /principal creator/);
});

test('health check fails closed when the registration table is unavailable', async () => {
  const pool = { query: async () => { throw new Error('missing table'); }, connect: async () => ({}) };
  const repository = new PostgresDiiMasRegistrationRepository(pool, {
    authorityId: 'authority', createPrincipal: async () => ({}),
  });
  assert.equal(await repository.healthCheck(), false);
});
