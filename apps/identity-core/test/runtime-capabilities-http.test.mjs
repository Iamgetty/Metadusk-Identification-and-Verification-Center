import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';
import { createRuntimeCapabilityDocument } from '../src/runtime-capabilities.mjs';

async function withServer(server, run) {
  await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', error => error ? reject(error) : resolve()));
  try { await run('http://127.0.0.1:' + server.address().port); }
  finally { await new Promise(resolve => server.close(resolve)); }
}

test('well-known capability endpoint exposes only the supplied public capability document', async () => {
  const capabilityDocument = createRuntimeCapabilityDocument({
    storageMode: 'customer-owned',
    authority: 'customer',
    services: { authentication: true, rateLimiting: true },
  });
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {},
    capabilityDocument,
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/.well-known/dii-capabilities');
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(body.storage.mode, 'customer-owned');
    assert.equal(body.storage.diiOwnsDatabase, false);
    assert.equal(body.stateAuthority.availability, 'not-configured');
    assert.equal(body.capabilities['identity.authentication'].availability, 'configured');
    assert.equal(body.qualification.status, 'not-qualified');
    assert.equal(JSON.stringify(body).includes('DATABASE_URL'), false);
  });
});

test('capability endpoint fails closed when the runtime document is absent', async () => {
  const server = createIdentityHttpServer({ identityService: {}, authenticationService: {} });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/.well-known/dii-capabilities');
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error.code, 'capability_discovery_unavailable');
  });
});
