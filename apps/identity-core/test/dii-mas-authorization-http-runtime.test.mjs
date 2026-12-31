import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasAuthorizationHttpRuntime, createDiiMasAuthorizationHttpServer, assertDiiMasAuthorizationRuntimeHealthy } from '../src/dii-mas-authorization-http-runtime.mjs';
import { DiiMasAuthorizationHttpAdapter } from '../src/dii-mas-authorization-http-adapter.mjs';

function persistenceFixture() {
  const ready = async () => true;
  return {
    masSubjectReferenceRegistry: { healthCheck: ready, resolve: async () => null },
    masClientResourceRegistry: { healthCheck: ready, resolve: async () => null },
    masRequestReplayRegistry: { healthCheck: ready, consume: async () => true },
    organisationRegistry: { healthCheck: ready, find: async () => null, membership: async () => null },
    serviceIdentityRegistry: { healthCheck: ready, find: async () => null },
  };
}

function stateAuthorityFixture() {
  const ready = async () => true;
  const forTenant = tenantId => ({
    tenantId,
    subjectReferenceRegistry: { tenantId, healthCheck: ready, resolve: async () => null },
    clientResourceContextRegistry: { tenantId, healthCheck: ready, resolve: async () => null },
    requestReplayRegistry: { tenantId, healthCheck: ready, consume: async () => true },
    organisationRegistry: {
      tenantId, healthCheck: ready, find: async () => null, membership: async () => null,
    },
    serviceIdentityRegistry: { tenantId, healthCheck: ready, find: async () => null },
    authorizationPolicyRegistry: {
      tenantId, healthCheck: ready, find: async () => ({ status: 'not_found' }),
    },
  });
  const defaultTenant = forTenant('tenant-test');
  return {
    ...defaultTenant,
    authorityId: 'metadusk-production-authority',
    forTenant,
    healthCheck: ready,
  };
}

function trustFixture() {
  return {
    tlsOptions: { key: 'test-key', cert: 'test-cert', ca: 'test-ca' },
    healthCheck: async () => true,
    authenticateTransport: async () => ({
      peerIdentity: { service: 'mas-test' },
      tenantContext: { tenantId: 'tenant-test' },
    }),
    validatePeerIdentity: async () => true,
    validateRequestTarget: () => true,
    resolveTrustedKey: async () => undefined,
    verifySignature: async () => false,
    now: () => new Date('2026-12-20T12:00:00.000Z'),
    clockSkew: { forward: 1, delay: 1 },
    validateFreshness: () => true,
    resolveResponseSigning: async () => ({
      keyId: 'dii-test-key',
      signer: async () => new Uint8Array(64),
      created: 1797768000,
      expiresAfter: 120,
    }),
  };
}

test('MAS authorization runtime requires the selected durable PostgreSQL authorities', () => {
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: {}, trustProvider: trustFixture(), createDecisionWindow: () => ({}),
  }), /Complete DII PostgreSQL MAS/);
});

test('MAS authorization runtime accepts the complete first-party DII State Authority composition', async () => {
  const stateAuthorityRuntime = stateAuthorityFixture();
  const runtime = createDiiMasAuthorizationHttpRuntime({
    stateAuthorityRuntime,
    trustProvider: trustFixture(),
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 1000).toISOString(),
    }),
  });
  assert.equal(await runtime.healthCheck(), true);
  assert.equal(await runtime.decisionRuntime.healthCheck(), true);
  assert.equal(typeof runtime.adapter.handle, 'function');
});

test('MAS authorization runtime rejects ambiguous or incomplete persistence selection', () => {
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    trustProvider: trustFixture(), createDecisionWindow: () => ({}),
  }), /Select exactly one DII MAS authorization persistence composition/);
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(), stateAuthorityRuntime: stateAuthorityFixture(),
    trustProvider: trustFixture(), createDecisionWindow: () => ({}),
  }), /Select exactly one DII MAS authorization persistence composition/);
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    stateAuthorityRuntime: {}, trustProvider: trustFixture(), createDecisionWindow: () => ({}),
  }), /Complete durable DII State Authority authorization providers/);
});

test('MAS authorization runtime fails closed when trust or decision-window policy is absent', () => {
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(), trustProvider: {}, createDecisionWindow: () => ({}),
  }), /server key, certificate and client CA/);
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(), trustProvider: trustFixture(),
  }), /decision validity policy/);
});

test('MAS authorization runtime rejects missing or unsafe clock-skew policy', () => {
  const trust = trustFixture();
  trust.clockSkew = { forward: -1, delay: 1 };
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(), trustProvider: trust, createDecisionWindow: () => ({}),
  }), /trust provider is incomplete/);
  trust.clockSkew = { forward: 1, delay: Number.NaN };
  assert.throws(() => createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(), trustProvider: trust, createDecisionWindow: () => ({}),
  }), /trust provider is incomplete/);
});

test('MAS authorization runtime composes PostgreSQL registries and requires all health checks', async () => {
  const runtime = createDiiMasAuthorizationHttpRuntime({
    persistence: persistenceFixture(),
    trustProvider: trustFixture(),
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 1000).toISOString(),
    }),
  });
  assert.equal(await runtime.healthCheck(), true);
  assert.equal(await runtime.decisionRuntime.healthCheck(), true);
  assert.equal(typeof runtime.adapter.handle, 'function');
});

test('MAS authorization HTTP adapter refuses incomplete trust and replay runtime dependencies', () => {
  assert.throws(() => new DiiMasAuthorizationHttpAdapter({}), /durable DII MAS authorization runtime/);
  assert.throws(() => new DiiMasAuthorizationHttpAdapter({
    runtime: { service: { decide() {} }, consumeVerifiedRequest() {} },
    serviceChannel: { authenticateTransport() {} },
  }), /validatePeerIdentity provider is required/);
});

test('MAS authorization HTTP adapter authenticates transport before rejecting unsigned requests', async () => {
  const calls = [];
  const runtime = {
    service: { decide: async () => { calls.push('decide'); return { decision: 'deny' }; } },
    consumeVerifiedRequest: async () => { calls.push('consume'); return true; },
  };
  const trust = trustFixture();
  trust.authenticateTransport = async context => {
    calls.push(context.transport.authorized ? 'transport-authorized' : 'transport-untrusted');
    return { peerIdentity: { service: 'mas-test' }, tenantContext: { tenantId: 'tenant-test' } };
  };
  const adapter = new DiiMasAuthorizationHttpAdapter({
    runtime,
    serviceChannel: { authenticateTransport: trust.authenticateTransport },
    validatePeerIdentity: trust.validatePeerIdentity,
    validateRequestTarget: trust.validateRequestTarget,
    resolveTrustedKey: trust.resolveTrustedKey,
    verifySignature: trust.verifySignature,
    now: trust.now,
    clockSkew: trust.clockSkew,
    validateFreshness: trust.validateFreshness,
    resolveResponseSigning: trust.resolveResponseSigning,
  });
  const request = {
    method: 'POST', url: '/v1/mas/authorization/decision',
    headers: { host: 'dii.internal', 'content-type': 'application/json' },
    socket: { encrypted: true, authorized: true },
  };
  const response = {
    req: request, headers: {},
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    end() { calls.push('end'); },
  };
  await assert.rejects(adapter.handle({
    requestContext: { transport: { encrypted: true, authorized: true } },
    request, response, rawBody: Buffer.from('{}'),
  }));
  assert.deepEqual(calls, ['transport-authorized']);
  assert.equal(response.headers['content-digest'], undefined);
});

test('dedicated MAS authorization listener refuses to start without a client CA', () => {
  assert.throws(() => createDiiMasAuthorizationHttpServer({
    adapter: { handle: async () => {} },
    tlsOptions: { key: 'server-key', cert: 'server-cert' },
  }), /server key, certificate and client CA/);
  assert.throws(() => createDiiMasAuthorizationHttpServer({
    adapter: { handle: async () => {} },
    tlsOptions: { key: 'server-key', cert: 'server-cert', ca: 'client-ca' },
    maxBodyBytes: 16 * 1024 + 1,
  }), /request body limit is invalid/);
});


test('MAS authorization startup gate refuses unhealthy durable or trust dependencies', async () => {
  assert.equal(await assertDiiMasAuthorizationRuntimeHealthy({ healthCheck: async () => true }), true);
  await assert.rejects(
    assertDiiMasAuthorizationRuntimeHealthy({ healthCheck: async () => false }),
    /trust or durable persistence health check failed/,
  );
  await assert.rejects(
    assertDiiMasAuthorizationRuntimeHealthy({ healthCheck: async () => { throw new Error('private dependency detail'); } }),
    error => {
      assert.match(error.message, /trust or durable persistence health check failed/);
      assert.doesNotMatch(error.message, /private dependency detail/);
      return true;
    },
  );
  await assert.rejects(
    assertDiiMasAuthorizationRuntimeHealthy({}),
    /health check is required/,
  );
});
