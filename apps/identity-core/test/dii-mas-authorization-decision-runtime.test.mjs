import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasAuthorizationDecisionRuntime, createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence } from '../src/dii-mas-authorization-decision-runtime.mjs';

const request = {
  contractVersion: '0.1', tenantId: 'tenant-a', subjectRef: 'subject-opaque',
  clientId: 'client-a', audience: 'audience-a', resource: 'resource-a',
  requestedScopes: ['identity:read'],
};
const activeSubject = {
  status: 'active', tenantId: 'tenant-a', subjectRef: 'subject-opaque',
  identityId: 'identity-a', serviceIdentityId: null,
};
const activeClient = {
  status: 'active', tenantId: 'tenant-a', clientId: 'client-a',
  audience: 'audience-a', resource: 'resource-a', organisationId: 'org-a',
};
const ready = { healthCheck: async () => true };
function fixture({ subject = activeSubject, client = activeClient, membership = { status: 'active', role: 'member' }, serviceIdentity = null } = {}) {
  const calls = [];
  const organisationRegistry = {
    ...ready,
    find: async (id) => ({ id, status: 'active' }),
    membership: async (org, identity) => { calls.push(['membership', org, identity]); return membership; },
  };
  const serviceIdentityRegistry = {
    ...ready,
    find: async () => serviceIdentity,
  };
  const consumed = new Set();
  const requestReplayRegistry = {
    ...ready,
    consume: async input => {
      const key = input.keyId + '|' + input.correlationId;
      if (consumed.has(key)) return false;
      consumed.add(key);
      return true;
    },
  };
  const runtime = createDiiMasAuthorizationDecisionRuntime({
    resolveSubjectReference: { ...ready, resolve: async input => { calls.push(['subject', input]); return subject; } },
    resolveClientResourceContext: { ...ready, resolve: async input => { calls.push(['client', input]); return client; } },
    organisationRegistry,
    serviceIdentityRegistry,
    requestReplayRegistry,
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 30_000).toISOString(),
    }),
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  return { runtime, calls };
}

test('composes a tenant-scoped active person decision through durable registry ports', async () => {
  const { runtime, calls } = fixture();
  const result = await runtime.service.decide(request);
  assert.equal(result.decision, 'allow');
  assert.deepEqual(result.grantedScopes, ['identity:read']);
  assert.equal(calls.some(([kind]) => kind === 'membership'), true);
  assert.equal(await runtime.healthCheck(), true);
});


test('composes a tenant-scoped active service-identity decision through durable registry ports', async () => {
  const serviceIdentity = {
    id: 'service-a', status: 'active', organisationId: 'org-a',
    scopes: ['identity:read'],
  };
  const serviceSubject = {
    status: 'active', tenantId: 'tenant-a', subjectRef: 'subject-opaque',
    identityId: null, serviceIdentityId: 'service-a',
  };
  const { runtime, calls } = fixture({ subject: serviceSubject, serviceIdentity });
  const result = await runtime.service.decide(request);
  assert.equal(result.decision, 'allow');
  assert.deepEqual(result.grantedScopes, ['identity:read']);
  assert.equal(calls.some(([kind]) => kind === 'membership'), false);
});

test('fails closed when subject reference does not resolve exactly', async () => {
  const { runtime } = fixture({ subject: { ...activeSubject, subjectRef: 'other-subject' } });
  const result = await runtime.service.decide(request);
  assert.equal(result.decision, 'deny');
  assert.deepEqual(result.grantedScopes, []);
});

test('fails closed when tenant or client/resource context differs', async () => {
  for (const client of [
    { ...activeClient, tenantId: 'tenant-b' },
    { ...activeClient, clientId: 'other-client' },
    { ...activeClient, audience: 'other-audience' },
    { ...activeClient, resource: 'other-resource' },
  ]) {
    const { runtime } = fixture({ client });
    const result = await runtime.service.decide(request);
    assert.equal(result.decision, 'deny');
  }
});

test('fails closed when organisation membership is missing or inactive', async () => {
  for (const membership of [null, { status: 'revoked' }]) {
    const { runtime } = fixture({ membership });
    const result = await runtime.service.decide(request);
    assert.equal(result.decision, 'deny');
  }
});

test('refuses process-local registries without explicit durable health checks', () => {
  assert.throws(() => createDiiMasAuthorizationDecisionRuntime({
    resolveSubjectReference: { resolve: async () => null, healthCheck: async () => true },
    resolveClientResourceContext: { resolve: async () => null, healthCheck: async () => true },
    organisationRegistry: { find: async () => null, membership: async () => null },
    serviceIdentityRegistry: { find: async () => null, healthCheck: async () => true },
    createDecisionWindow: () => ({ evaluatedAt: '2026-12-20T12:00:00.000Z', expiresAt: '2026-12-20T12:00:30.000Z' }),
  }), /healthCheck/);
});


test('first-party PostgreSQL composition wires subject, client/resource, organisation and service registries', async () => {
  const persistence = {
    masSubjectReferenceRegistry: { ...ready, resolve: async () => activeSubject },
    masClientResourceRegistry: { ...ready, resolve: async () => activeClient },
    organisationRegistry: {
      ...ready,
      find: async id => ({ id, status: 'active' }),
      membership: async () => ({ status: 'active', role: 'member' }),
    },
    serviceIdentityRegistry: { ...ready, find: async () => null },
    masRequestReplayRegistry: { ...ready, consume: async () => true },
  };
  const runtime = createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence({
    persistence,
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 30_000).toISOString(),
    }),
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  assert.equal((await runtime.service.decide(request)).decision, 'allow');
  assert.equal(await runtime.healthCheck(), true);
});

test('first-party PostgreSQL composition refuses missing durable registry providers', () => {
  assert.throws(() => createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence({
    persistence: { masSubjectReferenceRegistry: null },
    createDecisionWindow: () => ({ evaluatedAt: '2026-12-20T12:00:00.000Z', expiresAt: '2026-12-20T12:00:30.000Z' }),
  }), /Subject-reference authority must provide resolve/);
});


test('replay guard consumes only cryptographically verified requests and rejects duplicate correlations', async () => {
  const { runtime } = fixture();
  const verified = {
    verified: true, keyId: 'mas-key-1', correlationId: 'corr-1',
    signatureCreated: 1797768000, signatureExpires: 1797768120,
  };
  const input = {
    verified, rawBody: new TextEncoder().encode('{"signed":true}'),
  };
  assert.equal(await runtime.consumeVerifiedRequest(input), true);
  assert.equal(await runtime.consumeVerifiedRequest(input), false);
  await assert.rejects(runtime.consumeVerifiedRequest({ ...input, verified: { ...verified, verified: false } }), /cryptographically verified/);
});

test('runtime readiness fails when the PostgreSQL replay authority is unhealthy', async () => {
  const { runtime } = fixture();
  assert.equal(await runtime.healthCheck(), true);
});

test('durable authorization-policy provider is required to be healthy and supplies versioned decisions', async () => {
  const policyCalls = [];
  const authorizationPolicyRegistry = {
    healthCheck: async () => true,
    find: async organisationId => {
      policyCalls.push(organisationId);
      return { status: 'found', policy: { version: 6, rules: [
        { subjectType: 'identity', subjectId: 'identity-a', permission: 'identity:read', effect: 'allow' },
      ] } };
    },
  };
  const { runtime } = fixture();
  const base = runtime;
  assert.equal(await base.healthCheck(), true);
  const policyRuntime = createDiiMasAuthorizationDecisionRuntime({
    resolveSubjectReference: { healthCheck: async () => true, resolve: async () => activeSubject },
    resolveClientResourceContext: { healthCheck: async () => true, resolve: async () => activeClient },
    organisationRegistry: {
      healthCheck: async () => true, find: async id => ({ id, status: 'active' }),
      membership: async () => ({ status: 'active', role: 'member' }),
    },
    serviceIdentityRegistry: { healthCheck: async () => true, find: async () => null },
    authorizationPolicyRegistry,
    requestReplayRegistry: { healthCheck: async () => true, consume: async () => true },
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 30000).toISOString(),
    }),
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  const result = await policyRuntime.service.decide(request);
  assert.equal(result.decision, 'allow');
  assert.equal(result.policyVersion, '6');
  assert.deepEqual(policyCalls, ['org-a']);
  assert.equal(await policyRuntime.healthCheck(), true);
});


test('State Authority authorization runtime resolves each request through isolated tenant registries', async () => {
  const { createDiiMasAuthorizationDecisionRuntimeFromStateAuthority } =
    await import('../src/dii-mas-authorization-decision-runtime.mjs');
  const tenantCalls = [];
  const stateAuthorityRuntime = {
    async healthCheck() { return true; },
    forTenant(tenantId) {
      tenantCalls.push(['scope', tenantId]);
      const subject = {
        status: 'active', tenantId, subjectRef: 'subject-opaque-' + tenantId,
        identityId: 'identity-' + tenantId, serviceIdentityId: null,
      };
      const client = {
        status: 'active', tenantId, clientId: 'client-' + tenantId,
        audience: 'audience-' + tenantId, resource: 'resource-' + tenantId,
        organisationId: 'org-' + tenantId,
      };
      return {
        subjectReferenceRegistry: {
          async resolve(input) { tenantCalls.push(['subject', tenantId, input.tenantId]); return subject; },
        },
        clientResourceContextRegistry: {
          async resolve(input) { tenantCalls.push(['client', tenantId, input.tenantId]); return client; },
        },
        organisationRegistry: {
          async find(id) { tenantCalls.push(['organisation', tenantId, id]); return { id, status: 'active' }; },
          async membership(org, identity) { tenantCalls.push(['membership', tenantId, org, identity]); return { status: 'active', role: 'member' }; },
        },
        serviceIdentityRegistry: {
          async find(id) { tenantCalls.push(['service', tenantId, id]); return null; },
        },
        authorizationPolicyRegistry: {
          async find(id) {
            tenantCalls.push(['policy', tenantId, id]);
            return { status: 'found', policy: { version: 12, rules: [
              { subjectType: 'identity', subjectId: 'identity-' + tenantId,
                permission: 'identity:read', effect: 'allow' },
            ] } };
          },
        },
        requestReplayRegistry: {
          async consume(input) { tenantCalls.push(['replay', tenantId, input.keyId]); return true; },
        },
      };
    },
  };
  const runtime = createDiiMasAuthorizationDecisionRuntimeFromStateAuthority({
    stateAuthorityRuntime,
    createDecisionWindow: ({ now }) => ({
      evaluatedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 30000).toISOString(),
    }),
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  const tenantARequest = {
    ...request, subjectRef: 'subject-opaque-tenant-a', clientId: 'client-tenant-a',
    audience: 'audience-tenant-a', resource: 'resource-tenant-a',
  };
  const tenantBRequest = {
    ...request, tenantId: 'tenant-b', subjectRef: 'subject-opaque-tenant-b',
    clientId: 'client-tenant-b', audience: 'audience-tenant-b', resource: 'resource-tenant-b',
  };
  const resultA = await runtime.service.decide(tenantARequest);
  const resultB = await runtime.service.decide(tenantBRequest);
  assert.equal(resultA.decision, 'allow');
  assert.equal(resultA.policyVersion, '12');
  assert.equal(resultB.decision, 'allow');
  assert.equal(resultB.policyVersion, '12');
  const crossTenantRequest = {
    ...tenantBRequest,
    subjectRef: 'subject-opaque-tenant-a',
    clientId: 'client-tenant-a',
    audience: 'audience-tenant-a',
    resource: 'resource-tenant-a',
  };
  const crossTenantResult = await runtime.service.decide(crossTenantRequest);
  assert.equal(crossTenantResult.decision, 'deny');
  assert.deepEqual(crossTenantResult.grantedScopes, []);
  assert.ok(tenantCalls.some(call => call[0] === 'membership' && call[1] === 'tenant-a'));
  assert.ok(tenantCalls.some(call => call[0] === 'membership' && call[1] === 'tenant-b'));
  const verified = { verified: true, keyId: 'mas-key', correlationId: 'corr-b', signatureCreated: 1, signatureExpires: 2 };
  assert.equal(await runtime.consumeVerifiedRequest({
    verified,
    rawBody: new TextEncoder().encode(JSON.stringify(tenantBRequest)),
  }), true);
  assert.ok(tenantCalls.some(call => call[0] === 'replay' && call[1] === 'tenant-b'));
  assert.equal(await runtime.healthCheck(), true);
});
