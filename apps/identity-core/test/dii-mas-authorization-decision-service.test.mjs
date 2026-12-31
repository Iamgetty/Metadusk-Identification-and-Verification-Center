import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasAuthorizationDecisionService } from '../src/dii-mas-authorization-decision-service.mjs';
import { validateDiiMasMessage } from '../src/dii-mas-contract.mjs';

const request = Object.freeze({
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  subjectRef: 'subject-opaque',
  clientId: 'client-a',
  audience: 'audience-a',
  resource: 'resource-a',
  requestedScopes: ['identity:read', 'sessions:read'],
});
const windowPolicy = ({ now }) => ({
  evaluatedAt: now.toISOString(),
  expiresAt: new Date(now.getTime() + 30_000).toISOString(),
});
const activeContext = {
  status: 'active',
  tenantId: 'tenant-a',
  subjectRef: 'subject-opaque',
  clientId: 'client-a',
  audience: 'audience-a',
  resource: 'resource-a',
  organisationId: 'org-a',
  identityId: 'identity-a',
  serviceIdentityId: null,
};
function makeService({ context = activeContext, allowed = true } = {}) {
  const calls = [];
  const service = createDiiMasAuthorizationDecisionService({
    resolveAuthorizationContext: async (input) => {
      calls.push(['resolve', input]);
      return context;
    },
    authorizationService: {
      catalogue: () => ({ policyVersion: 'policy-7' }),
      decide: async (input) => {
        calls.push(['decide', input]);
        return { allowed, policyVersion: 'policy-7' };
      },
    },
    createDecisionWindow: windowPolicy,
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  return { service, calls };
}

test('maps a tenant-bound active subject to the DII policy and returns a contract-valid allow', async () => {
  const { service, calls } = makeService();
  const result = await service.decide(request);
  assert.equal(result.decision, 'allow');
  assert.deepEqual(result.grantedScopes, request.requestedScopes);
  assert.equal(result.policyVersion, 'policy-7');
  assert.equal(validateDiiMasMessage(result).valid, true);
  assert.equal(calls.filter(([kind]) => kind === 'decide').length, 2);
  assert.deepEqual(calls.filter(([kind]) => kind === 'decide').map(([, input]) => input.tenantId), ['tenant-a', 'tenant-a']);
});

test('denies without granting scopes when one requested permission is denied', async () => {
  const { service } = makeService({ allowed: false });
  const result = await service.decide(request);
  assert.equal(result.decision, 'deny');
  assert.deepEqual(result.grantedScopes, []);
  assert.equal(validateDiiMasMessage(result).valid, true);
});

test('fails closed for missing, inactive, or cross-tenant subject context', async () => {
  for (const context of [null, { ...activeContext, status: 'inactive' }, { ...activeContext, tenantId: 'tenant-b' }, { ...activeContext, subjectRef: 'subject-other' }]) {
    const { service, calls } = makeService({ context });
    const result = await service.decide(request);
    assert.equal(result.decision, 'deny');
    assert.deepEqual(result.grantedScopes, []);
    assert.equal(calls.filter(([kind]) => kind === 'decide').length, 0);
  }
});

test('rejects malformed requests before resolving identity context', async () => {
  const { service, calls } = makeService();
  await assert.rejects(() => service.decide({ ...request, unexpected: true }), { code: 'DII_MAS_CONTRACT_INVALID' });
  assert.equal(calls.length, 0);
});

test('requires an explicit validity policy and rejects invalid decision windows', async () => {
  assert.throws(() => createDiiMasAuthorizationDecisionService({
    resolveAuthorizationContext: async () => activeContext,
    authorizationService: { catalogue: () => ({ policyVersion: '1' }), decide: async () => ({ allowed: true, policyVersion: '1' }) },
  }), /validity policy/);
  const { service } = makeService();
  const invalid = createDiiMasAuthorizationDecisionService({
    resolveAuthorizationContext: async () => activeContext,
    authorizationService: { catalogue: () => ({ policyVersion: '1' }), decide: async () => ({ allowed: true }) },
    createDecisionWindow: () => ({ evaluatedAt: '2026-12-20T12:00:00.000Z', expiresAt: '2026-12-20T12:00:00.000Z' }),
    now: () => new Date('2026-12-20T12:00:00.000Z'),
  });
  await assert.rejects(() => invalid.decide(request), /validity policy/);
  assert.ok(service);
});
