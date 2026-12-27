import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthoritySubjectReferenceRegistry } from '../src/dii-state-authority-subject-reference-registry.mjs';

const tenantId = 'metadusk-first-party';
const personSubjectRef = 'dii_sub_' + 'a'.repeat(32);
const serviceSubjectRef = 'mdi_svc_' + 'b'.repeat(32);

function fixture(result = { status: 'active', tenantId, subjectRef: personSubjectRef,
  principalType: 'person', identityId: 'identity-subject-00000001' }) {
  const calls = [];
  const authority = {
    calls,
    async resolveDiiSubjectReference(input) { calls.push(input); return result; },
    async healthCheck() {
      return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } };
    },
  };
  return { authority, registry: new DiiStateAuthoritySubjectReferenceRegistry({ authority, tenantId }) };
}

test('resolves person subject references through the tenant-scoped State Authority', async () => {
  const { authority, registry } = fixture();
  const result = await registry.resolve({ subjectRef: personSubjectRef });
  assert.equal(result.status, 'active');
  assert.equal(result.identityId, 'identity-subject-00000001');
  assert.equal(result.subjectRef, personSubjectRef);
  assert.deepEqual(authority.calls, [{ tenantId, subjectRef: personSubjectRef }]);
});

test('resolves service subject references without storing service credentials', async () => {
  const { registry } = fixture({
    status: 'active', tenantId, subjectRef: serviceSubjectRef,
    principalType: 'service', serviceIdentityId: serviceSubjectRef,
    organisationId: 'mdi_org_' + 'c'.repeat(32),
  });
  const result = await registry.resolve({ subjectRef: serviceSubjectRef });
  assert.equal(result.status, 'active');
  assert.equal(result.serviceIdentityId, serviceSubjectRef);
  assert.equal('credential' in result, false);
  assert.equal('clientSecret' in result, false);
});

test('tenant mismatch and invalid references fail closed without authority lookup', async () => {
  const { authority, registry } = fixture();
  assert.deepEqual(await registry.resolve({ tenantId: 'other-tenant', subjectRef: personSubjectRef }),
    { status: 'not_found' });
  assert.deepEqual(await registry.resolve({ subjectRef: 'bad' }), { status: 'not_found' });
  assert.equal(authority.calls.length, 0);
});

test('invalid active authority results are rejected rather than trusted', async () => {
  const { registry } = fixture({
    status: 'active', tenantId: 'other-tenant', subjectRef: personSubjectRef,
    principalType: 'person', identityId: 'identity-subject-00000001',
  });
  await assert.rejects(() => registry.resolve({ subjectRef: personSubjectRef }), /scope is invalid/);
});

test('inactive references disclose no subject material and readiness requires durable tenant isolation', async () => {
  const { registry } = fixture({ status: 'disabled' });
  assert.deepEqual(await registry.resolve({ subjectRef: personSubjectRef }), { status: 'disabled' });
  assert.equal(await registry.healthCheck(), true);
});
