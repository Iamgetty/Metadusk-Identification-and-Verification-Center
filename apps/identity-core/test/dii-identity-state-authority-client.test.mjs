import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DII_IDENTITY_STATE_AUTHORITY_GUARANTEES,
  assertDiiIdentityStateAuthority,
} from '../src/dii-identity-state-authority-contract.mjs';
import { createDiiIdentityStateAuthorityClient } from '../src/dii-identity-state-authority-client.mjs';

const token = 'test-dii-state-authority-token-' + 'x'.repeat(32);
const tenantId = 'tenant-client-contract';

function response(result, status = 200) {
  return Response.json({ ok: true, result }, { status });
}

test('client exposes the exact versioned contract but makes no unqualified production guarantee claims', () => {
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example',
    serviceToken: token,
    fetchImpl: async () => response({
      status: 'degraded', contractVersion: '0.3.0',
      guarantees: {}, blockers: ['dii-identity-state-runtime-conformance-pending'],
    }),
  });
  assert.equal(client.contractVersion, '0.3.0');
  assert.equal(assertDiiIdentityStateAuthority(client), client);
  assert.throws(
    () => assertDiiIdentityStateAuthority(client, { requireProductionGuarantees: true }),
    { code: 'DII_IDENTITY_STATE_AUTHORITY_GUARANTEES_MISSING' },
  );
  assert.ok(DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.every(key => client.guarantees[key] === false));
});

test('health check uses the dedicated DII identity-state route and returns degraded readiness without upgrading it', async () => {
  let captured;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example',
    serviceToken: token,
    fetchImpl: async (url, init) => {
      captured = { url: String(url), init };
      return response({
        status: 'degraded', contractVersion: '0.3.0',
        guarantees: { signerRuntime: true, independentWitness: true },
        blockers: ['backup-and-restore-not-qualified'],
      });
    },
  });
  const result = await client.healthCheck(tenantId);
  assert.equal(result.status, 'degraded');
  assert.match(captured.url, /\/v1\/dii\/identity-state\/healthCheckDiiIdentityState$/);
  assert.equal(captured.init.method, 'POST');
  assert.equal(captured.init.redirect, 'error');
  assert.equal(captured.init.headers.authorization, 'Bearer ' + token);
});

test('rejects malformed origins, credentials and tenant context before network access', () => {
  assert.throws(() => createDiiIdentityStateAuthorityClient({
    endpoint: 'http://state-authority.example', serviceToken: token,
  }), /HTTPS origin/);
  assert.throws(() => createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example/private', serviceToken: token,
  }), /HTTPS origin/);
  assert.throws(() => createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: 'short',
  }), /configuration is invalid/);
  let called = false;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => { called = true; return response({}); },
  });
  return assert.rejects(() => client.getIdentity({ tenantId: '../other', identityId: 'identity-0000000001' }),
    /tenant context is invalid/).then(() => assert.equal(called, false));
});

test('identity mutations reject MAS credentials before sending any request', async () => {
  let called = false;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => { called = true; return response({}); },
  });
  await assert.rejects(() => client.createOrRecoverIdentity({
    tenantId, identityId: 'identity-client-00000001',
    idempotencyKey: 'idempotency-client-000001',
    profile: { displayName: 'Example', password_hash: 'forbidden' },
  }), { code: 'DII_MAS_AUTHENTICATION_MATERIAL_FORBIDDEN' });
  await assert.rejects(() => client.bindProofingDecision({
    tenantId, identityId: 'identity-client-00000001',
    passwordVerifier: 'forbidden',
  }), { code: 'DII_MAS_AUTHENTICATION_MATERIAL_FORBIDDEN' });
  assert.equal(called, false);
});

test('bounds outbound request bodies before network access', async () => {
  let called = false;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => { called = true; return response({}); },
  });
  await assert.rejects(() => client.createOrRecoverIdentity({
    tenantId, identityId: 'identity-client-00000001',
    idempotencyKey: 'idempotency-client-000002',
    profile: { displayName: 'x'.repeat(33000) },
  }), /request exceeded its size limit/);
  assert.equal(called, false);
});

test('rejects unserializable and non-string request payloads before network access', async () => {
  let called = false;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => { called = true; return response({}); },
  });
  const circular = { tenantId, identityId: 'identity-client-00000001' };
  circular.self = circular;
  await assert.rejects(() => client.getIdentity(circular), /request is not serializable/);
  await assert.rejects(() => client.getIdentity({
    tenantId, identityId: 'identity-client-00000001',
    toJSON() { return undefined; },
  }), /request is not serializable/);
  assert.equal(called, false);
});

test('validates response envelopes and rejects non-success HTTP responses', async () => {
  const invalid = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => Response.json({ ok: false, error: 'unavailable' }, { status: 503 }),
  });
  await assert.rejects(() => invalid.getIdentity({ tenantId, identityId: 'identity-client-00000001' }),
    /request failed/);
  const malformed = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => Response.json({ result: {} }),
  });
  await assert.rejects(() => malformed.getIdentity({ tenantId, identityId: 'identity-client-00000001' }),
    /envelope is invalid/);
});

test('does not accept undeclared operation names', async () => {
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => response({}),
  });
  assert.equal(typeof client.createOrRecoverIdentity, 'function');
  assert.equal(typeof client.claimLifecycleOutbox, 'function');
  assert.equal(client.deleteMasIdentity, undefined);
});

test('DII-only lifecycle transitions accept a null MAS outbox event id', async () => {
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example',
    serviceToken: token,
    fetchImpl: async () => response({
      status: 'suspended', statusVersion: 2, lifecycleEventId: null,
    }),
  });
  const result = await client.transitionIdentityStatus({
    tenantId, identityId: 'identity-client-00000001',
    expectedStatusVersion: 1, status: 'suspended', reasonCode: 'risk.review',
  });
  assert.deepEqual(result, {
    status: 'suspended', statusVersion: 2, lifecycleEventId: null,
  });
});

test('MAS-registered lifecycle transitions preserve their outbox event id', async () => {
  const eventId = 'dii_evt_0123456789abcdefghijklmnopqrstuv';
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example',
    serviceToken: token,
    fetchImpl: async () => response({
      status: 'suspended', statusVersion: 2, lifecycleEventId: eventId,
    }),
  });
  const result = await client.transitionIdentityStatus({
    tenantId, identityId: 'identity-client-00000001',
    expectedStatusVersion: 1, status: 'suspended', reasonCode: 'risk.review',
  });
  assert.equal(result.lifecycleEventId, eventId);
});


test('audit verification rejects malformed, mismatched and incomplete proof responses', async () => {
  const receiptId = 'receipt-client-000000000001';
  const digest = 'a'.repeat(64);
  const signature = 'A'.repeat(86);
  const checkpoint = {
    version: 1, tenantId, treeSize: 1, rootHash: digest, issuedAt: 1700000000,
    keyId: 'dii-audit-key-1', signature,
  };
  const valid = {
    proof: {
      version: 1, keyId: 'dii-audit-key-1', tenantId, receiptId,
      digest, issuedAt: 1700000000, signature,
    },
    inclusionProof: {
      checkpoint,
      leaf: { version: 1, tenantId, receiptId, sequence: 1, digest, createdAt: 1700000000 },
      leafIndex: 0, inclusionPath: [],
    },
    checkpoint, consistencyPath: [],
  };
  const clientFor = result => createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example',
    serviceToken: token,
    fetchImpl: async () => response(result),
  });
  assert.deepEqual(await clientFor(valid).verifyAuditHistory({ tenantId, receiptId }), valid);

  const mismatchedTenant = structuredClone(valid);
  mismatchedTenant.proof.tenantId = 'tenant-other';
  await assert.rejects(
    () => clientFor(mismatchedTenant).verifyAuditHistory({ tenantId, receiptId }),
    /audit verification response is invalid/,
  );
  const mismatchedReceipt = structuredClone(valid);
  mismatchedReceipt.inclusionProof.leaf.receiptId = 'receipt-other-000000000001';
  await assert.rejects(
    () => clientFor(mismatchedReceipt).verifyAuditHistory({ tenantId, receiptId }),
    /audit verification response is invalid/,
  );
  const malformedPath = structuredClone(valid);
  malformedPath.inclusionProof.inclusionPath = ['not-a-sha256-digest'];
  await assert.rejects(
    () => clientFor(malformedPath).verifyAuditHistory({ tenantId, receiptId }),
    /audit verification response is invalid/,
  );

  const mismatchedProofTime = structuredClone(valid);
  mismatchedProofTime.proof.issuedAt += 1;
  await assert.rejects(
    () => clientFor(mismatchedProofTime).verifyAuditHistory({ tenantId, receiptId }),
    /audit verification response is invalid/,
  );
  const checkpointPredatesReceipt = structuredClone(valid);
  checkpointPredatesReceipt.checkpoint.issuedAt -= 1;
  checkpointPredatesReceipt.inclusionProof.checkpoint.issuedAt -= 1;
  await assert.rejects(
    () => clientFor(checkpointPredatesReceipt).verifyAuditHistory({ tenantId, receiptId }),
    /audit verification response is invalid/,
  );
  await assert.rejects(
    () => clientFor(valid).verifyAuditHistory({ tenantId, receiptId: '' }),
    /audit receipt reference is invalid/,
  );
});

test('profile updates use the dedicated DII State Authority operation and enforce versioned responses', async () => {
  let captured;
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async (url, init) => {
      captured = { url: String(url), body: JSON.parse(init.body) };
      return response({
        updated: true, identityId: 'identity-client-00000001',
        profile: { displayName: 'Updated Name' }, profileVersion: 2, updatedAt: 1700000000,
      });
    },
  });
  const result = await client.updateProfile({
    tenantId, identityId: 'identity-client-00000001',
    expectedProfileVersion: 1, profile: { displayName: 'Updated Name' },
    idempotencyKey: 'profile-update-idempotency-0001',
  });
  assert.equal(result.profileVersion, 2);
  assert.match(captured.url, /updateDiiIdentityProfile$/);
  assert.equal(captured.body.expectedProfileVersion, 1);
  assert.deepEqual(captured.body.profile, { displayName: 'Updated Name' });
});

test('profile update response rejects malformed profile data', async () => {
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => response({
      updated: true, identityId: 'identity-client-00000001',
      profile: { displayName: 'bad\nname' }, profileVersion: 2,
    }),
  });
  await assert.rejects(() => client.updateProfile({
    tenantId, identityId: 'identity-client-00000001',
    expectedProfileVersion: 1, profile: { displayName: 'Updated Name' },
    idempotencyKey: 'profile-update-idempotency-0002',
  }), /profile update response is invalid/);
});


test('client exposes tenant-scoped organisation and membership operations with response validation', async () => {
  const seen = [];
  const organisation = { organisationId:'mdi_org_0123456789abcdef0123456789abcdef',
    name:'Example Org',status:'active',createdAt:1798400000,updatedAt:1798400000,version:2 };
  const member = {identityId:'identity-member-00000001',role:'member',status:'active',joinedAt:1798400000};
  const results = {
    createDiiOrganisation:{created:true,organisation,auditReceipt:{receiptId:'receipt-1'}},
    getDiiOrganisation:{status:'found',organisation},
    listDiiOrganisationsForIdentity:{organisations:[organisation]},
    getDiiOrganisationMembers:{members:[member]},
    addDiiOrganisationMember:{added:true,member},
    updateDiiOrganisationMemberRole:{updated:true,member:{...member,role:'developer'},version:3},
    removeDiiOrganisationMember:{removed:true,version:4},
  };
  const client = createDiiIdentityStateAuthorityClient({
    endpoint:'https://state-authority.example',serviceToken:token,
    fetchImpl:async (url,init) => {
      const operation=String(url).split('/').at(-1);
      const body=JSON.parse(init.body);
      seen.push({operation,body});
      return response(results[operation]);
    },
  });
  const base={tenantId,organisationId:organisation.organisationId};
  assert.equal((await client.createOrganisation({...base,ownerIdentityId:'identity-owner-00000001',
    name:'Example Org',idempotencyKey:'organisation-create-key-0001'})).created,true);
  assert.equal((await client.getOrganisation(base)).status,'found');
  assert.equal((await client.listOrganisationsForIdentity({tenantId,identityId:'identity-owner-00000001'})).organisations.length,1);
  assert.equal((await client.getOrganisationMembers(base)).members.length,1);
  assert.equal((await client.addOrganisationMember({...base,identityId:member.identityId,role:'member',
    idempotencyKey:'organisation-member-key-0001'})).added,true);
  assert.equal((await client.updateOrganisationMemberRole({...base,identityId:member.identityId,role:'developer',
    expectedVersion:2,idempotencyKey:'organisation-role-key-0001'})).version,3);
  assert.equal((await client.removeOrganisationMember({...base,identityId:member.identityId,
    expectedVersion:3,idempotencyKey:'org-remove-0001'})).removed,true);
  assert.equal(seen.length,7);
  assert.ok(seen.every(({body})=>body.tenantId===tenantId));
  assert.ok(seen.every(({operation})=>[
    'createDiiOrganisation','getDiiOrganisation','listDiiOrganisationsForIdentity',
    'getDiiOrganisationMembers','addDiiOrganisationMember',
    'updateDiiOrganisationMemberRole','removeDiiOrganisationMember',
  ].includes(operation)));
});


test('client resolves person and service subject references with strict response scope validation', async () => {
  const seen = [];
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async (url, init) => {
      const body = JSON.parse(init.body);
      seen.push({ operation: String(url).split('/').at(-1), body });
      return response({
        status: 'active', tenantId, subjectRef: body.subjectRef,
        principalType: body.subjectRef.startsWith('mdi_svc_') ? 'service' : 'person',
        ...(body.subjectRef.startsWith('mdi_svc_')
          ? { serviceIdentityId: body.subjectRef }
          : { identityId: 'identity-client-00000001' }),
      });
    },
  });
  const serviceRef = 'mdi_svc_' + 'a'.repeat(32);
  const personRef = 'dii_sub_' + 'b'.repeat(32);
  const service = await client.resolveDiiSubjectReference({ tenantId, subjectRef: serviceRef });
  const person = await client.resolveDiiSubjectReference({ tenantId, subjectRef: personRef });
  assert.equal(service.serviceIdentityId, serviceRef);
  assert.equal(person.identityId, 'identity-client-00000001');
  assert.deepEqual(seen.map(x => x.operation), ['resolveDiiSubjectReference','resolveDiiSubjectReference']);
  assert.ok(seen.every(x => x.body.tenantId === tenantId));
});

test('client rejects subject-reference responses that cross tenant or expose inactive references', async () => {
  const crossTenant = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => response({
      status: 'active', tenantId: 'other-tenant', subjectRef: 'dii_sub_' + 'b'.repeat(32),
      principalType: 'person', identityId: 'identity-client-00000001',
    }),
  });
  await assert.rejects(() => crossTenant.resolveDiiSubjectReference({
    tenantId, subjectRef: 'dii_sub_' + 'b'.repeat(32),
  }), /scope is invalid/);
  const inactive = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://state-authority.example', serviceToken: token,
    fetchImpl: async () => response({ status: 'disabled', subjectRef: 'dii_sub_' + 'b'.repeat(32) }),
  });
  await assert.rejects(() => inactive.resolveDiiSubjectReference({
    tenantId, subjectRef: 'dii_sub_' + 'b'.repeat(32),
  }), /disclosed a subject reference/);
});
