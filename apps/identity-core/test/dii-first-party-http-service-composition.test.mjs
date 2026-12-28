import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiFirstPartyHttpServiceComposition } from '../src/dii-first-party-http-service-composition.mjs';

function runtime() {
  const identity = { id: 'mdi_identity_1234567890', status: 'active', email: null, displayName: 'Owner' };
  const identityRepository = {
    async create() { throw Object.assign(new Error('MAS registration required'), { code: 'DII_MAS_REGISTRATION_REQUIRED' }); },
    async findByEmail() { throw Object.assign(new Error('email lookup unavailable'), { code: 'DII_IDENTITY_EMAIL_LOOKUP_UNSUPPORTED' }); },
    async findById(id) { return id === identity.id ? identity : null; },
    async updateProfile(id, patch) { return id === identity.id ? { ...identity, ...patch } : null; },
    async setStatus(id, status) { return id === identity.id ? { ...identity, status } : null; },
  };
  const organisationRegistry = {
    async create(value) { return value; },
    async listForIdentity() { return []; },
    async find() { return { status: 'active' }; },
    async membership() { return { status: 'active', role: 'owner' }; },
    async members() { return []; },
    async addMember() { return null; },
    async updateRole() { return null; },
    async removeMember() { return false; },
  };
  const applicationRegistry = { async createMetadata() {}, async listForOrganisation() {}, async find() {}, async update() {}, async revoke() {} };
  const serviceIdentityRegistry = { async create() {}, async listForOrganisation() {}, async find() {}, async update() {}, async revoke() {} };
  const authorizationPolicyRegistry = { async find() { return { status: 'found', policy: { version: 1, rules: [] } }; }, async replace() {} };
  return {
    identity,
    stateAuthorityRuntime: {
      identityRepository, organisationRegistry, applicationRegistry,
      serviceIdentityRegistry, authorizationPolicyRegistry,
      async healthCheck() { return true; },
    },
  };
}

test('first-party HTTP composition requires a health-checked MAS session verifier', () => {
  const { stateAuthorityRuntime } = runtime();
  assert.throws(
    () => createDiiFirstPartyHttpServiceComposition({ stateAuthorityRuntime }),
    { code: 'DII_MAS_SESSION_VALIDATION_REQUIRED' },
  );
});

test('first-party HTTP composition wires durable DII providers and MAS authentication only', async () => {
  const { identity, stateAuthorityRuntime } = runtime();
  let authenticated = 0;
  const masAuthenticationService = {
    async authenticate() { authenticated++; return { identity, authTime: new Date().toISOString() }; },
    async healthCheck() { return true; },
  };
  const composition = createDiiFirstPartyHttpServiceComposition({
    stateAuthorityRuntime, masAuthenticationService,
  });
  assert.equal(composition.authenticationService, masAuthenticationService);
  assert.equal(composition.applicationRegistry, stateAuthorityRuntime.applicationRegistry);
  assert.equal(composition.organisationRegistry, stateAuthorityRuntime.organisationRegistry);
  assert.equal(composition.serviceIdentityRegistry, stateAuthorityRuntime.serviceIdentityRegistry);
  assert.equal(composition.authorizationPolicyRegistry, stateAuthorityRuntime.authorizationPolicyRegistry);
  assert.equal(composition.disableLegacyPasswordFlows, true);
  assert.equal(composition.disableLegacyTokenFlows, true);
  assert.equal(composition.diiFirstPartyMetadataOnly, true);
  assert.equal('sessions' in composition, false);
  assert.equal('register' in composition.identityService, false);
  assert.equal('login' in composition.authenticationService, false);
  assert.equal('oauthServer' in composition, false);
  assert.equal(await composition.healthCheck(), true);
  assert.equal((await composition.identityService.getById(identity.id)).id, identity.id);
  assert.equal((await composition.organisationService.list(identity.id)).length, 0);
  assert.equal(await composition.authorizationService.decide({
    identityId: identity.id, organisationId: 'mdi_org_1234567890', permission: 'identity:read',
  }).then(result => result.allowed), false);
  assert.equal(authenticated, 0, 'the composition must not mint or locally validate a session');
});

test('first-party HTTP composition fails readiness when either authority is unhealthy', async () => {
  const { stateAuthorityRuntime } = runtime();
  const composition = createDiiFirstPartyHttpServiceComposition({
    stateAuthorityRuntime,
    masAuthenticationService: { async authenticate() { return null; }, async healthCheck() { return false; } },
  });
  assert.equal(await composition.healthCheck(), false);
});
