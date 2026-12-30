import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createDiiFirstPartyStandaloneRuntime } from '../src/dii-first-party-standalone-runtime.mjs';

function dependencies() {
  const identity = { id: 'mdi_identity_1234567890', status: 'active', displayName: 'Owner', email: null };
  const identityRepository = {
    async create() { throw Object.assign(new Error('MAS registration required'), { code: 'DII_MAS_REGISTRATION_REQUIRED' }); },
    async findByEmail() { throw Object.assign(new Error('MAS subject lookup required'), { code: 'DII_IDENTITY_EMAIL_LOOKUP_UNSUPPORTED' }); },
    async findById(id) { return id === identity.id ? identity : null; },
    async updateProfile() { return identity; },
    async setStatus() { return identity; },
  };
  const organisationRegistry = {
    async create() {}, async listForIdentity() { return []; }, async find() { return { status: 'active' }; },
    async membership() { return { status: 'active', role: 'owner' }; }, async members() { return []; },
    async addMember() {}, async updateRole() {}, async removeMember() {},
  };
  const stateAuthorityRuntime = {
    identityRepository, organisationRegistry,
    applicationRegistry: { async createMetadata() {}, async listForOrganisation() {}, async find() {}, async update() {}, async revoke() {} },
    serviceIdentityRegistry: { async create() {}, async listForOrganisation() {}, async find() {}, async update() {}, async revoke() {} },
    authorizationPolicyRegistry: { async find() { return { status: 'found', policy: { version: 1, rules: [] } }; }, async replace() {} },
    async healthCheck() { return true; },
  };
  const listener = () => ({ server: createServer(), host: '127.0.0.1', port: 8790, async healthCheck() { return true; }, async close() {} });
  return {
    stateAuthorityRuntime,
    masAuthenticationService: { async authenticate() { return null; }, async healthCheck() { return true; } },
    registrationRuntime: listener(),
    authorizationRuntime: listener(),
  };
}

test('first-party standalone runtime is State Authority-backed and requires both MAS listeners', async () => {
  const runtime = createDiiFirstPartyStandaloneRuntime({
    env: {
      NODE_ENV: 'production',
      IDENTITY_RUNTIME_PROFILE: 'first-party-standalone',
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_PERSISTENCE: 'state-authority',
      HOST: '127.0.0.1',
      PORT: '8788',
    },
    ...dependencies(),
  });
  assert.equal(await runtime.readinessCheck(), true);
  assert.equal(runtime.capabilityDocument.storage.stateCustody, 'dii-state-authority');
  assert.equal(runtime.capabilityDocument.storage.diiOwnsDatabase, false);
  assert.equal(runtime.capabilityDocument.runtimeProfile, 'first-party-standalone');
  assert.equal(runtime.capabilityDocument.capabilities['oauth.oidc'].availability, 'not-configured');
  assert.equal(typeof runtime.shutdown, 'function');
  assert.equal(runtime.server.listening, false);
});

test('first-party standalone runtime defaults to a container-reachable listener', () => {
  const runtime = createDiiFirstPartyStandaloneRuntime({
    env: {
      NODE_ENV: 'production',
      IDENTITY_RUNTIME_PROFILE: 'first-party-standalone',
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_PERSISTENCE: 'state-authority',
    },
    ...dependencies(),
  });
  assert.equal(runtime.host, '0.0.0.0');
  assert.equal(runtime.port, 8788);
  assert.equal(runtime.server.listening, false);
});

test('first-party standalone runtime rejects database ownership and missing MAS listeners', () => {
  const deps = dependencies();
  assert.throws(() => createDiiFirstPartyStandaloneRuntime({
    env: {
      NODE_ENV: 'production', IDENTITY_RUNTIME_PROFILE: 'first-party-standalone',
      IDENTITY_AUTHORITY: 'metadusk', IDENTITY_PERSISTENCE: 'state-authority',
      IDENTITY_DATABASE_OWNER: 'metadusk',
    },
    ...deps,
  }), { code: 'DII_STATE_AUTHORITY_REQUIRED' });
  assert.throws(() => createDiiFirstPartyStandaloneRuntime({
    env: {
      NODE_ENV: 'production', IDENTITY_RUNTIME_PROFILE: 'first-party-standalone',
      IDENTITY_AUTHORITY: 'metadusk', IDENTITY_PERSISTENCE: 'state-authority',
    },
    ...deps, registrationRuntime: null,
  }), /qualified MAS registration listener is required/);
});

test('partial first-party startup closes every acquired dependency even when one close fails', async () => {
  const { closeDiiFirstPartyStartupDependencies } = await import('../src/dii-first-party-standalone-runtime.mjs');
  const closed = [];
  const results = await closeDiiFirstPartyStartupDependencies({
    registrationRuntime: { async close() { closed.push('registration'); throw new Error('close failed'); } },
    authorizationRuntime: { async close() { closed.push('authorization'); } },
    masAuthenticationService: { async close() { closed.push('mas-authentication'); } },
  });
  assert.deepEqual(closed.sort(), ['authorization', 'mas-authentication', 'registration']);
  assert.equal(results.filter(result => result.status === 'rejected').length, 1);
});

test('first-party startup uses aggregate graceful shutdown after runtime composition succeeds', async () => {
  const { closeDiiFirstPartyStartupDependencies } = await import('../src/dii-first-party-standalone-runtime.mjs');
  let shutdowns = 0;
  const closed = [];
  await closeDiiFirstPartyStartupDependencies({
    runtime: { async shutdown() { shutdowns += 1; } },
    registrationRuntime: { async close() { closed.push('registration'); } },
    authorizationRuntime: { async close() { closed.push('authorization'); } },
  });
  assert.equal(shutdowns, 1);
  assert.deepEqual(closed, []);
});
