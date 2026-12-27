import test from 'node:test';
import assert from 'node:assert/strict';
import { runFirstPartyRegistrationConformance } from '../src/first-party-registration-conformance.mjs';

function fixture({ cleanup = true } = {}) {
  const records = new Map();
  let sequence = 0;
  let cleanupCalls = 0;
  const createRepository = async () => ({
    async registerOrRecover(input) {
      const key = [input.tenantId, input.clientId, input.registrationRequestRef].join('|');
      const fingerprint = JSON.stringify([input.principalType, input.identity]);
      const prior = records.get(key);
      if (prior) {
        if (prior.fingerprint !== fingerprint) {
          return {
            tenantId: input.tenantId, clientId: input.clientId,
            registrationRequestRef: input.registrationRequestRef, status: 'conflict',
          };
        }
        return {
          tenantId: input.tenantId, clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef, status: 'already_processed',
          principalRef: prior.principalRef, subjectRef: prior.subjectRef,
        };
      }
      const value = {
        fingerprint,
        principalRef: 'principal-' + (++sequence),
        subjectRef: 'subject-' + sequence,
      };
      records.set(key, value);
      return {
        tenantId: input.tenantId, clientId: input.clientId,
        registrationRequestRef: input.registrationRequestRef, status: 'created',
        principalRef: value.principalRef, subjectRef: value.subjectRef,
      };
    },
  });
  return {
    records,
    async createRepositoryForTest() { return createRepository(); },
    async cleanup({ namespace }) {
      cleanupCalls += 1;
      for (const [key] of records) if (key.includes(namespace)) records.delete(key);
      return cleanup;
    },
    async verifyNoCredentialMaterial({ namespace }) {
      return [...records.entries()]
        .filter(([key]) => key.includes(namespace))
        .every(([, value]) => !Object.keys(value).some(key =>
          /password|credential|verifier|authenticator|recovery|refresh|signing/i.test(key)));
    },
    get cleanupCalls() { return cleanupCalls; },
  };
}

test('first-party registration conformance records durable contract scenarios and cleans synthetic data', async () => {
  const f = fixture();
  const report = await runFirstPartyRegistrationConformance({
    createRepository: f.createRepositoryForTest,
    cleanup: f.cleanup,
    verifyCleanup: async () => f.records.size === 0,
    verifyNoCredentialMaterial: options => f.verifyNoCredentialMaterial(options),
  });
  assert.equal(report.passed, true, JSON.stringify(report));
  assert.equal(report.checks.length, 15);
  assert.equal(report.checks.every(check => check.passed), true);
  assert.equal(report.evidenceAuthenticated, false);
  assert.equal(report.productionQualified, false);
  assert.equal(f.cleanupCalls, 1);
  assert.equal(f.records.size, 0);
});

test('failed cleanup prevents a passing first-party registration report', async () => {
  const f = fixture({ cleanup: false });
  const report = await runFirstPartyRegistrationConformance({
    createRepository: f.createRepositoryForTest,
    cleanup: f.cleanup,
    verifyCleanup: async () => f.records.size === 0,
    verifyNoCredentialMaterial: options => f.verifyNoCredentialMaterial(options),
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.at(-1).id, 'first-party-registration-synthetic-cleanup');
  assert.equal(report.checks.at(-1).passed, false);
});

test('credential persistence read-back failure prevents a passing registration report', async () => {
  const f = fixture();
  const report = await runFirstPartyRegistrationConformance({
    createRepository: f.createRepositoryForTest,
    cleanup: f.cleanup,
    verifyCleanup: async () => f.records.size === 0,
    verifyNoCredentialMaterial: async () => false,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check =>
    check.id === 'first-party-registration-no-credential-persistence').passed, false);
});

test('unreserved namespaces fail closed without invoking repository creation', async () => {
  let created = false;
  const report = await runFirstPartyRegistrationConformance({
    namespace: 'production-customer',
    createRepository: async () => { created = true; return {}; },
    cleanup: async () => true,
    verifyCleanup: async () => true,
    verifyNoCredentialMaterial: async () => true,
  });
  assert.equal(report.passed, false);
  assert.equal(created, false);
});
