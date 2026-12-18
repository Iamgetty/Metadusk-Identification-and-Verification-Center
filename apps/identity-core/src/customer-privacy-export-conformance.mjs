import { randomUUID } from 'node:crypto';

const TENANT = /^mdi-conformance-[A-Za-z0-9._:-]{1,100}$/;
const SUBJECT = /^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/;
const FORBIDDEN = /password|passphrase|verifier|credential|session.?token|refresh.?token|access.?token|secret|mfa.?seed|recovery.?code|private.?key|identity.?document|biometric|national.?identifier|raw.?evidence|webauthn.?response/i;
const ALLOWED_SECTIONS = new Set(['identity','consents','auditEvents','linkedResources']);

function inspectExport(value, depth = 0) {
  if (depth > 12) return false;
  if (Array.isArray(value)) return value.length <= 10000 && value.every(item => inspectExport(item, depth + 1));
  if (!value || typeof value !== 'object') return value === null ||
    typeof value === 'string' && value.length <= 4096 ||
    typeof value === 'number' && Number.isFinite(value) ||
    typeof value === 'boolean';
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN.test(key) || !inspectExport(child, depth + 1)) return false;
  }
  return true;
}

function validExport(value, subject) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !['schemaVersion','subject','sections'].includes(key)) ||
      Object.keys(value).length !== 3 || value.subject !== subject || value.schemaVersion !== '1.0' ||
      !value.sections || typeof value.sections !== 'object' || Array.isArray(value.sections)) return false;
  const keys = Object.keys(value.sections);
  return keys.length > 0 && keys.every(key => ALLOWED_SECTIONS.has(key)) && inspectExport(value.sections);
}

/**
 * Provider-neutral, test-only privacy export conformance.
 * The customer authority owns export authorization, source data and retention.
 * Fixtures are synthetic and created/deleted by the provider in its own test tenant.
 */
export async function runCustomerPrivacyExportConformance({
  provider, tenantId, expectedSubject, allowTestWrites = false,
}) {
  const checks = [];
  let fixture;
  let cleanupSucceeded = false;
  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));
  const report = () => Object.freeze({
    runId: randomUUID(), contractVersion: '1.0.0',
    passed: checks.length > 0 && checks.every(check => check.passed),
    checks: Object.freeze([...checks]),
  });

  if (allowTestWrites !== true || typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
      typeof expectedSubject !== 'string' || !SUBJECT.test(expectedSubject)) {
    record('isolated-test-write-authorization', false);
    return report();
  }
  record('isolated-test-write-authorization', true);

  const required = ['createPrivacyExportFixture','exportIdentityData','cleanupPrivacyExportFixture'];
  if (!provider || typeof provider !== 'object' || required.some(name => typeof provider[name] !== 'function')) {
    for (const id of ['privacy-export-fixture-created','privacy-export-subject-binding',
      'privacy-export-tenant-isolation','privacy-export-completeness','privacy-export-data-minimization',
      'privacy-export-no-credential-material','privacy-export-cleanup']) record(id, false);
    return report();
  }
  const context = Object.freeze({ tenantId });
  try {
    fixture = await provider.createPrivacyExportFixture({ subject: expectedSubject, context });
    const fixtureId = fixture?.fixtureId;
    const expectedSections = fixture?.expectedSections;
    const fixtureCreated = typeof fixtureId === 'string' && fixtureId.length > 0 &&
      fixtureId.length <= 128 && Array.isArray(expectedSections) && expectedSections.length > 0 &&
      expectedSections.every(section => ALLOWED_SECTIONS.has(section)) &&
      new Set(expectedSections).size === expectedSections.length;
    record('privacy-export-fixture-created', fixtureCreated);
    if (fixtureCreated) {
      const exported = await provider.exportIdentityData({ subject: expectedSubject, context });
      const valid = validExport(exported, expectedSubject);
      record('privacy-export-subject-binding', valid);
      record('privacy-export-completeness', valid &&
        expectedSections.every(section => Object.hasOwn(exported.sections, section)));

      const foreignTenant = 'mdi-conformance-export-isolation-' + randomUUID();
      const foreign = await provider.exportIdentityData({
        subject: expectedSubject, context: Object.freeze({ tenantId: foreignTenant }),
      });
      record('privacy-export-tenant-isolation',
        foreign === null || foreign?.status === 'not-found' || foreign?.status === 'denied');

      record('privacy-export-data-minimization', valid &&
        Object.keys(exported.sections).every(section => ALLOWED_SECTIONS.has(section)));
      record('privacy-export-no-credential-material', valid && inspectExport(exported.sections));
    }
  } catch {
    for (const id of ['privacy-export-fixture-created','privacy-export-subject-binding',
      'privacy-export-tenant-isolation','privacy-export-completeness','privacy-export-data-minimization',
      'privacy-export-no-credential-material']) {
      if (!checks.some(check => check.id === id)) record(id, false);
    }
  } finally {
    if (fixture && typeof fixture.fixtureId === 'string') {
      try {
        cleanupSucceeded = await provider.cleanupPrivacyExportFixture({ fixtureId: fixture.fixtureId, context }) === true;
      } catch {}
    }
    record('privacy-export-cleanup', cleanupSucceeded);
  }
  return report();
}
