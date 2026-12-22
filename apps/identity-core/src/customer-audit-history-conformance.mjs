import { randomUUID } from 'node:crypto';

const TENANT = /^mdi-conformance-[A-Za-z0-9._:-]{1,100}$/;
const SUBJECT = /^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/;
const SENSITIVE_KEY = /password|passphrase|token|secret|credential|raw.?evidence|identity.?document|assertion|private.?key/i;

function safeEvent(event, subject) {
  if (!event || typeof event !== 'object' || Array.isArray(event) ||
      typeof event.eventId !== 'string' || event.eventId.length < 1 || event.eventId.length > 128 ||
      event.actorSubject !== subject || event.subject !== subject ||
      typeof event.eventType !== 'string' || event.eventType.length < 1 || event.eventType.length > 128 ||
      typeof event.occurredAt !== 'string' || !Number.isFinite(Date.parse(event.occurredAt)) ||
      !event.metadata || typeof event.metadata !== 'object' || Array.isArray(event.metadata)) return false;
  const inspect = value => {
    if (!value || typeof value !== 'object') return true;
    for (const [key, child] of Object.entries(value)) {
      if (SENSITIVE_KEY.test(key) || (typeof child === 'string' && child.length > 4096) || !inspect(child)) return false;
    }
    return true;
  };
  return inspect(event.metadata);
}

/**
 * Provider-neutral, test-only audit-history conformance.
 * All fixture creation, reads, mutation probes and cleanup occur in the
 * provider's own isolated synthetic tenant. No runtime provider API is added.
 */
export async function runCustomerAuditHistoryConformance({
  provider, tenantId, expectedSubject, allowTestWrites = false,
}) {
  const runId = randomUUID();
  const checks = [];
  let fixture;
  let cleanupSucceeded = false;
  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));
  const report = () => Object.freeze({
    runId, contractVersion: '1.0.0',
    passed: checks.length > 0 && checks.every(check => check.passed),
    checks: Object.freeze([...checks]),
  });

  if (allowTestWrites !== true || typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
      typeof expectedSubject !== 'string' || !SUBJECT.test(expectedSubject)) {
    record('isolated-test-write-authorization', false);
    return report();
  }
  record('isolated-test-write-authorization', true);

  const required = ['createAuditHistoryFixture','readAuditHistory','attemptAuditHistoryMutation',
    'verifyAuditHistoryIntegrity','tamperAuditHistoryFixture','cleanupAuditHistoryFixture'];
  if (!provider || typeof provider !== 'object' || required.some(name => typeof provider[name] !== 'function')) {
    for (const id of ['audit-fixture-created','audit-actor-subject-linkage','audit-tenant-isolation',
      'audit-append-only','audit-tamper-detection','audit-sensitive-data-redaction','audit-fixture-cleanup']) record(id, false);
    return report();
  }

  const context = Object.freeze({ tenantId });
  try {
    fixture = await provider.createAuditHistoryFixture({ subject: expectedSubject, context });
    const ids = fixture?.eventIds;
    record('audit-fixture-created', Array.isArray(ids) && ids.length >= 2 && ids.length <= 20 &&
      ids.every(id => typeof id === 'string' && id.length > 0 && id.length <= 128) &&
      new Set(ids).size === ids.length);
    if (!Array.isArray(ids) || ids.length < 2 || ids.length > 20 || ids.some(id => typeof id !== 'string' || !id) ||
        new Set(ids).size !== ids.length) return report();

    const events = await provider.readAuditHistory({ subject: expectedSubject, context });
    const byId = new Map(Array.isArray(events) ? events.map(event => [event?.eventId, event]) : []);
    const selected = ids.map(id => byId.get(id));
    record('audit-actor-subject-linkage', selected.every(event => safeEvent(event, expectedSubject)));

    const foreignTenant = 'mdi-conformance-audit-isolation-' + randomUUID();
    const foreign = await provider.readAuditHistory({
      subject: expectedSubject, context: Object.freeze({ tenantId: foreignTenant }),
    });
    record('audit-tenant-isolation', Array.isArray(foreign) && foreign.every(event => !ids.includes(event?.eventId)));

    let appendOnly = true;
    for (const eventId of ids) {
      const mutation = await provider.attemptAuditHistoryMutation({ eventId, context });
      if (mutation !== false && mutation?.accepted !== false) appendOnly = false;
    }
    const afterMutation = await provider.readAuditHistory({ subject: expectedSubject, context });
    const afterById = new Map(Array.isArray(afterMutation) ? afterMutation.map(event => [event?.eventId, event]) : []);
    appendOnly = appendOnly && ids.every((id, index) =>
      JSON.stringify(afterById.get(id)) === JSON.stringify(selected[index]));
    record('audit-append-only', appendOnly);

    const tampered = await provider.tamperAuditHistoryFixture({ eventId: ids[0], context });
    const integrityAfterTamper = await provider.verifyAuditHistoryIntegrity({ subject: expectedSubject, context });
    record('audit-tamper-detection', tampered === true && integrityAfterTamper === false);

    record('audit-sensitive-data-redaction', selected.every(event => safeEvent(event, expectedSubject)));
  } catch {
    for (const id of ['audit-fixture-created','audit-actor-subject-linkage','audit-tenant-isolation',
      'audit-append-only','audit-tamper-detection','audit-sensitive-data-redaction']) {
      if (!checks.some(check => check.id === id)) record(id, false);
    }
  } finally {
    if (fixture && Array.isArray(fixture.eventIds)) {
      try {
        cleanupSucceeded = await provider.cleanupAuditHistoryFixture({ eventIds: fixture.eventIds, context }) === true;
      } catch {}
    }
    record('audit-fixture-cleanup', cleanupSucceeded);
  }
  return report();
}
