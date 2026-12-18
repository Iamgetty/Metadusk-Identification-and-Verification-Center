import test from 'node:test';
import assert from 'node:assert/strict';
import { runCustomerAuditHistoryConformance } from '../src/customer-audit-history-conformance.mjs';

function fixtureProvider() {
  const events = new Map();
  const provider = {
    async createAuditHistoryFixture({subject}) {
      const eventIds = ['audit-1','audit-2'];
      for (const eventId of eventIds) events.set(eventId, {
        eventId, actorSubject:subject, subject, eventType:'identity.synthetic-event',
        occurredAt:new Date().toISOString(), metadata:{source:'conformance-fixture'},
      });
      return {eventIds};
    },
    async readAuditHistory({subject,context}) {
      if (context.tenantId !== 'mdi-conformance-audit') return [];
      return [...events.values()].filter(event => event.subject === subject).map(event => structuredClone(event));
    },
    async attemptAuditHistoryMutation({eventId}) {
      return events.has(eventId) ? {accepted:false} : {accepted:false};
    },
    async tamperAuditHistoryFixture({eventId}) { const event=events.get(eventId); if(!event)return false; events.set(eventId,{...event,eventType:'tampered'}); return true; },
    async verifyAuditHistoryIntegrity({subject}) { return [...events.values()].filter(event=>event.subject===subject).every(event=>event.eventType==='identity.synthetic-event'); },
    async cleanupAuditHistoryFixture({eventIds}) {
      for (const id of eventIds) events.delete(id);
      return eventIds.every(id => !events.has(id));
    },
  };
  return {provider,events};
}

test('audit history conformance verifies linkage, isolation, append-only behavior, integrity and cleanup', async () => {
  const {provider,events}=fixtureProvider();
  const report=await runCustomerAuditHistoryConformance({
    provider,tenantId:'mdi-conformance-audit',expectedSubject:'synthetic-audit-user',allowTestWrites:true,
  });
  assert.equal(report.passed,true,JSON.stringify(report.checks.filter(check=>!check.passed)));
  assert.equal(events.size,0);
  assert.deepEqual(report.checks.map(check=>check.id),[
    'isolated-test-write-authorization','audit-fixture-created','audit-actor-subject-linkage',
    'audit-tenant-isolation','audit-append-only','audit-tamper-detection',
    'audit-sensitive-data-redaction','audit-fixture-cleanup',
  ]);
});

test('audit history conformance fails closed when tenant isolation is absent', async () => {
  const {provider}=fixtureProvider();
  provider.readAuditHistory=async()=>[];
  const report=await runCustomerAuditHistoryConformance({
    provider,tenantId:'mdi-conformance-audit',expectedSubject:'synthetic-audit-user',allowTestWrites:true,
  });
  assert.equal(report.checks.find(check=>check.id==='audit-actor-subject-linkage').passed,false);
  assert.equal(report.passed,false);
});

test('audit history conformance refuses writes outside reserved synthetic tenants', async () => {
  let called=false;
  const report=await runCustomerAuditHistoryConformance({
    provider:{async createAuditHistoryFixture(){called=true;}},
    tenantId:'production-tenant',expectedSubject:'synthetic-audit-user',allowTestWrites:true,
  });
  assert.equal(called,false);
  assert.equal(report.passed,false);
});
