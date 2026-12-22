import test from 'node:test';
import assert from 'node:assert/strict';
import { runCustomerPrivacyExportConformance } from '../src/customer-privacy-export-conformance.mjs';

function fixtureProvider() {
  const fixtures = new Map();
  const provider = {
    async createPrivacyExportFixture({subject}) {
      const fixtureId='privacy-fixture-1';
      fixtures.set(fixtureId,{subject,sections:{
        identity:{displayName:'Synthetic User'},
        consents:[{scope:'profile.read',status:'granted'}],
        auditEvents:[{eventType:'synthetic.created',occurredAt:new Date().toISOString()}],
      }});
      return {fixtureId,expectedSections:['identity','consents','auditEvents']};
    },
    async exportIdentityData({subject,context}) {
      if(context.tenantId!=='mdi-conformance-export') return {status:'denied'};
      const fixture=[...fixtures.values()].find(item=>item.subject===subject);
      return fixture ? {schemaVersion:'1.0',subject,sections:structuredClone(fixture.sections)} : null;
    },
    async cleanupPrivacyExportFixture({fixtureId}) {
      fixtures.delete(fixtureId);
      return !fixtures.has(fixtureId);
    },
  };
  return {provider,fixtures};
}

test('privacy export runner checks subject binding, isolation, completeness, minimization and cleanup',async()=>{
  const {provider,fixtures}=fixtureProvider();
  const report=await runCustomerPrivacyExportConformance({
    provider,tenantId:'mdi-conformance-export',expectedSubject:'synthetic-export-user',allowTestWrites:true,
  });
  assert.equal(report.passed,true,JSON.stringify(report.checks.filter(item=>!item.passed)));
  assert.equal(fixtures.size,0);
  assert.deepEqual(report.checks.map(item=>item.id),[
    'isolated-test-write-authorization','privacy-export-fixture-created','privacy-export-subject-binding',
    'privacy-export-completeness','privacy-export-tenant-isolation','privacy-export-data-minimization',
    'privacy-export-no-credential-material','privacy-export-cleanup',
  ]);
});

test('privacy export runner rejects exports containing credential or identity evidence fields',async()=>{
  const {provider}=fixtureProvider();
  const original=provider.exportIdentityData;
  provider.exportIdentityData=async args=>{
    const result=await original(args);
    if(result?.sections) result.sections.credentials={passwordVerifier:'must-not-export'};
    return result;
  };
  const report=await runCustomerPrivacyExportConformance({
    provider,tenantId:'mdi-conformance-export',expectedSubject:'synthetic-export-user',allowTestWrites:true,
  });
  assert.equal(report.checks.find(item=>item.id==='privacy-export-no-credential-material').passed,false);
  assert.equal(report.passed,false);
});

test('privacy export runner refuses non-synthetic tenants before provider writes',async()=>{
  let called=false;
  const report=await runCustomerPrivacyExportConformance({
    provider:{async createPrivacyExportFixture(){called=true;}},
    tenantId:'production-tenant',expectedSubject:'synthetic-export-user',allowTestWrites:true,
  });
  assert.equal(called,false);
  assert.equal(report.passed,false);
});
