import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiStateAuthorityOrganisationRuntime } from '../src/dii-state-authority-organisation-runtime.mjs';

const baseEnv={
  IDENTITY_DII_STATE_AUTHORITY_URL:'https://dii-edge.example',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN:'state-authority-token-'+'x'.repeat(32),
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID:'metadusk-first-party',
};

test('organisation runtime requires explicit dedicated endpoint, token and tenant',()=>{
  for(const key of Object.keys(baseEnv)) {
    const env={...baseEnv}; delete env[key];
    assert.throws(()=>createDiiStateAuthorityOrganisationRuntime({env}),new RegExp(key));
  }
});

test('organisation runtime constructs only the State Authority-backed registry',async()=>{
  let requestUrl;
  const runtime=createDiiStateAuthorityOrganisationRuntime({
    env:baseEnv,
    fetchImpl:async url=>{
      requestUrl=String(url);
      return Response.json({ok:true,result:{status:'degraded',contractVersion:'0.1.0',
        guarantees:{durableState:true,strictTenantIsolation:true},blockers:['runtime-not-qualified']}});
    },
  });
  assert.equal(typeof runtime.identityRepository.findById,'function');
  assert.equal(typeof runtime.identityRepository.updateProfile,'function');
  assert.equal(typeof runtime.organisationRegistry.create,'function');
  assert.equal(typeof runtime.organisationRegistry.listForIdentity,'function');
  assert.equal(await runtime.healthCheck(),false);
  assert.match(requestUrl,/dii-edge\.example\/internal\/dii-state-authority\/v1\/dii\/identity-state\/healthCheckDiiIdentityState$/);
  assert.equal('fallback' in runtime,false);
});

test('organisation runtime rejects non-HTTPS and malformed service configuration',()=>{
  assert.throws(()=>createDiiStateAuthorityOrganisationRuntime({env:{
    ...baseEnv,IDENTITY_DII_STATE_AUTHORITY_URL:'http://dii-edge.example',
  }}),/HTTPS origin/);
});
