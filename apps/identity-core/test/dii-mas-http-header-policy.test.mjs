import test from 'node:test';
import assert from 'node:assert/strict';
import { assertNoDuplicateDiiMasSecurityHeaders } from '../src/dii-mas-http-header-policy.mjs';

test('accepts unique security headers',()=>{
 assert.equal(assertNoDuplicateDiiMasSecurityHeaders(['host','identity.example','content-type','application/json','signature','sig','signature-input','input','content-digest','sha-256=:AA==:']),true);
});
test('rejects duplicate security headers case-insensitively',()=>{
 assert.throws(()=>assertNoDuplicateDiiMasSecurityHeaders(['Signature','one','signature','two']),{code:'DII_SERVICE_AUTH_REQUIRED',status:401});
});
test('allows duplicate non-security extension headers',()=>{
 assert.equal(assertNoDuplicateDiiMasSecurityHeaders(['x-trace','one','x-trace','two']),true);
});
test('rejects malformed raw header pairs',()=>{
 assert.throws(()=>assertNoDuplicateDiiMasSecurityHeaders(['host']),{code:'DII_SERVICE_AUTH_REQUIRED',status:401});
 assert.throws(()=>assertNoDuplicateDiiMasSecurityHeaders(['bad name','value']),{code:'DII_SERVICE_AUTH_REQUIRED',status:401});
});
test('rejects content-length and transfer-encoding ambiguity',()=>{
 assert.throws(()=>assertNoDuplicateDiiMasSecurityHeaders(['content-length','10','transfer-encoding','chunked']),{code:'DII_SERVICE_AUTH_REQUIRED',status:401});
});
