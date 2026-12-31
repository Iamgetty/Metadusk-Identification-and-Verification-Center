import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, X509Certificate } from 'node:crypto';
import {
  signAsRFC9421ToRequestOrResponse,
  parseRFC9421RequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';
import { DiiMasRegistrationService } from '../src/dii-mas-registration-service.mjs';
import { DiiMasSubjectResolutionService } from '../src/dii-mas-subject-resolution-service.mjs';
import { DiiMasSubjectReferenceStatusService } from '../src/dii-mas-subject-reference-status-service.mjs';
import { createDiiMasRegistrationHttpRuntime, createDiiMasRegistrationHttpServer } from '../src/dii-mas-registration-http-runtime.mjs';

const REQUEST_COMPONENTS=['@method','@authority','@path','content-type','content-digest','x-dii-mas-correlation-id'];
const RESPONSE_BINDINGS=['"@status":','"content-type":','"content-digest":','"x-dii-mas-correlation-id":',
  '"@method";req:','"@authority";req:','"@path";req:','"content-digest";req:','"x-dii-mas-correlation-id";req:'];
const digest=body=>'sha-256=:'+createHash('sha256').update(body).digest('base64')+':';
const flatten=headers=>Object.entries(headers).flatMap(([key,value])=>[key,value]);

function createTestCertificates(directory) {
  const run=(...args)=>execFileSync('openssl',args,{cwd:directory,stdio:'ignore'});
  run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.crt','-subj','/CN=Metadusk DII MAS Test CA','-days','2');
  run('req','-newkey','rsa:2048','-nodes','-keyout','dii-server.key','-out','dii-server.csr','-subj','/CN=dii.internal');
  writeFileSync(join(directory,'server.ext'),'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:dii.internal\n');
  run('x509','-req','-in','dii-server.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-out','dii-server.crt','-days','2','-extfile','server.ext');
  run('req','-newkey','rsa:2048','-nodes','-keyout','mas-client.key','-out','mas-client.csr','-subj','/CN=mas.internal');
  writeFileSync(join(directory,'client.ext'),'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:mas.internal\n');
  run('x509','-req','-in','mas-client.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-out','mas-client.crt','-days','2','-extfile','client.ext');
  return Object.fromEntries(['ca.crt','dii-server.crt','dii-server.key','mas-client.crt','mas-client.key']
    .map(name=>[name,readFileSync(join(directory,name))]));
}
function signRequest({ method='POST', path='/v1/mas/identities', body, keyId, privateKey, nonce, correlationId, created=Math.floor(Date.now()/1000) }) {
  const headers={
    host:'dii.internal',
    'content-type':'application/json',
    'content-digest':digest(body),
    'x-dii-mas-correlation-id':correlationId,
  };
  const request={method,url:'https://dii.internal'+path,headers,body};
  return signAsRFC9421ToRequestOrResponse(request,{mas:{
    key:{keyId,algorithm:{name:'Ed25519'},signatureAlgorithm:'ed25519',
      signer:async({signingString})=>cryptoSign(null,Buffer.from(signingString,'utf8'),privateKey)},
    identifiers:REQUEST_COMPONENTS,created,expiresAfter:60,nonce,
  }},{scheme:'https'}).then(()=>request);
}
async function sendSigned({port,cert,key,ca,request}) {
  return new Promise((resolve,reject)=>{
    const req=https.request({
      hostname:'127.0.0.1',port,servername:'dii.internal',path:new URL(request.url).pathname,
      method:'POST',headers:request.headers,cert,key,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
    },res=>{
      const chunks=[];
      res.on('data',chunk=>chunks.push(Buffer.from(chunk)));
      res.on('end',()=>resolve({
        statusCode:res.statusCode,headers:res.headers,rawHeaders:res.rawHeaders,
        body:Buffer.concat(chunks),request,
      }));
    });
    req.on('error',reject);
    req.end(request.body);
  });
}
async function verifyDiiResponse(response, keyring) {
  assert.equal(await verifyRFC9530DigestHeader(response,response.body,{algorithms:['sha-256'],verifyAll:true}),true);
  assert.equal(response.headers['x-dii-mas-correlation-id'],response.request.headers['x-dii-mas-correlation-id']);
  const parsed=parseRFC9421RequestOrResponse({...response,req:response.request});
  for(const component of RESPONSE_BINDINGS) assert.ok(parsed.value[0][1].base.includes(component),component);
  const params=parsed.value[0][1];
  const trusted=keyring.get(params.keyid);
  assert.ok(trusted?.active && trusted.publicKey);
  assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
    verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),trusted.publicKey,signature)}),true);
  return JSON.parse(response.body.toString('utf8'));
}

test('DII MAS registration runs end-to-end over mTLS with signed bytes, replay rejection, retries and key rotation',async t=>{
  try { execFileSync('openssl',['version'],{stdio:'ignore'}); }
  catch { t.skip('OpenSSL is required only to generate ephemeral test certificates.'); return; }
  const directory=mkdtempSync(join(tmpdir(),'dii-mas-e2e-'));
  let server;
  try {
    const certificates=createTestCertificates(directory);
    const clientCertificate=new X509Certificate(certificates['mas-client.crt']);
    const masKey1=generateKeyPairSync('ed25519'),masKey2=generateKeyPairSync('ed25519');
    const diiKey1=generateKeyPairSync('ed25519'),diiKey2=generateKeyPairSync('ed25519');
    const masKeyring=new Map([
      ['mas-k1',{active:true,serviceIdentity:'mas',publicKey:masKey1.publicKey}],
      ['mas-k2',{active:true,serviceIdentity:'mas',publicKey:masKey2.publicKey}],
    ]);
    const diiKeyring=new Map([
      ['dii-k1',{active:true,serviceIdentity:'dii',publicKey:diiKey1.publicKey}],
      ['dii-k2',{active:true,serviceIdentity:'dii',publicKey:diiKey2.publicKey}],
    ]);
    let activeDiiKey={active:true,keyId:'dii-k1',privateKey:diiKey1.privateKey};
    let clientCertificateActive=true;
    const replayed=new Set();
    const registrations=new Map();
    const registrationService=new DiiMasRegistrationService({
      registrationRepository:{
        async consumeServiceNonce({nonce}){if(replayed.has(nonce))return false;replayed.add(nonce);return true;},
        async registerOrRecover(input){
          const prior=registrations.get(input.registrationRequestRef);
          if(prior)return {...prior,status:'already_processed'};
          const created={tenantId:input.tenantId,clientId:input.clientId,
            registrationRequestRef:input.registrationRequestRef,status:'created',
            principalRef:'principal-e2e-001',subjectRef:'subject-e2e-0001'};
          registrations.set(input.registrationRequestRef,created);
          return created;
        },
      },
    });
    const subjectResolutionService=new DiiMasSubjectResolutionService({
      subjectRepository:{
        async healthCheck(){return true;},
        async resolvePrincipalReference(input){
          assert.equal(input.tenantId,'tenant-e2e');
          assert.equal(input.principalType,'person');
          assert.equal(input.clientId,'client-e2e');
          const status = input.principalRef === 'disabled-principal' ? 'disabled'
            : input.principalRef === 'missing-principal' ? 'not_found'
              : input.principalRef === 'ambiguous-principal' ? 'ambiguous' : 'active';
          return status === 'active' ? {...input,status,subjectRef:'subject-e2e-0001'} : {...input,status};
        },
      },
    });
    const subjectReferenceStatusService=new DiiMasSubjectReferenceStatusService({
      subjectReferenceRegistry:{
        async resolve(input){
          assert.equal(input.tenantId,'tenant-e2e');
          return input.subjectRef==='disabled-subject'
            ? {status:'disabled'}
            : {status:'active',tenantId:input.tenantId,subjectRef:input.subjectRef};
        },
        async healthCheck(){return true;},
      },
    });
    const runtime=createDiiMasRegistrationHttpRuntime({
      registrationService,subjectResolutionService,subjectReferenceStatusService,expectedAuthority:'dii.internal',
      resolvePeerCertificate:async({fingerprint256})=>({
        active:clientCertificateActive && fingerprint256===clientCertificate.fingerprint256,
        serviceIdentity:'mas',
      }),
      resolveMasPublicKey:async({keyId})=>masKeyring.get(keyId)??null,
      authorizeOperation:async()=>true,
      diiSigningKeyProvider:async()=>activeDiiKey,
      freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
    });
    server=createDiiMasRegistrationHttpServer({
      adapter:runtime.adapter,
      tlsOptions:{key:certificates['dii-server.key'],cert:certificates['dii-server.crt'],ca:certificates['ca.crt']},
    });
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
    const port=server.address().port;
    const body=Buffer.from(JSON.stringify({
      contractVersion:'0.1',tenantId:'tenant-e2e',clientId:'client-e2e',
      registrationRequestRef:'registration-e2e-001',principalType:'person',
      identity:{email:'e2e@example.test',displayName:'E2E Test'},
    }));
    const request1=await signRequest({body,keyId:'mas-k1',privateKey:masKey1.privateKey,
      nonce:'masnonceabcdefghijklmnopqrstuvwx',correlationId:'mascorrelationabcdefghijklmnop'});
    const response1=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:request1});
    assert.equal(response1.statusCode,201);
    const registration1=(await verifyDiiResponse(response1,diiKeyring)).registration;
    assert.equal(registration1.status,'created');
    assert.equal(registration1.subjectRef,'subject-e2e-0001');

    const resolveBody=Buffer.from(JSON.stringify({
      contractVersion:'0.1',tenantId:'tenant-e2e',principalType:'person',
      principalRef:'principal-e2e-001',clientId:'client-e2e',
    }));
    const resolveRequest=await signRequest({path:'/v1/mas/subjects/resolve',body:resolveBody,
      keyId:'mas-k1',privateKey:masKey1.privateKey,
      nonce:'masresolveabcdefghijklmnopqrstuvwx',correlationId:'masresolvecorrelationabcdefgh'});
    const resolveResponse=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:resolveRequest});
    assert.equal(resolveResponse.statusCode,200);
    const resolution=(await verifyDiiResponse(resolveResponse,diiKeyring)).resolution;
    assert.deepEqual(resolution,{contractVersion:'0.1',tenantId:'tenant-e2e',status:'active',subjectRef:'subject-e2e-0001'});

    const statusBody=Buffer.from(JSON.stringify({
      contractVersion:'0.1',tenantId:'tenant-e2e',subjectRef:'subject-e2e-0001',clientId:'client-e2e',
    }));
    const statusRequest=await signRequest({path:'/v1/mas/subjects/status',body:statusBody,
      keyId:'mas-k1',privateKey:masKey1.privateKey,
      nonce:'masstatusabcdefghijklmnopqrstuvwx',correlationId:'masstatuscorrelationabcdefgh'});
    const statusResponse=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:statusRequest});
    assert.equal(statusResponse.statusCode,200,statusResponse.body.toString('utf8'));
    assert.deepEqual((await verifyDiiResponse(statusResponse,diiKeyring)).subjectReference,{
      contractVersion:'0.1',tenantId:'tenant-e2e',clientId:'client-e2e',status:'active',subjectRef:'subject-e2e-0001',
    });

    const disabledStatusBody=Buffer.from(JSON.stringify({
      contractVersion:'0.1',tenantId:'tenant-e2e',subjectRef:'disabled-subject',clientId:'client-e2e',
    }));
    const disabledStatusRequest=await signRequest({path:'/v1/mas/subjects/status',body:disabledStatusBody,
      keyId:'mas-k1',privateKey:masKey1.privateKey,
      nonce:'masstatus2abcdefghijklmnopqrstuvw',correlationId:'masstatus2correlationabcdefg'});
    const disabledStatusResponse=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:disabledStatusRequest});
    assert.equal(disabledStatusResponse.statusCode,403);
    const disabledStatus=(await verifyDiiResponse(disabledStatusResponse,diiKeyring)).subjectReference;
    assert.deepEqual(disabledStatus,{contractVersion:'0.1',tenantId:'tenant-e2e',clientId:'client-e2e',status:'disabled'});
    assert.equal(Object.hasOwn(disabledStatus,'subjectRef'),false);

    for (const [index,principalRef,status,httpStatus] of [
      [1,'disabled-principal','disabled',403],
      [2,'missing-principal','not_found',404],
      [3,'ambiguous-principal','ambiguous',409],
    ]) {
      const body=Buffer.from(JSON.stringify({
        contractVersion:'0.1',tenantId:'tenant-e2e',principalType:'person',
        principalRef,clientId:'client-e2e',
      }));
      const request=await signRequest({path:'/v1/mas/subjects/resolve',body,
        keyId:'mas-k1',privateKey:masKey1.privateKey,
        nonce:'masresolve'+index+'abcdefghijklmnopqrstuvwx',
        correlationId:'masresolvecorrelation'+index+'abcdefgh'});
      const response=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request});
      assert.equal(response.statusCode,httpStatus);
      const payload=(await verifyDiiResponse(response,diiKeyring)).resolution;
      assert.deepEqual(payload,{contractVersion:'0.1',tenantId:'tenant-e2e',status});
      assert.equal(Object.hasOwn(payload,'subjectRef'),false);
    }

    const replay=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:request1});
    assert.equal(replay.statusCode,503,'the same signed nonce must be rejected');

    const tamperedRequest={...request1,body:Buffer.from(body.toString('utf8').replace('E2E Test','Tampered'))};
    const tampered=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:tamperedRequest});
    assert.equal(tampered.statusCode,503,'a modified body must fail exact-byte digest verification');

    const staleRequest=await signRequest({body,keyId:'mas-k1',privateKey:masKey1.privateKey,
      nonce:'masnonce5abcdefghijklmnopqrstuvwxy',correlationId:'mascorrelation5abcdefghijklmnop',
      created:Math.floor(Date.now()/1000)-120});
    const stale=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:staleRequest});
    assert.equal(stale.statusCode,503,'an expired request signature must fail closed');

    // Retry the same logical registration with a fresh nonce after the first response.
    // Both service keys rotate through active key providers; no private key is sent in the message.
    masKeyring.set('mas-k1',{active:false,serviceIdentity:'mas',publicKey:masKey1.publicKey});
    activeDiiKey={active:true,keyId:'dii-k2',privateKey:diiKey2.privateKey};
    const request2=await signRequest({body,keyId:'mas-k2',privateKey:masKey2.privateKey,
      nonce:'masnonce2abcdefghijklmnopqrstuvwxy',correlationId:'mascorrelation2abcdefghijklmnop'});
    const response2=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:request2});
    assert.equal(response2.statusCode,200);
    const registration2=(await verifyDiiResponse(response2,diiKeyring)).registration;
    assert.equal(registration2.status,'already_processed');
    assert.equal(registration2.subjectRef,registration1.subjectRef);

    masKeyring.set('mas-k2',{active:false,serviceIdentity:'mas',publicKey:masKey2.publicKey});
    const revokedRequest=await signRequest({body,keyId:'mas-k2',privateKey:masKey2.privateKey,
      nonce:'masnonce3abcdefghijklmnopqrstuvwxy',correlationId:'mascorrelation3abcdefghijklmnop'});
    const revoked=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:revokedRequest});
    assert.equal(revoked.statusCode,503,'a revoked MAS signing key must fail closed');

    masKeyring.set('mas-k2',{active:true,serviceIdentity:'mas',publicKey:masKey2.publicKey});
    clientCertificateActive=false;
    const certRevokedRequest=await signRequest({body,keyId:'mas-k2',privateKey:masKey2.privateKey,
      nonce:'masnonce4abcdefghijklmnopqrstuvwxy',correlationId:'mascorrelation4abcdefghijklmnop'});
    const certRevoked=await sendSigned({port,cert:certificates['mas-client.crt'],key:certificates['mas-client.key'],ca:certificates['ca.crt'],request:certRevokedRequest});
    assert.equal(certRevoked.statusCode,401,'a revoked mTLS workload certificate must fail closed');
  } finally {
    if(server?.listening)await new Promise(resolve=>server.close(resolve));
    rmSync(directory,{recursive:true,force:true});
  }
});
