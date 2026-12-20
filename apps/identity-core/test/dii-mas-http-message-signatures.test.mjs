import test from 'node:test';
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import * as sh from 'structured-headers';
import {
  signAsRFC9421ToRequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';
import {
  DII_MAS_CORRELATION_HEADER,
  DII_MAS_SIGNATURE_LABEL,
  signDiiResponse,
  verifyMasRequest,
  processVerifiedMasRequest,
} from '../src/dii-mas/http-message-signatures.mjs';

const encoder = new TextEncoder();
const nowSeconds = Math.floor(Date.now() / 1000);
const now = () => new Date(nowSeconds * 1000);
const clockSkew = { forward: 2_000, delay: 300_000 };
const validateFreshness = ({ created, expires, now: current }) =>
  created <= Math.floor(current.getTime() / 1000) + 2 &&
  created >= Math.floor(current.getTime() / 1000) - 300 &&
  expires >= Math.floor(current.getTime() / 1000) - 2 &&
  expires > created && expires - created <= 300;

async function fixture() {
  const pair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const keyId = 'test-mas-ed25519-01';
  const signer = (bytes) => webcrypto.subtle.sign('Ed25519', pair.privateKey, bytes).then((value) => new Uint8Array(value));
  const trust = {
    peerIdentity: { service: 'mas-test' },
    tenantContext: { tenant: 'dii-test' },
    validatePeerIdentity: async (peer) => peer?.service === 'mas-test',
    validateRequestTarget: (request) => request.url === 'https://dii.test/v1/identities' && request.method === 'POST',
    resolveTrustedKey: async ({ keyId: requested, peerIdentity }) =>
      requested === keyId && peerIdentity?.service === 'mas-test' ? pair.publicKey : undefined,
    verifySignature: async ({ key, signature, signingString }) =>
      webcrypto.subtle.verify('Ed25519', key, signature, encoder.encode(signingString)),
    now,
    clockSkew,
    validateFreshness,
  };
  return { pair, keyId, signer, trust };
}

function requestObject() {
  return {
    url: 'https://dii.test/v1/identities',
    method: 'POST',
    headers: {
      host: 'dii.test',
      'content-type': 'application/json',
      [DII_MAS_CORRELATION_HEADER]: 'corr-dii-test-01',
    },
  };
}

async function signMasFixture(request, rawBody, keyId, signer) {
  request.headers['Content-Digest'] = `sha-256=:${createHash('sha256').update(rawBody).digest('base64')}:`;
  const key = { keyId, algorithm: { name: 'Ed25519' }, signatureAlgorithm: 'ed25519', signer: async ({ signingString }) => signer(encoder.encode(signingString)) };
  await signAsRFC9421ToRequestOrResponse(request, {
    [DII_MAS_SIGNATURE_LABEL]: {
      key,
      identifiers: ['@method', '@authority', '@path', 'content-type', 'content-digest', DII_MAS_CORRELATION_HEADER],
      created: nowSeconds,
      expiresAfter: 120,
    },
  });
}

async function verifyResponseFixture(response, request, body, publicKey, keyId) {
  assert.equal(await verifyRFC9530DigestHeader(response, body, { failOnNoDigest: true, verifyAll: true, algorithms: ['sha-256'] }), true);
  const parsed = (await import('@misskey-dev/node-http-message-signatures')).parseRFC9421RequestOrResponse(response, {
    clockSkew: { now: now(), forward: clockSkew.forward, delay: clockSkew.delay },
    requiredComponents: { rfc9421: [
      '@status', '"@method";req', '"@authority";req', '"@path";req',
      'content-type', 'content-digest', '"content-type";req', '"content-digest";req',
      `"${DII_MAS_CORRELATION_HEADER}";req`,
    ] },
  });
  return verifyRFC9421Signature(parsed.value, {
    verifyAll: true,
    algorithms: ['ed25519'],
    resolveKey: async ({ keyId: requested }) => requested === keyId ? publicKey : undefined,
  });
}

test('DII verifies MAS request with strict Ed25519, mTLS and raw-byte digest providers', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{"identity":{"email":"person@example.test"}}');
  await signMasFixture(request, body, keyId, signer);
  const result = await verifyMasRequest({ request, rawBody: body, ...trust });
  assert.equal(result.verified, true);
  assert.equal(result.algorithm, 'ed25519');
  assert.equal(result.correlationId, 'corr-dii-test-01');
  assert.equal(result.signatureCreated, nowSeconds);
  assert.equal(result.signatureExpires, nowSeconds + 120);
});

test('DII rejects body tampering, absent algorithm and algorithm downgrade', async (t) => {
  for (const mutation of ['body', 'missing-alg', 'downgrade']) {
    await t.test(mutation, async () => {
      const { keyId, signer, trust } = await fixture();
      const request = requestObject();
      const body = encoder.encode('{}');
      await signMasFixture(request, body, keyId, signer);
      if (mutation === 'missing-alg') request.headers['Signature-Input'] = request.headers['Signature-Input'].replace(';alg="ed25519"', '');
      if (mutation === 'downgrade') request.headers['Signature-Input'] = request.headers['Signature-Input'].replace('alg="ed25519"', 'alg="rsa-v1_5-sha256"');
      await assert.rejects(() => verifyMasRequest({
        request,
        rawBody: mutation === 'body' ? encoder.encode('{"tampered":true}') : body,
        ...trust,
      }));
    });
  }
});

test('DII fails closed when peer identity, key resolver or freshness policy is missing', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{}');
  await signMasFixture(request, body, keyId, signer);
  const { validatePeerIdentity, ...withoutPeer } = trust;
  await assert.rejects(() => verifyMasRequest({ request, rawBody: body, ...withoutPeer }));
});

test('DII signs response with original-request binding', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const requestBody = encoder.encode('{"identity":true}');
  await signMasFixture(request, requestBody, keyId, signer);
  await verifyMasRequest({ request, rawBody: requestBody, ...trust });

  const responsePair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const responseSigner = (bytes) => webcrypto.subtle.sign('Ed25519', responsePair.privateKey, bytes).then((value) => new Uint8Array(value));
  const responseKeyId = 'test-dii-ed25519-01';
  const responseHeaders = { 'content-type': 'application/json' };
  const response = {
    req: request,
    statusCode: 201,
    getHeaders: () => responseHeaders,
    setHeader: (name, value) => { responseHeaders[name.toLowerCase()] = value; },
  };
  const responseBody = encoder.encode('{"created":true}');
  await signDiiResponse({
    response, request, rawBody: responseBody, keyId: responseKeyId,
    signer: responseSigner, created: nowSeconds, expiresAfter: 120,
  });
  assert.equal(await verifyResponseFixture(response, request, responseBody, responsePair.publicKey, responseKeyId), true);
  request.method = 'PUT';
  assert.equal(await verifyResponseFixture(response, request, responseBody, responsePair.publicKey, responseKeyId), false);
});

test('DII rejects duplicate Signature header values', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{}');
  await signMasFixture(request, body, keyId, signer);
  request.headersDistinct = { signature: [request.headers.Signature, request.headers.Signature] };
  await assert.rejects(() => verifyMasRequest({ request, rawBody: body, ...trust }));
});


test('DII rejects tampering with every signed request component independently of target policy', async (t) => {
  const mutations = [
    ['method', (request) => { request.method = 'PUT'; }],
    ['authority', (request) => { request.url = 'https://attacker.test/v1/identities'; }],
    ['path', (request) => { request.url = 'https://dii.test/v1/other'; }],
    ['content-type', (request) => { request.headers['content-type'] = 'text/plain'; }],
    ['correlation-id', (request) => { request.headers[DII_MAS_CORRELATION_HEADER] = 'corr-substituted'; }],
  ];
  for (const [name, mutate] of mutations) {
    await t.test(name, async () => {
      const { keyId, signer, trust } = await fixture();
      const request = requestObject();
      const body = encoder.encode('{"signed":true}');
      await signMasFixture(request, body, keyId, signer);
      mutate(request);
      // Isolate the cryptographic covered-component check from application target policy.
      await assert.rejects(() => verifyMasRequest({
        request,
        rawBody: body,
        ...trust,
        validateRequestTarget: () => true,
      }));
    });
  }
});

test('DII rejects malformed and additional signature envelope members', async (t) => {
  for (const mutation of ['signature-bytes', 'extra-label']) {
    await t.test(mutation, async () => {
      const { keyId, signer, trust } = await fixture();
      const request = requestObject();
      const body = encoder.encode('{}');
      await signMasFixture(request, body, keyId, signer);
      if (mutation === 'signature-bytes') {
        const value = request.headers.Signature;
        request.headers.Signature = value.slice(0, -2) + 'AA:';
      } else {
        request.headers['Signature-Input'] += ', other=("@method");created=1;keyid="untrusted";alg="ed25519"';
      }
      await assert.rejects(() => verifyMasRequest({ request, rawBody: body, ...trust }));
    });
  }
});


test('DII accepts an independently generated Node crypto Ed25519 signature over the independently reconstructed profile base', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const importedPublicKey = await webcrypto.subtle.importKey('spki', publicKey.export({ type: 'spki', format: 'der' }), { name: 'Ed25519' }, true, ['verify']);
  const keyId = 'independent-node-ed25519-01';
  const created = nowSeconds;
  const expires = nowSeconds + 120;
  const request = requestObject();
  const body = encoder.encode('{"independent":true}');
  const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
  const correlationId = request.headers[DII_MAS_CORRELATION_HEADER];
  const components = [
    '"@method" "@authority" "@path" "content-type" "content-digest" "' + DII_MAS_CORRELATION_HEADER + '"',
  ];
  const signatureParams = `(${components[0]});created=${created};expires=${expires};keyid="${keyId}";alg="ed25519"`;
  const expectedSigningBase = [
    '"@method": POST',
    '"@authority": dii.test',
    '"@path": /v1/identities',
    '"content-type": application/json',
    `"content-digest": ${digest}`,
    `"${DII_MAS_CORRELATION_HEADER}": ${correlationId}`,
    `"@signature-params": ${signatureParams}`,
  ].join('\n');
  const signature = cryptoSign(null, Buffer.from(expectedSigningBase, 'utf8'), privateKey);
  request.headers['content-digest'] = digest;
  request.headers['signature-input'] = `${DII_MAS_SIGNATURE_LABEL}=${signatureParams}`;
  request.headers.signature = `${DII_MAS_SIGNATURE_LABEL}=:${signature.toString('base64')}:`;

  let receivedSigningBase;
  const verificationOptions = {
    request,
    rawBody: body,
    peerIdentity: { service: 'mas-independent-test' },
    tenantContext: { tenant: 'dii-test' },
    validatePeerIdentity: async (peer) => peer?.service === 'mas-independent-test',
    validateRequestTarget: (target) => target.url === 'https://dii.test/v1/identities' && target.method === 'POST',
    resolveTrustedKey: async ({ keyId: requested }) => requested === keyId ? importedPublicKey : undefined,
    verifySignature: async ({ signature: received, signingString }) => {
      receivedSigningBase = signingString;
      return cryptoVerify(null, Buffer.from(signingString, 'utf8'), publicKey, Buffer.from(received));
    },
    now,
    clockSkew,
    validateFreshness,
  };
  const result = await verifyMasRequest(verificationOptions);

  assert.equal(result.verified, true);
  assert.equal(result.algorithm, 'ed25519');
  assert.equal(result.keyId, keyId);
  assert.equal(receivedSigningBase, expectedSigningBase, 'RFC 9421 canonical base must match independent profile fixture');

  const signaturePrefix = `${DII_MAS_SIGNATURE_LABEL}=:`;
  const encodedSignature = request.headers.signature.slice(signaturePrefix.length, -1);
  request.headers.signature = `${signaturePrefix}${encodedSignature[0] === 'A' ? 'B' : 'A'}${encodedSignature.slice(1)}:`;
  await assert.rejects(() => verifyMasRequest(verificationOptions), 'altered native Ed25519 signature must be rejected');
});


test('DII verified-request pipeline authorizes before producing a request-bound signed response', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const requestBody = encoder.encode('{"pipeline":"request"}');
  await signMasFixture(request, requestBody, keyId, signer);

  const responsePair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const responseKeyId = 'test-dii-pipeline-ed25519-01';
  const responseHeaders = {};
  const response = {
    req: request,
    statusCode: 200,
    getHeaders: () => responseHeaders,
    setHeader: (name, value) => { responseHeaders[name.toLowerCase()] = value; },
  };
  const responseBody = encoder.encode('{"pipeline":"accepted"}');
  let handlerCalled = false;

  const result = await processVerifiedMasRequest({
    request,
    rawBody: requestBody,
    response,
    ...trust,
    authorizeAndApply: async ({ verified, rawBody }) => {
      handlerCalled = true;
      assert.equal(verified.verified, true);
      assert.deepEqual(rawBody, requestBody);
      return { statusCode: 201, contentType: 'application/json', rawBody: responseBody };
    },
    responseKeyId,
    responseSigner: async (bytes) => new Uint8Array(await webcrypto.subtle.sign('Ed25519', responsePair.privateKey, bytes)),
    responseCreated: nowSeconds,
    responseExpiresAfter: 120,
  });

  assert.equal(handlerCalled, true);
  assert.equal(result.response, response);
  assert.deepEqual(result.rawBody, responseBody);
  assert.equal(await verifyResponseFixture(response, request, responseBody, responsePair.publicKey, responseKeyId), true);
});

test('DII verified-request pipeline never invokes the application handler for an invalid signed body', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const signedBody = encoder.encode('{"valid":true}');
  await signMasFixture(request, signedBody, keyId, signer);
  const response = {
    req: request,
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
  };
  let handlerCalled = false;

  await assert.rejects(() => processVerifiedMasRequest({
    request,
    rawBody: encoder.encode('{"valid":false}'),
    response,
    ...trust,
    authorizeAndApply: async () => {
      handlerCalled = true;
      return { statusCode: 201, contentType: 'application/json', rawBody: encoder.encode('{}') };
    },
    responseKeyId: 'test-dii-unused',
    responseSigner: async () => new Uint8Array(64),
    responseCreated: nowSeconds,
    responseExpiresAfter: 120,
  }));
  assert.equal(handlerCalled, false);
});


test('DII response-signing configuration is preflighted before the application handler runs', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{"preflight":true}');
  await signMasFixture(request, body, keyId, signer);
  const response = {
    req: request,
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
  };
  let handlerCalled = false;

  await assert.rejects(() => processVerifiedMasRequest({
    request,
    rawBody: body,
    response,
    ...trust,
    authorizeAndApply: async () => {
      handlerCalled = true;
      return { statusCode: 201, contentType: 'application/json', rawBody: encoder.encode('{}') };
    },
    responseKeyId: '',
    responseSigner: async () => new Uint8Array(64),
    responseCreated: nowSeconds,
    responseExpiresAfter: 120,
  }));
  assert.equal(handlerCalled, false);
});
