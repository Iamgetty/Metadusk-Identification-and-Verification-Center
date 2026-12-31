import test from 'node:test';
import assert from 'node:assert/strict';
import { processMasAuthorizationExchange } from '../src/dii-mas/authorization-exchange.mjs';

const rawBody = new TextEncoder().encode(JSON.stringify({
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  subjectRef: 'subject-opaque-1',
  clientId: 'client-a',
  audience: 'https://api.example.test',
  resource: 'https://api.example.test/contracts',
  requestedScopes: ['contracts:read'],
}));

function fixture({ consumed = true } = {}) {
  const request = {
    method: 'POST', url: 'https://dii.example.test/v1/authorization/decision',
    headers: { host: 'dii.example.test', 'content-type': 'application/json' },
  };
  const responseHeaders = {};
  const response = {
    req: request, statusCode: 200,
    setHeader(name, value) { responseHeaders[name.toLowerCase()] = value; },
  };
  const calls = [];
  const runtime = {
    consumeVerifiedRequest: async input => {
      calls.push({ action: 'consume', input });
      return consumed;
    },
    service: {
      decide: async input => {
        calls.push({ action: 'decide', input });
        return { contractVersion: '0.1', decision: 'allow', tenantId: input.tenantId, grantedScopes: input.requestedScopes };
      },
    },
  };
  const verified = {
    verified: true, keyId: 'mas-key-a', correlationId: 'corr-a',
    signatureCreated: 1797768000, signatureExpires: 1797768120,
  };
  const verifyRequest = async input => {
    calls.push({ action: 'verify', input });
    return verified;
  };
  const signResponse = async input => {
    calls.push({ action: 'sign', input });
  };
  return {
    request, response, responseHeaders, calls, runtime, verified, verifyRequest, signResponse,
    input: {
      request, rawBody, response, tenantContext: { tenantId: 'tenant-a' },
      peerIdentity: { service: 'mas' }, runtime,
      validatePeerIdentity: async () => true,
      validateRequestTarget: () => true,
      resolveTrustedKey: async () => ({}),
      verifySignature: async () => true,
      now: () => new Date('2026-12-20T12:00:00.000Z'),
      clockSkew: { forward: 1, delay: 1 },
      validateFreshness: () => true,
      responseKeyId: 'dii-response-key',
      responseSigner: async () => new Uint8Array(64),
      responseCreated: 1797768000,
      responseExpiresAfter: 120,
      verifyRequest, signResponse,
    },
  };
}

test('verifies, atomically consumes, authorizes and signs a MAS authorization decision in order', async () => {
  const f = fixture();
  const result = await processMasAuthorizationExchange(f.input);
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume', 'decide', 'sign']);
  assert.equal(result.decision.decision, 'allow');
  assert.equal(result.response.statusCode, 200);
  assert.equal(f.responseHeaders['content-type'], 'application/json');
  assert.deepEqual(f.calls[1].input.verified, f.verified);
  assert.deepEqual(f.calls[1].input.rawBody, rawBody);
  assert.deepEqual(f.calls[2].input, JSON.parse(new TextDecoder().decode(rawBody)));
  assert.equal(f.calls[3].input.keyId, 'dii-response-key');
});

test('rejects replay before calling the DII authorization service', async () => {
  const f = fixture({ consumed: false });
  await assert.rejects(processMasAuthorizationExchange(f.input), error => error.code === 'DII_MAS_REPLAY_REJECTED');
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume']);
});

test('rejects invalid signatures before consuming replay state', async () => {
  const f = fixture();
  f.input.verifyRequest = async () => ({ verified: false });
  await assert.rejects(processMasAuthorizationExchange(f.input), error => error.code === 'DII_MAS_VERIFIED_METADATA_INVALID');
  assert.deepEqual(f.calls, []);
});

test('preflights response signing configuration before verification or replay consumption', async () => {
  const f = fixture();
  f.input.responseKeyId = '';
  await assert.rejects(processMasAuthorizationExchange(f.input), error => error.code === 'DII_MAS_SIGNER_CONFIG_REQUIRED');
  assert.deepEqual(f.calls, []);
});

test('rejects non-JSON content types before signature verification', async () => {
  const f = fixture();
  f.request.headers['content-type'] = 'text/plain';
  await assert.rejects(processMasAuthorizationExchange(f.input), error => error.code === 'DII_MAS_CONTENT_TYPE_REJECTED');
  assert.deepEqual(f.calls, []);
});

test('consumes a verified correlation before parsing malformed JSON, preventing repeated malformed signed requests', async () => {
  const f = fixture();
  f.input.rawBody = new TextEncoder().encode('{bad');
  await assert.rejects(processMasAuthorizationExchange(f.input), error => error.code === 'DII_MAS_BODY_INVALID');
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume']);
});


test('binds a multi-tenant request tenant only after signature verification under the production authority context', async () => {
  const f = fixture();
  f.input.tenantContext = { authorityId: 'metadusk-production-authority', environment: 'production' };
  const result = await processMasAuthorizationExchange(f.input);
  assert.equal(result.decision.decision, 'allow');
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume', 'decide', 'sign']);
});

test('rejects an unbound global transport context without a trusted production authority', async () => {
  const f = fixture();
  f.input.tenantContext = { authorityId: 'metadusk-production-authority' };
  await assert.rejects(
    processMasAuthorizationExchange(f.input),
    error => error.code === 'DII_MAS_TENANT_CONTEXT_MISMATCH',
  );
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume']);
});

test('rejects a signed body tenant that differs from authenticated transport tenant before authorization', async () => {
  const f = fixture();
  f.input.tenantContext = { tenantId: 'tenant-b' };
  await assert.rejects(
    processMasAuthorizationExchange(f.input),
    error => error.code === 'DII_MAS_TENANT_CONTEXT_MISMATCH',
  );
  assert.deepEqual(f.calls.map(call => call.action), ['verify', 'consume']);
});
