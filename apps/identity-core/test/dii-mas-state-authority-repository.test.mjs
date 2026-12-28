import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasStateAuthorityRepository } from '../src/dii-mas-state-authority-repository.mjs';

const token = 'x'.repeat(48);
const registration = {
  tenantId: 'tenant-a',
  clientId: 'mas-client',
  registrationRequestRef: 'request-0001',
  principalType: 'person',
  identity: { email: 'person@example.com', displayName: 'Person' },
};

test('registration adapter uses the fixed HTTPS operation path and strips internal fields', async () => {
  let seen;
  const repository = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example',
    serviceToken: token,
    fetchImpl: async (url, options) => {
      seen = { url: String(url), options };
      return Response.json({ ok: true, result: {
        ...registration, status: 'created', principalRef: 'dii_prn_reference',
        subjectRef: 'dii_sub_reference', identityDigest: 'must-not-escape',
      } });
    },
  });
  const result = await repository.registerOrRecover(registration);
  assert.equal(seen.url, 'https://authority.example/internal/dii-state-authority/v1/dii/identity-state/registerMasIdentity');
  assert.equal(seen.options.headers.authorization, 'Bearer ' + token);
  assert.equal(result.status, 'created');
  assert.equal(result.principalRef, 'dii_prn_reference');
  assert.equal(Object.hasOwn(result, 'identityDigest'), false);
});

test('nonce adapter uses the fixed system tenant and returns only the atomic consume result', async () => {
  let payload;
  const repository = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example',
    serviceToken: token,
    fetchImpl: async (_url, options) => {
      payload = JSON.parse(options.body);
      return Response.json({ ok: true, result: { consumed: true } });
    },
  });
  assert.equal(await repository.consumeServiceNonce({
    scope: 'dii.mas.registration', keyId: 'mas-key-1',
    nonce: 'abcdefghijklmnop', expiresAt: 2000000000, correlationId: 'corr-1',
  }), true);
  assert.equal(payload.tenantId, 'dii.mas.service');
  assert.equal(payload.scope, 'dii.mas.registration');
});

test('adapter rejects insecure or caller-controlled endpoint configuration', () => {
  assert.throws(() => createDiiMasStateAuthorityRepository({
    endpoint: 'http://authority.example', serviceToken: token,
  }), /HTTPS origin/);
  assert.throws(() => createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example/path', serviceToken: token,
  }), /HTTPS origin/);
});

test('adapter fails closed on invalid authority envelopes and failed HTTP responses', async () => {
  const invalid = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => Response.json({ ok: false, error: 'UNAUTHORIZED' }, { status: 401 }),
  });
  await assert.rejects(() => invalid.registerOrRecover(registration), /unavailable/);
  const malformed = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => Response.json({ ok: true, result: null }),
  });
  await assert.rejects(() => malformed.consumeServiceNonce({
    scope: 'dii.mas.registration', keyId: 'k', nonce: 'abcdefghijklmnop',
    expiresAt: 2000000000, correlationId: 'c',
  }), /nonce result is invalid/);
});


test('adapter rejects oversized state-authority responses before JSON parsing', async () => {
  const declaredOversize = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => new Response(' '.repeat(65537), {
      headers: { 'content-type': 'application/json' },
    }),
  });
  await assert.rejects(() => declaredOversize.healthCheck(), /size limit/);

  const streamedOversize = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(40000));
        controller.enqueue(new Uint8Array(30000));
        controller.close();
      },
    }), { headers: { 'content-type': 'application/json' } }),
  });
  await assert.rejects(() => streamedOversize.healthCheck(), /size limit/);
});

test('adapter rejects non-JSON and malformed UTF-8 authority responses', async () => {
  const nonJson = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => new Response('not json', {
      headers: { 'content-type': 'text/plain' },
    }),
  });
  await assert.rejects(() => nonJson.healthCheck(), /content type/);

  const invalidUtf8 = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example', serviceToken: token,
    fetchImpl: async () => new Response(new Uint8Array([0xc3, 0x28]), {
      headers: { 'content-type': 'application/json' },
    }),
  });
  await assert.rejects(() => invalidUtf8.healthCheck(), /invalid JSON/);
});


test('adapter rejects oversized requests before invoking the authority transport', async () => {
  let called = false;
  const repository = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example',
    serviceToken: token,
    fetchImpl: async () => {
      called = true;
      return Response.json({ ok: true, result: { status: 'created' } });
    },
  });
  await assert.rejects(() => repository.registerOrRecover({
    ...registration,
    identity: { displayName: 'x'.repeat(33000) },
  }), /request exceeded its size limit/);
  assert.equal(called, false);
});

test('registration provider health uses the dedicated DII identity-state health operation', async () => {
  let seen;
  const repository = createDiiMasStateAuthorityRepository({
    endpoint: 'https://authority.example',
    serviceToken: token,
    fetchImpl: async (url) => {
      seen = String(url);
      return Response.json({ ok: true, result: { status: 'ready', blockers: [] } });
    },
  });
  const result = await repository.healthCheck();
  assert.equal(result.status, 'ready');
  assert.equal(seen, 'https://authority.example/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState');
});
