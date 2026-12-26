import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createHttpPortableIdentityCredentialAuthority } from '../adapters/http-portable-identity-credential-authority.mjs';
import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
} from '../src/portable-identity-credential-authority-contract.mjs';

const env = {
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL: 'https://authority.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN: 'a'.repeat(48),
};

function response(result, status = 200) {
  const body = Buffer.from(JSON.stringify({ ok: true, result }));
  return new Response(Readable.toWeb(Readable.from([body])), {
    status,
    headers: { 'content-type': 'application/json', 'content-length': String(body.length) },
  });
}

test('requires an HTTPS endpoint and secret-managed bearer token', () => {
  assert.throws(() => createHttpPortableIdentityCredentialAuthority({
    env: { ...env, IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL: 'http://authority.example.test' },
  }), /HTTPS/);
  assert.throws(() => createHttpPortableIdentityCredentialAuthority({
    env: { ...env, IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN: 'short' },
  }), /secret manager/);
});

test('implements every authority operation over bounded no-redirect HTTPS requests', async () => {
  const calls = [];
  const authority = createHttpPortableIdentityCredentialAuthority({
    env,
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      return response({ status: 'ready', contractVersion: PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
        guarantees: Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.map(name => [name, true])) });
    },
  });
  assert.equal(authority.contractVersion, PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION);
  assert.equal(authority.guarantees.durableState, undefined,
    'production guarantees must not be declared before live readiness');
  assert.equal(await authority.healthCheck({ tenantId: 'tenant-a' }), true);
  assert.equal(authority.guarantees.durableState, true);
  await authority.registerCredential({ tenantId: 'tenant-a', idempotencyKey: 'case-0001' });
  await authority.readAuditHistory({ tenantId: 'tenant-a', limit: 10 });
  await authority.verifyAuditHistory({ tenantId: 'tenant-a', receiptId: 'receipt-0001' });
  assert.equal(calls.length, 4);
  assert.match(calls[1].url, /registerCredential$/);
  assert.match(calls[2].url, /readAuditHistory$/);
  assert.match(calls[3].url, /verifyAuditHistory$/);
  assert.equal(calls[1].options.redirect, 'error');
  assert.equal(calls[1].options.headers.authorization, 'Bearer ' + env.IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN);
  assert.equal(calls[1].options.headers['idempotency-key'], 'case-0001');
});

test('fails closed on tenant omission, HTTP errors, invalid envelopes and transport failures', async () => {
  const authority = createHttpPortableIdentityCredentialAuthority({ env, fetchImpl: async () => response({}) });
  await assert.rejects(() => authority.registerCredential({}), /tenant-scoped/);
  const unavailable = createHttpPortableIdentityCredentialAuthority({
    env, fetchImpl: async () => response({}, 503),
  });
  await assert.rejects(() => unavailable.registerCredential({ tenantId: 'tenant-a' }), /rejected/);
  const badEnvelope = createHttpPortableIdentityCredentialAuthority({
    env, fetchImpl: async () => new Response(JSON.stringify({ result: {} }), { status: 200 }),
  });
  await assert.rejects(() => badEnvelope.registerCredential({ tenantId: 'tenant-a' }), /invalid response envelope/);
  const transport = createHttpPortableIdentityCredentialAuthority({
    env, fetchImpl: async () => { throw new Error('private transport details'); },
  });
  await assert.rejects(() => transport.registerCredential({ tenantId: 'tenant-a' }), /unavailable/);
});


test('bounds streamed authority responses and rejects malformed UTF-8', async () => {
  let cancelled = false;
  const oversized = createHttpPortableIdentityCredentialAuthority({
    env,
    fetchImpl: async () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(524289)); },
      cancel() { cancelled = true; },
    })),
  });
  await assert.rejects(() => oversized.registerCredential({ tenantId: 'tenant-a' }),
    /exceeded the permitted size/);
  assert.equal(cancelled, true);
  const malformed = createHttpPortableIdentityCredentialAuthority({
    env, fetchImpl: async () => new Response(new Uint8Array([0xc3, 0x28])),
  });
  await assert.rejects(() => malformed.registerCredential({ tenantId: 'tenant-a' }));
});

test('rejects declared oversized responses before parsing', async () => {
  let cancelled = false;
  const authority = createHttpPortableIdentityCredentialAuthority({
    env,
    fetchImpl: async () => new Response(new ReadableStream({
      start() {},
      cancel() { cancelled = true; },
    }), { headers: { 'content-length': '524289' } }),
  });
  await assert.rejects(() => authority.registerCredential({ tenantId: 'tenant-a' }),
    /exceeded the permitted size/);
  assert.equal(cancelled, true);
});
