import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import worker from '../cloudflare/metadusk-dii-email-relay.mjs';

const issuer = 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc';
const jwksUrl = issuer + '/jwks';
const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const publicJwk = { ...pair.publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'ES384', kid: 'test-dii-key' };
function relayAssertion(purpose, overrides = {}, bodySha256 = null) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'ES384', typ: 'JWT', kid: publicJwk.kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    iss: issuer, sub: 'metadusk-dii-identity', aud: 'metadusk-dii-email-relay',
    purpose, iat: now, exp: now + 60, jti: 'test-jti-01234567890123456789',
    ...(bodySha256 ? { body_sha256: bodySha256 } : {}), ...overrides,
  })).toString('base64url');
  const input = header + '.' + payload;
  const signer = createSign('SHA384');
  signer.update(input);
  signer.end();
  const signature = signer.sign({ key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return 'Bearer ' + input + '.' + signature;
}
const env = { RESEND_API_KEY: 're_test_synthetic_api_key', DII_OIDC_ISSUER: issuer, DII_EMAIL_FROM: 'Metadusk Identity <identity@example.com>' };

test('relay rejects unauthenticated and malformed email requests before contacting Resend', async () => {
  const denied = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ to: 'delivered@resend.dev', subject: 'Verify', text: 'Test', purpose: 'email_verification', idempotencyKey: 'dii-' + 'a'.repeat(64) }),
  }), env);
  assert.equal(denied.status, 401);
  const malformed = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST', headers: { authorization: relayAssertion('email_verification'), 'content-type': 'application/json' },
    body: JSON.stringify({ to: 'not-an-email', subject: 'test', text: 'test', purpose: 'email_verification', idempotencyKey: 'bad' }),
  }), env);
  assert.equal(malformed.status, 400);
});

test('relay verifies DII ES384 assertions and forwards only the allowed transactional email to Resend', async t => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options = {}) => {
    const target = String(url);
    calls.push({ url: target, options });
    if (target === jwksUrl) return Response.json({ keys: [publicJwk] });
    if (target === 'https://api.resend.com/emails') {
      assert.equal(options.headers.authorization, 'Bearer ' + env.RESEND_API_KEY);
      assert.match(options.headers['Idempotency-Key'], /^dii-[a-f0-9]{64}$/);
      const body = JSON.parse(options.body);
      assert.equal(body.from, env.DII_EMAIL_FROM);
      assert.deepEqual(body.to, ['person@example.com']);
      assert.equal(body.subject, 'Verify');
      assert.equal(body.text, 'Test message');
      return Response.json({ id: 'resend-synthetic-message' });
    }
    throw new Error('Unexpected outbound request');
  });
  const requestBody = JSON.stringify({
    to: 'person@example.com', subject: 'Verify', text: 'Test message', purpose: 'email_verification',
    idempotencyKey: 'dii-' + 'a'.repeat(64)
  });
  const bodySha256 = createHash('sha256').update(requestBody).digest('hex');
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { authorization: relayAssertion('email_verification', {}, bodySha256), 'content-type': 'application/json' },
    body: requestBody,
  }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { accepted: true, messageId: 'resend-synthetic-message' });
  assert.equal(calls.filter(call => call.url === jwksUrl).length, 1);
  assert.equal(calls.filter(call => call.url === 'https://api.resend.com/emails').length, 1);
});

test('relay readiness validates DII assertion and reports Resend configuration without sending', async t => {
  t.mock.method(globalThis, 'fetch', async url => {
    if (String(url) === jwksUrl) return Response.json({ keys: [publicJwk] });
    throw new Error('No provider request expected for readiness.');
  });
  const response = await worker.fetch(new Request('https://relay.example/health/provider', {
    headers: { authorization: relayAssertion('email_provider_check') },
  }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { configured: true, resendReady: true });
});

test('relay rejects signed assertions with the wrong purpose', async () => {
  const response = await worker.fetch(new Request('https://relay.example/health/provider', {
    headers: { authorization: relayAssertion('password_reset') },
  }), env);
  assert.equal(response.status, 401);
});

test('relay enforces the request body limit when Content-Length is absent', async () => {
  const oversized = new Uint8Array(16001);
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(oversized);
      controller.close();
    },
  });
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    duplex: 'half',
  }), env);
  assert.equal(response.status, 413);
});


test('relay fails closed when the shared Metadusk OIDC issuer is missing or misconfigured', async () => {
  const missing = await worker.fetch(new Request('https://relay.example/health'), {
    RESEND_API_KEY: env.RESEND_API_KEY,
  });
  assert.equal(missing.status, 503);
  const missingBody = await missing.json();
  assert.equal(missingBody.jwksAvailable, false);
  assert.equal(missingBody.issuerConfigured, false);

  const legacy = await worker.fetch(new Request('https://relay.example/health'), {
    ...env,
    DII_OIDC_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
  });
  assert.equal(legacy.status, 503);
  const legacyBody = await legacy.json();
  assert.equal(legacyBody.jwksAvailable, false);
});

test('relay rejects assertions signed with a non-shared issuer', async () => {
  const response = await worker.fetch(new Request('https://relay.example/health/provider', {
    headers: { authorization: relayAssertion('email_provider_check', { iss: 'https://wrong.example/aws-email-oidc' }) },
  }), env);
  assert.equal(response.status, 401);
});

test('relay fails closed when a verified-domain Metadusk sender is not configured', async () => {
  const response = await worker.fetch(new Request('https://relay.example/health'), {
    RESEND_API_KEY: env.RESEND_API_KEY,
    DII_OIDC_ISSUER: issuer,
  });
  assert.equal(response.status, 503);
  const body = await response.json();
  assert.equal(body.configured, false);
  assert.equal(body.resendConfigured, true);
});

test('relay rejects malformed sender configuration before attempting Resend delivery', async () => {
  const requestBody = JSON.stringify({
    to: 'person@example.com', subject: 'Verify', text: 'Test message',
    purpose: 'email_verification', idempotencyKey: 'dii-' + 'c'.repeat(64),
  });
  const bodySha256 = createHash('sha256').update(requestBody).digest('hex');
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { authorization: relayAssertion('email_verification', {}, bodySha256), 'content-type': 'application/json' },
    body: requestBody,
  }), { ...env, DII_EMAIL_FROM: 'Founder@trademate.cfd' });
  assert.equal(response.status, 503);
});

test('relay rejects a modified recipient or message body under a valid assertion', async () => {
  const signedBody = JSON.stringify({
    to: 'approved@example.com', subject: 'Verify', text: 'Original message',
    purpose: 'email_verification', idempotencyKey: 'dii-' + 'd'.repeat(64),
  });
  const bodySha256 = createHash('sha256').update(signedBody).digest('hex');
  const modifiedBody = JSON.stringify({
    to: 'different@example.com', subject: 'Verify', text: 'Modified message',
    purpose: 'email_verification', idempotencyKey: 'dii-' + 'd'.repeat(64),
  });
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { authorization: relayAssertion('email_verification', {}, bodySha256), 'content-type': 'application/json' },
    body: modifiedBody,
  }), env);
  assert.equal(response.status, 401);
});


test('relay suppresses rejected Resend diagnostics and cancels the unread provider response', async t => {
  let providerBodyCancelled = false;
  const privateDiagnostic = 'private-provider-account-token-recipient@example.com';
  t.mock.method(globalThis, 'fetch', async (url, options = {}) => {
    if (String(url) === jwksUrl) return Response.json({ keys: [publicJwk] });
    assert.equal(String(url), 'https://api.resend.com/emails');
    assert.equal(options.redirect, 'manual');
    return new Response(new ReadableStream({
      start(controller) { controller.enqueue(new TextEncoder().encode(privateDiagnostic)); },
      cancel() { providerBodyCancelled = true; },
    }), { status: 502, headers: { 'content-type': 'text/plain' } });
  });
  const requestBody = JSON.stringify({
    to: 'person@example.com', subject: 'Verify', text: 'Test message',
    purpose: 'email_verification', idempotencyKey: 'dii-' + 'e'.repeat(64),
  });
  const bodySha256 = createHash('sha256').update(requestBody).digest('hex');
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { authorization: relayAssertion('email_verification', {}, bodySha256), 'content-type': 'application/json' },
    body: requestBody,
  }), env);
  assert.equal(response.status, 502);
  const body = await response.text();
  assert.equal(body, 'Email delivery failed');
  assert.equal(body.includes(privateDiagnostic), false);
  assert.equal(providerBodyCancelled, true);
});

test('relay suppresses malformed successful Resend response bodies', async t => {
  const privateDiagnostic = 'private-resend-response-token';
  t.mock.method(globalThis, 'fetch', async url => {
    if (String(url) === jwksUrl) return Response.json({ keys: [publicJwk] });
    return new Response(privateDiagnostic, { status: 200, headers: { 'content-type': 'application/json' } });
  });
  const requestBody = JSON.stringify({
    to: 'person@example.com', subject: 'Verify', text: 'Test message',
    purpose: 'email_verification', idempotencyKey: 'dii-' + 'f'.repeat(64),
  });
  const bodySha256 = createHash('sha256').update(requestBody).digest('hex');
  const response = await worker.fetch(new Request('https://relay.example/send', {
    method: 'POST',
    headers: { authorization: relayAssertion('email_verification', {}, bodySha256), 'content-type': 'application/json' },
    body: requestBody,
  }), env);
  assert.equal(response.status, 502);
  const body = await response.text();
  assert.equal(body, 'Email delivery failed');
  assert.equal(body.includes(privateDiagnostic), false);
});
