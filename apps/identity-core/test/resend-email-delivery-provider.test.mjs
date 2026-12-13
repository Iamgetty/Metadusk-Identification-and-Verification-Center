import test from 'node:test';
import assert from 'node:assert/strict';
import { createEmailDeliveryProvider } from '../src/resend-email-delivery-provider.mjs';

const env = { IDENTITY_RESEND_API_KEY: 're_test_key_for_unit_tests_1234567890' };
const payload = {
  email: 'verified-recipient@example.com',
  token: 'A'.repeat(48),
  displayName: 'Test User',
  expiresAt: '2026-12-13T12:00:00.000Z',
};

test('Resend uses its shared testing sender by default and sends verification email', async () => {
  const calls = [];
  const provider = createEmailDeliveryProvider({
    env,
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      return new Response(JSON.stringify({ id: 'email_test_123' }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    },
  });

  await provider.sendEmailVerification(payload);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.resend.com/emails');
  assert.equal(calls[0].options.method, 'POST');
  assert.equal(calls[0].options.headers.Authorization, 'Bearer ' + env.IDENTITY_RESEND_API_KEY);
  const body = JSON.parse(calls[0].options.body);
  assert.equal(body.from, 'onboarding@resend.dev');
  assert.deepEqual(body.to, [payload.email]);
  assert.match(body.subject, /verify/i);
  assert.match(body.text, new RegExp(payload.token));
  assert.deepEqual(body.tags, [
    { name: 'service', value: 'metadusk-identity' },
    { name: 'purpose', value: 'email_verification' },
  ]);
});

test('Resend password reset uses the same testing sender and correct purpose', async () => {
  let sent;
  const provider = createEmailDeliveryProvider({
    env: { ...env, IDENTITY_EMAIL_FROM: 'onboarding@resend.dev' },
    fetchImpl: async (_url, options) => {
      sent = JSON.parse(options.body);
      return new Response(JSON.stringify({ id: 'email_test_456' }), { status: 200 });
    },
  });
  await provider.sendPasswordReset(payload);
  assert.equal(sent.from, 'onboarding@resend.dev');
  assert.match(sent.subject, /reset/i);
  assert.deepEqual(sent.tags[1], { name: 'purpose', value: 'password_reset' });
});

test('Resend health check validates API access without sending an email', async () => {
  const calls = [];
  const provider = createEmailDeliveryProvider({
    env,
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      return new Response(JSON.stringify({ data: [] }), { status: 200 });
    },
  });
  assert.equal(await provider.healthCheck(), true);
  assert.equal(calls[0].url, 'https://api.resend.com/domains');
  assert.equal(calls[0].options.method, 'GET');
});

test('Resend adapter rejects invalid credentials, sender, recipient and token', async () => {
  assert.throws(() => createEmailDeliveryProvider({ env: {} }), /IDENTITY_RESEND_API_KEY/);
  assert.throws(() => createEmailDeliveryProvider({
    env: { ...env, IDENTITY_EMAIL_FROM: 'not-an-email' },
  }), /IDENTITY_EMAIL_FROM/);
  const provider = createEmailDeliveryProvider({ env, fetchImpl: async () => {
    throw new Error('fetch should not run');
  } });
  await assert.rejects(provider.sendEmailVerification({ ...payload, email: 'bad' }), /valid recipient/);
  await assert.rejects(provider.sendEmailVerification({ ...payload, token: 'bad' }), /opaque account-security token/);
});

test('Resend errors do not disclose provider response bodies', async () => {
  const provider = createEmailDeliveryProvider({
    env,
    fetchImpl: async () => new Response('sensitive provider diagnostics', { status: 401 }),
  });
  await assert.rejects(provider.sendEmailVerification(payload), error => {
    assert.match(error.message, /HTTP 401/);
    assert.doesNotMatch(error.message, /sensitive provider diagnostics/);
    return true;
  });
});
