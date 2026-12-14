import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createEmailDeliveryProvider } from '../src/cloudflare-email-delivery-provider.mjs';

test('DII email verification uses a purpose-bound assertion and stable idempotency key', async () => {
  const calls = [];
  const signedDigests = [];
  const provider = createEmailDeliveryProvider({
    env: { IDENTITY_EMAIL_RELAY_URL: 'https://relay.example/send' },
    oidcProvider: { signRelayAssertion: (purpose, digest) => { signedDigests.push({ purpose, digest }); return 'signed-' + purpose; } },
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return Response.json({ accepted: true, messageId: 'synthetic-message' });
    },
  });
  const payload = { email: 'user@example.test', displayName: 'Test User', token: 'A'.repeat(48), expiresAt: 'in 10 minutes' };
  const result = await provider.sendEmailVerification(payload);
  assert.deepEqual(result, { accepted: true, messageId: 'synthetic-message' });
  assert.equal(calls[0].url, 'https://relay.example/send');
  assert.equal(calls[0].options.headers.authorization, 'Bearer signed-email_verification');
  const body = JSON.parse(calls[0].options.body);
  assert.equal(body.to, payload.email);
  assert.equal(body.purpose, 'email_verification');
  assert.match(body.idempotencyKey, /^dii-[a-f0-9]{64}$/);
  assert.match(body.text, /A{48}/);
  assert.deepEqual(signedDigests[0], {
    purpose: 'email_verification',
    digest: createHash('sha256').update(calls[0].options.body).digest('hex'),
  });
  await provider.sendEmailVerification(payload);
  assert.equal(JSON.parse(calls[1].options.body).idempotencyKey, body.idempotencyKey);
});

test('DII password reset and readiness use separate purpose-bound assertions', async () => {
  const calls = [];
  const provider = createEmailDeliveryProvider({
    env: { IDENTITY_EMAIL_RELAY_URL: 'http://dii-email-egress:8080/send' },
    oidcProvider: { signRelayAssertion: purpose => 'signed-' + purpose },
    fetchImpl: async (url, options = {}) => {
      calls.push({ url, options });
      return Response.json({ configured: true, resendReady: true });
    },
  });
  await provider.sendPasswordReset({ email: 'user@example.test', displayName: 'Test User', token: 'B'.repeat(48) });
  assert.equal(calls[0].options.headers.authorization, 'Bearer signed-password_reset');
  assert.equal(JSON.parse(calls[0].options.body).purpose, 'password_reset');
  assert.equal(calls[0].options.body && createHash('sha256').update(calls[0].options.body).digest('hex').length, 64);
  assert.equal(await provider.healthCheck(), true);
  assert.equal(calls[1].url, 'http://dii-email-egress:8080/health/provider');
  assert.equal(calls[1].options.headers.authorization, 'Bearer signed-email_provider_check');
});

test('DII email provider rejects invalid payloads and relay URLs', async () => {
  const provider = createEmailDeliveryProvider({
    env: { IDENTITY_EMAIL_RELAY_URL: 'https://relay.example/send' },
    oidcProvider: { signRelayAssertion: () => 'signed' },
    fetchImpl: async () => Response.json({ accepted: true }),
  });
  await assert.rejects(provider.sendEmailVerification({ email: 'invalid', token: 'A'.repeat(48) }), /valid recipient/);
  assert.throws(() => createEmailDeliveryProvider({
    env: { IDENTITY_EMAIL_RELAY_URL: 'http://relay.example/send' },
    oidcProvider: { signRelayAssertion: () => 'signed' },
    fetchImpl: async () => Response.json({}),
  }), /valid Cloudflare email relay URL/);
});
