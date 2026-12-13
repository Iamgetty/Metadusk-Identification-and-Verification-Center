import test from 'node:test';
import assert from 'node:assert/strict';
import { createEmailDeliveryProvider } from '../src/aws-ses-email-delivery-provider.mjs';

const env = {
  AWS_REGION: 'eu-north-1',
  AWS_ACCESS_KEY_ID: 'AKIAEXAMPLE',
  AWS_SECRET_ACCESS_KEY: 'example-secret-for-tests-only',
  AWS_SESSION_TOKEN: 'example-session-token',
  IDENTITY_EMAIL_FROM: 'no-reply@identity.example.test',
};

test('AWS SES adapter signs requests and sends account security email', async () => {
  const calls = [];
  const provider = createEmailDeliveryProvider({
    env,
    clock: () => new Date('2026-12-04T12:00:00.000Z'),
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      return { ok: true, status: 200, json: async () => ({ MessageId: 'synthetic-message-id' }) };
    },
  });
  await provider.sendEmailVerification({
    email: 'person@example.test', token: 'A'.repeat(48),
    displayName: 'Test User', expiresAt: '2026-12-04T13:00:00Z',
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://email.eu-north-1.amazonaws.com/v2/email/outbound-emails');
  assert.match(calls[0].options.headers.authorization, /^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE\//);
  assert.equal(calls[0].options.headers['x-amz-security-token'], env.AWS_SESSION_TOKEN);
  const payload = JSON.parse(calls[0].options.body);
  assert.deepEqual(payload.Destination.ToAddresses, ['person@example.test']);
  assert.match(payload.Content.Simple.Body.Text.Data, /A{48}/);
  assert.doesNotMatch(JSON.stringify(calls[0].options.headers), /example-secret-for-tests-only/);
});

test('AWS SES adapter checks account API without sending email', async () => {
  const calls = [];
  const provider = createEmailDeliveryProvider({
    env,
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      return { ok: true, status: 200, json: async () => ({ ProductionAccessEnabled: true }) };
    },
  });
  assert.equal(await provider.healthCheck(), true);
  assert.equal(calls[0].options.method, 'GET');
  assert.equal(calls[0].url, 'https://email.eu-north-1.amazonaws.com/v2/email/account');
});

test('AWS SES adapter fails closed on missing credentials, invalid sender and failed delivery', async () => {
  assert.throws(() => createEmailDeliveryProvider({ env: { ...env, IDENTITY_EMAIL_FROM: 'invalid' } }), /valid verified sender/);
  const noCredentials = createEmailDeliveryProvider({
    env: { AWS_REGION: env.AWS_REGION, IDENTITY_EMAIL_FROM: env.IDENTITY_EMAIL_FROM },
  });
  assert.equal(await noCredentials.healthCheck(), false);
  const rejected = createEmailDeliveryProvider({
    env,
    fetchImpl: async () => ({ ok: false, status: 403, json: async () => ({}) }),
  });
  await assert.rejects(() => rejected.sendPasswordReset({
    email: 'person@example.test', token: 'B'.repeat(48),
  }), /AWS SES request failed with HTTP 403/);
});


test('AWS SES adapter retrieves short-lived credentials from an isolated ECS task endpoint', async () => {
  const calls = [];
  const taskEnv = {
    AWS_REGION: 'eu-north-1',
    AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/credentials/task',
    AWS_CONTAINER_AUTHORIZATION_TOKEN: 'test-task-token',
    IDENTITY_EMAIL_FROM: 'founder@identity.example.test',
  };
  const provider = createEmailDeliveryProvider({
    env: taskEnv,
    clock: () => new Date('2026-12-04T12:00:00.000Z'),
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      if (calls.length === 1) {
        return {
          ok: true, status: 200,
          json: async () => ({
            AccessKeyId: 'ASIAEXAMPLE',
            SecretAccessKey: 'temporary-secret',
            Token: 'temporary-session-token',
            Expiration: '2026-12-04T13:00:00.000Z',
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({ MessageId: 'test-message' }) };
    },
  });
  await provider.sendEmailVerification({
    email: 'founder@identity.example.test', token: 'C'.repeat(48),
    displayName: 'Staging Test', expiresAt: '2026-12-04T13:00:00Z',
  });
  assert.equal(calls[0].url, 'http://169.254.170.2/v2/credentials/task');
  assert.equal(calls[0].options.headers.Authorization, 'test-task-token');
  assert.ok(calls[1].options.headers.authorization.includes('Credential=ASIAEXAMPLE/'));
  assert.equal(calls[1].options.headers['x-amz-security-token'], 'temporary-session-token');
});

test('AWS SES adapter rejects arbitrary credential endpoints and expired task credentials', async () => {
  const base = {
    AWS_REGION: 'eu-north-1',
    IDENTITY_EMAIL_FROM: 'founder@identity.example.test',
  };
  assert.equal(await createEmailDeliveryProvider({
    env: { ...base, AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://example.com/credentials' },
    fetchImpl: async () => { throw new Error('must not fetch an untrusted endpoint'); },
  }).healthCheck(), false);

  assert.equal(await createEmailDeliveryProvider({
    env: { ...base, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/credentials/task' },
    fetchImpl: async () => ({
      ok: true, status: 200,
      json: async () => ({
        AccessKeyId: 'ASIAEXAMPLE', SecretAccessKey: 'temporary-secret',
        Token: 'temporary-session-token', Expiration: '2020-01-01T00:00:00.000Z',
      }),
    }),
  }).healthCheck(), false);
});


test('AWS SES adapter rejects complete and partial static credentials in production', async () => {
  const production = {
    AWS_REGION: 'eu-north-1',
    NODE_ENV: 'production',
    IDENTITY_EMAIL_FROM: 'founder@identity.example.test',
    AWS_ACCESS_KEY_ID: 'AKIASTATIC',
    AWS_SECRET_ACCESS_KEY: 'static-secret',
    AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/credentials/task',
  };
  const staticOnly = createEmailDeliveryProvider({
    env: production,
    fetchImpl: async () => { throw new Error('production must reject static credentials before fetching'); },
  });
  assert.equal(await staticOnly.healthCheck(), false);

  for (const partial of [
    { AWS_ACCESS_KEY_ID: 'AKIASTATIC' },
    { AWS_SECRET_ACCESS_KEY: 'static-secret' },
  ]) {
    const provider = createEmailDeliveryProvider({
      env: { ...production, AWS_SECRET_ACCESS_KEY: undefined, AWS_ACCESS_KEY_ID: undefined, ...partial },
      fetchImpl: async () => { throw new Error('partial static credentials must fail before fetching'); },
    });
    assert.equal(await provider.healthCheck(), false);
  }
});
