import { createHash } from 'node:crypto';
import { createAwsWorkloadOidc } from './aws-workload-oidc.mjs';

const clean = (value, fallback) => String(value ?? fallback).replace(/[\r\n\u0000-\u001f\u007f]/g, ' ').slice(0, 180);
const validEmail = value => typeof value === 'string' && value.length <= 254 &&
  /^[A-Za-z0-9.!#$%&'*+/=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$/.test(value);

/** DII sends purpose-bound, short-lived assertions through its fixed Cloudflare-to-Resend relay. */
export function createEmailDeliveryProvider({ env = process.env, fetchImpl = globalThis.fetch, oidcProvider } = {}) {
  const endpoint = env.IDENTITY_EMAIL_RELAY_URL;
  const oidc = oidcProvider ?? createAwsWorkloadOidc({ env });
  const validEndpoint = typeof endpoint === 'string' && (
    /^https:\/\/[a-z0-9.-]+\/send$/.test(endpoint) || endpoint === 'http://dii-email-egress:8080/send'
  );
  if (!validEndpoint || typeof fetchImpl !== 'function' || typeof oidc?.signRelayAssertion !== 'function') {
    throw new TypeError('A valid Cloudflare email relay URL and DII workload signer are required.');
  }

  const send = async (payload, purpose) => {
    if (!payload || !validEmail(payload.email) || typeof payload.token !== 'string' ||
        !/^[A-Za-z0-9_-]{40,256}$/.test(payload.token)) {
      throw new TypeError('A valid recipient and opaque account-security token are required.');
    }
    const reset = purpose === 'password_reset';
    const text = [
      'Hello ' + clean(payload.displayName, 'there') + ',', '',
      reset ? 'A password reset was requested for your Metadusk Identity account.' :
        'Verify the email address associated with your Metadusk Identity account.',
      '', 'Your one-time security token is: ' + payload.token,
      'Expires: ' + clean(payload.expiresAt, 'the stated expiry'), '',
      'If you did not request this, you can ignore this message.', 'Metadusk Identity'
    ].join('\n');
    // The opaque token is hashed, never persisted or logged, to make safe retries idempotent.
    const idempotencyKey = 'dii-' + createHash('sha256')
      .update(purpose + ':' + payload.email.toLowerCase() + ':' + payload.token)
      .digest('hex');
    const requestBody = JSON.stringify({
      to: payload.email,
      subject: reset ? 'Reset your Metadusk Identity password' : 'Verify your Metadusk Identity email',
      text,
      purpose,
      idempotencyKey
    });
    const bodySha256 = createHash('sha256').update(requestBody).digest('hex');
    const assertion = await oidc.signRelayAssertion(purpose, bodySha256);
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + assertion, 'content-type': 'application/json' },
      body: requestBody,
      signal: AbortSignal.timeout(8000),
      redirect: 'error'
    });
    if (!response.ok) throw new Error('DII email relay failed with HTTP ' + response.status + '.');
    return response.json();
  };

  return Object.freeze({
    sendPasswordReset: payload => send(payload, 'password_reset'),
    sendEmailVerification: payload => send(payload, 'email_verification'),
    async healthCheck() {
      try {
        const assertion = await oidc.signRelayAssertion('email_provider_check');
        const response = await fetchImpl(endpoint.replace(/\/send$/, '/health/provider'), {
          headers: { authorization: 'Bearer ' + assertion },
          signal: AbortSignal.timeout(10000),
          redirect: 'error'
        });
        if (!response.ok) return false;
        const result = await response.json();
        return result.configured === true && result.resendReady === true;
      } catch { return false; }
    }
  });
}
