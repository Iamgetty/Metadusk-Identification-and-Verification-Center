import { timingSafeEqual } from 'node:crypto';

const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$/;

function safeText(value, fallback) {
  return String(value ?? fallback).replace(/[\r\n\u0000-\u001f\u007f]/g, ' ').slice(0, 180);
}

function validEmail(value) {
  return typeof value === 'string' && value.length <= 254 && EMAIL.test(value);
}

/**
 * Stateless Resend email adapter. The default onboarding@resend.dev sender is
 * Resend's shared testing sender; Resend restricts its recipients to the
 * account's verified address. A verified Metadusk domain can replace it later.
 */
export function createEmailDeliveryProvider({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const apiKey = env.IDENTITY_RESEND_API_KEY;
  const from = env.IDENTITY_EMAIL_FROM ?? 'onboarding@resend.dev';
  if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 4096 ||
      /[\r\n]/.test(apiKey)) {
    throw new TypeError('IDENTITY_RESEND_API_KEY must contain a valid Resend API key.');
  }
  if (!validEmail(from)) throw new TypeError('IDENTITY_EMAIL_FROM must be a valid sender address.');
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');

  const request = async (path, { method = 'GET', payload } = {}) => {
    const response = await fetchImpl(new URL(path, 'https://api.resend.com'), {
      method,
      headers: {
        Authorization: 'Bearer ' + apiKey,
        Accept: 'application/json',
        ...(payload ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(payload ? { body: JSON.stringify(payload) } : {}),
      signal: AbortSignal.timeout(8000),
      redirect: 'error',
    });
    if (!response.ok) {
      // Do not expose provider response bodies, recipient data, or credentials.
      throw new Error('Resend email request failed with HTTP ' + response.status + '.');
    }
    return response.status === 204 ? {} : response.json();
  };

  const send = async (payload, purpose) => {
    if (!payload || !validEmail(payload.email) ||
        typeof payload.token !== 'string' || !/^[A-Za-z0-9_-]{40,256}$/.test(payload.token)) {
      throw new TypeError('A valid recipient and opaque account-security token are required.');
    }
    const reset = purpose === 'password_reset';
    const subject = reset ? 'Reset your Metadusk Identity password' : 'Verify your Metadusk Identity email';
    const text = [
      'Hello ' + safeText(payload.displayName, 'there') + ',',
      '',
      reset ? 'A password reset was requested for your Metadusk Identity account.' :
        'Verify the email address associated with your Metadusk Identity account.',
      '',
      'Your one-time security token is: ' + payload.token,
      'Expires: ' + safeText(payload.expiresAt, 'the stated expiry'),
      '',
      'If you did not request this, you can ignore this message.',
      'Metadusk Identity',
    ].join('\n');
    return request('/emails', {
      method: 'POST',
      payload: {
        from,
        to: [payload.email],
        subject,
        text,
        tags: [
          { name: 'service', value: 'metadusk-identity' },
          { name: 'purpose', value: purpose },
        ],
      },
    });
  };

  return Object.freeze({
    sendPasswordReset: payload => send(payload, 'password_reset'),
    sendEmailVerification: payload => send(payload, 'email_verification'),
    async healthCheck() {
      try {
        await request('/domains');
        return true;
      } catch {
        return false;
      }
    },
  });
}
