import { createHash } from 'node:crypto';

/**
 * Bounded process-local throttling for explicitly non-durable standalone DII
 * and ephemeral staging preview. It is single-instance only, not distributed.
 */
export function createEphemeralAccountSecurityRateLimiter({ now = () => Date.now(), maxEntries = 10_000 } = {}) {
  if (typeof now !== 'function' || !Number.isSafeInteger(maxEntries) || maxEntries < 100 || maxEntries > 100_000) {
    throw new TypeError('Invalid ephemeral rate-limiter configuration.');
  }
  const windows = new Map();
  const digest = value => createHash('sha256').update(value, 'utf8').digest('hex');
  const limiter = async ({ action, subject = null, requestContext = {} } = {}) => {
    if (typeof action !== 'string' || !/^[a-z][a-z0-9_-]{0,63}$/.test(action)) return false;
    const ip = requestContext?.ipAddress;
    if (typeof ip !== 'string' || ip.length < 1 || ip.length > 128) return false;
    const policy = action === 'authentication_login' || action.startsWith('mfa_')
      ? { limit: 10, windowMs: 15 * 60_000 }
      : action.startsWith('password_reset') || action.startsWith('email_verification')
        ? { limit: 5, windowMs: 60 * 60_000 }
        : action === 'identity_registration'
          ? { limit: 10, windowMs: 15 * 60_000 }
          : { limit: 30, windowMs: 15 * 60_000 };
    const key = digest([action, typeof subject === 'string' ? subject : '', ip].join('\0'));
    const current = now();
    for (const [entry, value] of windows) if (value.resetAt <= current) windows.delete(entry);
    let state = windows.get(key);
    if (!state || state.resetAt <= current) {
      if (windows.size >= maxEntries && !windows.has(key)) return false;
      state = { count: 0, resetAt: current + policy.windowMs };
    }
    state.count += 1;
    windows.set(key, state);
    return state.count <= policy.limit;
  };
  limiter.healthCheck = async () => true;
  limiter.close = async () => { windows.clear(); };
  return limiter;
}
