/**
 * TTL cache for secret-manager values. Expired credentials are never served
 * during a failed refresh. Concurrent refreshes share one load.
 */
export function createExpiringSecretCache({ load, ttlMs = 60_000, now = Date.now } = {}) {
  if (typeof load !== 'function') throw new TypeError('A secret loader is required.');
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > 300_000) {
    throw new TypeError('Secret cache TTL must be between 1 and 300 seconds.');
  }
  if (typeof now !== 'function') throw new TypeError('A clock function is required.');
  let value;
  let expiresAt = 0;
  let pending;
  return Object.freeze({
    async get() {
      if (value !== undefined && now() < expiresAt) return value;
      if (!pending) {
        pending = Promise.resolve().then(load).then(next => {
          if (typeof next !== 'string' || next.length < 1) {
            throw new TypeError('Secret loader returned an invalid value.');
          }
          value = next;
          expiresAt = now() + ttlMs;
          return value;
        }).finally(() => { pending = undefined; });
      }
      return pending;
    },
    clear() {
      value = undefined;
      expiresAt = 0;
    },
  });
}
