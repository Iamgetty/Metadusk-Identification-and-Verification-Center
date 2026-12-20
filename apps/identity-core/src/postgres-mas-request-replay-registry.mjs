import { createHash } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });

function requiredText(value, name, max) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
    throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
  }
}

function epochDate(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError(name + ' must be Unix epoch seconds.');
  const date = new Date(value * 1000);
  if (!Number.isFinite(date.getTime())) throw new TypeError(name + ' is outside the supported date range.');
  return date;
}

/**
 * PostgreSQL-backed one-time correlation guard for verified MAS HTTP requests.
 * Call only after mTLS, RFC 9421, raw-body digest and freshness verification.
 * A successful insert consumes the correlation ID atomically across DII instances.
 */
export class PostgresMasRequestReplayRegistry {
  constructor(pool, { authorityId } = {}) {
    if (!pool || typeof pool.query !== 'function') throw new TypeError('A PostgreSQL pool is required.');
    requiredText(authorityId, 'authorityId', 128);
    this.pool = pool;
    this.authorityId = authorityId;
  }

  async healthCheck() {
    try {
      await this.pool.query('SELECT 1 FROM mas_request_replay_markers LIMIT 1');
      return true;
    } catch { return false; }
  }

  async consume({ keyId, correlationId, signatureCreated, signatureExpires, rawBody } = {}) {
    requiredText(keyId, 'keyId', 256);
    requiredText(correlationId, 'correlationId', 256);
    const createdAt = epochDate(signatureCreated, 'signatureCreated');
    const expiresAt = epochDate(signatureExpires, 'signatureExpires');
    if (expiresAt <= createdAt) throw new TypeError('Signature expiry must be later than signature creation.');
    if (!(rawBody instanceof Uint8Array)) throw new TypeError('Exact verified raw request body bytes are required.');
    const bodyDigest = createHash('sha256').update(rawBody).digest();
    const { rows } = await this.pool.query(
      `INSERT INTO mas_request_replay_markers
        (mas_authority_id,key_id,correlation_id,signature_created_at,signature_expires_at,request_body_sha256)
       VALUES($1,$2,$3,$4,$5,$6)
       ON CONFLICT ON CONSTRAINT mas_request_replay_once DO NOTHING
       RETURNING correlation_id`,
      [this.authorityId, keyId, correlationId, createdAt, expiresAt, bodyDigest],
    );
    return rows.length === 1;
  }

  /**
   * Retention is explicit: callers may prune only before a policy-approved
   * cutoff. The registry never invents clock-skew or replay-retention values.
   */
  async pruneExpired({ safeBefore } = {}) {
    if (!(safeBefore instanceof Date) || !Number.isFinite(safeBefore.getTime())) {
      throw new TypeError('A policy-approved safeBefore Date is required.');
    }
    const { rowCount } = await this.pool.query(
      'DELETE FROM mas_request_replay_markers WHERE signature_expires_at < $1',
      [safeBefore],
    );
    return rowCount ?? 0;
  }
}
