import { createHash } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });

function requiredText(value, name, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
  }
}

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (!value || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError('Registration identity must contain only JSON values.');
  }
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}

function fingerprint(input) {
  return createHash('sha256').update(canonical({
    principalType: input.principalType,
    identity: input.identity,
  }), 'utf8').digest();
}

function validateInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('Registration input is required.');
  requiredText(input.tenantId, 'tenantId', 256);
  requiredText(input.clientId, 'clientId', 256);
  requiredText(input.registrationRequestRef, 'registrationRequestRef', 256);
  if (input.principalType !== 'person') throw new TypeError('Only person registration is supported by this repository.');
  if (!input.identity || typeof input.identity !== 'object' || Array.isArray(input.identity)) {
    throw new TypeError('A normalized registration identity is required.');
  }
  canonical(input.identity);
}

/**
 * Durable, transaction-scoped MAS registration idempotency for DII.
 *
 * createPrincipal must create the DII principal using the supplied transaction
 * client and return { principalRef, subjectRef }. It must not open another
 * connection, perform network I/O, or commit. The principal, registration row,
 * and audit event are committed or rolled back together.
 */
export class PostgresDiiMasRegistrationRepository {
  constructor(pool, { authorityId, createPrincipal } = {}) {
    if (!pool || typeof pool.connect !== 'function') throw new TypeError('A PostgreSQL pool with connect() is required.');
    requiredText(authorityId, 'authorityId', 128);
    if (typeof createPrincipal !== 'function') {
      throw new TypeError('A transaction-scoped DII principal creator is required.');
    }
    this.pool = pool;
    this.authorityId = authorityId;
    this.createPrincipal = createPrincipal;
  }

  async healthCheck() {
    try {
      await this.pool.query('SELECT 1 FROM dii_mas_registration_requests LIMIT 1');
      return true;
    } catch { return false; }
  }

  async registerOrRecover(input) {
    validateInput(input);
    const requestFingerprint = fingerprint(input);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const inserted = await client.query(
        `INSERT INTO dii_mas_registration_requests
          (mas_authority_id,tenant_id,client_id,registration_request_ref,request_fingerprint,status)
         VALUES($1,$2,$3,$4,$5,'processing')
         ON CONFLICT ON CONSTRAINT dii_mas_registration_once DO NOTHING
         RETURNING registration_request_ref`,
        [this.authorityId, input.tenantId, input.clientId, input.registrationRequestRef, requestFingerprint],
      );

      if (inserted.rows.length === 0) {
        const existing = await client.query(
          `SELECT request_fingerprint,status,principal_ref,subject_ref
             FROM dii_mas_registration_requests
            WHERE mas_authority_id=$1 AND tenant_id=$2 AND client_id=$3 AND registration_request_ref=$4
            FOR UPDATE`,
          [this.authorityId, input.tenantId, input.clientId, input.registrationRequestRef],
        );
        const row = existing.rows[0];
        if (!row) throw fail('Registration idempotency record disappeared during conflict recovery.', 'DII_REGISTRATION_STATE_LOST');
        if (!row.request_fingerprint.equals(requestFingerprint)) {
          await client.query('COMMIT');
          return Object.freeze({
            tenantId: input.tenantId, clientId: input.clientId,
            registrationRequestRef: input.registrationRequestRef, status: 'conflict',
          });
        }
        if (row.status !== 'complete' || !row.principal_ref || !row.subject_ref) {
          throw fail('Registration record is not in a recoverable terminal state.', 'DII_REGISTRATION_STATE_INVALID');
        }
        await client.query('COMMIT');
        return Object.freeze({
          tenantId: input.tenantId, clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef, status: 'already_processed',
          principalRef: row.principal_ref, subjectRef: row.subject_ref,
        });
      }

      const principal = await this.createPrincipal(Object.freeze({
        client, authorityId: this.authorityId, input,
      }));
      requiredText(principal?.principalRef, 'principalRef', 512);
      requiredText(principal?.subjectRef, 'subjectRef', 512);

      await client.query(
        `UPDATE dii_mas_registration_requests
            SET status='complete',principal_ref=$5,subject_ref=$6,completed_at=now()
          WHERE mas_authority_id=$1 AND tenant_id=$2 AND client_id=$3 AND registration_request_ref=$4`,
        [this.authorityId, input.tenantId, input.clientId, input.registrationRequestRef,
          principal.principalRef, principal.subjectRef],
      );
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES(NULL,'mas.identity.registered','identity',$1,$2::jsonb)`,
        [principal.principalRef, JSON.stringify({
          authorityId: this.authorityId, tenantId: input.tenantId, clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef, subjectRef: principal.subjectRef,
        })],
      );
      await client.query('COMMIT');
      return Object.freeze({
        tenantId: input.tenantId, clientId: input.clientId,
        registrationRequestRef: input.registrationRequestRef, status: 'created',
        principalRef: principal.principalRef, subjectRef: principal.subjectRef,
      });
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* preserve the original failure */ }
      throw error;
    } finally {
      client.release();
    }
  }
}
