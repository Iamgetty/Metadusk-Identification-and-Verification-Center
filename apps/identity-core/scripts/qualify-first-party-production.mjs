import { createPublicKey, verify } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { createPostgresPool } from '../src/postgres-persistence.mjs';
import { assertLeastPrivilegeRuntimeRole } from '../src/postgres-runtime-role.mjs';
import { verifyMigrations } from '../src/migrations.mjs';
import { createAwsKmsSigningKeyProvider } from '../src/aws-kms-signing-provider.mjs';
import { createAwsWorkloadOidc } from '../src/aws-workload-oidc.mjs';
import { createEmailDeliveryProvider } from '../src/cloudflare-email-delivery-provider.mjs';

function add(checks, id, passed, detail) {
  checks.push(Object.freeze({ id, passed: passed === true, detail }));
}
async function probe(checks, id, detail, operation) {
  try { add(checks, id, await operation() === true, detail); }
  catch { add(checks, id, false, detail + ' Probe failed; provider errors and secrets were suppressed.'); }
}


export async function qualifyAuditWitness({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const endpointValue = env.DII_AUDIT_WITNESS_URL;
  const token = env.DII_AUDIT_WITNESS_TOKEN;
  const tenantId = env.DII_AUDIT_WITNESS_QUALIFICATION_TENANT_ID;
  if (typeof endpointValue !== 'string' || typeof token !== 'string' ||
      token.length < 32 || token.length > 4096 ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) return false;

  let endpoint;
  try { endpoint = new URL(endpointValue); } catch { return false; }
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password ||
      endpoint.search || endpoint.hash) return false;

  try {
    const base = endpoint.toString().replace(/\\/+$/g, '') + '/';
    const response = await fetchImpl(new URL('v1/dii/audit-witness/health', base), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body: JSON.stringify({ tenantId }),
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) { await response.body?.cancel(); return false; }
    const declared = response.headers?.get?.('content-length');
    if (declared && (!/^\\d+$/.test(declared) || Number(declared) > 8192)) {
      await response.body?.cancel();
      return false;
    }
    const bytes = await response.arrayBuffer();
    if (bytes.byteLength > 8192) return false;
    let envelope;
    try { envelope = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
    catch { return false; }
    const result = envelope?.result;
    return envelope?.ok === true && result?.status === 'ready' &&
      result.tenantId === tenantId &&
      result.atomicCompareAndSet === true && result.tenantIsolation === true &&
      result.durable === true && result.immutableArchive === true &&
      result.encryptedArchive === true && result.pointInTimeRecovery === true &&
      result.encryptedTable === true && result.archiveConsistent === true;
  } catch { return false; }
}

export async function qualifyFirstPartyProduction({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const checks = [];
  if (env.NODE_ENV !== 'production' || env.IDENTITY_RUNTIME_PROFILE !== 'first-party-production' ||
      env.IDENTITY_AUTHORITY !== 'metadusk' || env.IDENTITY_AUTO_MIGRATE !== 'false' ||
      env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'false') {
    add(checks, 'release-safety', false,
      'Qualification requires first-party-production, Metadusk authority, auto-migration disabled and release approval false.');
    return { passed: false, checks };
  }

  let pool, kms, oidc, email;
  try {
    await probe(checks, 'customer-postgres-connectivity', 'Customer PostgreSQL TLS connection and server identity were verified.', async () => {
      const url = env.IDENTITY_CUSTOMER_DATABASE_URL;
      if (!url) throw new Error('Missing customer database URL.');
      pool = await createPostgresPool({ connectionString: url, env, max: 2 });
      const result = await pool.query(`SELECT current_database() AS database_name,
        current_user AS role_name, current_setting('server_version_num') AS server_version_num,
        inet_server_addr()::text AS server_address`);
      const row = result.rows?.[0];
      if (!row || Number(row.server_version_num) < 140000 || !row.database_name || !row.role_name) return false;
      return true;
    });
    if (pool) {
      await probe(checks, 'customer-postgres-runtime-role', 'Connected runtime role is not owner, superuser, RLS bypass or cluster-wide reader/writer.', async () => {
        await assertLeastPrivilegeRuntimeRole(pool);
        return true;
      });
      await probe(checks, 'customer-postgres-schema-checksums', 'Every repository migration exists with the exact approved checksum; no schema changes were applied.', async () => {
        const result = await verifyMigrations(pool);
        return result.verified === true && result.versionsVerified.length > 0;
      });
      await probe(checks, 'customer-postgres-rls', 'Application tables expose row-level security and forced row-level security where the migration contract requires it.', async () => {
        const result = await pool.query(`SELECT count(*)::int AS total,
          count(*) FILTER (WHERE c.relrowsecurity)::int AS rls,
          count(*) FILTER (WHERE c.relforcerowsecurity)::int AS forced
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='public' AND c.relkind IN ('r','p')
          AND c.relname NOT IN ('identity_schema_migrations')
          AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='tenant_id' AND a.attnum>0 AND NOT a.attisdropped)`);
        const row = result.rows?.[0];
        return Boolean(row && row.total > 0 && row.rls === row.total && row.forced === row.total);
      });
    }

    await probe(checks, 'independent-audit-witness', 'Authenticated DII audit witness reports a consistent checkpoint and verified DynamoDB PITR, table encryption, S3 versioning, KMS encryption and COMPLIANCE retention.', async () => {
      return await qualifyAuditWitness({ env, fetchImpl });
    });

    await probe(checks, 'aws-kms-iam-key-policy', 'Dedicated DII workload federation can assume the approved AWS role and describe, inspect and sign with tenant-tagged Ed25519 keys under effective IAM and key policies.', async () => {
      if (!env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN || env.AWS_EC2_METADATA_DISABLED !== 'true') {
        throw new Error('First-party KMS qualification requires explicit web identity and disabled EC2 metadata fallback.');
      }
      kms = await createAwsKmsSigningKeyProvider({ env, fetchImpl });
      const active = kms.getActiveKey();
      const input = Buffer.from('dii-production-provider-qualification:' + Date.now()).toString('base64url') +
        '.' + Buffer.from(JSON.stringify({ purpose: 'qualification', exp: Math.floor(Date.now()/1000)+60 })).toString('base64url');
      const signature = Buffer.from(await kms.sign({ kid: active.kid, signingInput: input }), 'base64url');
      const publicKey = createPublicKey({ key: active.publicJwk, format: 'jwk' });
      return signature.length === 64 && verify(null, Buffer.from(input), publicKey, signature) && await kms.healthCheck();
    });

    await probe(checks, 'cloudflare-workload-oidc', 'Cloudflare Access signing-key discovery is healthy; the separate AWS KMS probe exercises actual DII workload token exchange and AWS STS role assumption.', async () => {
      oidc = createAwsWorkloadOidc({ env, fetchImpl });
      return await oidc.healthCheck() === true;
    });
    if (oidc) {
      await probe(checks, 'cloudflare-email-relay-provider', 'Authenticated Cloudflare relay health confirms configured delivery provider readiness.', async () => {
        email = createEmailDeliveryProvider({ env, fetchImpl, oidcProvider: oidc });
        return await email.healthCheck() === true;
      });
    }
  } finally {
    for (const provider of [email, oidc, kms]) {
      if (typeof provider?.close === 'function') { try { await provider.close(); } catch {} }
    }
    if (pool) { try { await pool.end(); } catch {} }
  }
  return Object.freeze({ passed: checks.length > 0 && checks.every(check => check.passed), checks: Object.freeze(checks) });
}

async function main() {
  const report = await qualifyFirstPartyProduction();
  process.stdout.write(JSON.stringify(report, null, 2) + '\\n');
  if (!report.passed) process.exitCode = 1;
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(() => {
    process.stderr.write('First-party production qualification failed. Provider errors and secrets were suppressed.\\n');
    process.exitCode = 1;
  });
}
