import test from 'node:test';
import assert from 'node:assert/strict';
import { resolve, join } from 'node:path';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { validateSelfHostedEnvironment } from '../scripts/self-hosted-preflight.mjs';

const root = resolve(new URL('..', import.meta.url).pathname);
const provider = resolve(root, 'src/customer-identity-provider.mjs');
const databaseAuth = resolve(root, 'src/customer-database-authentication.mjs');
const trademateDatabaseAuth = resolve(root, 'adapters/trademate-customer-database-auth.mjs');
const trademateMetadata = resolve(root, 'src/trademate-postgres-metadata-store.mjs');
const trademateRateLimiter = resolve(root, 'src/trademate-postgres-rate-limiter.mjs');
const metadata = resolve(root, 'src/customer-metadata-store.mjs');
const signing = resolve(root, 'src/managed-signing-key-store.mjs');
const limiter = resolve(root, 'src/runtime-readiness.mjs');
const trustedOwnerUid = process.getuid?.() ?? 0;
const validate = (env, version = '24.0.0') => validateSelfHostedEnvironment(env, version, trustedOwnerUid);

function validEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '127.0.0.1',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'systemd',
    IDENTITY_ISSUER: 'https://identity.customer.example',
    IDENTITY_TOKEN_AUDIENCES: 'https://api.customer.example',
    IDENTITY_PERSISTENCE: 'memory',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a',
    IDENTITY_CUSTOMER_PROVIDER_MODULE: provider,
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: metadata,
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: signing,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: limiter,
    ...overrides,
  };
}

test('self-hosted preflight accepts complete delegated systemd staging configuration', () => {
  assert.deepEqual(validate(validEnvironment(), '24.0.0'), { ok: true, errors: [] });
});

test('self-hosted preflight accepts the customer-database authentication mode', () => {
  const env = validEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
    IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: databaseAuth,
  });
  assert.deepEqual(validate(env, '24.0.0'), { ok: true, errors: [] });
});

test('self-hosted preflight rejects configuring both or neither authentication mode', () => {
  const both = validate(validEnvironment({ IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: databaseAuth }), '24.0.0');
  assert.ok(both.errors.some(error => error.includes('exactly one customer authentication module')));
  const neither = validate(validEnvironment({ IDENTITY_CUSTOMER_PROVIDER_MODULE: '' }), '24.0.0');
  assert.ok(neither.errors.some(error => error.includes('exactly one customer authentication module')));
});

test('self-hosted preflight rejects production while the release gate is active', () => {
  const result = validate(validEnvironment({ NODE_ENV: 'production' }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('release-gated')));
});

test('self-hosted preflight requires absolute provider paths and all delegated adapters', () => {
  const result = validate(validEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: './provider.mjs',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('absolute path')));
  assert.ok(result.errors.some(error => error.includes('IDENTITY_CUSTOMER_METADATA_STORE_MODULE')));
});

test('self-hosted preflight rejects weak runtime and persistence configuration', () => {
  const result = validate(validEnvironment({
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_AUTO_MIGRATE: 'true',
    IDENTITY_ISSUER: 'http://identity.customer.example',
    IDENTITY_TOKEN_AUDIENCES: '',
    PORT: '70000',
  }), '20.0.0');
  assert.ok(result.errors.length >= 6);
});

test('self-hosted preflight rejects missing provider module paths', () => {
  const result = validate(validEnvironment({
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '/does/not/exist.mjs',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_SIGNING_KEY_PROVIDER_MODULE')));
});

test('self-hosted preflight rejects writable provider modules and directories', () => {
  const directory = mkdtempSync(join(tmpdir(), 'mdi-preflight-'));
  const modulePath = join(directory, 'provider.mjs');
  try {
    writeFileSync(modulePath, 'export default {};');
    chmodSync(modulePath, 0o666);
    const result = validate(validEnvironment({
      IDENTITY_CUSTOMER_PROVIDER_MODULE: modulePath,
    }), '24.0.0');
    assert.ok(result.errors.some(error => error.includes('group-writable or world-writable')));
    assert.ok(result.errors.some(error => error.includes('directories')));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('self-hosted preflight requires explicit dependency health checks', () => {
  const result = validate(validEnvironment({
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK')));
});

test('systemd profile rejects non-loopback listener addresses', () => {
  const result = validate(validEnvironment({ HOST: '0.0.0.0' }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('loopback')));
});

test('container profile allows wildcard bind only with explicit container network mode', () => {
  const valid = validate(validEnvironment({
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
  }), '24.0.0');
  assert.deepEqual(valid, { ok: true, errors: [] });
  const invalid = validate(validEnvironment({
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'systemd',
  }), '24.0.0');
  assert.ok(invalid.errors.some(error => error.includes('loopback')));
});


test('self-hosted preflight rejects provider modules not owned by root or trusted deployment account', () => {
  const result = validateSelfHostedEnvironment(validEnvironment(), '24.0.0', trustedOwnerUid + 1);
  assert.ok(result.errors.some(error => error.includes('owned by root or the trusted deployment account')));
});

const firstPartySigning = resolve(root, 'deploy/staging/signing-key-provider.mjs');
const firstPartyLimiter = resolve(root, 'deploy/staging/account-security-rate-limiter.mjs');
const firstPartyEmail = resolve(root, 'src/cloudflare-email-delivery-provider.mjs');

function validMetaduskEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_AUTHORITY: 'metadusk',
    IDENTITY_ISSUER: 'https://identity.staging.example',
    IDENTITY_TOKEN_AUDIENCES: 'metadusk-platform',
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_AUTO_MIGRATE: 'true',
    IDENTITY_DATABASE_OWNER: 'metadusk',
    DATABASE_URL: 'postgresql://dii_staging:synthetic@identity-db:5432/metadusk_identity',
    IDENTITY_MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
    IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE: '/var/lib/metadusk-identity/signing-key.pem',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: firstPartySigning,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: firstPartyLimiter,
    IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: firstPartyEmail,
    ...overrides,
  };
}

test('first-party Metadusk staging preflight accepts its own PostgreSQL runtime profile', () => {
  assert.deepEqual(validate(validMetaduskEnvironment(), '24.0.0'), { ok: true, errors: [] });
});

test('first-party Metadusk staging preflight rejects unsafe migration and local secret configuration', () => {
  const result = validate(validMetaduskEnvironment({
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_MFA_ENCRYPTION_KEY: 'not-a-key',
    IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE: 'relative/key.pem',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_AUTO_MIGRATE')));
  assert.ok(result.errors.some(error => error.includes('canonical 32-byte base64url')));
  assert.ok(result.errors.some(error => error.includes('absolute protected file path')));
});

test('first-party durable Metadusk staging preflight delegates to the durable configuration validator', () => {
  const result = validate({
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_AUTHORITY: 'metadusk',
    IDENTITY_ISSUER: 'https://identity.staging.example',
    IDENTITY_TOKEN_AUDIENCES: 'metadusk-platform',
    IDENTITY_STAGING_DURABLE: 'true',
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_DATABASE_OWNER: 'customer',
    IDENTITY_CUSTOMER_DATABASE_URL: 'postgresql://dii_runtime:synthetic@db.customer.test:5432/dii_identity',
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:aws-kms',
    IDENTITY_KMS_TENANT_ID: 'metadusk-dii-staging',
    AWS_REGION: 'eu-north-1',
    IDENTITY_KMS_KEY_NAMESPACE: 'dii-staging',
    IDENTITY_KMS_ACTIVE_KEY_ID: 'key-active',
    IDENTITY_KMS_VERIFY_KEY_IDS: 'key-active,key-previous',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:postgres',
    IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: 'builtin:cloudflare-relay',
    IDENTITY_EMAIL_RELAY_URL: 'https://relay.example.test/send',
    IDENTITY_AWS_WORKLOAD_ISSUER: 'https://identity.example.test/aws-email-oidc',
    IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: '/run/secrets/aws-workload-signing-key.pem',
    IDENTITY_AWS_WORKLOAD_ACCESS_AUD: Buffer.alloc(32, 9).toString('hex'),
    IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://identity.example.test/aws-email-oidc/token',
    IDENTITY_MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
  }, '24.0.0');
  assert.deepEqual(result, { ok: true, errors: [] });
});



function validFirstPartyProductionEnvironment(overrides = {}) {
  return {
    NODE_ENV:'production', IDENTITY_RUNTIME_PROFILE:'first-party-production',
    IDENTITY_PRODUCTION_RELEASE_APPROVED:'true', IDENTITY_PRODUCTION_RELEASE_ID:'dii-first-party-prod-2026-12',
    IDENTITY_AUTHORITY:'metadusk', IDENTITY_PERSISTENCE:'postgres', IDENTITY_DATABASE_OWNER:'customer',
    IDENTITY_CUSTOMER_DATABASE_URL:'postgresql://dii_runtime:synthetic@db.customer.internal:5432/dii_identity',
    IDENTITY_POSTGRES_SSL_CA_FILE:'/run/secrets/customer-postgres-ca.pem',
    IDENTITY_POSTGRES_SSL_SERVERNAME:'db.customer.internal',
    IDENTITY_AUTO_MIGRATE:'false', IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK:'true',
    IDENTITY_SELF_HOSTED_NETWORK_MODE:'container', HOST:'0.0.0.0', PORT:'8788',
    IDENTITY_ISSUER:'https://identity.metadusk.example', IDENTITY_TOKEN_AUDIENCES:'metadusk-platform',
    IDENTITY_KMS_TENANT_ID:'metadusk-first-party', IDENTITY_RATE_LIMIT_TENANT_ID:'metadusk-first-party',
    IDENTITY_KMS_KEY_NAMESPACE:'dii-production', AWS_REGION:'eu-north-1',
    IDENTITY_KMS_ACTIVE_KEY_ID:'arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000001',
    IDENTITY_KMS_NEXT_KEY_ID:'arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000002',
    IDENTITY_KMS_VERIFY_KEY_IDS:'arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000001,arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000002',
    IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN:'arn:aws:iam::000000000000:role/MetaduskDIIFirstPartyProductionKmsRole',
    AWS_EC2_METADATA_DISABLED:'true',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE:'builtin:aws-kms',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE:'builtin:postgres',
    IDENTITY_RATE_LIMIT_HMAC_KEY:Buffer.alloc(32,12).toString('base64url'),
    IDENTITY_MFA_ENCRYPTION_KEY:Buffer.alloc(32,7).toString('base64url'),
    IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE:'builtin:cloudflare-relay',
    IDENTITY_EMAIL_RELAY_URL:'https://email-relay.metadusk.example/send',
    IDENTITY_AWS_WORKLOAD_ISSUER:'https://identity-aws-oidc.metadusk.example/aws-email-oidc',
    IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL:'http://dii-db-egress:8443/oidc/sign',
    IDENTITY_AWS_WORKLOAD_KMS_KEY_ID:'00000000-0000-0000-0000-000000000003',
    IDENTITY_AWS_WORKLOAD_KMS_KID:'aws-email-aaaaaaaaaaaaaaaaaaaaaaaa',
    IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON:JSON.stringify({keys:[{kty:'EC',crv:'P-384',x:'A'.repeat(64),y:'A'.repeat(64),use:'sig',alg:'ES384',kid:'aws-email-aaaaaaaaaaaaaaaaaaaaaaaa'}]}),
    IDENTITY_AWS_WORKLOAD_ACCESS_AUD:Buffer.alloc(32,9).toString('hex'),
    IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://identity-aws-oidc-token.metadusk.example/aws-email-oidc/token',
    IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL:'http://dii-email-egress:8080/access/certs',
    AWS_USE_DUALSTACK_ENDPOINT:'true',
    ...overrides,
  };
}
function validFirstPartyStandaloneEnvironment(overrides = {}) {
 return {
  NODE_ENV:'production', IDENTITY_RUNTIME_PROFILE:'first-party-standalone',
  IDENTITY_PRODUCTION_RELEASE_APPROVED:'true', IDENTITY_PRODUCTION_RELEASE_ID:'dii-first-party-sa-2026-12',
  IDENTITY_AUTHORITY:'metadusk', IDENTITY_PERSISTENCE:'state-authority',
  IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK:'true', IDENTITY_SELF_HOSTED_NETWORK_MODE:'container',
  HOST:'0.0.0.0', PORT:'8788',
  IDENTITY_DII_STATE_AUTHORITY_URL:'https://metadusk-dii-edge.metadusk.workers.dev',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE:'/run/metadusk-dii/state-authority.token',
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID:'metadusk-first-party',
  IDENTITY_MAS_AUTHORITY_ID:'metadusk-mas',
  IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE:provider,
  IDENTITY_MAS_REGISTRATION_ENABLED:'true',
  IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE:'builtin:dii-state-authority',
  IDENTITY_MAS_REGISTRATION_TRUST_MODULE:signing,
  IDENTITY_MAS_REGISTRATION_HOST:'0.0.0.0', IDENTITY_MAS_REGISTRATION_PORT:'8790',
  IDENTITY_MAS_AUTHORIZATION_ENABLED:'true',
  IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE:metadata,
  IDENTITY_MAS_AUTHORIZATION_HOST:'0.0.0.0', IDENTITY_MAS_AUTHORIZATION_PORT:'8791',
  ...overrides,
 };
}

test('first-party standalone preflight accepts database-free State Authority and MAS adapters',()=>{
 assert.deepEqual(validate(validFirstPartyStandaloneEnvironment()),{ok:true,errors:[]});
});
test('first-party standalone preflight rejects database and process-local persistence fallback',()=>{
 const r=validate(validFirstPartyStandaloneEnvironment({
  IDENTITY_PERSISTENCE:'memory', DATABASE_URL:'postgresql://local.invalid/dii',
  IDENTITY_DATABASE_OWNER:'metadusk',
 }));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_PERSISTENCE=state-authority')));
 assert.ok(r.errors.some(e=>e.includes('DATABASE_URL')));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_DATABASE_OWNER')));
});
test('first-party standalone preflight requires the dedicated DII edge and protected token file',()=>{
 const r=validate(validFirstPartyStandaloneEnvironment({
  IDENTITY_DII_STATE_AUTHORITY_URL:'https://metadusk-identity.metadusk.workers.dev',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE:'',
 }));
 assert.ok(r.errors.some(e=>e.includes('dedicated DII edge origin')));
 assert.ok(r.errors.some(e=>e.includes('protected State Authority token file')));
});
test('first-party standalone accepts only the explicit built-in MAS package runtime',()=>{
 const valid=validate(validFirstPartyStandaloneEnvironment({
  IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE:'builtin:mas-package',
 }));
 assert.deepEqual(valid,{ok:true,errors:[]});
 const invalid=validate(validFirstPartyStandaloneEnvironment({
  IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE:'builtin:unknown',
 }));
 assert.ok(invalid.errors.some(e=>e.includes('IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE')));
});

test('first-party standalone preflight requires trusted MAS authentication and trust modules',()=>{
 const r=validate(validFirstPartyStandaloneEnvironment({
  IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE:'',
  IDENTITY_MAS_REGISTRATION_TRUST_MODULE:'',
  IDENTITY_MAS_AUTHORIZATION_ENABLED:'false',
 }));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE')));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_MAS_REGISTRATION_TRUST_MODULE')));
 assert.ok(r.errors.some(e=>e.includes('MAS authorization listener')));
});

test('first-party production preflight accepts release-gated customer PostgreSQL and managed providers',()=>{
 assert.deepEqual(validate(validFirstPartyProductionEnvironment()),{ok:true,errors:[]});
});
test('first-party production preflight requires distinct active and next KMS keys in the verification set',()=>{
 const missingNext=validate(validFirstPartyProductionEnvironment({IDENTITY_KMS_NEXT_KEY_ID:''}));
 assert.ok(missingNext.errors.some(e=>e.includes('IDENTITY_KMS_NEXT_KEY_ID')));
 const missingOverlap=validate(validFirstPartyProductionEnvironment({IDENTITY_KMS_VERIFY_KEY_IDS:'arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000001'}));
 assert.ok(missingOverlap.errors.some(e=>e.includes('must include IDENTITY_KMS_NEXT_KEY_ID')));
 const duplicate=validate(validFirstPartyProductionEnvironment({IDENTITY_KMS_NEXT_KEY_ID:'arn:aws:kms:eu-north-1:000000000000:key/00000000-0000-0000-0000-000000000001'}));
 assert.ok(duplicate.errors.some(e=>e.includes('must differ')));
});
test('first-party production preflight requires an explicit customer CA file and certificate hostname',()=>{
 const noCa=validate(validFirstPartyProductionEnvironment({IDENTITY_POSTGRES_SSL_CA_FILE:''}));
 assert.ok(noCa.errors.some(e=>e.includes('IDENTITY_POSTGRES_SSL_CA_FILE')));
 const noHostname=validate(validFirstPartyProductionEnvironment({IDENTITY_POSTGRES_SSL_SERVERNAME:''}));
 assert.ok(noHostname.errors.some(e=>e.includes('IDENTITY_POSTGRES_SSL_SERVERNAME')));
 const invalidHostname=validate(validFirstPartyProductionEnvironment({IDENTITY_POSTGRES_SSL_SERVERNAME:'bad..hostname'}));
 assert.ok(invalidHostname.errors.some(e=>e.includes('IDENTITY_POSTGRES_SSL_SERVERNAME')));
});
test('first-party production preflight requires an explicit workload-federated KMS role and disables EC2 credential fallback',()=>{
 const missing=validate(validFirstPartyProductionEnvironment({IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN:''}));
 assert.ok(missing.errors.some(e=>e.includes('IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN')));
 const malformed=validate(validFirstPartyProductionEnvironment({IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN:'not-an-arn'}));
 assert.ok(malformed.errors.some(e=>e.includes('IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN')));
 const fallback=validate(validFirstPartyProductionEnvironment({AWS_EC2_METADATA_DISABLED:'false'}));
 assert.ok(fallback.errors.some(e=>e.includes('AWS_EC2_METADATA_DISABLED')));
});
test('first-party production preflight rejects missing approval and automatic migrations',()=>{
 const r=validate(validFirstPartyProductionEnvironment({IDENTITY_PRODUCTION_RELEASE_APPROVED:'false',IDENTITY_AUTO_MIGRATE:'true'}));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_PRODUCTION_RELEASE_APPROVED')));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_AUTO_MIGRATE')));
});
test('first-party production preflight rejects memory and process-local provider fallback',()=>{
 const r=validate(validFirstPartyProductionEnvironment({IDENTITY_PERSISTENCE:'memory',IDENTITY_SIGNING_KEY_PROVIDER_MODULE:'',IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE:''}));
 assert.ok(r.errors.some(e=>e.includes('durable PostgreSQL')));
 assert.ok(r.errors.some(e=>e.includes('AWS KMS')));
 assert.ok(r.errors.some(e=>e.includes('distributed account-security')));
});
test('first-party production preflight rejects delegated authority and tenant mismatch',()=>{
 const r=validate(validFirstPartyProductionEnvironment({IDENTITY_AUTHORITY:'customer',IDENTITY_RATE_LIMIT_TENANT_ID:'other-tenant'}));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_AUTHORITY=metadusk')));
 assert.ok(r.errors.some(e=>e.includes('must match')));
});
test('first-party production preflight rejects local database, insecure relay and weak MFA key',()=>{
 const r=validate(validFirstPartyProductionEnvironment({IDENTITY_CUSTOMER_DATABASE_URL:'postgresql://user:password@localhost:5432/db',IDENTITY_EMAIL_RELAY_URL:'http://relay.invalid/send',IDENTITY_MFA_ENCRYPTION_KEY:'weak'}));
 assert.ok(r.errors.some(e=>e.includes('remote PostgreSQL')));
 assert.ok(r.errors.some(e=>e.includes('HTTPS or the fixed internal DII email egress endpoint')));
 assert.ok(r.errors.some(e=>e.includes('MFA encryption key')));
});


test('first-party production preflight rejects connection-string TLS overrides',()=>{
 for (const option of ['sslmode=disable','sslmode=require','sslrootcert=%2Ftmp%2Fca.pem','sslcert=%2Ftmp%2Fclient.pem','sslkey=%2Ftmp%2Fclient.key','sslpassword=secret']) {
  const r=validate(validFirstPartyProductionEnvironment({
   IDENTITY_CUSTOMER_DATABASE_URL:'postgresql://runtime:secret@db.customer.internal:5432/dii_identity?'+option,
  }));
  assert.ok(r.errors.some(e=>e.includes('must not contain')&&e.includes(option.split('=')[0])),option);
 }
});

test('first-party production preflight rejects staging profiles and database URL aliases',()=>{
 const r=validate(validFirstPartyProductionEnvironment({
  IDENTITY_STAGING_DURABLE:'true',
  DATABASE_URL:'postgresql://migration-role:secret@db.internal:5432/dii',
  IDENTITY_DATABASE_URL:'postgresql://other:secret@db.internal:5432/dii',
 }));
 assert.ok(r.errors.some(e=>e.includes('Staging runtime profiles')));
 assert.ok(r.errors.some(e=>e.includes('DATABASE_URL')));
 assert.ok(r.errors.some(e=>e.includes('IDENTITY_DATABASE_URL')));
});
test('first-party production preflight enforces the AWS workload issuer and token endpoint paths',()=>{
 const r=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_ISSUER:'https://dii-aws-oidc-prod.trademate.cfd/wrong-path',
  IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://dii-aws-oidc-token.trademate.cfd/token',
 }));
 assert.ok(r.errors.some(e=>e.includes('non-placeholder first-party HTTPS OIDC issuer')));
 assert.ok(r.errors.some(e=>e.includes('non-placeholder first-party HTTPS token endpoint')));
});
test('first-party production preflight permits a separate Access-protected token endpoint hostname',()=>{
 const r=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_ISSUER:'https://identity-aws-oidc.metadusk.example/aws-email-oidc',
  IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://identity-aws-oidc-token.metadusk.example/aws-email-oidc/token',
 }));
 assert.deepEqual(r.errors,[]);
});

function validDelegatedProductionEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'production',
    IDENTITY_PRODUCTION_RELEASE_APPROVED: 'true',
    IDENTITY_PRODUCTION_RELEASE_ID: 'dii-prod-release-2026-12',
    IDENTITY_RUNTIME_PROFILE: 'delegated-production',
    IDENTITY_AUTHORITY: 'customer',
    IDENTITY_PERSISTENCE: 'memory',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    HOST: '0.0.0.0',
    PORT: '8788',
    IDENTITY_ISSUER: 'https://identity.metadusk.com',
    IDENTITY_TOKEN_AUDIENCES: 'metadusk-platform',
    IDENTITY_CUSTOMER_TENANT_ID: 'launch-tenant',
    IDENTITY_OIDC_ISSUER: 'https://login.customer.example',
    IDENTITY_OIDC_CLIENT_ID: 'dii-client',
    IDENTITY_OIDC_CLIENT_SECRET: 'synthetic-client-secret',
    IDENTITY_OIDC_REDIRECT_URI: 'https://identity.metadusk.com/v1/oidc/callback',
    IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64url'),
    IDENTITY_SIGNER_URL: 'https://dii-signer.example.workers.dev',
    IDENTITY_SIGNER_SHARED_SECRET: 'synthetic-signer-secret-'.padEnd(40, 'x'),
    IDENTITY_SIGNING_PUBLIC_KEYS_JSON: JSON.stringify({ activeKid: 'dii-test-key', keys: [{ kid: 'dii-test-key', publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'synthetic' } }] }),
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.example',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'synthetic-metadata-token-'.padEnd(40, 'x'),
    IDENTITY_RATE_LIMIT_REDIS_URL: 'rediss://rate-limit.customer.example:6380',
    IDENTITY_RATE_LIMIT_TENANT_ID: 'launch-tenant',
    IDENTITY_RATE_LIMIT_HMAC_KEY: Buffer.alloc(32, 11).toString('base64url'),
    IDENTITY_CUSTOMER_PROVIDER_MODULE: provider,
    IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: metadata,
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: signing,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: limiter,
    DATABASE_URL: '',
    IDENTITY_DATABASE_URL: '',
    IDENTITY_CUSTOMER_DATABASE_URL: '',
    ...overrides,
  };
}

test('delegated production preflight requires explicit release identity and approval', () => {
  const missingApproval = validate(validDelegatedProductionEnvironment({
    IDENTITY_PRODUCTION_RELEASE_APPROVED: 'false',
  }), '24.0.0');
  assert.ok(missingApproval.errors.some(error => error.includes('IDENTITY_PRODUCTION_RELEASE_APPROVED')));

  const missingReleaseId = validate(validDelegatedProductionEnvironment({
    IDENTITY_PRODUCTION_RELEASE_ID: 'placeholder',
  }), '24.0.0');
  assert.ok(missingReleaseId.errors.some(error => error.includes('IDENTITY_PRODUCTION_RELEASE_ID')));
});

test('delegated production preflight accepts the explicit database-free customer-provider profile', () => {
  assert.deepEqual(validate(validDelegatedProductionEnvironment(), '24.0.0'), { ok: true, errors: [] });
});

test('delegated production preflight accepts TradeMate customer-owned PostgreSQL authority with KMS workload signing', () => {
  const workloadKid = 'aws-email-' + 'a'.repeat(24);
  const env = validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
    IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: trademateDatabaseAuth,
    IDENTITY_CUSTOMER_TENANT_ID: 'trademate-staging',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: trademateMetadata,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: trademateRateLimiter,
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:aws-kms',
    IDENTITY_KMS_TENANT_ID: 'trademate-production',
    IDENTITY_KMS_KEY_NAMESPACE: 'trademate-production',
    IDENTITY_KMS_ACTIVE_KEY_ID: '00000000-0000-0000-0000-000000000001',
    IDENTITY_KMS_NEXT_KEY_ID: '00000000-0000-0000-0000-000000000002',
    IDENTITY_KMS_VERIFY_KEY_IDS: '00000000-0000-0000-0000-000000000001,00000000-0000-0000-0000-000000000002',
    IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: 'arn:aws:iam::661406600284:role/MetaduskDIIProductionKmsSigningRole',
    IDENTITY_KMS_STS_PROXY_URL: 'http://dii-db-egress:8443/sts/AssumeRoleWithWebIdentity',
    IDENTITY_KMS_API_PROXY_URL: 'http://dii-db-egress:8443/kms',
    AWS_REGION: 'eu-north-1',
    AWS_EC2_METADATA_DISABLED: 'true',
    AWS_USE_DUALSTACK_ENDPOINT: 'true',
    IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc',
    IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
    IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(32),
    IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL: 'http://dii-email-egress:8080/access/certs',
    IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL: 'http://dii-db-egress:8443/oidc/sign',
    IDENTITY_AWS_WORKLOAD_KMS_KEY_ID: '00000000-0000-0000-0000-000000000003',
    IDENTITY_AWS_WORKLOAD_KMS_KID: workloadKid,
    IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON: JSON.stringify({ keys: [{
      kty: 'EC', crv: 'P-384', x: 'A'.repeat(64), y: 'A'.repeat(64),
      use: 'sig', alg: 'ES384', kid: workloadKid,
    }] }),
    TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://trademate_identity_login:synthetic@dii-db-egress:5432/trademate',
    TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
    TRADEMATE_IDENTITY_PGSSL_SERVERNAME: 'trademate-db.cnoaequa8k6z.eu-north-1.rds.amazonaws.com',
    TRADEMATE_IDENTITY_PGSSLROOTCERT: '/etc/metadusk-dii/certs/rds-global-bundle.pem',
    IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
    TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY: 'A'.repeat(43),
  });
  assert.deepEqual(validate(env, '24.0.0'), { ok: true, errors: [] });
});

test('delegated production preflight rejects first-party authority, databases and local fallback profiles', () => {
  const cases = [
    { IDENTITY_AUTHORITY: 'metadusk' },
    { IDENTITY_PERSISTENCE: 'postgres' },
    { DATABASE_URL: 'postgresql://forbidden.invalid/db' },
    { IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: databaseAuth },
    { IDENTITY_CUSTOMER_PROVIDER_MODULE: '' },
    { IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '' },
    { IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '' },
    { IDENTITY_STAGING_EPHEMERAL_PREVIEW: 'true' },
  ];
  for (const overrides of cases) {
    const result = validate(validDelegatedProductionEnvironment(overrides), '24.0.0');
    assert.equal(result.ok, false, JSON.stringify(overrides));
  }
});


test('delegated production preflight requires production HTTPS issuer, audiences and health checks', () => {
  const result = validate(validDelegatedProductionEnvironment({
    IDENTITY_ISSUER: 'http://identity.invalid',
    IDENTITY_TOKEN_AUDIENCES: '',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('HTTPS URL')));
  assert.ok(result.errors.some(error => error.includes('audience')));
  assert.ok(result.errors.some(error => error.includes('IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK')));
});

test('delegated production preflight accepts only the implemented built-in provider adapters', () => {
  const valid = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:remote-http',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis',
  }), '24.0.0');
  assert.deepEqual(valid, { ok: true, errors: [] });

  const invalid = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:redis',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:redis',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:postgres',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:cloudflare-remote',
  }), '24.0.0');
  assert.ok(invalid.errors.some(error => error.includes('IDENTITY_CUSTOMER_PROVIDER_MODULE') && error.includes('unsupported built-in')));
  assert.ok(invalid.errors.some(error => error.includes('IDENTITY_CUSTOMER_METADATA_STORE_MODULE') && error.includes('unsupported built-in')));
  assert.ok(invalid.errors.some(error => error.includes('IDENTITY_SIGNING_KEY_PROVIDER_MODULE') && error.includes('unsupported built-in')));
  assert.ok(invalid.errors.some(error => error.includes('IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE') && error.includes('unsupported built-in')));
});

test('delegated production preflight rejects missing or unsafe OIDC and metadata API configuration', () => {
  const missingOidc = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
    IDENTITY_OIDC_CLIENT_SECRET: '',
  }), '24.0.0');
  assert.ok(missingOidc.errors.some(error => error.includes('IDENTITY_OIDC_CLIENT_SECRET')));

  const weakKey = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
    IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: 'weak',
  }), '24.0.0');
  assert.ok(weakKey.errors.some(error => error.includes('32-byte base64url')));

  const insecureMetadata = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:remote-http',
    IDENTITY_CUSTOMER_METADATA_API_URL: 'http://metadata.customer.example',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'short',
  }), '24.0.0');
  assert.ok(insecureMetadata.errors.some(error => error.includes('HTTPS origin')));
  assert.ok(insecureMetadata.errors.some(error => error.includes('at least 32 characters')));

  const newlineToken = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:remote-http',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(32) + '\n',
  }), '24.0.0');
  assert.ok(newlineToken.errors.some(error => error.includes('IDENTITY_CUSTOMER_METADATA_API_TOKEN')));
});

test('delegated production preflight rejects unsafe managed signer configuration', () => {
  const insecureUrl = validate(validDelegatedProductionEnvironment({
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_SIGNER_URL: 'http://signer.customer.example',
  }), '24.0.0');
  assert.ok(insecureUrl.errors.some(error => error.includes('IDENTITY_SIGNER_URL')));

  const shortSecret = validate(validDelegatedProductionEnvironment({
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_SIGNER_SHARED_SECRET: 'short',
  }), '24.0.0');
  assert.ok(shortSecret.errors.some(error => error.includes('IDENTITY_SIGNER_SHARED_SECRET')));

  const malformedKeys = validate(validDelegatedProductionEnvironment({
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_SIGNING_PUBLIC_KEYS_JSON: '{',
  }), '24.0.0');
  assert.ok(malformedKeys.errors.some(error => error.includes('IDENTITY_SIGNING_PUBLIC_KEYS_JSON')));
});

test('delegated production preflight rejects unsafe or cross-tenant distributed rate-limit configuration', () => {
  const mismatchedTenant = validate(validDelegatedProductionEnvironment({
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis',
    IDENTITY_RATE_LIMIT_TENANT_ID: 'another-tenant',
  }), '24.0.0');
  assert.ok(mismatchedTenant.errors.some(error => error.includes('must exactly match')));

  const insecureRemoteRedis = validate(validDelegatedProductionEnvironment({
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis',
    IDENTITY_RATE_LIMIT_REDIS_URL: 'redis://redis.customer.example:6379',
  }), '24.0.0');
  assert.ok(insecureRemoteRedis.errors.some(error => error.includes('must use rediss:// TLS')));

  const invalidKey = validate(validDelegatedProductionEnvironment({
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis',
    IDENTITY_RATE_LIMIT_HMAC_KEY: 'weak',
  }), '24.0.0');
  assert.ok(invalidKey.errors.some(error => error.includes('32-byte base64url')));
});


test('delegated production accepts DII-bundled PostgreSQL metadata and rate-limit adapters', () => {
  const result = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:postgres',
    IDENTITY_CUSTOMER_METADATA_DATABASE_URL: 'postgresql://dii_runtime:synthetic@customer-db.internal:5432/customer_identity',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:postgres',
    IDENTITY_RATE_LIMIT_POSTGRES_URL: 'postgresql://dii_runtime:synthetic@customer-db.internal:5432/customer_identity',
    IDENTITY_RATE_LIMIT_TENANT_ID: 'launch-tenant',
    IDENTITY_RATE_LIMIT_HMAC_KEY: Buffer.alloc(32, 12).toString('base64url'),
  }), '24.0.0');
  assert.deepEqual(result, { ok: true, errors: [] });
});

test('delegated production rejects non-TLS remote Redis and malformed customer database URLs', () => {
  const redis = validate(validDelegatedProductionEnvironment({
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis',
    IDENTITY_RATE_LIMIT_REDIS_URL: 'redis://rate-limit.customer.example:6379',
    IDENTITY_RATE_LIMIT_TENANT_ID: 'launch-tenant',
    IDENTITY_RATE_LIMIT_HMAC_KEY: Buffer.alloc(32, 13).toString('base64url'),
  }), '24.0.0');
  assert.ok(redis.errors.some(error => error.includes('rediss:// TLS')));
  const postgres = validate(validDelegatedProductionEnvironment({
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:postgres',
    IDENTITY_CUSTOMER_METADATA_DATABASE_URL: 'https://not-postgres.example/db',
  }), '24.0.0');
  assert.ok(postgres.errors.some(error => error.includes('IDENTITY_CUSTOMER_METADATA_DATABASE_URL')));
});

function validStandaloneProductionEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'production',
    IDENTITY_RUNTIME_PROFILE: 'standalone',
    IDENTITY_PRODUCTION_RELEASE_APPROVED: 'true',
    IDENTITY_PRODUCTION_RELEASE_ID: 'dii-standalone-prod-01',
    IDENTITY_AUTHORITY: 'customer',
    IDENTITY_PERSISTENCE: 'memory',
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE: 'true',
    IDENTITY_STANDALONE_SINGLE_INSTANCE: 'true',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    HOST: '0.0.0.0',
    PORT: '8788',
    IDENTITY_ISSUER: 'https://identity.customer.example',
    IDENTITY_TOKEN_AUDIENCES: 'customer-api',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_SIGNER_URL: 'https://metadusk-dii-signer.metadusk.workers.dev',
    IDENTITY_SIGNER_SHARED_SECRET: 'synthetic-secret-'.padEnd(40, 'x'),
    IDENTITY_SIGNING_PUBLIC_KEYS_JSON: JSON.stringify({ activeKid: 'key-01', keys: [{ kid: 'key-01', publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) } }] }),
    ...overrides,
  };
}

test('standalone production preflight remains blocked until full identity parity is qualified', () => {
  const result = validate(validStandaloneProductionEnvironment(), '24.0.0');
  assert.equal(result.ok, false);
  assert.ok(result.errors.some(error => error.includes('not qualified for full identity parity')));
});

test('standalone production remains blocked even when optional signing is absent', () => {
  const result = validate(validStandaloneProductionEnvironment({ IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '' }), '24.0.0');
  assert.equal(result.ok, false);
  assert.ok(result.errors.some(error => error.includes('not qualified for full identity parity')));
});

test('standalone production requires explicit non-durable acknowledgement and single-instance guard', () => {
  const result = validate(validStandaloneProductionEnvironment({
    IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE: 'false',
    IDENTITY_STANDALONE_SINGLE_INSTANCE: 'false',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('NON_DURABLE_ACKNOWLEDGE')));
  assert.ok(result.errors.some(error => error.includes('SINGLE_INSTANCE')));
});

test('standalone production rejects customer service dependencies, databases and process-local signing', () => {
  const cases = [
    { DATABASE_URL: 'postgresql://forbidden.invalid/db' },
    { IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc' },
    { IDENTITY_CUSTOMER_METADATA_STORE_MODULE: 'builtin:postgres' },
    { IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:redis' },
    { IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:local' },
    { IDENTITY_PERSISTENCE: 'postgres' },
  ];
  for (const overrides of cases) {
    const result = validate(validStandaloneProductionEnvironment(overrides), '24.0.0');
    assert.equal(result.ok, false, JSON.stringify(overrides));
  }
});


test('first-party production accepts separately configured HTTPS workload OIDC and token origins',()=>{
 const result=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_ISSUER:'https://first-party-issuer.metadusk.example/aws-email-oidc',
  IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://first-party-token.metadusk.example/aws-email-oidc/token',
 }));
 assert.deepEqual(result,{ok:true,errors:[]});
});
test('first-party production rejects placeholder and non-HTTPS workload OIDC endpoints',()=>{
 const issuer=validate(validFirstPartyProductionEnvironment({IDENTITY_AWS_WORKLOAD_ISSUER:'https://replace-with-issuer/aws-email-oidc'}));
 assert.ok(issuer.errors.some(e=>e.includes('non-placeholder first-party HTTPS OIDC issuer')));
 const token=validate(validFirstPartyProductionEnvironment({IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'http://token.metadusk.example/aws-email-oidc/token'}));
 assert.ok(token.errors.some(e=>e.includes('non-placeholder first-party HTTPS token endpoint')));
});

test('first-party production rejects TradeMate customer OIDC issuer and token endpoint domains',()=>{
 const tradeMateIssuer=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_ISSUER:'https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc',
 }));
 assert.ok(tradeMateIssuer.errors.some(e=>e.includes('first-party HTTPS OIDC issuer')&&e.includes('TradeMate customer issuer')));
 const nestedTradeMateIssuer=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_ISSUER:'https://identity.customer.trademate.cfd/aws-email-oidc',
 }));
 assert.ok(nestedTradeMateIssuer.errors.some(e=>e.includes('first-party HTTPS OIDC issuer')));
 const tradeMateToken=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
 }));
 assert.ok(tradeMateToken.errors.some(e=>e.includes('first-party HTTPS token endpoint')&&e.includes('TradeMate customer endpoint')));
 const nestedTradeMateToken=validate(validFirstPartyProductionEnvironment({
  IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'https://identity-token.customer.trademate.cfd/aws-email-oidc/token',
 }));
 assert.ok(nestedTradeMateToken.errors.some(e=>e.includes('first-party HTTPS token endpoint')));
});
