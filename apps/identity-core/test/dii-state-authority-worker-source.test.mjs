import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const worker = await readFile(resolve(root, 'cloudflare/dii-state-authority-worker.mjs'), 'utf8');
const config = await readFile(resolve(root, 'wrangler.dii-state-authority.toml'), 'utf8');

test('DII state authority uses a SQLite-backed tenant-partitioned Durable Object', () => {
  assert.match(worker, /import \{ DurableObject \} from 'cloudflare:workers'/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS tenant_metadata/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS state_records/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS audit_events/);
  assert.match(worker, /TENANT_STATE\.idFromName\(tenantId\)/);
  assert.match(worker, /TENANT_ISOLATION_VIOLATION/);
  assert.match(config, /new_sqlite_classes = \["DiiTenantState"\]/);
  assert.match(config, /name = "metadusk-dii-state-authority"/);
});

test('state authority endpoint requires bearer authentication and bounded JSON input', () => {
  assert.match(worker, /DII_STATE_AUTHORITY_TOKEN/);
  assert.match(worker, /constantTimeEqual/);
  assert.match(worker, /524288/);
  assert.match(worker, /redirect/); // no redirects are added to this service's upstream adapter contract
});

test('production readiness remains closed until audit signing and independent witness qualify', () => {
  assert.match(worker, /status: 'degraded'/);
  assert.match(worker, /signed-audit-checkpoints-not-implemented/);
  assert.match(worker, /independent-audit-witness-not-connected/);
  assert.doesNotMatch(worker, /status: 'ready'/);
  assert.match(worker, /AUDIT_SIGNATURE_AND_MERKLE_PROOF_NOT_YET_QUALIFIED/);
});

test('credential challenge and lifecycle paths use durable SQLite state', () => {
  for (const operation of [
    'registerCredential', 'getCredentialStatus', 'createHolderChallenge',
    'consumeHolderChallenge', 'revokeCredential', 'recoverCredential',
    'rotateHolderKey', 'revokeAllSessions', 'createOAuthState',
    'consumeOAuthState', 'createAuthorizationCode', 'redeemAuthorizationCode',
    'recordIssuedToken', 'isTokenRevoked', 'revokeToken', 'createOidcSession',
    'getOidcSession', 'deleteOidcSession',
  ]) assert.ok(worker.includes(`case '${operation}'`), operation);
  assert.match(worker, /transactionSync/);
});
