import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { buildInstallationConfiguration, writeInstallationConfiguration } from '../scripts/installation-config-generator.mjs';

test('standalone configuration draft contains safe built-in defaults and stays release-gated', () => {
  const result = buildInstallationConfiguration('dii_standalone', {
    issuer: 'https://identity.customer.example',
    audiences: 'https://api.customer.example,metadusk-client',
  });
  assert.equal(result.releaseApproved, false);
  assert.equal(result.containsSecrets, false);
  assert.match(result.content, /IDENTITY_PRODUCTION_RELEASE_APPROVED=false/);
  assert.match(result.content, /IDENTITY_PERSISTENCE=memory/);
  assert.match(result.content, /IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE=true/);
  assert.match(result.content, /IDENTITY_TOKEN_AUDIENCES=https:\/\/api\.customer\.example,metadusk-client/);
  assert.doesNotMatch(result.content, /DATABASE_URL|OIDC_CLIENT_SECRET|SIGNER_SHARED_SECRET/);
});

test('customer database and MIS plans cannot generate runtime configuration before release', () => {
  assert.throws(() => buildInstallationConfiguration('dii_customer_database', {
    issuer: 'https://identity.customer.example', audiences: 'api',
  }), /not available for installation/);
  assert.throws(() => buildInstallationConfiguration('dii_metadusk_mis', {
    issuer: 'https://identity.customer.example', audiences: 'api',
  }), /not available for installation/);
});

test('configuration generator rejects insecure issuer and placeholder audience', () => {
  assert.throws(() => buildInstallationConfiguration('dii_standalone', {
    issuer: 'http://identity.customer.example', audiences: 'api',
  }), /HTTPS/);
  assert.throws(() => buildInstallationConfiguration('dii_standalone', {
    issuer: 'https://identity.customer.example', audiences: 'replace-me',
  }), /non-placeholder/);
});

test('writer creates owner-only files and refuses overwrite', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-config-'));
  const path = join(directory, 'identity.env');
  try {
    await writeInstallationConfiguration(path, 'IDENTITY_RUNTIME_PROFILE=standalone\n');
    const file = await stat(path);
    assert.equal(file.mode & 0o777, 0o600);
    assert.equal(await readFile(path, 'utf8'), 'IDENTITY_RUNTIME_PROFILE=standalone\n');
    await assert.rejects(() => writeInstallationConfiguration(path, 'overwrite'), /EEXIST/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('writer requires an absolute output path', async () => {
  await assert.rejects(() => writeInstallationConfiguration('identity.env', 'x'), /absolute/);
});
