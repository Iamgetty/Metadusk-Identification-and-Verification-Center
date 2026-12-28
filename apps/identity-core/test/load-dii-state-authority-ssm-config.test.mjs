import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, chmod, readFile, stat, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  loadDiiStateAuthoritySsmConfig,
  DII_STATE_AUTHORITY_URL_PARAMETER,
  DII_STATE_AUTHORITY_TOKEN_PARAMETER,
  DII_STATE_AUTHORITY_EXPECTED_ORIGIN,
} from '../scripts/load-dii-state-authority-ssm-config.mjs';
import { loadDiiStateAuthorityToken } from '../src/dii-state-authority-credentials.mjs';

test('SSM loader writes only the dedicated edge URL and a protected token file', async () => {
  const root = await mkdtemp(join(tmpdir(), 'dii-ssm-runtime-'));
  await chmod(root, 0o700);
  const calls = [];
  const token = 'dii-secret-token-'.padEnd(64, 'x');
  try {
    const result = await loadDiiStateAuthoritySsmConfig({
      secretDirectory: join(root, 'run', 'secrets'),
      environmentFile: join(root, 'run', 'state-authority.env'),
      getParameter: async name => {
        calls.push(name);
        return name === DII_STATE_AUTHORITY_URL_PARAMETER
          ? DII_STATE_AUTHORITY_EXPECTED_ORIGIN : token;
      },
    });
    assert.deepEqual(calls.sort(), [
      DII_STATE_AUTHORITY_TOKEN_PARAMETER, DII_STATE_AUTHORITY_URL_PARAMETER,
    ].sort());
    assert.equal(result.endpoint, DII_STATE_AUTHORITY_EXPECTED_ORIGIN);
    assert.equal(await readFile(result.tokenFile, 'utf8'), token);
    assert.equal(await loadDiiStateAuthorityToken({
      NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: result.tokenFile,
    }), token);
    const tokenStat = await stat(result.tokenFile);
    const envStat = await stat(result.environmentFile);
    assert.equal(tokenStat.mode & 0o777, 0o400);
    assert.equal(envStat.mode & 0o777, 0o600);
    const envText = await readFile(result.environmentFile, 'utf8');
    assert.match(envText, /IDENTITY_DII_STATE_AUTHORITY_URL=https:\/\/metadusk-dii-edge\.metadusk\.workers\.dev/);
    assert.match(envText, /IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE=/);
    assert.equal(envText.includes(token), false);
    assert.equal(Object.hasOwn(result, 'token'), false);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('SSM loader refuses the shared Identity Worker and writes no secret files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'dii-ssm-wrong-origin-'));
  await chmod(root, 0o700);
  const secretDirectory = join(root, 'run', 'secrets');
  try {
    await assert.rejects(() => loadDiiStateAuthoritySsmConfig({
      secretDirectory,
      environmentFile: join(root, 'run', 'state-authority.env'),
      getParameter: async name => name === DII_STATE_AUTHORITY_URL_PARAMETER
        ? 'https://metadusk-identity.metadusk.workers.dev' : 's'.repeat(48),
    }), /dedicated production edge/);
    await assert.rejects(() => stat(secretDirectory), /ENOENT/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('SSM loader suppresses AWS CLI failures and never includes returned secret material in errors', async () => {
  const secret = 'do-not-print-' + 'z'.repeat(48);
  await assert.rejects(() => loadDiiStateAuthoritySsmConfig({
    getParameter: async () => { throw new Error(secret); },
  }), error => {
    assert.equal(error.message.includes(secret), false);
    return /could not be loaded/.test(error.message);
  });
});
