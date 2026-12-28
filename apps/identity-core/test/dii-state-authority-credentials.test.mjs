import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, chmod, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadDiiStateAuthorityToken, assertDedicatedDiiStateAuthorityEndpoint, DII_STATE_AUTHORITY_EXPECTED_ORIGIN } from '../src/dii-state-authority-credentials.mjs';

test('local development may use an injected token but production requires a protected file', () => {
  const token = 't'.repeat(48);
  assert.equal(loadDiiStateAuthorityToken({ IDENTITY_DII_STATE_AUTHORITY_TOKEN: token }), token);
  assert.throws(() => loadDiiStateAuthorityToken({
    NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN: token,
  }), /protected token file/);
  assert.throws(() => loadDiiStateAuthorityToken({
    IDENTITY_DII_STATE_AUTHORITY_TOKEN: token,
    IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: '/run/secret',
  }), /only the DII State Authority token file/);
});

test('production reads an owner-only regular token file without following symlinks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-state-token-'));
  try {
    await chmod(directory, 0o700);
    const file = join(directory, 'token');
    const token = 's'.repeat(64);
    await writeFile(file, token, { mode: 0o400 });
    await chmod(file, 0o400);
    assert.equal(loadDiiStateAuthorityToken({
      NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: file,
    }), token);
    const link = join(directory, 'token-link');
    await symlink(file, link);
    assert.throws(() => loadDiiStateAuthorityToken({
      NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: link,
    }), /unavailable or invalid/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production rejects weak token-file permissions and malformed token content', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-state-token-bad-'));
  try {
    await chmod(directory, 0o700);
    const file = join(directory, 'token');
    await writeFile(file, 'x'.repeat(48), { mode: 0o640 });
    await chmod(file, 0o640);
    assert.throws(() => loadDiiStateAuthorityToken({
      NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: file,
    }), /unavailable or invalid/);
    await chmod(file, 0o600);
    await writeFile(file, 'x'.repeat(48) + '\n', { mode: 0o600 });
    await chmod(file, 0o400);
    assert.throws(() => loadDiiStateAuthorityToken({
      NODE_ENV: 'production', IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: file,
    }), /unavailable or invalid/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production runtime accepts only the dedicated DII edge origin', () => {
  assert.equal(assertDedicatedDiiStateAuthorityEndpoint(DII_STATE_AUTHORITY_EXPECTED_ORIGIN, {
    NODE_ENV: 'production',
  }), DII_STATE_AUTHORITY_EXPECTED_ORIGIN);
  assert.throws(() => assertDedicatedDiiStateAuthorityEndpoint('https://metadusk-identity.metadusk.workers.dev', {
    NODE_ENV: 'production',
  }), /dedicated DII edge origin/);
});
