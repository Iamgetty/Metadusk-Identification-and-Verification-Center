import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const source = await readFile(resolve(import.meta.dirname, '../scripts/upload-dii-state-authority-backup.mjs'), 'utf8');

test('DII backup uploader applies per-object COMPLIANCE retention on every PutObject', () => {
  assert.match(source, /'put-object',[\s\S]*'--object-lock-mode',[\s\S]*'COMPLIANCE'/);
  assert.match(source, /'--object-lock-retain-until-date',[\s\S]*retainUntil/);
  assert.match(source, /'--server-side-encryption',[\s\S]*'AES256'/);
});

test('DII backup uploader verifies retention and content after upload', () => {
  assert.match(source, /'head-object'/);
  assert.match(source, /head\.ObjectLockMode !== 'COMPLIANCE'/);
  assert.match(source, /head\.ObjectLockRetainUntilDate/);
  assert.match(source, /head\.Metadata\?\.sha256 !== sha256/);
  assert.match(source, /head\.ContentLength !== bytes\.length/);
});

test('DII backup uploader validates namespace, unique object ids and archive digest before writing', () => {
  assert.match(source, /namespaceId/);
  assert.match(source, /seen\.has\(entry\.objectId\)/);
  assert.match(source, /BACKUP_ARCHIVE_DIGEST_MISMATCH/);
  assert.match(source, /dii-state-authority-backups/);
});


test('DII backup uploader supports the Cloudflare export base64-gzip transport without weakening digest or lock checks', () => {
  assert.match(source, /\['zip', 'base64-gzip'\]/);
  assert.match(source, /manifest\.encoding === 'base64' && manifest\.compression === 'gzip'/);
  assert.match(source, /\.zip\.gz\.b64/);
  assert.match(source, /encoding=base64,compression=gzip/);
  assert.match(source, /head\.ObjectLockMode !== 'COMPLIANCE'/);
  assert.match(source, /createHash\('sha256'\)/);
});


test('DII uploader hashes decoded gzip payload and validates Cloudflare export ZIP before upload', () => {
  assert.match(source, /Buffer\.from\(encoded, 'base64'\)/);
  assert.match(source, /gunzipSync\(digestBytes, \{ maxOutputLength: maxArchiveBytes \}\)/);
  assert.match(source, /BACKUP_EXPORTED_ARCHIVE_INVALID/);
  assert.match(source, /createHash\('sha256'\)\.update\(digestBytes\)/);
});

test('DII backup uploader requires an explicit dedicated backup bucket and has no witness-bucket fallback', () => {
  assert.match(source, /const bucket = process\.env\.DII_BACKUP_S3_BUCKET;/);
  assert.match(source, /DII_BACKUP_BUCKET_REQUIRED_OR_INVALID/);
  assert.match(source, /DII_BACKUP_BUCKET_MUST_BE_SEPARATE/);
  assert.doesNotMatch(source, /DII_BACKUP_S3_BUCKET\s*\?\?/);
  assert.doesNotMatch(source, /metadusk-dii-kms-signer-artifacts/);
});

test('DII backup uploader preflights bucket versioning and 365-day COMPLIANCE Object Lock before writes', () => {
  assert.match(source, /DII_BACKUP_RETENTION_DAYS \?\? 365/);
  assert.match(source, /get-bucket-versioning/);
  assert.match(source, /DII_BACKUP_BUCKET_VERSIONING_NOT_ENABLED/);
  assert.match(source, /get-object-lock-configuration/);
  assert.match(source, /ObjectLockEnabled !== 'Enabled'/);
  assert.match(source, /defaultRetention\?\.Mode !== 'COMPLIANCE'/);
  assert.match(source, /configuredRetentionDays < retentionDays/);
});


import { mkdtemp, mkdir, chmod, writeFile, readFile as readFsFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

async function uploaderPreflightFixture({ versioning = 'Enabled', mode = 'COMPLIANCE', retentionDays = 365 } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'dii-uploader-preflight-'));
  const archives = join(directory, 'archives');
  const bin = join(directory, 'bin');
  await mkdir(archives);
  await mkdir(bin);
  const objectId = 'a'.repeat(64);
  const zipPath = join(archives, objectId + '.zip');
  const zipped = spawnSync('zip', ['-q', zipPath, '-'], { input: 'synthetic archive', encoding: 'utf8' });
  assert.equal(zipped.status, 0, zipped.stderr || 'zip fixture creation failed');
  const archiveBytes = await readFsFile(zipPath);
  const { createHash } = await import('node:crypto');
  const manifestPath = join(directory, 'manifest.json');
  await writeFile(manifestPath, JSON.stringify({
    formatVersion: 1, namespaceId: 'synthetic-namespace', objectCount: 1,
    objects: [{ objectId, sha256: createHash('sha256').update(archiveBytes).digest('hex') }],
  }));
  const callsPath = join(directory, 'aws-calls.jsonl');
  const fakeAws = join(bin, 'aws');
  await writeFile(fakeAws, `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.AWS_CALL_LOG, JSON.stringify(args) + '\\n');
if (args[1] === 'get-bucket-versioning') {
  process.stdout.write(JSON.stringify({ Status: process.env.TEST_VERSIONING }));
} else if (args[1] === 'get-object-lock-configuration') {
  process.stdout.write(JSON.stringify({ ObjectLockConfiguration: {
    ObjectLockEnabled: 'Enabled',
    Rule: { DefaultRetention: { Mode: process.env.TEST_MODE, Days: Number(process.env.TEST_RETENTION_DAYS) } }
  } }));
} else {
  process.stderr.write('unexpected AWS operation');
  process.exit(2);
}
`);
  await chmod(fakeAws, 0o755);
  return { directory, archives, manifestPath, callsPath, bin, versioning, mode, retentionDays };
}

function runUploaderPreflight(fixture) {
  const env = {
    ...process.env,
    PATH: fixture.bin + ':' + process.env.PATH,
    AWS_CALL_LOG: fixture.callsPath,
    DII_BACKUP_S3_BUCKET: 'dii-dedicated-backup-bucket',
    TEST_VERSIONING: fixture.versioning,
    TEST_MODE: fixture.mode,
    TEST_RETENTION_DAYS: String(fixture.retentionDays),
  };
  return spawnSync(process.execPath, [
    resolve(import.meta.dirname, '../scripts/upload-dii-state-authority-backup.mjs'),
    fixture.manifestPath, fixture.archives,
  ], { encoding: 'utf8', env });
}

test('DII backup uploader refuses suspended bucket versioning before any object write', async () => {
  const fixture = await uploaderPreflightFixture({ versioning: 'Suspended' });
  try {
    const result = runUploaderPreflight(fixture);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /DII_BACKUP_BUCKET_VERSIONING_NOT_ENABLED/);
    const calls = (await readFsFile(fixture.callsPath, 'utf8')).trim().split(/\r?\n/).map(line => JSON.parse(line));
    assert.deepEqual(calls.map(args => args[1]), ['get-bucket-versioning']);
    assert.equal(calls.some(args => args[1] === 'put-object'), false);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});

test('DII backup uploader refuses GOVERNANCE default retention before any object write', async () => {
  const fixture = await uploaderPreflightFixture({ mode: 'GOVERNANCE' });
  try {
    const result = runUploaderPreflight(fixture);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /DII_BACKUP_BUCKET_COMPLIANCE_RETENTION_INVALID/);
    const calls = (await readFsFile(fixture.callsPath, 'utf8')).trim().split(/\r?\n/).map(line => JSON.parse(line));
    assert.deepEqual(calls.map(args => args[1]), ['get-bucket-versioning', 'get-object-lock-configuration']);
    assert.equal(calls.some(args => args[1] === 'put-object'), false);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});

test('DII backup uploader refuses a default retention shorter than the requested 365 days', async () => {
  const fixture = await uploaderPreflightFixture({ retentionDays: 30 });
  try {
    const result = runUploaderPreflight(fixture);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /DII_BACKUP_BUCKET_COMPLIANCE_RETENTION_INVALID/);
    const calls = (await readFsFile(fixture.callsPath, 'utf8')).trim().split(/\r?\n/).map(line => JSON.parse(line));
    assert.deepEqual(calls.map(args => args[1]), ['get-bucket-versioning', 'get-object-lock-configuration']);
    assert.equal(calls.some(args => args[1] === 'put-object'), false);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});


test('DII backup uploader bounds gzip expansion before any object write', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-uploader-gzip-limit-'));
  try {
    const archives = join(directory, 'archives');
    const bin = join(directory, 'bin');
    await mkdir(archives);
    await mkdir(bin);
    const objectId = 'b'.repeat(64);
    const archivePath = join(archives, objectId + '.zip.gz.b64');
    const { gzipSync } = await import('node:zlib');
    const { createHash } = await import('node:crypto');
    const compressed = gzipSync(Buffer.alloc(4096, 0x41));
    await writeFile(archivePath, compressed.toString('base64'));
    const manifestPath = join(directory, 'manifest.json');
    await writeFile(manifestPath, JSON.stringify({
      formatVersion: 1, namespaceId: 'synthetic-namespace', objectCount: 1,
      encoding: 'base64', compression: 'gzip',
      objects: [{ objectId, sha256: createHash('sha256').update(compressed).digest('hex') }],
    }));
    const callsPath = join(directory, 'aws-calls.jsonl');
    const fakeAws = join(bin, 'aws');
    await writeFile(fakeAws, `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.AWS_CALL_LOG, JSON.stringify(args) + '\\n');
if (args[1] === 'get-bucket-versioning') process.stdout.write(JSON.stringify({ Status: 'Enabled' }));
else if (args[1] === 'get-object-lock-configuration') process.stdout.write(JSON.stringify({
  ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: 365 } } }
}));
else { process.stderr.write('unexpected AWS operation'); process.exit(2); }
`);
    await chmod(fakeAws, 0o755);
    const env = {
      ...process.env,
      PATH: bin + ':' + process.env.PATH,
      AWS_CALL_LOG: callsPath,
      DII_BACKUP_S3_BUCKET: 'dii-dedicated-backup-bucket',
      DII_BACKUP_MAX_ARCHIVE_BYTES: '1024',
    };
    const result = spawnSync(process.execPath, [
      resolve(import.meta.dirname, '../scripts/upload-dii-state-authority-backup.mjs'),
      manifestPath, archives,
    ], { encoding: 'utf8', env });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED/);
    const calls = (await readFsFile(callsPath, 'utf8')).trim().split(/\\r?\\n/).map(line => JSON.parse(line));
    assert.deepEqual(calls.map(args => args[1]), ['get-bucket-versioning', 'get-object-lock-configuration']);
    assert.equal(calls.some(args => args[1] === 'put-object'), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
