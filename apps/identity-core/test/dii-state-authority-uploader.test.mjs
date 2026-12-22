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
  assert.match(source, /gunzipSync\(digestBytes\)/);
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
