import { createHash } from 'node:crypto';
import { readFile, realpath, stat } from 'node:fs/promises';
import { resolve, relative, isAbsolute, sep } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { gunzipSync } from 'node:zlib';

const execFileAsync = promisify(execFile);
const fail = code => { throw new Error(code); };
const bucket = process.env.DII_BACKUP_S3_BUCKET;
const prefix = 'dii-state-authority-backups';
const retentionDays = Number(process.env.DII_BACKUP_RETENTION_DAYS ?? 365);
const maxArchiveBytes = Number(process.env.DII_BACKUP_MAX_ARCHIVE_BYTES ?? 536870912);
const maxTransportBytes = Math.ceil(maxArchiveBytes * 4 / 3) + 1048576;

async function aws(args) {
  const { stdout } = await execFileAsync('aws', ['s3api', ...args, '--output', 'json'], {
    maxBuffer: 1024 * 1024, env: process.env,
  });
  return JSON.parse(stdout || '{}');
}

async function main() {
  const [manifestPath, archiveDirectory] = process.argv.slice(2);
  if (!manifestPath || !archiveDirectory || process.argv.length !== 4 ||
      !Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650 ||
      !Number.isSafeInteger(maxArchiveBytes) || maxArchiveBytes < 1024 || maxArchiveBytes > 2147483648) {
    fail('USAGE: node scripts/upload-dii-state-authority-backup.mjs <manifest.json> <archive-directory>');
  }
  if (typeof bucket !== 'string' || bucket.length < 3 || bucket.length > 63 ||
      !/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(bucket)) {
    fail('DII_BACKUP_BUCKET_REQUIRED_OR_INVALID');
  }
  const witnessBucket = process.env.DII_AUDIT_WITNESS_ARCHIVE_BUCKET;
  if (witnessBucket && bucket === witnessBucket) fail('DII_BACKUP_BUCKET_MUST_BE_SEPARATE');

  const versioning = await aws(['get-bucket-versioning', '--bucket', bucket]);
  if (versioning.Status !== 'Enabled') fail('DII_BACKUP_BUCKET_VERSIONING_NOT_ENABLED');

  const lock = await aws(['get-object-lock-configuration', '--bucket', bucket]);
  const lockConfig = lock.ObjectLockConfiguration;
  const defaultRetention = lockConfig?.Rule?.DefaultRetention;
  const configuredRetentionDays = defaultRetention?.Days ??
    (defaultRetention?.Years ? defaultRetention.Years * 365 : 0);
  if (lockConfig?.ObjectLockEnabled !== 'Enabled' ||
      defaultRetention?.Mode !== 'COMPLIANCE' ||
      configuredRetentionDays < retentionDays) {
    fail('DII_BACKUP_BUCKET_COMPLIANCE_RETENTION_INVALID');
  }

  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  if (!manifest || manifest.formatVersion !== 1 ||
      !/^[A-Za-z0-9_-]{8,128}$/.test(manifest.namespaceId ?? '') ||
      !Number.isInteger(manifest.objectCount) || manifest.objectCount < 1 ||
      !Array.isArray(manifest.objects) || manifest.objects.length !== manifest.objectCount) {
    fail('BACKUP_MANIFEST_INVALID');
  }

  const root = await realpath(archiveDirectory);
  const retainUntil = new Date(Date.now() + retentionDays * 86400000).toISOString();
  const verified = [];
  const seen = new Set();

  for (const entry of manifest.objects) {
    if (!entry || !/^[a-f0-9]{64}$/.test(entry.objectId ?? '') ||
        !/^[a-f0-9]{64}$/.test(entry.sha256 ?? '') || seen.has(entry.objectId)) {
      fail('BACKUP_MANIFEST_ENTRY_INVALID');
    }
    seen.add(entry.objectId);
    const encoding = entry.encoding ?? (manifest.encoding === 'base64' && manifest.compression === 'gzip' ? 'base64-gzip' : 'zip');
    if (!['zip', 'base64-gzip'].includes(encoding)) fail('BACKUP_ENCODING_UNSUPPORTED');
    const extension = encoding === 'base64-gzip' ? '.zip.gz.b64' : '.zip';
    const file = resolve(root, entry.objectId + extension);
    const rel = relative(root, file);
    if (!rel || rel.startsWith('..' + sep) || isAbsolute(rel)) fail('BACKUP_ARCHIVE_PATH_INVALID');

    const fileStat = await stat(file);
    if (!fileStat.isFile() || fileStat.size > maxTransportBytes) fail('BACKUP_TRANSPORT_SIZE_LIMIT_EXCEEDED');
    const bytes = await readFile(file);
    let digestBytes = bytes;
    if (encoding === 'base64-gzip') {
      const encoded = bytes.toString('utf8').trim();
      digestBytes = Buffer.from(encoded, 'base64');
      if (!encoded || digestBytes.toString('base64') !== encoded) fail('BACKUP_BASE64_INVALID');
      let archive;
      try {
        archive = gunzipSync(digestBytes, { maxOutputLength: maxArchiveBytes });
      } catch {
        fail('BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED');
      }
      if (archive.subarray(0, 2).toString('ascii') !== 'PK' || !archive.includes(Buffer.from('main.sqlite')) || archive.includes(Buffer.from('INCOMPLETE.txt'))) {
        fail('BACKUP_EXPORTED_ARCHIVE_INVALID');
      }
    }
    if (digestBytes.length > maxArchiveBytes) fail('BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED');
    const sha256 = createHash('sha256').update(digestBytes).digest('hex');
    if (sha256 !== entry.sha256) fail('BACKUP_ARCHIVE_DIGEST_MISMATCH');
    const suffix = encoding === 'base64-gzip' ? '.zip.gz.b64' : '.zip';
    const key = prefix + '/' + manifest.namespaceId + '/' + entry.objectId + suffix;

    await aws([
      'put-object', '--bucket', bucket, '--key', key, '--body', file,
      '--server-side-encryption', 'AES256',
      '--object-lock-mode', 'COMPLIANCE',
      '--object-lock-retain-until-date', retainUntil,
      '--metadata', 'sha256=' + sha256 + (encoding === 'base64-gzip' ? ',encoding=base64,compression=gzip' : ''),
      ...(encoding === 'base64-gzip' ? ['--content-type', 'text/plain'] : ['--content-type', 'application/zip']),
    ]);

    const head = await aws(['head-object', '--bucket', bucket, '--key', key]);
    if (head.ObjectLockMode !== 'COMPLIANCE' ||
        !head.ObjectLockRetainUntilDate ||
        new Date(head.ObjectLockRetainUntilDate).getTime() < Date.parse(retainUntil) ||
        head.Metadata?.sha256 !== sha256 ||
        head.ServerSideEncryption !== 'AES256' ||
        head.ContentLength !== bytes.length) {
      fail('BACKUP_OBJECT_LOCK_READBACK_FAILED');
    }
    verified.push({ key, sha256, encoding, size: bytes.length,
      objectLockMode: head.ObjectLockMode, retainUntil: head.ObjectLockRetainUntilDate });
  }

  process.stdout.write(JSON.stringify({
    ok: true, bucket, prefix, namespaceId: manifest.namespaceId,
    retentionDays, uploadedObjects: verified.length, objects: verified,
  }, null, 2) + '\n');
}

main().catch(error => {
  process.stderr.write((error?.message ?? 'BACKUP_UPLOAD_FAILED') + '\n');
  process.exitCode = 1;
});
