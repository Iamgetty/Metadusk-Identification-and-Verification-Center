import { createHash } from 'node:crypto';
import { readFile, realpath, lstat } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep, posix } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const fail = message => { throw new Error(message); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const maxArchiveBytes = Number(process.env.DII_BACKUP_MAX_ARCHIVE_BYTES ?? 536870912);
const maxManifestBytes = Number(process.env.DII_BACKUP_MAX_MANIFEST_BYTES ?? 1048576);

function validateArchiveMembers(names) {
  const seen = new Set();
  for (const name of names) {
    const segments = name.split('/');
    if (!name || name.includes('\\\\') || name.startsWith('/') ||
        /^[a-zA-Z]:/.test(name) || segments.includes('..') ||
        posix.normalize(name) !== name || seen.has(name)) {
      fail('BACKUP_ARCHIVE_MEMBER_PATH_INVALID');
    }
    seen.add(name);
  }
}

async function main() {
  const [manifestPath, archiveDirectory] = process.argv.slice(2);
  if (!manifestPath || !archiveDirectory || process.argv.length !== 4) {
    fail('Usage: node scripts/verify-dii-state-authority-backup.mjs <manifest.json> <archive-directory>');
  }
  if (!Number.isSafeInteger(maxArchiveBytes) || maxArchiveBytes < 1024 || maxArchiveBytes > 2147483648 ||
      !Number.isSafeInteger(maxManifestBytes) || maxManifestBytes < 1024 || maxManifestBytes > 16777216) {
    fail('BACKUP_VERIFIER_SIZE_LIMIT_CONFIGURATION_INVALID');
  }

  const manifestInfo = await lstat(manifestPath);
  if (!manifestInfo.isFile() || manifestInfo.size > maxManifestBytes) fail('BACKUP_MANIFEST_SIZE_LIMIT_EXCEEDED');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  if (!isObject(manifest) || manifest.formatVersion !== 1 ||
      !Number.isInteger(manifest.objectCount) || manifest.objectCount < 1 ||
      manifest.objectCount > 100000 ||
      !Array.isArray(manifest.objects) || manifest.objects.length !== manifest.objectCount) {
    fail('BACKUP_MANIFEST_INVALID');
  }
  const root = await realpath(archiveDirectory);
  const seen = new Set();
  const verified = [];

  for (const entry of manifest.objects) {
    if (!isObject(entry) || !/^[a-f0-9]{64}$/.test(entry.objectId ?? '') ||
        !/^[a-f0-9]{64}$/.test(entry.sha256 ?? '') ||
        !/^[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{32}$/.test(entry.bookmark ?? '') ||
        seen.has(entry.objectId)) fail('BACKUP_MANIFEST_ENTRY_INVALID');
    seen.add(entry.objectId);

    const archivePath = resolve(root, entry.objectId + '.zip');
    const rel = relative(root, archivePath);
    if (!rel || rel.startsWith('..' + sep) || isAbsolute(rel)) fail('BACKUP_ARCHIVE_PATH_INVALID');
    const archiveInfo = await lstat(archivePath);
    if (!archiveInfo.isFile()) fail('BACKUP_ARCHIVE_PATH_INVALID');
    if (archiveInfo.size > maxArchiveBytes) fail('BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED');
    const archiveRealPath = await realpath(archivePath);
    const realRel = relative(root, archiveRealPath);
    if (!realRel || realRel.startsWith('..' + sep) || isAbsolute(realRel)) fail('BACKUP_ARCHIVE_PATH_INVALID');
    const archive = await readFile(archivePath);
    if (archive.length > maxArchiveBytes) fail('BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED');
    const digest = createHash('sha256').update(archive).digest('hex');
    if (digest !== entry.sha256) fail('BACKUP_ARCHIVE_DIGEST_MISMATCH');

    await execFileAsync('unzip', ['-tq', archivePath], { maxBuffer: 1024 * 1024 });
    const { stdout: listing } = await execFileAsync('unzip', ['-Z1', archivePath], { maxBuffer: 1024 * 1024 });
    const names = listing.split(/\\r?\\n/).filter(Boolean);
    validateArchiveMembers(names);
    if (names.includes('INCOMPLETE.txt') || !names.includes('main.sqlite') || !names.includes('BOOKMARK.txt')) {
      fail('BACKUP_ARCHIVE_CONTENT_INVALID');
    }
    const { stdout: bookmark } = await execFileAsync('unzip', ['-p', archivePath, 'BOOKMARK.txt'], {
      maxBuffer: 4096,
    });
    if (bookmark.trim() !== entry.bookmark) fail('BACKUP_BOOKMARK_MISMATCH');
    verified.push({ objectId: entry.objectId, sha256: digest });
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    verifiedObjects: verified.length,
    namespaceId: manifest.namespaceId ?? null,
    createdAt: manifest.createdAt ?? null,
    integrity: 'archive checksum, ZIP member paths, ZIP structure, SQLite payload presence and recovery bookmark verified',
    recovery: 'NOT TESTED — this command does not import or restore Durable Objects',
  }, null, 2) + '\\n');
}

main().catch(error => {
  process.stderr.write((error?.message ?? 'BACKUP_VERIFICATION_FAILED') + '\\n');
  process.exitCode = 1;
});
