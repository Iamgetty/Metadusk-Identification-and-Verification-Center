import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const verifier = resolve('scripts/verify-dii-state-authority-backup.mjs');
const objectId = 'a'.repeat(64);
const bookmark = '12345678-12345678-12345678-12345678901234567890123456789012';

async function fixture({ files = { 'main.sqlite': 'synthetic sqlite payload', 'BOOKMARK.txt': bookmark }, manifestBookmark = bookmark, digestOverride, duplicate = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'dii-backup-verify-'));
  const archives = join(directory, 'archives');
  await mkdir(archives);
  const archive = join(archives, objectId + '.zip');
  for (const [name, value] of Object.entries(files)) await writeFile(join(directory, name), value);
  const zipped = spawnSync('zip', ['-q', archive, ...Object.keys(files)], { cwd: directory, encoding: 'utf8' });
  assert.equal(zipped.status, 0, zipped.stderr || 'zip fixture creation failed');
  const bytes = await import('node:fs/promises').then(fs => fs.readFile(archive));
  const digest = digestOverride ?? createHash('sha256').update(bytes).digest('hex');
  const entry = { objectId, sha256: digest, bookmark: manifestBookmark };
  const objects = duplicate ? [entry, entry] : [entry];
  const manifest = join(directory, 'manifest.json');
  await writeFile(manifest, JSON.stringify({
    formatVersion: 1, namespaceId: 'synthetic-namespace', createdAt: '2026-12-22T00:00:00.000Z',
    objectCount: objects.length, objects,
  }));
  return { directory, archives, manifest };
}

function run(manifest, archives, extraEnv = {}) {
  return spawnSync(process.execPath, [verifier, manifest, archives], {
    encoding: 'utf8', env: { ...process.env, ...extraEnv },
  });
}

test('backup verifier rejects an empty or malformed manifest', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-backup-verify-'));
  try {
    const manifest = join(directory, 'manifest.json');
    const archives = join(directory, 'archives');
    await mkdir(archives);
    await writeFile(manifest, JSON.stringify({ formatVersion: 1, objectCount: 0, objects: [] }));
    const result = run(manifest, archives);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_MANIFEST_INVALID/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('backup verifier accepts a complete ZIP with matching digest and recovery bookmark', async () => {
  const f = await fixture();
  try {
    const result = run(f.manifest, f.archives);
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.verifiedObjects, 1);
    assert.match(report.recovery, /NOT TESTED/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});

test('backup verifier rejects an archive whose checksum differs from the manifest', async () => {
  const f = await fixture({ digestOverride: 'f'.repeat(64) });
  try {
    const result = run(f.manifest, f.archives);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_ARCHIVE_DIGEST_MISMATCH/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});

test('backup verifier rejects incomplete exports and archives missing required recovery files', async () => {
  for (const files of [
    { 'main.sqlite': 'synthetic sqlite payload', 'BOOKMARK.txt': bookmark, 'INCOMPLETE.txt': 'export incomplete' },
    { 'main.sqlite': 'synthetic sqlite payload' },
  ]) {
    const f = await fixture({ files });
    try {
      const result = run(f.manifest, f.archives);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /BACKUP_ARCHIVE_CONTENT_INVALID/);
    } finally {
      await rm(f.directory, { recursive: true, force: true });
    }
  }
});

test('backup verifier rejects a recovery bookmark that differs from the manifest', async () => {
  const f = await fixture({ manifestBookmark: '87654321-87654321-87654321-87654321876543218765432187654321' });
  try {
    const result = run(f.manifest, f.archives);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_BOOKMARK_MISMATCH/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});

test('backup verifier rejects duplicate object identifiers before archive verification', async () => {
  const f = await fixture({ duplicate: true });
  try {
    const result = run(f.manifest, f.archives);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_MANIFEST_ENTRY_INVALID/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});

test('backup verifier rejects non-canonical ZIP member paths', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-backup-verify-path-'));
  try {
    const archives = join(directory, 'archives');
    await mkdir(archives);
    const archive = join(archives, objectId + '.zip');
    const name = Buffer.from('../escape.txt');
    const payload = Buffer.from('synthetic path traversal member');
    const crc32 = input => {
      let crc = 0xffffffff;
      for (const byte of input) {
        crc ^= byte;
        for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
      }
      return (crc ^ 0xffffffff) >>> 0;
    };
    const crc = crc32(payload);
    const local = Buffer.alloc(30 + name.length + payload.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(payload.length, 22);
    local.writeUInt16LE(name.length, 26);
    name.copy(local, 30);
    payload.copy(local, 30 + name.length);
    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(payload.length, 24);
    central.writeUInt16LE(name.length, 28);
    name.copy(central, 46);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(1, 8);
    end.writeUInt16LE(1, 10);
    end.writeUInt32LE(central.length, 12);
    end.writeUInt32LE(local.length, 16);
    await writeFile(archive, Buffer.concat([local, central, end]));
    const bytes = await import('node:fs/promises').then(fs => fs.readFile(archive));
    const manifest = join(directory, 'manifest.json');
    await writeFile(manifest, JSON.stringify({
      formatVersion: 1, namespaceId: 'synthetic-namespace', objectCount: 1,
      objects: [{ objectId, sha256: createHash('sha256').update(bytes).digest('hex'), bookmark }],
    }));
    const result = run(manifest, archives);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_ARCHIVE_MEMBER_PATH_INVALID/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});


test('backup verifier rejects an oversized manifest before parsing it', async () => {
  const f = await fixture();
  try {
    const current = await import('node:fs/promises').then(fs => fs.readFile(f.manifest));
    await writeFile(f.manifest, Buffer.concat([current, Buffer.alloc(1024, 0x20)]));
    const result = run(f.manifest, f.archives, { DII_BACKUP_MAX_MANIFEST_BYTES: '1024' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_MANIFEST_SIZE_LIMIT_EXCEEDED/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});

test('backup verifier rejects an oversized archive before reading or invoking unzip', async () => {
  const f = await fixture();
  try {
    const archive = join(f.archives, objectId + '.zip');
    const bytes = await import('node:fs/promises').then(fs => fs.readFile(archive));
    await writeFile(archive, Buffer.concat([bytes, Buffer.alloc(2048)]));
    const result = run(f.manifest, f.archives, { DII_BACKUP_MAX_ARCHIVE_BYTES: '1024' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_ARCHIVE_SIZE_LIMIT_EXCEEDED/);
  } finally {
    await rm(f.directory, { recursive: true, force: true });
  }
});
