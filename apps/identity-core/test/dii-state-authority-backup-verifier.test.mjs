import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

test('backup verifier rejects an empty or malformed manifest', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-backup-verify-'));
  try {
    const manifest = join(directory, 'manifest.json');
    const archives = join(directory, 'archives');
    await import('node:fs/promises').then(fs => fs.mkdir(archives));
    await writeFile(manifest, JSON.stringify({ formatVersion: 1, objectCount: 0, objects: [] }));
    const result = spawnSync(process.execPath, [
      resolve('scripts/verify-dii-state-authority-backup.mjs'), manifest, archives,
    ], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /BACKUP_MANIFEST_INVALID/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
