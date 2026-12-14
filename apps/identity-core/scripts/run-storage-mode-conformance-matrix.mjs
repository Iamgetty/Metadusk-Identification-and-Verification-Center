import { readFileSync, openSync, fstatSync, closeSync, constants as fsConstants } from 'node:fs';
import { isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_STORAGE_MODES,
} from '../src/storage-mode-conformance.mjs';
import {
  DII_STORAGE_MODE_RUNNER_IDS,
  runDiiStorageModeCell,
  evaluateDiiStorageModeCellRuns,
} from '../src/storage-mode-cell-runner.mjs';
import { createDiiProcessBackedRunners } from '../src/storage-mode-process-runners.mjs';

function readCellEnvironment(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) {
    throw new Error('An absolute protected per-cell runner environment file is required.');
  }
  let fd, bytes;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!stat.isFile() || stat.size < 2 || stat.size > 128 * 1024 ||
        ![0o400, 0o600].includes(stat.mode & 0o777) ||
        (uid !== undefined && stat.uid !== uid)) {
      throw new Error('Per-cell runner environment file permissions or metadata are invalid.');
    }
    bytes = readFileSync(fd);
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Per-cell runner environment file must contain a JSON object.');
    }
    return parsed;
  } finally {
    bytes?.fill(0);
    if (fd !== undefined) closeSync(fd);
  }
}

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true') {
    throw new Error('Actual storage-mode conformance execution requires explicit staging/test approval.');
  }
  const configPath = process.env.DII_CONFORMANCE_CELL_ENV_FILE;
  const cellEnvironment = readCellEnvironment(configPath);
  const runners = createDiiProcessBackedRunners({ cellEnvironment });
  const cells = [];
  for (const storageMode of DII_STORAGE_MODES) {
    for (const identityAuthority of DII_IDENTITY_AUTHORITIES) {
      const run = await runDiiStorageModeCell({
        storageMode,
        identityAuthority,
        runners,
        requiredRunnerIds: DII_STORAGE_MODE_RUNNER_IDS,
      });
      cells.push(run);
      process.stdout.write(JSON.stringify({
        cell: storageMode + '.' + identityAuthority,
        status: run.status,
        failedChecks: run.failedChecks,
        errors: run.errors,
        sourceRuns: run.sourceRuns,
      }) + '\n');
    }
  }
  const result = evaluateDiiStorageModeCellRuns(cells);
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.parityPassed) process.exitCode = 1;
}

main().catch(() => {
  process.stderr.write('Storage-mode conformance execution failed. Verify isolated staging configuration and inspect redacted runner reports.\n');
  process.exitCode = 1;
});
