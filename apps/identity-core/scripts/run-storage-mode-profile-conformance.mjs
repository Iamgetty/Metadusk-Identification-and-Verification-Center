import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { resolve } from 'node:path';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_STORAGE_MODES,
} from '../src/storage-mode-conformance.mjs';
import { runDiiStorageModeCell } from '../src/storage-mode-cell-runner.mjs';
import { createDiiProcessBackedRunners } from '../src/storage-mode-process-runners.mjs';

function readCellEnvironment(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) {
    throw new Error('An absolute protected per-cell runner environment file is required.');
  }
  let fd;
  let bytes;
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
    throw new Error('Single-profile conformance requires explicit staging/test execution approval.');
  }

  const storageMode = process.env.DII_CONFORMANCE_STORAGE_MODE;
  const identityAuthority = process.env.DII_CONFORMANCE_IDENTITY_AUTHORITY;
  if (!DII_STORAGE_MODES.includes(storageMode) ||
      !DII_IDENTITY_AUTHORITIES.includes(identityAuthority)) {
    throw new Error('Select one supported DII storage mode and identity authority.');
  }

  const cellEnvironment = readCellEnvironment(process.env.DII_CONFORMANCE_CELL_ENV_FILE);
  const runners = createDiiProcessBackedRunners({ cellEnvironment });
  const run = await runDiiStorageModeCell({
    storageMode,
    identityAuthority,
    runners,
  });

  // This command deliberately reports only one profile. It does not evaluate
  // cross-profile parity or grant production qualification.
  const report = Object.freeze({
    contractVersion: run.contractVersion,
    runnerContractVersion: run.runnerContractVersion,
    cellRunId: run.cellRunId,
    storageMode: run.storageMode,
    identityAuthority: run.identityAuthority,
    status: run.status,
    passedChecks: run.checks.filter(check => check.passed).length,
    requiredChecks: 18,
    checks: run.checks,
    failedChecks: run.failedChecks,
    sourceRuns: run.sourceRuns,
    errors: run.errors,
    evidenceAuthenticated: false,
    productionQualified: false,
  });
  process.stdout.write(JSON.stringify(report, null, 2) + '\\n');
  if (report.status !== 'coverage-complete-unverified' ||
      report.passedChecks !== report.requiredChecks) {
    process.exitCode = 1;
  }
}

main().catch(() => {
  process.stderr.write('Single-profile DII conformance failed closed. Verify the protected synthetic staging configuration and inspect the redacted report.\\n');
  process.exitCode = 1;
});
