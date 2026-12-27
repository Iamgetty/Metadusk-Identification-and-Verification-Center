import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { loadTrustedOperatorModule } from '../src/trusted-operator-module.mjs';
import { runFirstPartyRegistrationConformance } from '../src/first-party-registration-conformance.mjs';

function readProtectedEnvironment(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) {
    throw new Error('An absolute protected first-party registration environment file is required.');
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
      throw new Error('Protected registration environment file permissions or metadata are invalid.');
    }
    bytes = readFileSync(fd);
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Protected registration environment file must contain a JSON object.');
    }
    return parsed;
  } finally {
    bytes?.fill(0);
    if (fd !== undefined) closeSync(fd);
  }
}

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.DII_CONFORMANCE_STORAGE_MODE !== 'customer-owned' ||
      process.env.DII_CONFORMANCE_IDENTITY_AUTHORITY !== 'first-party') {
    throw new Error('First-party registration conformance requires explicit customer-owned staging/test execution approval.');
  }
  const fixturePath = process.env.DII_FIRST_PARTY_REGISTRATION_FIXTURES_MODULE;
  if (typeof fixturePath !== 'string' || !isAbsolute(fixturePath)) {
    throw new Error('An absolute protected first-party registration fixture module is required.');
  }
  const env = Object.freeze({ ...readProtectedEnvironment(process.env.DII_CONFORMANCE_CELL_ENV_FILE), ...process.env });
  const loaded = await loadTrustedOperatorModule(fixturePath, 'DII_FIRST_PARTY_REGISTRATION_FIXTURES_MODULE');
  const factory = loaded.createDiiFirstPartyRegistrationConformanceFixtures ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('Fixture module must export createDiiFirstPartyRegistrationConformanceFixtures().');
  }
  const fixtures = await factory({ env });
  if (!fixtures) throw new Error('First-party registration fixture factory returned no fixture.');
  try {
    if (fixtures.targetEnvironment !== process.env.NODE_ENV ||
        fixtures.storageMode !== 'customer-owned' ||
        fixtures.databaseOwner !== 'customer' ||
        fixtures.databaseProvider !== 'postgres' ||
        fixtures.isolated !== true ||
        fixtures.syntheticOnly !== true ||
        typeof fixtures.createRepository !== 'function' ||
        typeof fixtures.cleanup !== 'function' ||
        typeof fixtures.verifyCleanup !== 'function' ||
        typeof fixtures.verifyNoCredentialMaterial !== 'function' ||
        typeof fixtures.healthCheck !== 'function' ||
        await fixtures.healthCheck() !== true) {
      throw new Error('First-party registration fixtures must prove an isolated synthetic customer-owned PostgreSQL test adapter and healthy cleanup contract.');
    }

    const report = await runFirstPartyRegistrationConformance({
      createRepository: options => fixtures.createRepository(options),
      cleanup: options => fixtures.cleanup(options),
      verifyCleanup: options => fixtures.verifyCleanup(options),
      verifyNoCredentialMaterial: options => fixtures.verifyNoCredentialMaterial(options),
    });
    process.stdout.write(JSON.stringify({
      ...report,
      evidenceAuthenticated: false,
      productionQualified: false,
    }, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    await fixtures.close?.();
  }
}

main().catch(() => {
  process.stderr.write('First-party DII registration conformance failed closed. Verify the protected synthetic test fixture and inspect its redacted output.\n');
  process.exitCode = 1;
});
