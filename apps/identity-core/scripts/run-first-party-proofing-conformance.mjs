import { isAbsolute } from 'node:path';
import { loadTrustedOperatorModule } from '../src/trusted-operator-module.mjs';
import { runFirstPartyProofingConformance } from '../src/first-party-proofing-conformance.mjs';

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.DII_CONFORMANCE_STORAGE_MODE !== 'customer-owned' ||
      process.env.DII_CONFORMANCE_IDENTITY_AUTHORITY !== 'first-party') {
    throw new Error('First-party proofing conformance requires explicit customer-owned staging/test execution approval.');
  }
  const fixturePath = process.env.DII_FIRST_PARTY_PROOFING_FIXTURES_MODULE;
  if (typeof fixturePath !== 'string' || !isAbsolute(fixturePath)) {
    throw new Error('An absolute protected first-party proofing fixture module is required.');
  }
  const loaded = await loadTrustedOperatorModule(
    fixturePath, 'DII_FIRST_PARTY_PROOFING_FIXTURES_MODULE',
  );
  const factory = loaded.createDiiFirstPartyProofingConformanceFixtures ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('Fixture module must export createDiiFirstPartyProofingConformanceFixtures().');
  }
  const fixtures = await factory({ env: Object.freeze({ ...process.env }) });
  if (!fixtures) throw new Error('First-party proofing fixture factory returned no fixture.');
  try {
    if (fixtures.targetEnvironment !== process.env.NODE_ENV ||
        fixtures.storageMode !== 'customer-owned' ||
        fixtures.identityAuthority !== 'first-party' ||
        fixtures.databaseOwner !== 'customer' ||
        fixtures.databaseProvider !== 'postgres' ||
        fixtures.isolated !== true ||
        fixtures.syntheticOnly !== true ||
        typeof fixtures.createRepository !== 'function' ||
        typeof fixtures.setSubjectStatus !== 'function' ||
        typeof fixtures.cleanup !== 'function' ||
        typeof fixtures.verifyCleanup !== 'function' ||
        typeof fixtures.healthCheck !== 'function' ||
        await fixtures.healthCheck() !== true) {
      throw new Error('Fixtures must prove a healthy, isolated synthetic customer-owned PostgreSQL first-party proofing adapter.');
    }
    const report = await runFirstPartyProofingConformance({
      createRepository: options => fixtures.createRepository(options),
      setSubjectStatus: options => fixtures.setSubjectStatus(options),
      cleanup: options => fixtures.cleanup(options),
      verifyCleanup: options => fixtures.verifyCleanup(options),
    });
    process.stdout.write(JSON.stringify({
      ...report, evidenceAuthenticated: false, productionQualified: false,
    }, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    await fixtures.close?.();
  }
}

main().catch(() => {
  process.stderr.write('First-party DII proofing conformance failed closed. Verify the protected synthetic PostgreSQL fixture and inspect its redacted output.\n');
  process.exitCode = 1;
});
