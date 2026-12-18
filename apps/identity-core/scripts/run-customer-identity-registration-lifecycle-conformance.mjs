import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runDelegatedRegistrationLifecycleConformance } from '../src/delegated-registration-lifecycle-conformance.mjs';

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Positive delegated conformance requires explicit staging/test and synthetic-write approval.');
  }
  const modulePath = process.env.IDENTITY_DELEGATED_CONFORMANCE_HARNESS_MODULE;
  const tenantId = process.env.IDENTITY_CONFORMANCE_TENANT_ID;
  if (typeof modulePath !== 'string' || !isAbsolute(modulePath) ||
      typeof tenantId !== 'string' ||
      !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId)) {
    throw new Error('An absolute isolated harness module and reserved synthetic tenant are required.');
  }

  let harness;
  try {
    const loaded = await import(pathToFileURL(resolve(modulePath)).href);
    const factory = loaded.createDiiDelegatedAuthorityConformanceHarness;
    if (typeof factory !== 'function') {
      throw new Error('Harness module must export createDiiDelegatedAuthorityConformanceHarness().');
    }
    harness = await factory({ tenantId, env: process.env });
    const report = await runDelegatedRegistrationLifecycleConformance({
      provider: harness?.provider,
      harness,
      tenantId,
    });
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    if (typeof harness?.close === 'function') {
      try { await harness.close(); } catch { process.exitCode = 1; }
    }
  }
}

main().catch(() => {
  process.stderr.write('Positive delegated registration/lifecycle conformance failed closed. Inspect only the redacted report and isolated synthetic harness.\n');
  process.exitCode = 1;
});
