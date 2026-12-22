import { pathToFileURL } from 'node:url';
import { resolve, isAbsolute } from 'node:path';
import { runCustomerPrivacyDeletionConformance } from '../src/customer-privacy-deletion-conformance.mjs';

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Privacy-deletion conformance requires explicit staging/test mode and write authorization.');
  }
  const modulePath = process.env.IDENTITY_PRIVACY_DELETION_CONFORMANCE_MODULE;
  const tenantId = process.env.IDENTITY_CONFORMANCE_TENANT_ID;
  const expectedSubject = process.env.IDENTITY_CONFORMANCE_EXPECTED_SUBJECT;
  if (typeof modulePath !== 'string' || !isAbsolute(modulePath) ||
      typeof tenantId !== 'string' || !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId) ||
      typeof expectedSubject !== 'string' || !/^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/.test(expectedSubject)) {
    throw new Error('Privacy-deletion conformance requires an absolute provider module and reserved synthetic identifiers.');
  }
  let provider;
  try {
    const loaded = await import(pathToFileURL(resolve(modulePath)).href);
    const factory = loaded.createCustomerPrivacyDeletionConformanceProvider ?? loaded.default;
    if (typeof factory !== 'function') throw new Error('Provider module must export createCustomerPrivacyDeletionConformanceProvider().');
    provider = await factory({ tenantId, env: process.env });
    if (typeof provider?.healthCheck !== 'function' || await provider.healthCheck({ tenantId }) !== true) {
      throw new Error('Privacy-deletion provider health check is not ready.');
    }
    const report = await runCustomerPrivacyDeletionConformance({
      provider, tenantId, expectedSubject, allowTestWrites: true,
    });
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    if (typeof provider?.close === 'function') {
      try { await provider.close(); } catch { process.exitCode = 1; }
    }
  }
}
main().catch(() => {
  process.stderr.write('Customer privacy-deletion conformance failed. Inspect the redacted report and isolated provider configuration.\n');
  process.exitCode = 1;
});
