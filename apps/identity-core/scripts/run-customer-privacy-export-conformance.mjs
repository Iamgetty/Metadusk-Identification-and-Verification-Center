import { pathToFileURL } from 'node:url';
import { resolve, isAbsolute } from 'node:path';
import { runCustomerPrivacyExportConformance } from '../src/customer-privacy-export-conformance.mjs';

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Privacy-export conformance requires explicit staging/test mode and write authorization.');
  }
  const modulePath = process.env.IDENTITY_PRIVACY_EXPORT_CONFORMANCE_MODULE;
  const tenantId = process.env.IDENTITY_CONFORMANCE_TENANT_ID;
  const expectedSubject = process.env.IDENTITY_CONFORMANCE_EXPECTED_SUBJECT;
  if (typeof modulePath !== 'string' || !isAbsolute(modulePath) ||
      typeof tenantId !== 'string' || !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId) ||
      typeof expectedSubject !== 'string' || !/^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/.test(expectedSubject)) {
    throw new Error('Privacy-export conformance requires an absolute provider module and reserved synthetic identifiers.');
  }
  let provider;
  try {
    const loaded = await import(pathToFileURL(resolve(modulePath)).href);
    const factory = loaded.createCustomerPrivacyExportConformanceProvider ?? loaded.default;
    if (typeof factory !== 'function') throw new Error('Provider module must export createCustomerPrivacyExportConformanceProvider().');
    provider = await factory({ tenantId, env: process.env });
    if (typeof provider?.healthCheck !== 'function' || await provider.healthCheck({ tenantId }) !== true) {
      throw new Error('Privacy-export provider health check is not ready.');
    }
    const report = await runCustomerPrivacyExportConformance({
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
  process.stderr.write('Customer privacy-export conformance failed. Inspect the redacted report and isolated provider configuration.\n');
  process.exitCode = 1;
});
