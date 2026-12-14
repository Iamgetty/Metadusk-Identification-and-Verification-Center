import { pathToFileURL } from 'node:url';
import { resolve, isAbsolute } from 'node:path';
import { createMisCustomerMetadataStore } from '../adapters/mis-customer-metadata-store.mjs';
import { runCustomerMetadataStoreConformance } from '../src/customer-metadata-store-conformance.mjs';
import { runCustomerMetadataRegistryConformance } from '../src/customer-metadata-registry-conformance.mjs';

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.IDENTITY_ALLOW_MIS_CONFORMANCE_WRITES !== 'true') {
    throw new Error('MIS conformance requires explicit staging/test mode and synthetic-write authorization.');
  }
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  const testIdentityId = process.env.IDENTITY_CONFORMANCE_TEST_IDENTITY_ID;
  const testClientId = process.env.IDENTITY_CONFORMANCE_TEST_CLIENT_ID;
  if (typeof tenantId !== 'string' || !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId) ||
      typeof testIdentityId !== 'string' || !testIdentityId.startsWith('mdi_ext_') ||
      typeof testClientId !== 'string' || !/^mdi_app_conformance_[A-Za-z0-9_-]{3,80}$/.test(testClientId)) {
    throw new Error('MIS conformance requires a reserved synthetic tenant, identity and client.');
  }
  let provider;
  try {
    provider = createMisCustomerMetadataStore({ tenantId, env: process.env });
    const state = await runCustomerMetadataStoreConformance({
      provider, tenantId, testIdentityId, testClientId, allowTestWrites: true, requireHealthCheck: true,
    });
    const registry = await runCustomerMetadataRegistryConformance({
      provider, tenantId, testIdentityId, allowTestWrites: true, requireHealthCheck: true,
    });
    const report = Object.freeze({
      runId: state.runId,
      provider: 'metadusk-mis',
      contractVersion: state.contractVersion,
      oauthStateContractVersion: state.oauthStateContractVersion,
      passed: state.passed && registry.passed,
      checks: Object.freeze([...state.checks, ...registry.checks]),
    });
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    if (typeof provider?.close === 'function') await provider.close();
  }
}
main().catch(() => {
  process.stderr.write('MIS provider conformance failed. Verify the isolated synthetic tenant and inspect the redacted report.\n');
  process.exitCode = 1;
});
