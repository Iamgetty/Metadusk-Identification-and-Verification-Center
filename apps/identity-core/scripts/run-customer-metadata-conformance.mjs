import { pathToFileURL } from 'node:url';
import { resolve, isAbsolute } from 'node:path';
import { runCustomerMetadataStoreConformance } from '../src/customer-metadata-store-conformance.mjs';
import { runCustomerMetadataRegistryConformance } from '../src/customer-metadata-registry-conformance.mjs';

const TENANT_PATTERN = /^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/;
const CLIENT_PATTERN = /^mdi_app_conformance_[A-Za-z0-9_-]{3,80}$/;

function validSyntheticIdentity(identityId, tenantId) {
  if (typeof identityId !== 'string' || !identityId.startsWith('mdi_ext_')) return false;
  const parts = identityId.slice(8).split('.');
  if (parts.length !== 2) return false;
  try {
    const tenant = Buffer.from(parts[0], 'base64url').toString('utf8');
    const subject = Buffer.from(parts[1], 'base64url').toString('utf8');
    return Buffer.from(tenant, 'utf8').toString('base64url') === parts[0] &&
      Buffer.from(subject, 'utf8').toString('base64url') === parts[1] &&
      tenant === tenantId && /^(synthetic|conformance)-[A-Za-z0-9._-]{1,120}$/.test(subject);
  } catch {
    return false;
  }
}

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV)) {
    throw new Error('Provider conformance is restricted to explicit staging or test mode.');
  }
  if (process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Explicit authorization for synthetic metadata-provider writes is required.');
  }

  const modulePath = process.env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE;
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  const testIdentityId = process.env.IDENTITY_CONFORMANCE_TEST_IDENTITY_ID;
  const testClientId = process.env.IDENTITY_CONFORMANCE_TEST_CLIENT_ID;
  if (!modulePath || (modulePath !== 'builtin:remote-http' && !isAbsolute(modulePath)) || !tenantId || !testIdentityId || !testClientId) {
    throw new Error('Conformance requires builtin:remote-http or an absolute trusted provider module path and complete synthetic fixtures.');
  }
  if (!TENANT_PATTERN.test(tenantId) || !validSyntheticIdentity(testIdentityId, tenantId) ||
      !CLIENT_PATTERN.test(testClientId)) {
    throw new Error('Conformance requires a reserved synthetic tenant, tenant-bound synthetic identity and dedicated test client.');
  }

  let provider;
  try {
    const loaded = modulePath === 'builtin:remote-http'
      ? await import('../src/remote-customer-metadata-store.mjs')
      : await import(pathToFileURL(resolve(modulePath)).href);
    const factory = modulePath === 'builtin:remote-http'
      ? loaded.createRemoteCustomerMetadataStore
      : loaded.createCustomerMetadataStore ?? loaded.default;
    if (typeof factory !== 'function') throw new Error('Customer metadata module must export its supported provider factory.');
    provider = await factory({ tenantId, env: process.env });
    const stateReport = await runCustomerMetadataStoreConformance({
      provider, tenantId, testIdentityId, testClientId, allowTestWrites: true, requireHealthCheck: true,
    });
    const registryReport = await runCustomerMetadataRegistryConformance({
      provider, tenantId, testIdentityId, allowTestWrites: true, requireHealthCheck: true,
    });
    const report = Object.freeze({
      runId: stateReport.runId,
      contractVersion: stateReport.contractVersion,
      oauthStateContractVersion: stateReport.oauthStateContractVersion,
      passed: stateReport.passed && registryReport.passed,
      checks: Object.freeze([...stateReport.checks, ...registryReport.checks]),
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
  process.stderr.write('Customer metadata conformance failed. Verify isolated synthetic configuration and inspect the redacted report.\n');
  process.exitCode = 1;
});
