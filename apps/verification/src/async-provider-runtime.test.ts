import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assertPersonaWorkflowCountryCohortQualified, computePersonaWorkflowCountryApprovalConfigDigest, computeSmileIdPartnerApprovalConfigDigest, loadAsyncProviderRuntimeFromEnv, loadPersonaWorkflowAdaptersFromEnv, loadPersonaWorkflowSecretsFromEnv, assertPersonaWorkflowTriggerFields } from './async-provider-runtime.js';
import { loadVerificationRuntimeFromEnv } from './runtime-config.js';

const sandbox = { partnerId: 'partner-test', apiKey: 'sandbox-test-secret', environment: 'sandbox' as const };
const adapterConfig = {
  adapterKey: 'sandbox-async-route',
  countryCodes: ['NG'],
  productIds: ['kyc'],
  assuranceLevels: ['standard'],
  verificationKinds: ['government_id'],
  jobType: 4,
  imageTypeIds: { government_id_front: 0 },
} as const;
const tenantConfig = {
  'tenant-123': {
    callbackUrl: 'https://hooks.customer.example/events',
    callbackSecret: 'customer-webhook-secret-with-at-least-32-bytes',
    allowedHosts: ['hooks.customer.example'],
  },
};

function withConfig(callback: (env: NodeJS.ProcessEnv, directory: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), 'mts-async-runtime-'));
  try {
    const adapterPath = join(directory, 'adapter.json');
    const tenantPath = join(directory, 'tenants.json');
    writeFileSync(adapterPath, JSON.stringify(adapterConfig), { mode: 0o600 });
    writeFileSync(tenantPath, JSON.stringify(tenantConfig), { mode: 0o600 });
    chmodSync(adapterPath, 0o600);
    chmodSync(tenantPath, 0o600);
    callback({
      METADUSK_ASYNC_ADAPTER_CONFIG_FILE: adapterPath,
      METADUSK_TENANT_CALLBACKS_FILE: tenantPath,
      METADUSK_CALLBACK_BASE_URL: 'https://mts.example.com',
    }, directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const PERSONA_TEMPLATE = 'itmpl_SyntheticTemplate123';
const PERSONA_API_KEY = 'persona_sandbox_' + 'x'.repeat(40);
const PERSONA_NOW = Date.parse('2026-12-15T12:00:00.000Z');
const PERSONA_COUNTRIES = ['NG', 'KE', 'ZA', 'GH', 'EG', 'UG', 'RW', 'SN'] as const;
const PERSONA_ID_CLASSES = [
  'Passport', 'Driver’s Licence', 'Voter’s Card', 'National ID',
  'Passport Card', 'Permanent Resident Card', 'Non-Citizen Travel Documents',
  'Visa', 'Work Permit',
];

function personaCountryConfiguration(countryCode: typeof PERSONA_COUNTRIES[number]) {
  return {
    countryCode,
    workflowId: 'wfl_SyntheticWorkflow' + countryCode + '123',
    workflowVersionId: 'wfv_SyntheticVersion' + countryCode + '123',
    accountReferenceField: 'mts_account_reference',
    countryCodeField: 'country_code',
    idClassField: 'selected_id_class',
    supportedIdClasses: [...PERSONA_ID_CLASSES],
    fields: {},
    required: [],
    evidenceFields: {
      government_id_front: 'front_photo',
      government_id_back: 'back_photo',
      selfie_center: 'center_photo',
      selfie_left: 'left_photo',
      selfie_right: 'right_photo',
    },
    requiredEvidence: ['government_id_front', 'government_id_back', 'selfie_center', 'selfie_left', 'selfie_right'],
    productIds: ['kyc'],
    assuranceLevels: ['standard'],
  };
}

function approvedPersonaCountryConfiguration(countryCode: typeof PERSONA_COUNTRIES[number]) {
  const configuration = personaCountryConfiguration(countryCode);
  return {
    ...configuration,
    partnerActivationConfirmed: true,
    partnerEvidenceRef: 'persona-partner-admin-' + countryCode + '-2026-12',
    partnerConfirmedAt: '2026-12-15T11:00:00.000Z',
    partnerConfirmedBy: 'partner_admin',
    partnerEvidenceConfigSha256: computePersonaWorkflowCountryApprovalConfigDigest({
      ...configuration,
      inquiryTemplateId: PERSONA_TEMPLATE,
    }),
  };
}

function withPersonaConfig(
  countries: readonly Record<string, unknown>[],
  callback: (env: NodeJS.ProcessEnv, directory: string) => void,
  enabled = true,
): void {
  const directory = mkdtempSync(join(tmpdir(), 'mts-persona-workflow-runtime-'));
  try {
    const path = join(directory, 'persona-workflow.json');
    writeFileSync(path, JSON.stringify({ environment: 'sandbox', enabled, countries }), { mode: 0o600 });
    chmodSync(path, 0o600);
    callback({
      METADUSK_PERSONA_WORKFLOW_CONFIG_FILE: path,
      METADUSK_PERSONA_WORKFLOW_ENABLED: enabled ? 'true' : 'false',
    }, directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test('approval digest is stable across object-key order and array ordering', () => {
  const digest = computeSmileIdPartnerApprovalConfigDigest(adapterConfig);
  assert.equal(digest, computeSmileIdPartnerApprovalConfigDigest({
    ...adapterConfig,
    countryCodes: ['NG'],
    imageTypeIds: { government_id_front: 0 },
  }));
  assert.match(digest, /^[a-f0-9]{64}$/);
});

test('approval digest changes when any approved routing or evidence mapping changes', () => {
  const digest = computeSmileIdPartnerApprovalConfigDigest(adapterConfig);
  for (const changed of [
    { ...adapterConfig, countryCodes: ['NG', 'KE'] },
    { ...adapterConfig, jobType: 2 as const },
    { ...adapterConfig, imageTypeIds: { government_id_front: 0, selfie: 2 } },
    { ...adapterConfig, assuranceLevels: ['enhanced'] },
  ]) {
    assert.notEqual(computeSmileIdPartnerApprovalConfigDigest(changed), digest);
  }
});

test('loads tenant-bound sandbox async composition but never enables its provider adapter', () => {
  withConfig(env => {
    const runtime = loadAsyncProviderRuntimeFromEnv(env, sandbox);
    assert.ok(runtime);
    assert.equal(runtime.providerAdapters.length, 1);
    assert.equal(runtime.providerAdapters[0]?.status, 'disabled');
    assert.equal(runtime.providerAdapters[0]?.adapterKey, 'sandbox-async-route');
    assert.equal(runtime.tenantCallbackRegistry['tenant-123']?.callbackUrl, tenantConfig['tenant-123'].callbackUrl);
    assert.equal(runtime.mtsCallbackBaseUrl, 'https://mts.example.com');
    assert.deepEqual(runtime.allowedMtsCallbackHosts, ['mts.example.com']);
  });
});

test('passes protected adapter and tenant settings into the authenticated service runtime', () => {
  withConfig(env => {
    const asyncRuntime = loadAsyncProviderRuntimeFromEnv(env, sandbox);
    assert.ok(asyncRuntime);
    const runtime = loadVerificationRuntimeFromEnv({
      NODE_ENV: 'test',
      METADUSK_OIDC_ISSUERS_JSON: JSON.stringify([{
        issuer: 'https://issuer.example.test',
        audience: 'mts-test',
        jwksUri: 'https://issuer.example.test/.well-known/jwks.json',
      }]),
      METADUSK_COVERAGE_REGISTRY_JSON: JSON.stringify({ version: 'test-v1', entries: [] }),
    }, {
      providerAdapters: asyncRuntime.providerAdapters,
      tenantCallbackRegistry: asyncRuntime.tenantCallbackRegistry,
    });
    assert.ok(runtime);
    assert.equal(runtime.providerAdapters.length, 1);
    assert.equal(runtime.providerAdapters[0]?.status, 'disabled');
    assert.equal(runtime.tenantCallbackRegistry?.['tenant-123']?.callbackUrl, tenantConfig['tenant-123'].callbackUrl);
  });
});

test('does not activate or compose a provider without the complete trusted configuration', () => {
  assert.equal(loadAsyncProviderRuntimeFromEnv({}, sandbox), undefined);
  assert.throws(() => loadAsyncProviderRuntimeFromEnv({ METADUSK_ASYNC_ADAPTER_CONFIG_FILE: '/tmp/adapter.json' }, sandbox));
  assert.throws(() => loadAsyncProviderRuntimeFromEnv({
    METADUSK_ASYNC_ADAPTER_CONFIG_FILE: '/tmp/adapter.json',
    METADUSK_TENANT_CALLBACKS_FILE: '/tmp/tenants.json',
    METADUSK_CALLBACK_BASE_URL: 'https://mts.example.com',
  }, undefined));
});

test('rejects non-HTTPS MTS callback origins', () => {
  withConfig(env => assert.throws(() => loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_CALLBACK_BASE_URL: 'http://mts.example.com' }, sandbox)));
});

test('rejects world-readable protected tenant configuration', () => {
  withConfig(env => {
    chmodSync(env.METADUSK_TENANT_CALLBACKS_FILE!, 0o644);
    assert.throws(() => loadAsyncProviderRuntimeFromEnv(env, sandbox));
  });
});

test('rejects unknown adapter configuration keys and unapproved job types', () => {
  withConfig(env => {
    const path = env.METADUSK_ASYNC_ADAPTER_CONFIG_FILE!;
    writeFileSync(path, JSON.stringify({ ...adapterConfig, provider: 'smile-id' }), { mode: 0o600 });
    chmodSync(path, 0o600);
    assert.throws(() => loadAsyncProviderRuntimeFromEnv(env, sandbox));
    writeFileSync(path, JSON.stringify({ ...adapterConfig, jobType: 99 }), { mode: 0o600 });
    chmodSync(path, 0o600);
    assert.throws(() => loadAsyncProviderRuntimeFromEnv(env, sandbox));
  });
});

test('keeps async adapter disabled unless an explicit sandbox enable flag is set', () => {
  withConfig(env => assert.equal(loadAsyncProviderRuntimeFromEnv(env, sandbox)?.providerAdapters[0]?.status, 'disabled'));
});

test('requires complete current partner-admin evidence before enabling the async adapter', () => {
  withConfig(env => assert.throws(() => loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_ASYNC_ADAPTER_ENABLED: 'true' }, sandbox)));
});

test('enables only with current partner-admin evidence bound to the exact config digest', () => {
  withConfig(env => {
    const path = env.METADUSK_ASYNC_ADAPTER_CONFIG_FILE!;
    const approval = {
      partnerActivationConfirmed: true,
      partnerEvidenceRef: 'partner-ticket-2026-12',
      partnerConfirmedAt: new Date().toISOString(),
      partnerConfirmedBy: 'partner_admin',
      partnerEvidenceConfigSha256: computeSmileIdPartnerApprovalConfigDigest(adapterConfig),
    };
    writeFileSync(path, JSON.stringify({ ...adapterConfig, ...approval }), { mode: 0o600 });
    chmodSync(path, 0o600);
    const runtime = loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_ASYNC_ADAPTER_ENABLED: 'true' }, sandbox);
    assert.equal(runtime?.providerAdapters[0]?.status, 'enabled');
  });
});

test('rejects approval evidence copied onto a changed country or image mapping', () => {
  withConfig(env => {
    const path = env.METADUSK_ASYNC_ADAPTER_CONFIG_FILE!;
    const approval = {
      partnerActivationConfirmed: true,
      partnerEvidenceRef: 'partner-ticket-2026-12',
      partnerConfirmedAt: new Date().toISOString(),
      partnerConfirmedBy: 'partner_admin',
      partnerEvidenceConfigSha256: computeSmileIdPartnerApprovalConfigDigest(adapterConfig),
    };
    for (const changed of [
      { ...adapterConfig, countryCodes: ['NG', 'KE'] },
      { ...adapterConfig, imageTypeIds: { government_id_front: 0, selfie: 2 } },
      { ...adapterConfig, jobType: 2 as const },
    ]) {
      writeFileSync(path, JSON.stringify({ ...changed, ...approval }), { mode: 0o600 });
      chmodSync(path, 0o600);
      assert.throws(() => loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_ASYNC_ADAPTER_ENABLED: 'true' }, sandbox));
    }
  });
});

test('rejects stale, future-dated and noncanonical partner evidence when activation is requested', () => {
  withConfig(env => {
    const approval = {
      partnerActivationConfirmed: true,
      partnerEvidenceRef: 'partner-ticket-2026-12',
      partnerConfirmedBy: 'partner_admin',
      partnerEvidenceConfigSha256: computeSmileIdPartnerApprovalConfigDigest(adapterConfig),
    };
    const path = env.METADUSK_ASYNC_ADAPTER_CONFIG_FILE!;
    for (const partnerConfirmedAt of ['2024-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z', '2026-12-04']) {
      writeFileSync(path, JSON.stringify({ ...adapterConfig, ...approval, partnerConfirmedAt }), { mode: 0o600 });
      chmodSync(path, 0o600);
      assert.throws(() => loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_ASYNC_ADAPTER_ENABLED: 'true' }, sandbox));
    }
  });
});

test('rejects invalid async activation flag values', () => {
  withConfig(env => assert.throws(() => loadAsyncProviderRuntimeFromEnv({ ...env, METADUSK_ASYNC_ADAPTER_ENABLED: 'yes' }, sandbox)));
});


test('loads only protected Persona sandbox API and Inquiry Template credentials', () => {
  const directory = mkdtempSync(join(tmpdir(), 'mts-persona-secrets-'));
  try {
    const path = join(directory, 'persona-secrets.json');
    writeFileSync(path, JSON.stringify({
      apiKey: 'persona_sandbox_' + 'x'.repeat(40),
      inquiryTemplateId: 'itmpl_SyntheticTemplate123',
    }), { mode: 0o600 });
    chmodSync(path, 0o600);
    const secrets = loadPersonaWorkflowSecretsFromEnv({ METADUSK_PERSONA_WORKFLOW_SECRETS_FILE: path });
    assert.equal(secrets?.inquiryTemplateId, 'itmpl_SyntheticTemplate123');
    assert.equal(secrets?.apiKey, 'persona_sandbox_' + 'x'.repeat(40));
    assert.ok(Object.isFrozen(secrets));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('composes custom-UI Persona Workflow adapters with document evidence disabled by default', () => {
  const directory = mkdtempSync(join(tmpdir(), 'mts-persona-workflow-runtime-'));
  try {
    const path = join(directory, 'persona-workflow.json');
    writeFileSync(path, JSON.stringify({
      environment: 'sandbox',
      enabled: false,
      countries: [{
        countryCode: 'NG',
        workflowId: 'wfl_SyntheticWorkflow123',
        workflowVersionId: 'wfv_SyntheticVersion123',
        accountReferenceField: 'mts_account_reference',
        countryCodeField: 'country_code',
        idClassField: 'selected_id_class',
        supportedIdClasses: ['Passport','Driver’s Licence','Voter’s Card','National ID','Passport Card','Permanent Resident Card','Non-Citizen Travel Documents','Visa','Work Permit'],
        fields: {},
        required: [],
        evidenceFields: { government_id_front: 'front_photo', government_id_back: 'back_photo', selfie_center: 'center_photo', selfie_left: 'left_photo', selfie_right: 'right_photo' },
        requiredEvidence: ['government_id_front','government_id_back','selfie_center','selfie_left','selfie_right'],
        productIds: ['kyc'],
        assuranceLevels: ['standard'],
      }],
    }), { mode: 0o600 });
    chmodSync(path, 0o600);
    const adapters = loadPersonaWorkflowAdaptersFromEnv({
      METADUSK_PERSONA_WORKFLOW_CONFIG_FILE: path,
    }, 'persona_sandbox_' + 'x'.repeat(40), 'itmpl_SyntheticTemplate123');
    assert.equal(adapters.length, 1);
    assert.equal(adapters[0]?.adapterKey, 'persona-workflow-ng');
    assert.equal(adapters[0]?.status, 'disabled');
    assert.deepEqual(adapters[0]?.countryCodes, ['NG']);
    assert.deepEqual(adapters[0]?.capabilities.verificationKinds, ['government_id']);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('rejects Persona activation when the protected mapping omits any country in the eight-country launch cohort', () => {
  withPersonaConfig([approvedPersonaCountryConfiguration('NG')], (env) => {
    assert.throws(() => loadPersonaWorkflowAdaptersFromEnv(
      env, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW,
    ), /complete eight-country MTS launch cohort/);
  });
});

test('requires current partner-admin evidence for every country/product mapping before Persona activation', () => {
  withPersonaConfig(PERSONA_COUNTRIES.map(personaCountryConfiguration), (env) => {
    assert.throws(() => loadPersonaWorkflowAdaptersFromEnv(
      env, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW,
    ), /partner-admin evidence/);
  });
});

test('enables Persona only when all eight country mappings have current evidence bound to their exact KYC configuration', () => {
  withPersonaConfig(PERSONA_COUNTRIES.map(approvedPersonaCountryConfiguration), (env) => {
    const adapters = loadPersonaWorkflowAdaptersFromEnv(
      env, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW,
    );
    assert.equal(adapters.length, 8);
    assert.deepEqual(adapters.map(adapter => adapter.adapterKey), [
      'persona-workflow-ng', 'persona-workflow-ke', 'persona-workflow-za', 'persona-workflow-gh',
      'persona-workflow-eg', 'persona-workflow-ug', 'persona-workflow-rw', 'persona-workflow-sn',
    ]);
    assert.ok(adapters.every(adapter => adapter.status === 'enabled'));
    assert.ok(adapters.every(adapter => adapter.productIds.includes('kyc')));
  });
});

test('requires every country/product/assurance route to resolve to its own Persona adapter', () => {
  const adapters = loadPersonaWorkflowAdaptersFromEnv(
    (() => {
      let result: NodeJS.ProcessEnv = {};
      withPersonaConfig(PERSONA_COUNTRIES.map(approvedPersonaCountryConfiguration), env => { result = env; });
      return result;
    })(),
    PERSONA_API_KEY,
    PERSONA_TEMPLATE,
    PERSONA_NOW,
  );
  const coverage = {
    version: 'persona-cohort-test-v1',
    entries: PERSONA_COUNTRIES.map(countryCode => ({
      countryCode,
      productId: 'kyc',
      status: 'live' as const,
      supportedSubjectTypes: ['person' as const],
      assuranceLevels: ['standard'],
      approvedAdapterKeys: ['persona-workflow-' + countryCode.toLowerCase()],
      policyVersion: 'persona-cohort-v1',
      effectiveFrom: '2026-12-15T00:00:00.000Z',
      reviewedAt: '2026-12-15T11:00:00.000Z',
      approvals: { legal: true, providerContract: true, security: true, operations: true, privacyAndTransfer: true },
    })),
  };
  assert.doesNotThrow(() => assertPersonaWorkflowCountryCohortQualified(
    coverage, adapters, new Date(PERSONA_NOW),
  ));
});

test('rejects partial, stale or non-Persona country coverage for the enabled cohort', () => {
  const directory = mkdtempSync(join(tmpdir(), 'mts-persona-cohort-coverage-'));
  const path = join(directory, 'persona-workflow.json');
  const config = {
    environment: 'sandbox',
    enabled: true,
    countries: PERSONA_COUNTRIES.map(approvedPersonaCountryConfiguration),
  };
  try {
    writeFileSync(path, JSON.stringify(config), { mode: 0o600 });
    chmodSync(path, 0o600);
    const adapters = loadPersonaWorkflowAdaptersFromEnv({
      METADUSK_PERSONA_WORKFLOW_CONFIG_FILE: path,
      METADUSK_PERSONA_WORKFLOW_ENABLED: 'true',
    }, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW);
    const complete = PERSONA_COUNTRIES.map(countryCode => ({
      countryCode,
      productId: 'kyc',
      status: 'live' as const,
      supportedSubjectTypes: ['person' as const],
      assuranceLevels: ['standard'],
      approvedAdapterKeys: ['persona-workflow-' + countryCode.toLowerCase()],
      policyVersion: 'persona-cohort-v1',
      effectiveFrom: '2026-12-15T00:00:00.000Z',
      reviewedAt: '2026-12-15T11:00:00.000Z',
      approvals: { legal: true, providerContract: true, security: true, operations: true, privacyAndTransfer: true },
    }));
    assert.throws(() => assertPersonaWorkflowCountryCohortQualified(
      { version: 'test-v1', entries: complete.slice(0, 7) }, adapters, new Date(PERSONA_NOW),
    ));
    assert.throws(() => assertPersonaWorkflowCountryCohortQualified(
      { version: 'test-v1', entries: complete.map((entry, index) => index === 3
        ? { ...entry, approvedAdapterKeys: ['persona-workflow-ng'] } : entry) },
      adapters, new Date(PERSONA_NOW),
    ));
    assert.throws(() => assertPersonaWorkflowCountryCohortQualified(
      { version: 'test-v1', entries: complete.map((entry, index) => index === 4
        ? { ...entry, status: 'planned' as const } : entry) },
      adapters, new Date(PERSONA_NOW),
    ));
    assert.throws(() => assertPersonaWorkflowCountryCohortQualified(
      { version: 'test-v1', entries: complete.map((entry, index) => index === 5
        ? { ...entry, approvals: { ...entry.approvals, privacyAndTransfer: false } } : entry) },
      adapters, new Date(PERSONA_NOW),
    ));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('rejects Persona partner evidence when a country mapping or product scope changes after approval', () => {
  const approved = approvedPersonaCountryConfiguration('NG');
  const changed = {
    ...approved,
    productIds: ['kyc', 'kyb'],
  };
  withPersonaConfig([changed, ...PERSONA_COUNTRIES.slice(1).map(approvedPersonaCountryConfiguration)], (env) => {
    assert.throws(() => loadPersonaWorkflowAdaptersFromEnv(
      env, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW,
    ), /partner-admin evidence/);
  });
});

test('rejects stale, future-dated and noncanonical Persona partner evidence', () => {
  const approved = approvedPersonaCountryConfiguration('NG');
  for (const partnerConfirmedAt of [
    '2025-12-14T11:00:00.000Z',
    '2026-12-15T12:00:01.000Z',
    '2026-12-15',
  ]) {
    const changed = { ...approved, partnerConfirmedAt };
    withPersonaConfig([changed, ...PERSONA_COUNTRIES.slice(1).map(approvedPersonaCountryConfiguration)], (env) => {
      assert.throws(() => loadPersonaWorkflowAdaptersFromEnv(
        env, PERSONA_API_KEY, PERSONA_TEMPLATE, PERSONA_NOW,
      ), /partner-admin evidence/);
    });
  }
});

test('rejects missing Workflow credentials and any attempt to activate an unqualified Workflow route', () => {
  assert.throws(() => loadPersonaWorkflowAdaptersFromEnv({
    METADUSK_PERSONA_WORKFLOW_CONFIG_FILE: '/tmp/persona-workflow.json',
  }));
  const directory = mkdtempSync(join(tmpdir(), 'mts-persona-workflow-runtime-'));
  try {
    const path = join(directory, 'persona-workflow.json');
    writeFileSync(path, JSON.stringify({ environment: 'sandbox', enabled: true, countries: [] }), { mode: 0o600 });
    chmodSync(path, 0o600);
    assert.throws(() => loadPersonaWorkflowAdaptersFromEnv({
      METADUSK_PERSONA_WORKFLOW_CONFIG_FILE: path,
    }, 'persona_sandbox_' + 'x'.repeat(40)));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});


test('Persona Workflow trigger schema gate requires a live published API-trigger version and exact fields', () => {
  const input = {
    workflowId: 'wfl_SyntheticWorkflow123',
    workflowVersionId: 'wfv_SyntheticVersion123',
    accountReferenceField: 'mts_account_reference',
    accountReferenceId: 'B'.repeat(43),
    fields: { mts_account_reference: 'B'.repeat(43), mts_callback_state: 'a'.repeat(64), name_first: 'Ada', id_front_photo: { filename: 'id.jpg', data: 'YWJj' } },
  };
  const versions = [{
    id: 'wfv_SyntheticVersion123',
    status: 'published' as const,
    triggerType: 'trigger-api',
    live: true,
    inputs: [
      { name: 'fields', type: 'object', required: true },
    ],
    outputs: [],
  }];
  assert.doesNotThrow(() => assertPersonaWorkflowTriggerFields(input, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields({ ...input, workflowVersionId: 'wfv_DifferentVersion123' }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields(input, [{
    ...versions[0]!, inputs: [{ name: 'fields', type: 'string', required: true }],
  }]));
  assert.throws(() => assertPersonaWorkflowTriggerFields(input, [{
    ...versions[0]!, live: false,
  }]));
  assert.throws(() => assertPersonaWorkflowTriggerFields({
    ...input, fields: undefined as never,
  }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields({
    ...input, fields: { ...input.fields, mts_account_reference: 'different-reference' },
  }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields({
    ...input, fields: { ...input.fields, mts_callback_state: undefined as never },
  }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields({
    ...input, fields: { ...input.fields, mts_callback_state: 'not-a-hash' },
  }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields({
    ...input, accountReferenceField: 'other_reference',
  }, versions));
  assert.throws(() => assertPersonaWorkflowTriggerFields(input, [{
    ...versions[0]!, inputs: [],
  }]));
});
