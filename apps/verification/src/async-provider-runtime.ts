import { createHash } from 'node:crypto';
import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import type { SmileIdConfiguration } from './smile-id-auth.js';
import { createSmileIdWebApiAdapter } from './smile-id-webapi-adapter.js';
import type { RuntimeProviderAdapter } from './provider-runtime-registry.js';
import { resolveTenantCallbackTarget, type TenantCallbackRegistry, type TenantCallbackRegistration } from './tenant-callback-configuration.js';
import { GOVERNMENT_ID_CLASSES, type VerificationKind, type VerificationEvidenceType } from './contracts.js';
import { resolveCountryCoverage, type AfricanCountryCode, type CountryCoverageRegistry } from './country-coverage.js';
import { MTS_INITIAL_LAUNCH_COUNTRIES } from './mts-launch-countries.js';
import { createPersonaInquiryPollClient } from './persona-inquiry-poll-client.js';
import { createPersonaWorkflowAdapter, type PersonaWorkflowCountryFieldMapping } from './persona-workflow-adapter.js';
import { createPersonaWorkflowRunClient, type PersonaWorkflowRunInput } from './persona-workflow-run-client.js';
import { createPersonaWorkflowVersionClient, type PersonaWorkflowVersion } from './persona-workflow-version-client.js';

const MAX_CONFIG_BYTES = 64 * 1024;
const COUNTRY_CODES: ReadonlySet<string> = new Set(MTS_INITIAL_LAUNCH_COUNTRIES.map(({ code }) => code));

export interface SmileIdPartnerApprovalConfiguration {
  adapterKey: string;
  countryCodes: readonly string[];
  productIds: readonly string[];
  assuranceLevels: readonly string[];
  verificationKinds: readonly string[];
  jobType: 2 | 4;
  imageTypeIds: Readonly<Record<string, number>>;
}

/**
 * Stable digest of the exact provider mapping submitted for partner approval.
 * Evidence metadata is deliberately excluded; all operational routing fields
 * are included so an approval cannot be reused after changing countries,
 * products, assurance, verification kinds, job type or image mappings.
 */
export function computeSmileIdPartnerApprovalConfigDigest(
  configuration: SmileIdPartnerApprovalConfiguration,
): string {
  const canonical = {
    adapterKey: configuration.adapterKey,
    countryCodes: [...configuration.countryCodes].sort(),
    productIds: [...configuration.productIds].sort(),
    assuranceLevels: [...configuration.assuranceLevels].sort(),
    verificationKinds: [...configuration.verificationKinds].sort(),
    jobType: configuration.jobType,
    imageTypeIds: Object.fromEntries(Object.entries(configuration.imageTypeIds).sort(([a], [b]) => a.localeCompare(b))),
  };
  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

function readProtectedJsonFile(path: string, label: string): unknown {
  if (!isAbsolute(path) || path.length > 4096 || path.includes(String.fromCharCode(0))) {
    throw new Error(label + ' must be an absolute path.');
  }
  let descriptor: number | undefined;
  let bytes: Buffer | undefined;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const metadata = fstatSync(descriptor);
    const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!metadata.isFile() || metadata.size < 2 || metadata.size > MAX_CONFIG_BYTES ||
        ![0o400, 0o600].includes(metadata.mode & 0o777) ||
        (uid !== undefined && metadata.uid !== uid)) {
      throw new Error(label + ' file permissions or metadata are invalid.');
    }
    bytes = readFileSync(descriptor);
    if (bytes.length < 2 || bytes.length > MAX_CONFIG_BYTES) throw new Error(label + ' file size is invalid.');
    try { return JSON.parse(bytes.toString('utf8')) as unknown; }
    catch { throw new Error(label + ' file must contain valid JSON.'); }
  } finally {
    bytes?.fill(0);
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function exactRecord(value: unknown, keys: readonly string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' schema is invalid.');
  const record = value as Record<string, unknown>;
  if (Object.keys(record).some(key => !keys.includes(key))) throw new Error(label + ' contains unknown fields.');
  return record;
}

function readAdapterOptions(value: unknown) {
  const record = exactRecord(value,
    ['adapterKey','countryCodes','productIds','assuranceLevels','verificationKinds','jobType','imageTypeIds','partnerActivationConfirmed','partnerEvidenceRef','partnerConfirmedAt','partnerConfirmedBy','partnerEvidenceConfigSha256'],
    'Async adapter configuration');
  if (typeof record.adapterKey !== 'string' ||
      (record.partnerActivationConfirmed !== undefined && record.partnerActivationConfirmed !== true) ||
      (record.partnerEvidenceRef !== undefined && (typeof record.partnerEvidenceRef !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._:/-]{7,255}$/.test(record.partnerEvidenceRef))) ||
      (record.partnerConfirmedAt !== undefined && (typeof record.partnerConfirmedAt !== 'string' ||
        !Number.isFinite(Date.parse(record.partnerConfirmedAt)) ||
        new Date(record.partnerConfirmedAt).toISOString() !== record.partnerConfirmedAt)) ||
      (record.partnerConfirmedBy !== undefined && record.partnerConfirmedBy !== 'partner_admin') ||
      (record.partnerEvidenceConfigSha256 !== undefined &&
        (typeof record.partnerEvidenceConfigSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(record.partnerEvidenceConfigSha256))) ||
      !Array.isArray(record.countryCodes) || !record.countryCodes.every(v => typeof v === 'string' && COUNTRY_CODES.has(v)) ||
      !Array.isArray(record.productIds) || !record.productIds.every(v => typeof v === 'string') ||
      !Array.isArray(record.assuranceLevels) || !record.assuranceLevels.every(v => typeof v === 'string') ||
      !Array.isArray(record.verificationKinds) || !record.verificationKinds.every(v => typeof v === 'string') ||
      (record.jobType !== 2 && record.jobType !== 4)) {
    throw new Error('Async adapter configuration is invalid.');
  }
  const imageTypes = exactRecord(record.imageTypeIds, [
    'government_id_front','government_id_back','selfie','business_registration',
  ], 'Async adapter image mapping');
  for (const value of Object.values(imageTypes)) {
    if (value !== 0 && value !== 2) throw new Error('Async adapter image mapping is invalid.');
  }
  return {
    adapterKey: record.adapterKey,
    countryCodes: record.countryCodes as AfricanCountryCode[],
    productIds: record.productIds as string[],
    assuranceLevels: record.assuranceLevels as string[],
    verificationKinds: record.verificationKinds as VerificationKind[],
    jobType: record.jobType as 2 | 4,
    imageTypeIds: imageTypes as Partial<Record<VerificationEvidenceType, 0 | 2>>,
    partnerActivationConfirmed: record.partnerActivationConfirmed,
    partnerEvidenceRef: record.partnerEvidenceRef,
    partnerConfirmedAt: record.partnerConfirmedAt,
    partnerConfirmedBy: record.partnerConfirmedBy,
    partnerEvidenceConfigSha256: record.partnerEvidenceConfigSha256,
  };
}

function readTenantRegistry(value: unknown): TenantCallbackRegistry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Tenant callback registry is invalid.');
  const registry = value as Record<string, unknown>;
  const ids = Object.keys(registry);
  if (ids.length < 1 || ids.length > 256) throw new Error('Tenant callback registry must contain 1 to 256 tenants.');
  const normalized: Record<string, TenantCallbackRegistration> = Object.create(null) as Record<string, TenantCallbackRegistration>;
  for (const tenantId of ids) {
    const target = resolveTenantCallbackTarget(registry as TenantCallbackRegistry, tenantId);
    normalized[tenantId] = Object.freeze({
      callbackUrl: target.callbackUrl,
      callbackSecret: target.callbackSecret,
      allowedHosts: target.allowedHosts,
    });
  }
  return Object.freeze(normalized);
}

function readMtsCallbackOrigin(value: string | undefined): { baseUrl: string; allowedHosts: readonly string[] } {
  if (!value || value.length > 2048 || value.trim() !== value) throw new Error('METADUSK_CALLBACK_BASE_URL is required.');
  let url: URL;
  try { url = new URL(value); } catch { throw new Error('METADUSK_CALLBACK_BASE_URL is invalid.'); }
  if (url.protocol !== 'https:' || url.port !== '' || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) {
    throw new Error('METADUSK_CALLBACK_BASE_URL must be an HTTPS origin without a path, query or fragment.');
  }
  return { baseUrl: url.origin, allowedHosts: Object.freeze([url.hostname.toLowerCase()]) };
}

export interface AsyncProviderRuntimeDependencies {
  providerAdapters: readonly RuntimeProviderAdapter[];
  tenantCallbackRegistry: TenantCallbackRegistry;
  mtsCallbackBaseUrl: string;
  allowedMtsCallbackHosts: readonly string[];
}

/**
 * Loads only operator-protected metadata and callback registrations. The
 * provider adapter is deliberately constructed disabled; enabling it requires
 * current partner approval bound cryptographically to the exact adapter config.
 */
export function loadAsyncProviderRuntimeFromEnv(
  env: NodeJS.ProcessEnv,
  configuration: SmileIdConfiguration | undefined,
): AsyncProviderRuntimeDependencies | undefined {
  const adapterPath = env.METADUSK_ASYNC_ADAPTER_CONFIG_FILE;
  const tenantPath = env.METADUSK_TENANT_CALLBACKS_FILE;
  const callbackOrigin = env.METADUSK_CALLBACK_BASE_URL;
  const supplied = [adapterPath, tenantPath, callbackOrigin].filter(value => value !== undefined).length;
  if (supplied === 0) return undefined;
  if (supplied !== 3) throw new Error('Async provider runtime requires adapter config, tenant callbacks and MTS callback origin together.');
  if (!configuration || configuration.environment !== 'sandbox') throw new Error('Async provider runtime requires sandbox credentials.');
  const adapterOptions = readAdapterOptions(readProtectedJsonFile(adapterPath!, 'Async adapter configuration'));
  const tenantCallbackRegistry = readTenantRegistry(readProtectedJsonFile(tenantPath!, 'Tenant callback registry'));
  const callback = readMtsCallbackOrigin(callbackOrigin);
  const enabledValue = env.METADUSK_ASYNC_ADAPTER_ENABLED ?? 'false';
  if (enabledValue !== 'true' && enabledValue !== 'false') throw new Error('METADUSK_ASYNC_ADAPTER_ENABLED must be true or false.');
  const configDigest = computeSmileIdPartnerApprovalConfigDigest(adapterOptions);
  const activationEvidenceIsCurrent =
    adapterOptions.partnerActivationConfirmed === true &&
    typeof adapterOptions.partnerEvidenceRef === 'string' &&
    typeof adapterOptions.partnerConfirmedAt === 'string' &&
    adapterOptions.partnerConfirmedBy === 'partner_admin' &&
    adapterOptions.partnerEvidenceConfigSha256 === configDigest &&
    Date.parse(adapterOptions.partnerConfirmedAt) <= Date.now() &&
    Date.now() - Date.parse(adapterOptions.partnerConfirmedAt) <= 365 * 24 * 60 * 60 * 1000;
  if (enabledValue === 'true' && !activationEvidenceIsCurrent) {
    throw new Error('Enabling the Smile ID async adapter requires current partner-admin evidence bound to the exact adapter configuration digest.');
  }
  const adapter = createSmileIdWebApiAdapter({
    ...adapterOptions,
    configuration,
    status: enabledValue === 'true' ? 'enabled' : 'disabled',
  });
  return Object.freeze({
    providerAdapters: Object.freeze([adapter]),
    tenantCallbackRegistry,
    mtsCallbackBaseUrl: callback.baseUrl,
    allowedMtsCallbackHosts: callback.allowedHosts,
  });
}

export function assertPersonaWorkflowTriggerFields(
  input: PersonaWorkflowRunInput,
  versions: readonly PersonaWorkflowVersion[],
): void {
  const active = versions.find(version => version.id === input.workflowVersionId);
  if (!active || active.status !== 'published' || !active.live || active.triggerType !== 'trigger-api') {
    throw new Error('The configured Persona Workflow Version is not the exact live published API-trigger version.');
  }
  // Persona's published API-trigger schema exposes one required top-level
  // `fields` object. Individual custom trigger fields are nested inside it
  // and are not enumerated as top-level Workflow Version inputs.
  const fieldsInput = active.inputs.find(field => field.name === 'fields');
  if (active.inputs.length !== 1 || !fieldsInput ||
      fieldsInput.type !== 'object' || fieldsInput.required !== true ||
      input.accountReferenceField !== 'mts_account_reference' ||
      !input.fields || typeof input.fields !== 'object' || Array.isArray(input.fields) ||
      input.fields.mts_account_reference !== input.accountReferenceId ||
      typeof input.fields.mts_callback_state !== 'string' ||
      !/^[a-f0-9]{64}$/.test(input.fields.mts_callback_state)) {
    throw new Error('Persona Workflow trigger fields do not match the live published schema.');
  }
}


export interface PersonaWorkflowSecrets {
  readonly apiKey: string;
  readonly inquiryTemplateId: string;
}

export interface PersonaWorkflowCountryApprovalConfiguration {
  countryCode: string;
  workflowId: string;
  workflowVersionId: string;
  inquiryTemplateId: string;
  accountReferenceField: string;
  countryCodeField: string;
  idClassField: string;
  supportedIdClasses: readonly string[];
  fields: Readonly<Partial<Record<string, string>>>;
  required: readonly string[];
  evidenceFields: Readonly<Partial<Record<string, string>>>;
  requiredEvidence: readonly string[];
  identifierType?: string;
  productIds: readonly string[];
  assuranceLevels: readonly string[];
}

/**
 * Bind partner-admin approval to the exact country, workflow, template,
 * document/evidence fields, product and assurance mapping. Approval metadata
 * itself is excluded so the digest can be computed before it is attached.
 */
export function computePersonaWorkflowCountryApprovalConfigDigest(
  configuration: PersonaWorkflowCountryApprovalConfiguration,
): string {
  const sortedRecord = (value: Readonly<Partial<Record<string, string>>>) =>
    Object.fromEntries(Object.entries(value).sort(([left], [right]) => left.localeCompare(right)));
  const canonical = {
    countryCode: configuration.countryCode,
    workflowId: configuration.workflowId,
    workflowVersionId: configuration.workflowVersionId,
    inquiryTemplateId: configuration.inquiryTemplateId,
    accountReferenceField: configuration.accountReferenceField,
    countryCodeField: configuration.countryCodeField,
    idClassField: configuration.idClassField,
    supportedIdClasses: [...configuration.supportedIdClasses].sort(),
    fields: sortedRecord(configuration.fields),
    required: [...configuration.required].sort(),
    evidenceFields: sortedRecord(configuration.evidenceFields),
    requiredEvidence: [...configuration.requiredEvidence].sort(),
    identifierType: configuration.identifierType ?? null,
    productIds: [...configuration.productIds].sort(),
    assuranceLevels: [...configuration.assuranceLevels].sort(),
  };
  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

/**
 * Prevents a partial country/product rollout. When Persona is enabled, every
 * country in the agreed MTS cohort must resolve to its own Persona adapter
 * through a current, fully approved live coverage record.
 */
export function assertPersonaWorkflowCountryCohortQualified(
  registry: CountryCoverageRegistry,
  adapters: readonly RuntimeProviderAdapter[],
  now: Date = new Date(),
): void {
  const expectedCountries = MTS_INITIAL_LAUNCH_COUNTRIES.map(({ code }) => code);
  const personaAdapters = adapters.filter(adapter => adapter.adapterKey.startsWith('persona-workflow-'));
  if (!Number.isFinite(now.getTime()) ||
      personaAdapters.length !== expectedCountries.length ||
      adapters.some(adapter => adapter.adapterKey.startsWith('persona-workflow-') &&
        adapter.status !== 'enabled')) {
    throw new Error('Persona eight-country launch cohort is not fully qualified.');
  }

  const products = [...(personaAdapters[0]?.productIds ?? [])].sort();
  const assuranceLevels = [...(personaAdapters[0]?.assuranceLevels ?? [])].sort();
  if (products.length !== 1 || products[0] !== 'kyc' ||
      assuranceLevels.length < 1 ||
      personaAdapters.some(adapter =>
        [...adapter.productIds].sort().join('|') !== products.join('|') ||
        [...adapter.assuranceLevels].sort().join('|') !== assuranceLevels.join('|'))) {
    throw new Error('Persona eight-country launch cohort must share one KYC product and assurance scope.');
  }

  for (const countryCode of expectedCountries) {
    const expectedAdapterKey = 'persona-workflow-' + countryCode.toLowerCase();
    const personaAdapter = personaAdapters.find(adapter => adapter.adapterKey === expectedAdapterKey);
    if (!personaAdapter || personaAdapter.status !== 'enabled' ||
        personaAdapter.countryCodes.length !== 1 ||
        personaAdapter.countryCodes[0] !== countryCode ||
        !personaAdapter.capabilities.countryCodes.includes(countryCode) ||
        !personaAdapter.capabilities.verificationKinds.includes('government_id')) {
      throw new Error('Persona eight-country launch cohort is not fully qualified.');
    }
    for (const assuranceLevel of assuranceLevels) {
      try {
        const resolved = resolveCountryCoverage(registry, adapters, {
          countryCode,
          productId: 'kyc',
          subjectType: 'person',
          assuranceLevel,
          verificationKind: 'government_id',
          now,
        });
        if (resolved.adapter.adapterKey !== expectedAdapterKey) {
          throw new Error('The approved Persona adapter does not match the country route.');
        }
      } catch {
        throw new Error('Persona eight-country launch cohort is not fully qualified.');
      }
    }
  }
}

function hasCurrentPersonaPartnerApproval(
  item: Record<string, unknown>,
  configuration: PersonaWorkflowCountryApprovalConfiguration,
  now: number,
): boolean {
  if (item.partnerActivationConfirmed !== true ||
      typeof item.partnerEvidenceRef !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:/-]{7,255}$/.test(item.partnerEvidenceRef) ||
      typeof item.partnerConfirmedAt !== 'string' ||
      !Number.isFinite(Date.parse(item.partnerConfirmedAt)) ||
      new Date(item.partnerConfirmedAt).toISOString() !== item.partnerConfirmedAt ||
      item.partnerConfirmedBy !== 'partner_admin' ||
      typeof item.partnerEvidenceConfigSha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(item.partnerEvidenceConfigSha256) ||
      !Number.isFinite(now)) {
    return false;
  }
  const confirmedAt = Date.parse(item.partnerConfirmedAt);
  return confirmedAt <= now &&
    now - confirmedAt <= 365 * 24 * 60 * 60 * 1000 &&
    item.partnerEvidenceConfigSha256 === computePersonaWorkflowCountryApprovalConfigDigest(configuration);
}

/** Reads only the sandbox API credential and Inquiry Template ID from a service-owned protected file. */
export function loadPersonaWorkflowSecretsFromEnv(env: NodeJS.ProcessEnv): PersonaWorkflowSecrets | undefined {
  const path = env.METADUSK_PERSONA_WORKFLOW_SECRETS_FILE;
  if (path === undefined) return undefined;
  const record = exactRecord(readProtectedJsonFile(path, 'Persona Workflow secrets'),
    ['apiKey', 'inquiryTemplateId'], 'Persona Workflow secrets');
  if (typeof record.apiKey !== 'string' || !/^persona_sandbox_[A-Za-z0-9._~-]{8,}$/.test(record.apiKey) ||
      typeof record.inquiryTemplateId !== 'string' || !/^itmpl_[A-Za-z0-9]+$/.test(record.inquiryTemplateId)) {
    throw new Error('Persona Workflow secrets are invalid.');
  }
  return Object.freeze({ apiKey: record.apiKey, inquiryTemplateId: record.inquiryTemplateId });
}


export function loadPersonaWorkflowAdaptersFromEnv(
  env: NodeJS.ProcessEnv,
  apiKey?: string,
  inquiryTemplateId?: string,
  now: number = Date.now(),
): readonly RuntimeProviderAdapter[] {
  const path = env.METADUSK_PERSONA_WORKFLOW_CONFIG_FILE;
  if (path === undefined) return Object.freeze([]);
  if (!apiKey || !/^persona_sandbox_[A-Za-z0-9._~-]{8,}$/.test(apiKey) ||
      !inquiryTemplateId || !/^itmpl_[A-Za-z0-9]+$/.test(inquiryTemplateId)) {
    throw new Error('Persona Workflow configuration requires protected sandbox API and Inquiry Template credentials.');
  }
  const root = exactRecord(readProtectedJsonFile(path, 'Persona Workflow configuration'),
    ['environment', 'enabled', 'countries'], 'Persona Workflow configuration');
  const enabledValue = env.METADUSK_PERSONA_WORKFLOW_ENABLED ?? 'false';
  if (enabledValue !== 'true' && enabledValue !== 'false') {
    throw new Error('METADUSK_PERSONA_WORKFLOW_ENABLED must be true or false.');
  }
  if (root.environment !== 'sandbox' || typeof root.enabled !== 'boolean' ||
      root.enabled !== (enabledValue === 'true') ||
      !Array.isArray(root.countries) || root.countries.length < 1 || root.countries.length > 8) {
    throw new Error('Persona Workflow configuration is invalid or the protected and runtime activation gates do not agree.');
  }
  const client = createPersonaWorkflowRunClient({ apiKey, environment: 'sandbox' });
  const inquiryPollClient = createPersonaInquiryPollClient({ apiKey, environment: 'sandbox' });
  const versionClient = createPersonaWorkflowVersionClient({ apiKey, environment: 'sandbox' });
  const seen = new Set<string>();
  const adapters: RuntimeProviderAdapter[] = [];
  const attributes = ['givenName','middleName','familyName','dateOfBirth','addressLine1',
    'addressLine2','addressCity','addressRegion','addressPostalCode','addressCountryCode','identifierValue'] as const;
  const evidenceTypes = ['government_id_front','government_id_back','selfie','selfie_center','selfie_left','selfie_right','business_registration'] as const;
  for (const raw of root.countries) {
    const item = exactRecord(raw,
      ['countryCode','workflowId','workflowVersionId','accountReferenceField','countryCodeField','idClassField','supportedIdClasses','fields','required','evidenceFields','requiredEvidence',
        'identifierType','productIds','assuranceLevels','partnerActivationConfirmed','partnerEvidenceRef','partnerConfirmedAt','partnerConfirmedBy','partnerEvidenceConfigSha256'],
      'Persona Workflow country configuration');
    if (typeof item.countryCode !== 'string' || !COUNTRY_CODES.has(item.countryCode) || seen.has(item.countryCode) ||
        typeof item.workflowId !== 'string' || !/^wfl_[A-Za-z0-9]+$/.test(item.workflowId) ||
        typeof item.workflowVersionId !== 'string' || !/^wfv_[A-Za-z0-9]+$/.test(item.workflowVersionId) ||
        typeof item.accountReferenceField !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(item.accountReferenceField) ||
        typeof item.countryCodeField !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(item.countryCodeField) ||
        typeof item.idClassField !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(item.idClassField) ||
        !Array.isArray(item.supportedIdClasses) || item.supportedIdClasses.length < 1 || item.supportedIdClasses.length > 32 ||
        !item.supportedIdClasses.every(value => typeof value === 'string' && (GOVERNMENT_ID_CLASSES as readonly string[]).includes(value)) || new Set(item.supportedIdClasses).size !== item.supportedIdClasses.length ||
        !Array.isArray(item.productIds) || !Array.isArray(item.assuranceLevels) ||
        !Array.isArray(item.required) || !Array.isArray(item.requiredEvidence) ||
        !item.fields || typeof item.fields !== 'object' || Array.isArray(item.fields) ||
        !item.evidenceFields || typeof item.evidenceFields !== 'object' || Array.isArray(item.evidenceFields) ||
        (item.identifierType !== undefined && (typeof item.identifierType !== 'string' ||
          !/^[A-Z][A-Z0-9_-]{1,31}$/.test(item.identifierType)))) {
      throw new Error('Persona Workflow country configuration is invalid.');
    }
    const fields: Partial<Record<(typeof attributes)[number], string>> = {};
    for (const [attribute, providerField] of Object.entries(item.fields as Record<string, unknown>)) {
      if (!(attributes as readonly string[]).includes(attribute) ||
          typeof providerField !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(providerField)) {
        throw new Error('Persona Workflow country configuration is invalid.');
      }
      fields[attribute as (typeof attributes)[number]] = providerField;
    }
    const evidenceFields: Partial<Record<(typeof evidenceTypes)[number], string>> = {};
    for (const [evidenceType, providerField] of Object.entries(item.evidenceFields as Record<string, unknown>)) {
      if (!(evidenceTypes as readonly string[]).includes(evidenceType) ||
          typeof providerField !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(providerField)) {
        throw new Error('Persona Workflow country configuration is invalid.');
      }
      evidenceFields[evidenceType as (typeof evidenceTypes)[number]] = providerField;
    }
    if (item.required.some(value => typeof value !== 'string' || !(attributes as readonly string[]).includes(value)) ||
        item.requiredEvidence.some(value => typeof value !== 'string' || !(evidenceTypes as readonly string[]).includes(value)) ||
        (Object.prototype.hasOwnProperty.call(fields, 'identifierValue') !== (item.identifierType !== undefined))) {
      throw new Error('Persona Workflow country configuration is invalid.');
    }
    seen.add(item.countryCode);
    const mapping: PersonaWorkflowCountryFieldMapping = {
      countryCode: item.countryCode as PersonaWorkflowCountryFieldMapping['countryCode'],
      workflowId: item.workflowId,
      workflowVersionId: item.workflowVersionId,
      inquiryTemplateId,
      accountReferenceField: item.accountReferenceField,
      countryCodeField: item.countryCodeField,
      idClassField: item.idClassField,
      supportedIdClasses: item.supportedIdClasses as string[],
      fields,
      required: item.required as PersonaWorkflowCountryFieldMapping['required'],
      evidenceFields,
      requiredEvidence: item.requiredEvidence as PersonaWorkflowCountryFieldMapping['requiredEvidence'],
      ...(typeof item.identifierType === 'string' ? { identifierType: item.identifierType } : {}),
    };
    const approvalConfiguration: PersonaWorkflowCountryApprovalConfiguration = {
      countryCode: mapping.countryCode,
      workflowId: mapping.workflowId,
      workflowVersionId: mapping.workflowVersionId,
      inquiryTemplateId: mapping.inquiryTemplateId,
      accountReferenceField: mapping.accountReferenceField,
      countryCodeField: mapping.countryCodeField,
      idClassField: mapping.idClassField,
      supportedIdClasses: mapping.supportedIdClasses,
      fields,
      required: mapping.required,
      evidenceFields,
      requiredEvidence: mapping.requiredEvidence,
      ...(mapping.identifierType ? { identifierType: mapping.identifierType } : {}),
      productIds: item.productIds as string[],
      assuranceLevels: item.assuranceLevels as string[],
    };
    if (enabledValue === 'true' &&
        (!Array.isArray(item.productIds) || !item.productIds.includes('kyc') ||
         !hasCurrentPersonaPartnerApproval(item, approvalConfiguration, now))) {
      throw new Error('Enabling Persona requires current partner-admin evidence bound to each exact country/product mapping.');
    }
    adapters.push(createPersonaWorkflowAdapter({
      countryMapping: mapping,
      productIds: item.productIds as string[],
      assuranceLevels: item.assuranceLevels as string[],
      status: enabledValue === 'true' ? 'enabled' : 'disabled',
      adapterKey: 'persona-workflow-' + item.countryCode.toLowerCase(),
      submitWorkflow: async (input, signal) => {
        const versions = await versionClient.list(input.workflowId, signal);
        assertPersonaWorkflowTriggerFields(input, versions);
        return (await client.trigger(input, signal)).workflowRunId;
      },
      pollWorkflow: async (workflowRunId, inquiryReferenceId, signal) => {
        const inquiry = await inquiryPollClient.poll(inquiryReferenceId, mapping.inquiryTemplateId, signal);
        if (inquiry.found) return {
          status: inquiry.status,
          ...(inquiry.status === 'completed' ? { outcome: inquiry.outcome ?? 'not_verified' as const } : {}),
        };
        // If the workflow itself ended without creating the correlated Inquiry,
        // stop waiting and fail closed. A pending Inquiry remains processing.
        return client.retrieve(workflowRunId, signal);
      },
    }));
  }
  if (enabledValue === 'true') {
    const expectedCountries = MTS_INITIAL_LAUNCH_COUNTRIES.map(({ code }) => code);
    if (seen.size !== expectedCountries.length ||
        expectedCountries.some(countryCode => !seen.has(countryCode))) {
      throw new Error('Enabling Persona requires the complete eight-country MTS launch cohort.');
    }
  }
  return Object.freeze(adapters);
}
