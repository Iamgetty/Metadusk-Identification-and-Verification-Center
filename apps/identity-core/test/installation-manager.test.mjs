import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPlanCatalog } from '../scripts/installation-plan-selector.mjs';
import { buildInstallationPlan, formatInstallationChoices, listInstallationChoices } from '../scripts/installation-manager.mjs';

const catalog = loadPlanCatalog();

test('Installation Manager preserves all four modes across both hosting locations', () => {
  const choices = listInstallationChoices(catalog);
  assert.equal(choices.length, 8);
  assert.deepEqual([...new Set(choices.map(choice => choice.installationMode))], [
    'standalone', 'customer_database', 'metadusk_mis', 'delegated_customer',
  ]);
  assert.deepEqual([...new Set(choices.map(choice => choice.hostingLocation))], [
    'metadusk_hosted', 'customer_hosted',
  ]);
});

test('human-readable choices distinguish qualification, approval and unavailable modes', () => {
  const choices = listInstallationChoices(catalog);
  const output = formatInstallationChoices(choices);
  const standalone = choices.find(choice => choice.planId === 'dii_standalone');
  const customerDatabase = choices.find(choice => choice.planId === 'dii_customer_database');
  assert.equal(standalone.qualificationRequired, true);
  assert.deepEqual(standalone.qualificationBlockers, catalog.plans.find(plan => plan.id === 'dii_standalone').excludedCapabilities);
  assert.match(output, /DII Standalone[\s\S]*Catalogue selectable: Yes — qualification required before production release approval/);
  assert.match(output, /Qualification blockers: production_activation_until_runtime_qualification/);
  assert.equal(customerDatabase.qualificationRequired, false);
  assert.match(output, /DII Customer Database[\s\S]*Catalogue selectable: No — installation mode not released/);
  assert.doesNotMatch(output, /Release approved:/);
});

test('delegated customer identity and customer-hosted DII can be selected together', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_delegated_customer',
    hostingLocation: 'customer_hosted',
  }, catalog);
  assert.equal(plan.installationMode, 'delegated_customer');
  assert.equal(plan.hostingLocation, 'customer_hosted');
  assert.equal(plan.identityProvider, 'dii');
  assert.equal(plan.externalIdentityProviderRequired, false);
  assert.equal(plan.status, 'unavailable');
});

test('standalone plan reports qualification blockers before release approval', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_standalone',
    hostingLocation: 'metadusk_hosted',
  }, catalog);
  const standalone = catalog.plans.find(item => item.id === 'dii_standalone');
  assert.equal(plan.status, 'qualification_required');
  assert.deepEqual(
    plan.blockingReasons,
    [
      ...standalone.excludedCapabilities.map(capability => 'capability_not_qualified:' + capability),
      'production_release_approval_required',
    ],
  );
  assert.equal(
    plan.nextStep,
    'complete_profile_qualification_before_obtaining_explicit_release_approval',
  );
});

test('DII-native identity is the default and needs no external provider details', () => {
  const plan = buildInstallationPlan({ planId: 'dii_standalone', hostingLocation: 'metadusk_hosted' }, catalog);
  assert.equal(plan.identityProvider, 'dii');
  assert.equal(plan.identityAuthority, 'dii');
  assert.equal(plan.authenticationAuthority, 'mas');
  assert.equal(plan.federationProvider, 'none');
  assert.equal(plan.externalIdentityProviderRequired, false);
  assert.ok(!plan.requiredCustomerInputs.includes('external_oidc_provider_module'));
});

test('external OIDC is optional and requested only when explicitly selected', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_standalone', hostingLocation: 'metadusk_hosted',
    identityProvider: 'external_oidc', externalProviderModule: '/opt/customer/oidc-provider.mjs',
  }, catalog);
  assert.equal(plan.identityProvider, 'dii');
  assert.equal(plan.identityAuthority, 'dii');
  assert.equal(plan.authenticationAuthority, 'mas');
  assert.equal(plan.federationProvider, 'external_oidc');
  assert.equal(plan.externalIdentityProviderRequired, true);
  assert.ok(plan.requiredCustomerInputs.includes('external_oidc_provider_module'));
  assert.throws(() => buildInstallationPlan({
    planId: 'dii_standalone', hostingLocation: 'metadusk_hosted', identityProvider: 'external_oidc',
  }, catalog), /required only when external_oidc is selected/);
});

test('DII does not ask for database details outside the customer database mode', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_standalone',
    hostingLocation: 'metadusk_hosted',
  }, catalog);
  assert.ok(!plan.requiredCustomerInputs.includes('customer_owned_postgresql_connection'));
  assert.ok(plan.requiredCustomerInputs.includes('organization_name'));
});

test('customer database inputs are requested only for the customer database mode', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_customer_database',
    hostingLocation: 'customer_hosted',
  }, catalog);
  assert.ok(plan.requiredCustomerInputs.includes('customer_owned_postgresql_connection'));
  assert.ok(plan.requiredCustomerInputs.includes('customer_infrastructure_target'));
});

test('DII generates tenant identifiers rather than requesting them from customers', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_standalone',
    hostingLocation: 'metadusk_hosted',
  }, catalog);
  assert.deepEqual(plan.generatedByDii, ['tenant_id']);
  assert.ok(!plan.requiredCustomerInputs.includes('tenant_id'));
});

test('plan generation never collects secrets, generates config or activates deployment', () => {
  const plan = buildInstallationPlan({
    planId: 'dii_standalone',
    hostingLocation: 'customer_hosted',
  }, catalog);
  assert.equal(plan.execution.secretsCollected, false);
  assert.equal(plan.execution.configurationGenerated, false);
  assert.equal(plan.execution.deploymentStarted, false);
  assert.equal(plan.execution.activationAllowed, false);
  assert.equal(plan.billing.checkoutEnabled, false);
});

test('invalid plan IDs and hosting locations fail closed', () => {
  assert.throws(() => buildInstallationPlan({ planId: '', hostingLocation: 'customer_hosted' }, catalog), /Select one of the four/);
  assert.throws(() => buildInstallationPlan({ planId: 'dii_standalone', hostingLocation: 'unknown' }, catalog), /Choose metadusk_hosted or customer_hosted/);
  assert.throws(() => buildInstallationPlan({ planId: 'unknown', hostingLocation: 'customer_hosted' }, catalog), /Unknown DII installation mode/);
});
