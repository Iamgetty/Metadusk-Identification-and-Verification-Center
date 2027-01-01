import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPlanCatalog, listInstallationPlans, resolveInstallationPlan } from '../scripts/installation-plan-selector.mjs';

const catalog = loadPlanCatalog();

test('catalogue preserves all four DII customer installation options', () => {
  assert.deepEqual(listInstallationPlans(catalog).map(plan => plan.id), [
    'dii_standalone',
    'dii_customer_database',
    'dii_metadusk_mis',
    'dii_delegated_customer',
  ]);
  assert.deepEqual(listInstallationPlans(catalog).map(plan => plan.installationMode), [
    'standalone', 'customer_database', 'metadusk_mis', 'delegated_customer',
  ]);
});

test('standalone selection returns a non-billable release-gated handoff', () => {
  const result = resolveInstallationPlan('dii_standalone', catalog);
  assert.equal(result.installationMode, 'standalone');
  assert.equal(result.billing.checkoutEnabled, false);
  assert.equal(result.billing.subscriptionPrice, null);
  assert.equal(result.runtime.releaseApprovalRequired, true);
  assert.equal(result.runtime.configurationGenerated, false);
  assert.ok(result.runtime.capabilities.includes('dedicated_dii_state_authority_durable_state_plane'));
  assert.ok(result.runtime.exclusions.includes('production_activation_until_runtime_qualification'));
  assert.ok(result.runtime.exclusions.includes('oauth_oidc_token_issuance_until_runtime_qualification'));
  const standalone = catalog.plans.find(plan => plan.id === 'dii_standalone');
  assert.ok(!standalone.includedCapabilities.includes('single_instance_volatile_identity_and_session_state'));
  assert.ok(standalone.commercialNotes.some(note => note.includes('dedicated DII State Authority')));
});

test('customer database plan remains visible but cannot be selected before commercial release approval', () => {
  assert.throws(() => resolveInstallationPlan('dii_customer_database', catalog), /not available for installation/);
});

test('MIS remains visible but cannot be selected or sold while under development', () => {
  assert.throws(() => resolveInstallationPlan('dii_metadusk_mis', catalog), /unavailable_mis_under_development/);
});

test('delegated customer installation remains a DII-native identity mode with delegated administration', () => {
  const plan = catalog.plans.find(item => item.id === 'dii_delegated_customer');
  assert.equal(plan.installationMode, 'delegated_customer');
  assert.equal(plan.availability, 'planned_for_commercial_release_after_qualification');
  assert.ok(plan.includedCapabilities.includes('dii_identity_provider_authority'));
  assert.ok(plan.includedCapabilities.includes('delegated_customer_tenant_administration'));
  assert.ok(plan.includedCapabilities.includes('no_external_identity_provider_required'));
  assert.deepEqual(plan.excludedCapabilities, []);
  assert.ok(plan.commercialNotes.some(note => note.includes('without supplying another identity provider')));
  assert.throws(() => resolveInstallationPlan('dii_delegated_customer', catalog), /not available for installation/);
});

test('unknown plans and missing selections fail closed', () => {
  assert.throws(() => resolveInstallationPlan(''), /Select a DII plan/);
  assert.throws(() => resolveInstallationPlan('made-up-plan'), /Unknown DII plan/);
});

test('plan selection never manufactures prices or usage allowances', () => {
  const result = resolveInstallationPlan('dii_standalone', catalog);
  assert.equal(result.billing.subscriptionPrice, null);
  assert.equal(result.billing.usageAllowances, null);
});
