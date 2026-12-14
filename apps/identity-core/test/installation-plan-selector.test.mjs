import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPlanCatalog, listInstallationPlans, resolveInstallationPlan } from '../scripts/installation-plan-selector.mjs';

const catalog = loadPlanCatalog();

test('catalogue exposes all three DII installation plans', () => {
  assert.deepEqual(listInstallationPlans(catalog).map(plan => plan.id), [
    'dii_standalone',
    'dii_customer_database',
    'dii_metadusk_mis',
  ]);
});

test('standalone selection returns a non-billable release-gated handoff', () => {
  const result = resolveInstallationPlan('dii_standalone', catalog);
  assert.equal(result.installationMode, 'standalone');
  assert.equal(result.billing.checkoutEnabled, false);
  assert.equal(result.billing.subscriptionPrice, null);
  assert.equal(result.runtime.releaseApprovalRequired, true);
  assert.equal(result.runtime.configurationGenerated, false);
  assert.ok(result.runtime.exclusions.includes('oauth_oidc_token_issuance'));
});

test('customer database plan remains visible but cannot be selected before commercial release approval', () => {
  assert.throws(
    () => resolveInstallationPlan('dii_customer_database', catalog),
    /not available for installation/
  );
});

test('MIS remains visible but cannot be selected or sold while under development', () => {
  assert.throws(
    () => resolveInstallationPlan('dii_metadusk_mis', catalog),
    /unavailable_mis_under_development/
  );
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
