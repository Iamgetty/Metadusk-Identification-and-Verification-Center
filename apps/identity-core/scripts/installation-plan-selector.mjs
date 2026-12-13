import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const DEFAULT_CATALOG_PATH = resolve(fileURLToPath(new URL('../config/commercial-plans.json', import.meta.url)));
const SELECTABLE_STATUSES = new Set(['available_subject_to_release_approval']);

export function loadPlanCatalog(path = DEFAULT_CATALOG_PATH) {
  const parsed = JSON.parse(readFileSync(path, 'utf8'));
  if (parsed?.schemaVersion !== 1 || !Array.isArray(parsed.plans)) {
    throw new Error('Unsupported DII commercial plan catalogue.');
  }
  const ids = new Set();
  for (const plan of parsed.plans) {
    if (!plan?.id || !plan?.installationMode || ids.has(plan.id)) {
      throw new Error('DII commercial plan catalogue contains an invalid or duplicate plan.');
    }
    ids.add(plan.id);
  }
  return parsed;
}

export function listInstallationPlans(catalog = loadPlanCatalog()) {
  return catalog.plans.map(plan => ({
    id: plan.id,
    name: plan.name,
    installationMode: plan.installationMode,
    availability: plan.availability,
    monthlyPrice: plan.subscription?.monthly ?? null,
    annualPrice: plan.subscription?.annual ?? null,
    priceStatus: plan.subscription?.status ?? 'not_configured',
    selectable: SELECTABLE_STATUSES.has(plan.availability),
  }));
}

export function resolveInstallationPlan(planId, catalog = loadPlanCatalog()) {
  if (typeof planId !== 'string' || !planId.trim()) {
    throw new Error('Select a DII plan using its plan ID.');
  }
  const plan = catalog.plans.find(item => item.id === planId);
  if (!plan) throw new Error('Unknown DII plan: ' + planId);
  if (!SELECTABLE_STATUSES.has(plan.availability)) {
    throw new Error(plan.name + ' is not available for installation: ' + plan.availability + '.');
  }
  return Object.freeze({
    planId: plan.id,
    planName: plan.name,
    installationMode: plan.installationMode,
    availability: plan.availability,
    billing: Object.freeze({
      configured: false,
      checkoutEnabled: false,
      subscriptionPrice: null,
      usageAllowances: null,
      status: 'commercial_approval_required',
    }),
    runtime: Object.freeze({
      configurationGenerated: false,
      releaseApprovalRequired: true,
      capabilities: Object.freeze([...plan.includedCapabilities]),
      exclusions: Object.freeze([...plan.excludedCapabilities]),
    }),
  });
}

function printUsage() {
  process.stdout.write(
    'DII installation plan selector\n\n' +
    '  node scripts/installation-plan-selector.mjs --list [--json]\n' +
    '  node scripts/installation-plan-selector.mjs --select <plan-id> [--json]\n\n' +
    'This selector does not collect payment details, enable checkout or deploy DII.\n'
  );
}

function main(argv) {
  const json = argv.includes('--json');
  if (argv.includes('--list')) {
    const plans = listInstallationPlans();
    process.stdout.write(json ? JSON.stringify(plans, null, 2) + '\n' : plans.map(plan =>
      [
        plan.name + ' (' + plan.id + ')',
        '  Mode: ' + plan.installationMode,
        '  Availability: ' + plan.availability,
        '  Price: ' + (plan.priceStatus === 'price_not_set' ? 'Not set' : 'Not configured'),
        '  Selection: ' + (plan.selectable ? 'available subject to release approval' : 'not selectable'),
      ].join('\n')
    ).join('\n\n') + '\n');
    return;
  }
  const selectIndex = argv.indexOf('--select');
  if (selectIndex >= 0) {
    const result = resolveInstallationPlan(argv[selectIndex + 1]);
    process.stdout.write(json ? JSON.stringify(result, null, 2) + '\n' :
      'Selected: ' + result.planName + '\n' +
      'Installation mode: ' + result.installationMode + '\n' +
      'Billing: not configured; checkout disabled\n' +
      'Runtime configuration: not generated\n' +
      'Release approval: required\n');
    return;
  }
  printUsage();
  if (argv.length) process.exitCode = 2;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write('DII plan selection failed: ' + error.message + '\n');
    process.exitCode = 1;
  }
}
