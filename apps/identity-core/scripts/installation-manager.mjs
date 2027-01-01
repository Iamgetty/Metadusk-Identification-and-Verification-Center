import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { loadPlanCatalog, listInstallationPlans } from './installation-plan-selector.mjs';
import { resolveIdentityProviderSelection } from './identity-provider-selection.mjs';

export const DII_HOSTING_LOCATIONS = Object.freeze([
  'metadusk_hosted',
  'customer_hosted',
]);

const SELECTABLE_STATUSES = new Set(['available_subject_to_release_approval']);

export function listInstallationChoices(catalog = loadPlanCatalog()) {
  const plans = listInstallationPlans(catalog);
  return plans.flatMap(plan => DII_HOSTING_LOCATIONS.map(hostingLocation => {
    const catalogueSelectable = SELECTABLE_STATUSES.has(plan.availability);
    const qualificationBlockers = [...(plan.excludedCapabilities ?? [])];
    return {
      id: plan.id + '@' + hostingLocation,
      planId: plan.id,
      name: plan.name,
      installationMode: plan.installationMode,
      hostingLocation,
      availability: plan.availability,
      selectableForPlanning: true,
      productionInstallAllowed: false,
      catalogueSelectable,
      qualificationRequired: catalogueSelectable && qualificationBlockers.length > 0,
      qualificationBlockers,
    };
  }));
}

export function formatInstallationChoices(choices) {
  return choices.map(choice => [
    choice.name + ' (' + choice.planId + ')',
    '  Hosting: ' + choice.hostingLocation,
    '  Availability: ' + choice.availability,
    '  Catalogue selectable: ' + (choice.catalogueSelectable
      ? choice.qualificationRequired
        ? 'Yes — qualification required before production release approval'
        : 'Yes — production release approval still required'
      : 'No — installation mode not released'),
    ...(choice.qualificationBlockers.length
      ? ['  Qualification blockers: ' + choice.qualificationBlockers.join(', ')]
      : []),
  ].join('\n')).join('\n\n') + '\n';
}

export function buildInstallationPlan({ planId, hostingLocation, identityProvider = 'dii', externalProviderModule = '' } = {}, catalog = loadPlanCatalog()) {
  if (typeof planId !== 'string' || !planId.trim()) {
    throw new Error('Select one of the four DII installation modes.');
  }
  if (!DII_HOSTING_LOCATIONS.includes(hostingLocation)) {
    throw new Error('Choose metadusk_hosted or customer_hosted as the DII hosting location.');
  }

  const plan = catalog.plans.find(item => item.id === planId);
  if (!plan) throw new Error('Unknown DII installation mode: ' + planId);

  const providerSelection = resolveIdentityProviderSelection({ identityProvider, externalProviderModule });
  const selectable = SELECTABLE_STATUSES.has(plan.availability);
  const qualificationBlockers = (plan.excludedCapabilities ?? [])
    .map(capability => 'capability_not_qualified:' + capability);
  const blockingReasons = selectable
    ? [...qualificationBlockers, 'production_release_approval_required']
    : ['installation_mode_not_released:' + plan.availability];

  const requiredCustomerInputs = ['organization_name', 'administrator_contact'];
  if (plan.installationMode === 'customer_database') {
    requiredCustomerInputs.push('customer_owned_postgresql_connection');
  }
  if (hostingLocation === 'customer_hosted') {
    requiredCustomerInputs.push('customer_infrastructure_target');
  }
  requiredCustomerInputs.push(...providerSelection.requiredInputs);

  return Object.freeze({
    schemaVersion: 1,
    product: 'DII',
    identityProvider: providerSelection.identityProvider,
    identityAuthority: providerSelection.authority,
    authenticationAuthority: providerSelection.authenticationAuthority,
    federationProvider: providerSelection.federationProvider,
    externalIdentityProviderRequired: providerSelection.externalIdentityProviderRequired,
    externalProviderModuleRequired: providerSelection.externalProviderModuleRequired,
    planId: plan.id,
    planName: plan.name,
    installationMode: plan.installationMode,
    hostingLocation,
    availability: plan.availability,
    status: !selectable ? 'unavailable' : qualificationBlockers.length ? 'qualification_required' : 'approval_required',
    requiredCustomerInputs: Object.freeze(requiredCustomerInputs),
    generatedByDii: Object.freeze(['tenant_id']),
    includedCapabilities: Object.freeze([...(plan.includedCapabilities ?? [])]),
    excludedCapabilities: Object.freeze([...(plan.excludedCapabilities ?? [])]),
    billing: Object.freeze({
      checkoutEnabled: false,
      subscriptionPrice: null,
      status: 'commercial_approval_required',
    }),
    execution: Object.freeze({
      configurationGenerated: false,
      secretsCollected: false,
      preflightExecuted: false,
      deploymentStarted: false,
      activationAllowed: false,
      productionReleaseApprovalRequired: true,
    }),
    blockingReasons: Object.freeze(blockingReasons),
    nextStep: qualificationBlockers.length
      ? 'complete_profile_qualification_before_obtaining_explicit_release_approval'
      : 'obtain_explicit_release_approval',
  });
}

function readOption(argv, name) {
  const index = argv.indexOf(name);
  if (index < 0 || !argv[index + 1] || argv[index + 1].startsWith('--')) {
    throw new Error('Missing value for ' + name + '.');
  }
  return argv[index + 1];
}

function printUsage() {
  process.stdout.write(
    'DII Installation Manager — read-only plan builder\n\n' +
    '  node scripts/installation-manager.mjs --list [--json]\n' +
    '  node scripts/installation-manager.mjs --plan <plan-id> --hosting <metadusk_hosted|customer_hosted> [--identity-provider <dii|external_oidc>] [--external-provider-module <absolute-path>] [--json]\n\n' +
    'This command creates a non-secret plan only. It does not configure, deploy or activate DII.\n'
  );
}

function main(argv) {
  const json = argv.includes('--json');
  if (argv.includes('--list')) {
    const choices = listInstallationChoices();
    process.stdout.write(json ? JSON.stringify(choices, null, 2) + '\n' : formatInstallationChoices(choices));
    return;
  }
  if (argv.includes('--plan')) {
    const plan = buildInstallationPlan({
      planId: readOption(argv, '--plan'),
      hostingLocation: readOption(argv, '--hosting'),
      identityProvider: argv.includes('--identity-provider') ? readOption(argv, '--identity-provider') : 'dii',
      externalProviderModule: argv.includes('--external-provider-module') ? readOption(argv, '--external-provider-module') : '',
    });
    process.stdout.write(JSON.stringify(plan, null, 2) + '\n');
    return;
  }
  printUsage();
  if (argv.length) process.exitCode = 2;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write('DII installation planning failed: ' + error.message + '\n');
    process.exitCode = 1;
  }
}
