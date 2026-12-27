import { randomUUID } from 'node:crypto';
import { DiiMasRegistrationService } from './dii-mas-registration-service.mjs';
import { runDiiMasRegistrationRepositoryContract } from './dii-mas-registration-repository-contract.mjs';

const REPOSITORY_SCENARIOS = Object.freeze([
  ['first-party-registration-atomic-create', 'atomic-create'],
  ['first-party-registration-idempotent-retry', 'idempotent-retry'],
  ['first-party-registration-payload-conflict', 'changed-payload-conflict'],
  ['first-party-registration-client-isolation', 'client-scope-isolation'],
  ['first-party-registration-tenant-isolation', 'tenant-scope-isolation'],
  ['first-party-registration-concurrent-single-subject', 'concurrent-single-subject'],
  ['first-party-registration-cross-instance-single-subject', 'cross-instance-concurrent-single-subject'],
  ['first-party-registration-restart-recovery', 'restart-recovery'],
]);
const SERVICE_SCENARIOS = Object.freeze([
  'first-party-registration-service-create-readback',
  'first-party-registration-service-scope-authorization',
  'first-party-registration-service-idempotent-retry',
  'first-party-registration-service-denial-before-write',
  'first-party-registration-credential-exclusion',
  'first-party-registration-no-credential-persistence',
]);
const RESERVED_NAMESPACE = /^dii-reg-conformance-[0-9a-f-]{36}$/i;

/**
 * Exercises both the DII MAS registration repository contract and the actual
 * DII registration application service against a protected customer-owned
 * PostgreSQL test adapter. The injected caller is a scoped test principal;
 * this runner does not qualify the mTLS/signature transport, which has its
 * own independent end-to-end test.
 *
 * The fixture must use isolated staging/test storage, return fresh repository
 * adapters over the same durable database, verify that the synthetic DII
 * principal has no credential material persisted, and remove all synthetic
 * rows with read-back verification. No MAS credential, verifier, authenticator,
 * session or signing key is accepted or passed to DII.
 */
export async function runFirstPartyRegistrationConformance({
  createRepository,
  cleanup,
  verifyCleanup,
  verifyNoCredentialMaterial,
  namespace = 'dii-reg-conformance-' + randomUUID(),
} = {}) {
  const runId = randomUUID();
  const checks = [];
  const recorded = new Set();
  let cleanupPassed = false;
  const record = (id, passed) => {
    if (recorded.has(id)) return;
    recorded.add(id);
    checks.push(Object.freeze({ id, passed: passed === true }));
  };

  if (!RESERVED_NAMESPACE.test(namespace) ||
      typeof createRepository !== 'function' ||
      typeof cleanup !== 'function' ||
      typeof verifyCleanup !== 'function' ||
      typeof verifyNoCredentialMaterial !== 'function') {
    for (const [id] of REPOSITORY_SCENARIOS) record(id, false);
    for (const id of SERVICE_SCENARIOS) record(id, false);
    record('first-party-registration-synthetic-cleanup', false);
    return Object.freeze({
      runId, passed: false, checks: Object.freeze(checks),
      evidenceAuthenticated: false, productionQualified: false,
    });
  }

  try {
    const result = await runDiiMasRegistrationRepositoryContract({
      createRepository,
      namespace,
    });
    const observed = new Set(result.scenarios);
    for (const [id, scenario] of REPOSITORY_SCENARIOS) {
      record(id, result.status === 'adapter-contract-passed' && observed.has(scenario));
    }
  } catch {
    for (const [id] of REPOSITORY_SCENARIOS) record(id, false);
  }

  try {
    const repository = await createRepository({ namespace });
    let repositoryCalls = 0;
    const registrationService = new DiiMasRegistrationService({
      registrationRepository: {
        async registerOrRecover(input) {
          repositoryCalls += 1;
          return repository.registerOrRecover(input);
        },
      },
    });
    const tenantId = namespace + '-service-tenant';
    const clientId = namespace + '-service-client';
    const registrationRequestRef = namespace + '-service-request';
    const request = Object.freeze({
      contractVersion: '0.1',
      tenantId,
      clientId,
      principalType: 'person',
      registrationRequestRef,
      identity: Object.freeze({
        email: namespace + '@example.invalid',
        displayName: 'DII First-party Conformance',
      }),
    });
    let authorizedCalls = 0;
    const trustedCaller = Object.freeze({
      async assertOperationAllowed(operation, scope) {
        if (operation !== 'dii.identity.register' ||
            scope?.tenantId !== tenantId ||
            scope?.clientId !== clientId ||
            scope?.principalType !== 'person') {
          throw new Error('DII registration caller scope mismatch.');
        }
        authorizedCalls += 1;
      },
    });

    const created = await registrationService.registerIdentity({ trustedCaller, request });
    record('first-party-registration-service-create-readback',
      created.status === 'created' &&
      created.contractVersion === '0.1' &&
      created.tenantId === tenantId &&
      created.clientId === clientId &&
      created.registrationRequestRef === registrationRequestRef &&
      typeof created.principalRef === 'string' &&
      typeof created.subjectRef === 'string');
    record('first-party-registration-service-scope-authorization', authorizedCalls === 1);

    const retry = await registrationService.registerIdentity({ trustedCaller, request });
    record('first-party-registration-service-idempotent-retry',
      retry.status === 'already_processed' &&
      retry.principalRef === created.principalRef &&
      retry.subjectRef === created.subjectRef &&
      authorizedCalls === 2);

    const writesBeforeDenial = repositoryCalls;
    let denied = false;
    try {
      await registrationService.registerIdentity({
        trustedCaller: Object.freeze({
          async assertOperationAllowed() { throw new Error('synthetic caller denied'); },
        }),
        request: Object.freeze({
          ...request,
          registrationRequestRef: namespace + '-service-denied',
        }),
      });
    } catch {
      denied = true;
    }
    record('first-party-registration-service-denial-before-write',
      denied && repositoryCalls === writesBeforeDenial);

    const writesBeforeCredentialProbes = repositoryCalls;
    const rootCredentialRejected = await registrationService.registerIdentity({
      trustedCaller,
      request: Object.freeze({ ...request, password: 'must-not-cross-into-dii' }),
    }).then(() => false, () => true);
    const nestedCredentialRejected = await registrationService.registerIdentity({
      trustedCaller,
      request: Object.freeze({
        ...request,
        identity: Object.freeze({ ...request.identity, password: 'must-not-cross-into-dii' }),
      }),
    }).then(() => false, () => true);
    record('first-party-registration-credential-exclusion',
      rootCredentialRejected && nestedCredentialRejected &&
      repositoryCalls === writesBeforeCredentialProbes && authorizedCalls === 2);

    let noCredentialMaterial = false;
    try {
      noCredentialMaterial = await verifyNoCredentialMaterial({
        namespace, tenantId, clientId, registrationRequestRef,
        principalRef: created.principalRef, subjectRef: created.subjectRef,
      }) === true;
    } catch {
      noCredentialMaterial = false;
    }
    record('first-party-registration-no-credential-persistence', noCredentialMaterial);
  } catch {
    for (const id of SERVICE_SCENARIOS) record(id, false);
  } finally {
    try {
      cleanupPassed = await cleanup({ namespace }) === true &&
        await verifyCleanup({ namespace }) === true;
    } catch {
      cleanupPassed = false;
    }
    record('first-party-registration-synthetic-cleanup', cleanupPassed);
  }

  return Object.freeze({
    runId,
    passed: cleanupPassed &&
      checks.length === REPOSITORY_SCENARIOS.length + SERVICE_SCENARIOS.length + 1 &&
      checks.every(check => check.passed),
    checks: Object.freeze(checks),
    evidenceAuthenticated: false,
    productionQualified: false,
  });
}
