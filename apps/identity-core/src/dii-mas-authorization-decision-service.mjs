import { validateDiiMasMessage } from './dii-mas-contract.mjs';

export function createDiiMasAuthorizationDecisionService({
  resolveAuthorizationContext,
  authorizationService,
  createDecisionWindow,
  now = () => new Date(),
}) {
  if (typeof resolveAuthorizationContext !== 'function') throw new TypeError('A tenant-scoped durable authorization-context resolver is required.');
  if (!authorizationService || typeof authorizationService.decide !== 'function' || typeof authorizationService.catalogue !== 'function') throw new TypeError('The DII authorization policy service is required.');
  if (typeof createDecisionWindow !== 'function') throw new TypeError('An explicit authorization-decision validity policy is required.');

  return Object.freeze({
    async decide(request) {
      const validation = validateDiiMasMessage(request);
      if (!validation.valid) {
        const error = new TypeError('MAS authorization request does not match DII–MAS contract v0.1.');
        error.code = 'DII_MAS_CONTRACT_INVALID';
        error.validationErrors = validation.errors;
        throw error;
      }
      if (request?.contractVersion !== '0.1' || !Object.hasOwn(request, 'requestedScopes') || !Object.hasOwn(request, 'subjectRef')) {
        throw new TypeError('A DII–MAS AuthorizationDecisionRequest is required.');
      }

      const context = await resolveAuthorizationContext({
        tenantId: request.tenantId,
        subjectRef: request.subjectRef,
        clientId: request.clientId,
        audience: request.audience,
        resource: request.resource,
      });
      const window = decisionWindow(createDecisionWindow, now);

      if (!context || context.status !== 'active' ||
          context.tenantId !== request.tenantId ||
          context.subjectRef !== request.subjectRef ||
          context.clientId !== request.clientId ||
          context.audience !== request.audience ||
          context.resource !== request.resource ||
          (context.identityId == null) === (context.serviceIdentityId == null) ||
          typeof context.organisationId !== 'string' || context.organisationId.length === 0) {
        return response(request, false, [], '1', window);
      }

      const catalogue = authorizationService.catalogue();
      if (!catalogue || typeof catalogue.policyVersion !== 'string' || catalogue.policyVersion.length === 0) {
        throw new Error('DII authorization policy version is unavailable.');
      }

      const granted = [];
      let decisionPolicyVersion = null;
      for (const permission of request.requestedScopes) {
        const result = await authorizationService.decide({
          tenantId: request.tenantId,
          identityId: context.identityId,
          serviceIdentityId: context.serviceIdentityId,
          organisationId: context.organisationId,
          permission,
        });
        if (!result || typeof result.policyVersion !== 'string' || result.policyVersion.length === 0) {
          throw new Error('DII authorization decision omitted its policy version.');
        }
        if (decisionPolicyVersion !== null && result.policyVersion !== decisionPolicyVersion) {
          return response(request, false, [], result.policyVersion, window);
        }
        decisionPolicyVersion = result.policyVersion;
        if (result.allowed !== true) {
          return response(request, false, [], decisionPolicyVersion, window);
        }
        granted.push(permission);
      }
      return response(request, true, granted, decisionPolicyVersion ?? catalogue.policyVersion, window);
    },
  });
}

function decisionWindow(createDecisionWindow, now) {
  const current = now();
  const window = createDecisionWindow({ now: current });
  if (!window || typeof window.evaluatedAt !== 'string' || typeof window.expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(window.evaluatedAt)) || !Number.isFinite(Date.parse(window.expiresAt)) ||
      Date.parse(window.expiresAt) <= Date.parse(window.evaluatedAt) ||
      Date.parse(window.evaluatedAt) > current.getTime()) {
    throw new Error('DII authorization decision validity policy returned an invalid window.');
  }
  return Object.freeze({ evaluatedAt: window.evaluatedAt, expiresAt: window.expiresAt });
}

function response(request, allowed, grantedScopes, policyVersion, window) {
  return Object.freeze({
    contractVersion: '0.1',
    decision: allowed ? 'allow' : 'deny',
    tenantId: request.tenantId,
    subjectRef: request.subjectRef,
    clientId: request.clientId,
    audience: request.audience,
    resource: request.resource,
    grantedScopes,
    policyVersion,
    evaluatedAt: window.evaluatedAt,
    expiresAt: window.expiresAt,
  });
}
