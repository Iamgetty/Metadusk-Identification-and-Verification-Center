import { AuthorizationService } from './authorization-service.mjs';
import { createDiiMasAuthorizationDecisionService } from './dii-mas-authorization-decision-service.mjs';

function requirePort(value, method, name) {
  if (!value || typeof value[method] !== 'function') {
    throw new TypeError(name + ' must provide ' + method + '().');
  }
}
function requireHealthChecked(value, name) {
  requirePort(value, 'healthCheck', name);
}

/**
 * Production composition for MAS authorization decisions.
 * All identity, client/resource and policy registries must be durable,
 * tenant-scoped providers with health checks. No process-local fallback.
 */
export function createDiiMasAuthorizationDecisionRuntime({
  resolveSubjectReference,
  resolveClientResourceContext,
  organisationRegistry,
  serviceIdentityRegistry,
  authorizationPolicyRegistry = null,
  requestReplayRegistry,
  createDecisionWindow,
  now,
} = {}) {
  requirePort(resolveSubjectReference, 'resolve', 'Subject-reference authority');
  requirePort(resolveSubjectReference, 'healthCheck', 'Subject-reference authority');
  requirePort(resolveClientResourceContext, 'resolve', 'Client/resource authority');
  requirePort(resolveClientResourceContext, 'healthCheck', 'Client/resource authority');
  requireHealthChecked(organisationRegistry, 'Organisation registry');
  requirePort(organisationRegistry, 'find', 'Organisation registry');
  requirePort(organisationRegistry, 'membership', 'Organisation registry');
  requireHealthChecked(serviceIdentityRegistry, 'Service-identity registry');
  requirePort(serviceIdentityRegistry, 'find', 'Service-identity registry');
  if (authorizationPolicyRegistry) {
    requireHealthChecked(authorizationPolicyRegistry, 'Authorization-policy registry');
    requirePort(authorizationPolicyRegistry, 'find', 'Authorization-policy registry');
  }
  requireHealthChecked(requestReplayRegistry, 'MAS request replay registry');
  requirePort(requestReplayRegistry, 'consume', 'MAS request replay registry');

  const authorizationService = new AuthorizationService({
    organisationRegistry,
    serviceIdentityRegistry,
    authorizationPolicyRegistry,
  });
  const resolveAuthorizationContext = async (request) => {
    const [subject, clientResource] = await Promise.all([
      resolveSubjectReference.resolve(request),
      resolveClientResourceContext.resolve(request),
    ]);
    if (!subject || subject.status !== 'active' ||
        subject.tenantId !== request.tenantId ||
        subject.subjectRef !== request.subjectRef ||
        (typeof subject.identityId === 'string') === (typeof subject.serviceIdentityId === 'string')) {
      return null;
    }
    if (!clientResource || clientResource.status !== 'active' ||
        clientResource.tenantId !== request.tenantId ||
        clientResource.clientId !== request.clientId ||
        clientResource.audience !== request.audience ||
        clientResource.resource !== request.resource ||
        typeof clientResource.organisationId !== 'string' ||
        clientResource.organisationId.length === 0) return null;

    if (typeof subject.identityId === 'string') {
      const membership = await organisationRegistry.membership(
        clientResource.organisationId, subject.identityId, request.tenantId,
      );
      if (!membership || membership.status !== 'active') return null;
    } else {
      const service = await serviceIdentityRegistry.find(subject.serviceIdentityId, request.tenantId);
      if (!service || service.status !== 'active' ||
          service.organisationId !== clientResource.organisationId) return null;
    }
    return {
      status: 'active',
      tenantId: request.tenantId,
      subjectRef: request.subjectRef,
      clientId: request.clientId,
      audience: request.audience,
      resource: request.resource,
      organisationId: clientResource.organisationId,
      identityId: subject.identityId ?? null,
      serviceIdentityId: subject.serviceIdentityId ?? null,
    };
  };

  const healthCheck = async () => {
    try {
      const checks = await Promise.all([
        resolveSubjectReference.healthCheck(),
        resolveClientResourceContext.healthCheck(),
        organisationRegistry.healthCheck(),
        serviceIdentityRegistry.healthCheck(),
        ...(authorizationPolicyRegistry ? [authorizationPolicyRegistry.healthCheck()] : []),
        requestReplayRegistry.healthCheck(),
      ]);
      return checks.every((result) => result === true || result?.status === 'ready');
    } catch {
      return false;
    }
  };

  const consumeVerifiedRequest = async ({ verified, rawBody } = {}) => {
    if (!verified || verified.verified !== true) {
      throw Object.assign(new Error('A cryptographically verified MAS request is required before replay consumption.'), { code: 'DII_MAS_REQUEST_NOT_VERIFIED' });
    }
    return requestReplayRegistry.consume({
      keyId: verified.keyId,
      correlationId: verified.correlationId,
      signatureCreated: verified.signatureCreated,
      signatureExpires: verified.signatureExpires,
      rawBody,
    });
  };

  return Object.freeze({
    service: createDiiMasAuthorizationDecisionService({
      resolveAuthorizationContext,
      authorizationService,
      createDecisionWindow,
      ...(now ? { now } : {}),
    }),
    authorizationService,
    consumeVerifiedRequest,
    healthCheck,
  });
}

/**
 * First-party composition: connect the two PostgreSQL MAS registries and the
 * existing PostgreSQL identity/organisation authorities without process-local
 * fallbacks. The persistence factory must receive an explicit MAS authority ID.
 */
export function createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence({
  persistence,
  createDecisionWindow,
  now,
} = {}) {
  if (!persistence || typeof persistence !== 'object') {
    throw new TypeError('DII PostgreSQL persistence is required.');
  }
  return createDiiMasAuthorizationDecisionRuntime({
    resolveSubjectReference: persistence.masSubjectReferenceRegistry,
    resolveClientResourceContext: persistence.masClientResourceRegistry,
    organisationRegistry: persistence.organisationRegistry,
    serviceIdentityRegistry: persistence.serviceIdentityRegistry,
    ...(persistence.authorizationPolicyRegistry ? { authorizationPolicyRegistry: persistence.authorizationPolicyRegistry } : {}),
    requestReplayRegistry: persistence.masRequestReplayRegistry,
    createDecisionWindow,
    ...(now ? { now } : {}),
  });
}


/**
 * First-party DII composition: use the dedicated State Authority for subject,
 * organisation, service-principal and policy state. MAS client/resource context
 * Client/resource bindings and replay protection are also State Authority-owned; MAS supplies only the verified request.
 */
export function createDiiMasAuthorizationDecisionRuntimeFromStateAuthority({
  stateAuthorityRuntime,
  resolveClientResourceContext,
  requestReplayRegistry,
  createDecisionWindow,
  now,
} = {}) {
  if (!stateAuthorityRuntime || typeof stateAuthorityRuntime !== 'object' ||
      typeof stateAuthorityRuntime.forTenant !== 'function' ||
      typeof stateAuthorityRuntime.healthCheck !== 'function') {
    throw new TypeError('A multi-tenant DII first-party State Authority runtime is required.');
  }
  const forTenant = tenantId => stateAuthorityRuntime.forTenant(tenantId);
  const healthCheck = () => stateAuthorityRuntime.healthCheck();
  const tenantScopedSubjectReferences = Object.freeze({
    resolve: request => forTenant(request.tenantId).subjectReferenceRegistry.resolve(request),
    healthCheck,
  });
  const tenantScopedClientResources = resolveClientResourceContext ?? Object.freeze({
    resolve: request => forTenant(request.tenantId).clientResourceContextRegistry.resolve(request),
    healthCheck,
  });
  const tenantScopedOrganisations = Object.freeze({
    find: (organisationId, tenantId) => forTenant(tenantId).organisationRegistry.find(organisationId),
    membership: (organisationId, identityId, tenantId) =>
      forTenant(tenantId).organisationRegistry.membership(organisationId, identityId),
    healthCheck,
  });
  const tenantScopedServiceIdentities = Object.freeze({
    find: (serviceIdentityId, tenantId) =>
      forTenant(tenantId).serviceIdentityRegistry.find(serviceIdentityId),
    healthCheck,
  });
  const tenantScopedPolicies = Object.freeze({
    find: (organisationId, tenantId) =>
      forTenant(tenantId).authorizationPolicyRegistry.find(organisationId),
    healthCheck,
  });
  const tenantScopedReplay = requestReplayRegistry ?? Object.freeze({
    async consume(input) {
      if (!(input?.rawBody instanceof Uint8Array)) throw new TypeError('Verified MAS request bytes are required for tenant-scoped replay protection.');
      let request;
      try { request = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(input.rawBody)); }
      catch { throw new TypeError('Verified MAS request body is invalid.'); }
      if (!request || typeof request.tenantId !== 'string') throw new TypeError('Verified MAS tenant scope is required.');
      return forTenant(request.tenantId).requestReplayRegistry.consume(input);
    },
    healthCheck,
  });
  return createDiiMasAuthorizationDecisionRuntime({
    resolveSubjectReference: tenantScopedSubjectReferences,
    resolveClientResourceContext: tenantScopedClientResources,
    organisationRegistry: tenantScopedOrganisations,
    serviceIdentityRegistry: tenantScopedServiceIdentities,
    authorizationPolicyRegistry: tenantScopedPolicies,
    requestReplayRegistry: tenantScopedReplay,
    createDecisionWindow,
    ...(now ? { now } : {}),
  });
}
