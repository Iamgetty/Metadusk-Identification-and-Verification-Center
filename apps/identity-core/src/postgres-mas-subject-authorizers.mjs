const fail = (message, code) => Object.assign(new Error(message), { code });

function requireMethod(value, method, name) {
  if (!value || typeof value[method] !== 'function') {
    throw new TypeError(name + ' must provide ' + method + '().');
  }
}

function exactEvidence(evidence, input, actorIdentityId, organisationId) {
  return evidence?.verified === true &&
    evidence.tenantId === input.tenantId &&
    evidence.authorityId === input.authorityId &&
    evidence.subjectRef === input.subjectRef &&
    evidence.identityId === input.identityId &&
    evidence.serviceIdentityId === input.serviceIdentityId &&
    evidence.evidenceRef === input.evidenceRef &&
    evidence.actorIdentityId === actorIdentityId &&
    evidence.organisationId === organisationId;
}

/**
 * Builds the trusted callbacks consumed by PostgresMasSubjectReferenceRegistry.
 * The verifier is an explicit trust root: it must independently validate the
 * evidence reference and the exact MAS-subject-to-DII-principal assertion.
 */
export function createPostgresMasSubjectAuthorizers({
  tenantOrganisationRegistry,
  organisationRegistry,
  identityRepository,
  serviceIdentityRegistry,
  evidenceVerifier,
} = {}) {
  requireMethod(tenantOrganisationRegistry, 'resolve', 'Tenant/organisation registry');
  requireMethod(tenantOrganisationRegistry, 'healthCheck', 'Tenant/organisation registry');
  requireMethod(organisationRegistry, 'find', 'Organisation registry');
  requireMethod(organisationRegistry, 'membership', 'Organisation registry');
  requireMethod(identityRepository, 'findById', 'Identity repository');
  requireMethod(identityRepository, 'healthCheck', 'Identity repository');
  requireMethod(serviceIdentityRegistry, 'find', 'Service-identity registry');
  requireMethod(evidenceVerifier, 'verifyMasSubjectLink', 'MAS subject-link evidence verifier');
  requireMethod(evidenceVerifier, 'healthCheck', 'MAS subject-link evidence verifier');

  async function resolveTenantActor(input, { requirePrincipal, requireEvidence }) {
    const binding = await tenantOrganisationRegistry.resolve({ tenantId: input.tenantId });
    if (!binding || binding.status !== 'active' || binding.tenantId !== input.tenantId ||
        binding.authorityId !== input.authorityId || typeof binding.organisationId !== 'string') return null;

    const organisation = await organisationRegistry.find(binding.organisationId);
    if (!organisation || organisation.status !== 'active') return null;

    const actor = await identityRepository.findById(input.linkedByIdentityId ?? input.actorIdentityId);
    if (!actor || actor.status !== 'active') return null;
    const actorMembership = await organisationRegistry.membership(binding.organisationId, actor.id);
    if (!actorMembership || actorMembership.status !== 'active' ||
        !['owner', 'admin'].includes(actorMembership.role)) return null;

    if (requirePrincipal) {
      if (typeof input.identityId === 'string') {
        const principal = await identityRepository.findById(input.identityId);
        if (!principal || principal.status !== 'active') return null;
        const membership = await organisationRegistry.membership(binding.organisationId, input.identityId);
        if (!membership || membership.status !== 'active') return null;
      } else {
        const principal = await serviceIdentityRegistry.find(input.serviceIdentityId);
        if (!principal || principal.status !== 'active' || principal.organisationId !== binding.organisationId) return null;
      }
    }

    if (requireEvidence) {
      const evidence = await evidenceVerifier.verifyMasSubjectLink(Object.freeze({
        tenantId: input.tenantId,
        authorityId: input.authorityId,
        subjectRef: input.subjectRef,
        identityId: input.identityId,
        serviceIdentityId: input.serviceIdentityId,
        actorIdentityId: actor.id,
        evidenceRef: input.evidenceRef,
        organisationId: binding.organisationId,
      }));
      if (!exactEvidence(evidence, input, actor.id, binding.organisationId)) return null;
    }

    return { organisationId: binding.organisationId, actor };
  }

  const authorizeLink = async input => {
    const resolved = await resolveTenantActor(input, { requirePrincipal: true, requireEvidence: true });
    if (!resolved) {
      return { authorized: false, tenantId: input.tenantId, authorityId: input.authorityId,
        subjectRef: input.subjectRef, identityId: input.identityId,
        serviceIdentityId: input.serviceIdentityId, linkedByIdentityId: input.linkedByIdentityId,
        evidenceRef: input.evidenceRef };
    }
    return Object.freeze({
      authorized: true,
      tenantId: input.tenantId,
      authorityId: input.authorityId,
      subjectRef: input.subjectRef,
      identityId: input.identityId,
      serviceIdentityId: input.serviceIdentityId,
      linkedByIdentityId: input.linkedByIdentityId,
      evidenceRef: input.evidenceRef,
      organisationId: resolved.organisationId,
      principalTenantBindingVerified: true,
      actorTenantMembershipVerified: true,
      actorPermissionVerified: true,
      evidenceVerified: true,
    });
  };

  const authorizeRevoke = async input => {
    const resolved = await resolveTenantActor({
      ...input, linkedByIdentityId: input.actorIdentityId,
    }, { requirePrincipal: false, requireEvidence: false });
    if (!resolved) {
      return { authorized: false, tenantId: input.tenantId, authorityId: input.authorityId,
        subjectRef: input.subjectRef, actorIdentityId: input.actorIdentityId, reasonCode: input.reasonCode };
    }
    return Object.freeze({
      authorized: true,
      tenantId: input.tenantId,
      authorityId: input.authorityId,
      subjectRef: input.subjectRef,
      actorIdentityId: input.actorIdentityId,
      reasonCode: input.reasonCode,
      organisationId: resolved.organisationId,
      actorTenantMembershipVerified: true,
      actorPermissionVerified: true,
    });
  };

  const healthCheck = async () => {
    try {
      const checks = await Promise.all([
        tenantOrganisationRegistry.healthCheck(),
        evidenceVerifier.healthCheck(),
        organisationRegistry.healthCheck(),
        identityRepository.healthCheck(),
        serviceIdentityRegistry.healthCheck(),
      ]);
      return checks.every(value => value === true || value?.status === 'ready');
    } catch { return false; }
  };

  return Object.freeze({ authorizeLink, authorizeRevoke, healthCheck });
}
