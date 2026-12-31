import { ALL_PERMISSIONS, isPermission, ROLE_PERMISSIONS } from './permissions.mjs';

/**
 * DII authorization decision service.
 * When a durable policy registry is supplied it is authoritative: missing,
 * malformed or unavailable policy is a deny, never an RBAC fallback.
 */
export class AuthorizationService {
  constructor({ organisationRegistry, serviceIdentityRegistry, authorizationPolicyRegistry = null }) {
    this.orgs = organisationRegistry;
    this.services = serviceIdentityRegistry;
    this.policies = authorizationPolicyRegistry;
  }

  async decide({ tenantId, identityId, serviceIdentityId, organisationId, permission }) {
    if (!isPermission(permission)) {
      return { allowed: false, reason: 'unknown_permission', permission, policyVersion: this.policies ? '0' : '1' };
    }
    if (Boolean(identityId) === Boolean(serviceIdentityId)) {
      return { allowed: false, reason: 'ambiguous_subject', permission, organisationId,
        policyVersion: this.policies ? '0' : '1' };
    }

    const organisation = await this.orgs.find(organisationId, tenantId);
    if (!organisation || organisation.status !== 'active') {
      return { allowed: false, reason: 'organisation_inactive', permission, organisationId,
        policyVersion: this.policies ? '0' : '1' };
    }

    let subjectType;
    let subjectId;
    let role = null;
    let serviceScopes = null;
    if (serviceIdentityId) {
      const service = await this.services.find(serviceIdentityId, tenantId);
      if (!service || service.status !== 'active' || service.organisationId !== organisationId) {
        return { allowed: false, reason: 'service_scope_missing', permission, organisationId,
          subjectType: 'service', policyVersion: this.policies ? '0' : '1' };
      }
      subjectType = 'service';
      subjectId = serviceIdentityId;
      serviceScopes = Array.isArray(service.scopes) ? service.scopes : null;
    } else {
      const membership = await this.orgs.membership(organisationId, identityId, tenantId);
      if (!membership || membership.status !== 'active') {
        return { allowed: false, reason: 'role_permission_missing', permission, organisationId,
          subjectType: 'identity', role: membership?.role ?? null, policyVersion: this.policies ? '0' : '1' };
      }
      subjectType = 'identity';
      subjectId = identityId;
      role = membership.role;
    }

    if (this.policies) {
      let result;
      try {
        result = await this.policies.find(organisationId, tenantId);
      } catch {
        return { allowed: false, reason: 'authorization_policy_unavailable', permission,
          organisationId, subjectType, policyVersion: '0' };
      }
      if (!result || result.status !== 'found' || !result.policy ||
          !Number.isSafeInteger(result.policy.version) || result.policy.version < 1 ||
          !Array.isArray(result.policy.rules)) {
        return { allowed: false, reason: 'authorization_policy_not_configured', permission,
          organisationId, subjectType, policyVersion: '0' };
      }
      const matching = result.policy.rules.filter(rule =>
        rule.subjectType === subjectType && rule.subjectId === subjectId && rule.permission === permission);
      const denied = matching.some(rule => rule.effect === 'deny');
      const allowed = !denied && matching.some(rule => rule.effect === 'allow');
      return {
        allowed,
        reason: denied ? 'policy_explicit_deny'
          : allowed ? 'policy_allow' : 'policy_no_matching_allow',
        permission,
        organisationId,
        subjectType,
        ...(role ? { role } : {}),
        policyVersion: String(result.policy.version),
      };
    }

    if (subjectType === 'service') {
      const allowed = serviceScopes?.includes(permission) === true;
      return { allowed, reason: allowed ? 'service_scope_granted' : 'service_scope_missing', permission,
        organisationId, subjectType, policyVersion: '1' };
    }
    const allowed = ROLE_PERMISSIONS[role]?.includes(permission) === true;
    return { allowed, reason: allowed ? 'role_permission_granted' : 'role_permission_missing',
      permission, organisationId, subjectType, role, policyVersion: '1' };
  }

  catalogue() {
    return {
      permissions: ALL_PERMISSIONS,
      roles: Object.fromEntries(Object.entries(ROLE_PERMISSIONS).map(([key, value]) => [key, [...value]])),
      policyVersion: '1',
      policyScope: this.policies ? 'per-organisation' : 'global',
    };
  }
}
