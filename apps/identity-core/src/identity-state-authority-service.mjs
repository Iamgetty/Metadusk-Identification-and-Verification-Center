const TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REQUEST_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const OPAQUE_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function fail(code) {
  return Object.assign(new Error(code), { code });
}

function exactKeys(value, allowed, required = allowed, code = "INVALID_INPUT") {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key)) ||
      required.some(key => !Object.hasOwn(value, key))) {
    throw fail(code);
  }
}

function requiredString(value, pattern, code) {
  if (typeof value !== "string" || !pattern.test(value)) throw fail(code);
  return value;
}

function validateProfileAttributes(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).some(key => !["email", "displayName"].includes(key)) ||
      typeof value.email !== "string" || typeof value.displayName !== "string") {
    throw fail("INVALID_IDENTITY_PROFILE_ATTRIBUTES");
  }
  return value;
}

export class IdentityStateAuthorityService {
  constructor({ client, tenantId, clientId }) {
    if (!client || client.contractVersion !== "1.2.0" ||
        typeof client.registerIdentity !== "function" ||
        typeof client.getIdentity !== "function" ||
        typeof client.getIdentityByIdentifier !== "function" ||
        typeof client.updateIdentityProfile !== "function" ||
        typeof client.setIdentityStatus !== "function" ||
        typeof client.createOrganizationRelationship !== "function" ||
        typeof client.listOrganizationRelationships !== "function" ||
        typeof client.setOrganizationRelationshipState !== "function" ||
        typeof client.recordProofingDecision !== "function" ||
        typeof client.listProofingDecisions !== "function" ||
        typeof client.createPrivacyRequest !== "function" ||
        typeof client.getPrivacyRequest !== "function" ||
        typeof client.setPrivacyRequestState !== "function" ||
        typeof client.readAuditHistory !== "function") {
      throw new TypeError("A DII identity-state authority client v1.2.0 is required.");
    }
    this.client = client;
    this.tenantId = requiredString(tenantId, TENANT_ID, "INVALID_TENANT_ID");
    this.clientId = requiredString(clientId, CLIENT_ID, "INVALID_CLIENT_ID");
  }

  async register(input) {
    exactKeys(input, [
      "registrationRequestRef", "requestDigest", "digestKeyVersion",
      "profileSchemaVersion", "profileAttributes", "identifierFingerprints"
    ], undefined, "INVALID_IDENTITY_REGISTRATION_INPUT");
    requiredString(input.registrationRequestRef, REQUEST_REF, "INVALID_REGISTRATION_REQUEST_REF");
    if (typeof input.requestDigest !== "string" || !/^[a-f0-9]{64}$/.test(input.requestDigest) ||
        typeof input.digestKeyVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.digestKeyVersion) ||
        typeof input.profileSchemaVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.profileSchemaVersion) ||
        !Array.isArray(input.identifierFingerprints)) {
      throw fail("INVALID_IDENTITY_REGISTRATION_INPUT");
    }
    const profileAttributes = validateProfileAttributes(input.profileAttributes);
    return this.client.registerIdentity({
      tenantId: this.tenantId,
      clientId: this.clientId,
      registrationRequestRef: input.registrationRequestRef,
      requestDigest: input.requestDigest,
      digestKeyVersion: input.digestKeyVersion,
      profileSchemaVersion: input.profileSchemaVersion,
      profileAttributes,
      identifierFingerprints: input.identifierFingerprints
    });
  }

  async getById(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.getIdentity({ tenantId: this.tenantId, clientId: this.clientId, identityId });
  }

  async getByIdentifier(input) {
    exactKeys(input, ["identifierType", "keyVersion", "fingerprint"], undefined, "INVALID_IDENTITY_IDENTIFIER");
    if (!["email", "phone", "government_id", "provider_subject"].includes(input.identifierType) ||
        typeof input.keyVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.keyVersion) ||
        typeof input.fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(input.fingerprint)) {
      throw fail("INVALID_IDENTITY_IDENTIFIER");
    }
    return this.client.getIdentityByIdentifier({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async updateProfile(input) {
    exactKeys(input, [
      "identityId", "expectedVersion", "profileSchemaVersion",
      "profileAttributes", "identifierFingerprints", "correlationRef"
    ], ["identityId", "expectedVersion", "profileSchemaVersion", "profileAttributes", "identifierFingerprints"], "INVALID_IDENTITY_PROFILE_UPDATE");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
        typeof input.profileSchemaVersion !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.profileSchemaVersion) ||
        !Array.isArray(input.identifierFingerprints) ||
        (input.correlationRef !== undefined && (typeof input.correlationRef !== "string" || !REQUEST_REF.test(input.correlationRef)))) {
      throw fail("INVALID_IDENTITY_PROFILE_UPDATE");
    }
    const profileAttributes = validateProfileAttributes(input.profileAttributes);
    return this.client.updateIdentityProfile({
      tenantId: this.tenantId, clientId: this.clientId,
      ...input, profileAttributes
    });
  }

  async setStatus(input) {
    exactKeys(input, ["identityId", "expectedVersion", "lifecycleState", "reasonCode"], undefined, "INVALID_IDENTITY_STATUS_UPDATE");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
        !["active", "suspended", "closed"].includes(input.lifecycleState) ||
        typeof input.reasonCode !== "string" || !/^[A-Z0-9_]{2,64}$/.test(input.reasonCode)) {
      throw fail("INVALID_IDENTITY_STATUS_UPDATE");
    }
    return this.client.setIdentityStatus({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async createOrganizationRelationship(input) {
    exactKeys(input, ["relationshipId", "identityId", "organizationRef", "roleRefs"], undefined, "INVALID_ORGANIZATION_RELATIONSHIP");
    requiredString(input.relationshipId, UUID, "INVALID_RELATIONSHIP_ID");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    requiredString(input.organizationRef, OPAQUE_REF, "INVALID_ORGANIZATION_REF");
    if (!Array.isArray(input.roleRefs) || input.roleRefs.length < 1 || input.roleRefs.length > 20) {
      throw fail("INVALID_ORGANIZATION_ROLES");
    }
    return this.client.createOrganizationRelationship({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async listOrganizationRelationships(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.listOrganizationRelationships({
      tenantId: this.tenantId, clientId: this.clientId, identityId
    });
  }

  async setOrganizationRelationshipState(input) {
    exactKeys(input, ["relationshipId", "expectedVersion", "relationshipState", "reasonCode"], undefined, "INVALID_ORGANIZATION_RELATIONSHIP_UPDATE");
    requiredString(input.relationshipId, UUID, "INVALID_RELATIONSHIP_ID");
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
        !["active", "suspended", "ended"].includes(input.relationshipState) ||
        typeof input.reasonCode !== "string" || !/^[A-Z0-9_]{2,64}$/.test(input.reasonCode)) {
      throw fail("INVALID_ORGANIZATION_RELATIONSHIP_UPDATE");
    }
    return this.client.setOrganizationRelationshipState({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async recordProofingDecision(input) {
    exactKeys(input, ["decisionRefId", "identityId", "providerRef", "decisionRef", "outcome", "assuranceLevel", "decidedAt"],
      ["decisionRefId", "identityId", "providerRef", "decisionRef", "outcome", "decidedAt"], "INVALID_PROOFING_DECISION");
    requiredString(input.decisionRefId, UUID, "INVALID_DECISION_REF_ID");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    requiredString(input.providerRef, OPAQUE_REF, "INVALID_PROVIDER_REF");
    requiredString(input.decisionRef, /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/, "INVALID_DECISION_REF");
    return this.client.recordProofingDecision({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async listProofingDecisions(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.listProofingDecisions({
      tenantId: this.tenantId, clientId: this.clientId, identityId
    });
  }

  async createPrivacyRequest(input) {
    exactKeys(input, ["privacyRequestId", "identityId", "requestType"], undefined, "INVALID_PRIVACY_REQUEST");
    requiredString(input.privacyRequestId, UUID, "INVALID_PRIVACY_REQUEST_ID");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    if (!["export", "deletion", "rectification"].includes(input.requestType)) {
      throw fail("INVALID_PRIVACY_REQUEST_TYPE");
    }
    return this.client.createPrivacyRequest({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async getPrivacyRequest(privacyRequestId) {
    requiredString(privacyRequestId, UUID, "INVALID_PRIVACY_REQUEST_ID");
    return this.client.getPrivacyRequest({
      tenantId: this.tenantId, clientId: this.clientId, privacyRequestId
    });
  }

  async setPrivacyRequestState(input) {
    exactKeys(input, ["privacyRequestId", "expectedVersion", "requestState", "completionRef"],
      ["privacyRequestId", "expectedVersion", "requestState"], "INVALID_PRIVACY_REQUEST_STATE");
    requiredString(input.privacyRequestId, UUID, "INVALID_PRIVACY_REQUEST_ID");
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
        !["processing", "completed", "rejected", "held"].includes(input.requestState) ||
        (input.completionRef !== undefined && !OPAQUE_REF.test(input.completionRef))) {
      throw fail("INVALID_PRIVACY_REQUEST_STATE");
    }
    return this.client.setPrivacyRequestState({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async readAuditHistory(input = {}) {
    exactKeys(input, ["afterSequence", "limit"], [], "INVALID_AUDIT_QUERY");
    if ((input.afterSequence !== undefined && (!Number.isSafeInteger(input.afterSequence) || input.afterSequence < 0)) ||
        (input.limit !== undefined && (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 100))) {
      throw fail("INVALID_AUDIT_QUERY");
    }
    return this.client.readAuditHistory({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }
}
