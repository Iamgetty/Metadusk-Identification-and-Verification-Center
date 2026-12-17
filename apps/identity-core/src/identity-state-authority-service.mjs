const TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REQUEST_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function exactKeys(value, expected, code) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).some(key => !expected.includes(key)) ||
      expected.some(key => !Object.hasOwn(value, key))) {
    throw Object.assign(new Error(code), { code });
  }
}

function requiredString(value, pattern, code) {
  if (typeof value !== "string" || !pattern.test(value)) {
    throw Object.assign(new Error(code), { code });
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
        typeof client.setIdentityStatus !== "function") {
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
    ], "INVALID_IDENTITY_REGISTRATION_INPUT");
    requiredString(input.registrationRequestRef, REQUEST_REF, "INVALID_REGISTRATION_REQUEST_REF");
    if (typeof input.requestDigest !== "string" || !/^[a-f0-9]{64}$/.test(input.requestDigest) ||
        typeof input.digestKeyVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.digestKeyVersion) ||
        typeof input.profileSchemaVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.profileSchemaVersion) ||
        !input.profileAttributes || typeof input.profileAttributes !== "object" || Array.isArray(input.profileAttributes) ||
        !Array.isArray(input.identifierFingerprints)) {
      throw Object.assign(new Error("INVALID_IDENTITY_REGISTRATION_INPUT"), { code: "INVALID_IDENTITY_REGISTRATION_INPUT" });
    }
    return this.client.registerIdentity({
      tenantId: this.tenantId,
      clientId: this.clientId,
      registrationRequestRef: input.registrationRequestRef,
      requestDigest: input.requestDigest,
      digestKeyVersion: input.digestKeyVersion,
      profileSchemaVersion: input.profileSchemaVersion,
      profileAttributes: input.profileAttributes,
      identifierFingerprints: input.identifierFingerprints
    });
  }

  async getById(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.getIdentity({ tenantId: this.tenantId, clientId: this.clientId, identityId });
  }

  async getByIdentifier({ identifierType, keyVersion, fingerprint }) {
    if (!["email", "phone", "government_id", "provider_subject"].includes(identifierType) ||
        typeof keyVersion !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(keyVersion) ||
        typeof fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(fingerprint)) {
      throw Object.assign(new Error("INVALID_IDENTITY_IDENTIFIER"), { code: "INVALID_IDENTITY_IDENTIFIER" });
    }
    return this.client.getIdentityByIdentifier({
      tenantId: this.tenantId, clientId: this.clientId, identifierType, keyVersion, fingerprint
    });
  }

  async updateProfile(input) {
    exactKeys(input, [
      "identityId", "expectedVersion", "profileSchemaVersion",
      "profileAttributes", "identifierFingerprints", "correlationRef"
    ], "INVALID_IDENTITY_PROFILE_UPDATE");
    requiredString(input.identityId, UUID, "INVALID_IDENTITY_ID");
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
        typeof input.profileSchemaVersion !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(input.profileSchemaVersion) ||
        !input.profileAttributes || typeof input.profileAttributes !== "object" ||
        Array.isArray(input.profileAttributes) || !Array.isArray(input.identifierFingerprints) ||
        (input.correlationRef !== undefined && (typeof input.correlationRef !== "string" || !REQUEST_REF.test(input.correlationRef)))) {
      throw Object.assign(new Error("INVALID_IDENTITY_PROFILE_UPDATE"), { code: "INVALID_IDENTITY_PROFILE_UPDATE" });
    }
    return this.client.updateIdentityProfile({
      tenantId: this.tenantId, clientId: this.clientId, ...input
    });
  }

  async setStatus({ identityId, expectedVersion, lifecycleState, reasonCode }) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1 ||
        !["active", "suspended", "closed"].includes(lifecycleState) ||
        typeof reasonCode !== "string" || !/^[A-Z0-9_]{2,64}$/.test(reasonCode)) {
      throw Object.assign(new Error("INVALID_IDENTITY_STATUS_UPDATE"), { code: "INVALID_IDENTITY_STATUS_UPDATE" });
    }
    return this.client.setIdentityStatus({
      tenantId: this.tenantId, clientId: this.clientId,
      identityId, expectedVersion, lifecycleState, reasonCode
    });
  }

  async listOrganizationRelationships(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.listOrganizationRelationships({
      tenantId: this.tenantId, clientId: this.clientId, identityId
    });
  }

  async listProofingDecisions(identityId) {
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    return this.client.listProofingDecisions({
      tenantId: this.tenantId, clientId: this.clientId, identityId
    });
  }

  async createPrivacyRequest({ privacyRequestId, identityId, requestType }) {
    requiredString(privacyRequestId, UUID, "INVALID_PRIVACY_REQUEST_ID");
    requiredString(identityId, UUID, "INVALID_IDENTITY_ID");
    if (!["export", "deletion", "rectification"].includes(requestType)) {
      throw Object.assign(new Error("INVALID_PRIVACY_REQUEST_TYPE"), { code: "INVALID_PRIVACY_REQUEST_TYPE" });
    }
    return this.client.createPrivacyRequest({
      tenantId: this.tenantId, clientId: this.clientId,
      privacyRequestId, identityId, requestType
    });
  }

  async getPrivacyRequest(privacyRequestId) {
    requiredString(privacyRequestId, UUID, "INVALID_PRIVACY_REQUEST_ID");
    return this.client.getPrivacyRequest({
      tenantId: this.tenantId, clientId: this.clientId, privacyRequestId
    });
  }

  async readAuditHistory({ afterSequence, limit } = {}) {
    return this.client.readAuditHistory({
      tenantId: this.tenantId, clientId: this.clientId, afterSequence, limit
    });
  }
}
