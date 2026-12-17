import { IdentityStateAuthorityService } from "./identity-state-authority-service.mjs";

function unauthorized() {
  return Object.assign(new Error("MAS_REQUEST_UNAUTHORIZED"), { code: "MAS_REQUEST_UNAUTHORIZED", statusCode: 401 });
}

function invalidContract() {
  return Object.assign(new Error("MAS_REGISTRATION_CONTRACT_INVALID"), { code: "MAS_REGISTRATION_CONTRACT_INVALID", statusCode: 400 });
}

function exactKeys(value, allowed) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).every(key => allowed.includes(key));
}

export function createMasIdentityRegistrationHandler({ verifyRequest, stateAuthorityClient }) {
  if (typeof verifyRequest !== "function" || !stateAuthorityClient ||
      typeof stateAuthorityClient.registerIdentity !== "function") {
    throw new TypeError("Verified MAS request processing and DII state authority client are required.");
  }

  return async function handleMasIdentityRegistration(request) {
    const verified = await verifyRequest(request);
    if (!verified || verified.authenticated !== true ||
        typeof verified.tenantId !== "string" || typeof verified.clientId !== "string" ||
        !verified.body || typeof verified.body !== "object" || Array.isArray(verified.body)) {
      throw unauthorized();
    }

    const body = verified.body;
    if (!exactKeys(body, ["contractVersion", "tenantId", "clientId", "principalType", "registrationRequestRef", "identity"]) ||
        body.contractVersion !== "0.1" || body.tenantId !== verified.tenantId ||
        body.clientId !== verified.clientId || body.principalType !== "person" ||
        typeof body.registrationRequestRef !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(body.registrationRequestRef) ||
        !exactKeys(body.identity, ["email", "displayName"]) ||
        typeof body.identity.email !== "string" || typeof body.identity.displayName !== "string") {
      throw invalidContract();
    }

    const service = new IdentityStateAuthorityService({
      client: stateAuthorityClient,
      tenantId: verified.tenantId,
      clientId: verified.clientId
    });
    const result = await service.register({
      registrationRequestRef: body.registrationRequestRef,
      profileSchemaVersion: "profile-v1",
      profileAttributes: body.identity
    });

    if (!result || !["created", "already_processed"].includes(result.outcome) ||
        typeof result.identityId !== "string" || typeof result.subjectRef !== "string") {
      throw Object.assign(new Error("DII_REGISTRATION_RESULT_INVALID"), {
        code: "DII_REGISTRATION_RESULT_INVALID",
        statusCode: 502
      });
    }
    return Object.freeze({
      contractVersion: "0.1",
      tenantId: verified.tenantId,
      clientId: verified.clientId,
      registrationRequestRef: body.registrationRequestRef,
      status: result.outcome,
      principalRef: result.identityId,
      subjectRef: result.subjectRef
    });
  };
}
