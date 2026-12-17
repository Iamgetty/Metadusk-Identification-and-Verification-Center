import { IdentityStateAuthorityService } from "./identity-state-authority-service.mjs";

function unauthorized() {
  return Object.assign(new Error("MAS_REQUEST_UNAUTHORIZED"), { code: "MAS_REQUEST_UNAUTHORIZED", statusCode: 401 });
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

    const service = new IdentityStateAuthorityService({
      client: stateAuthorityClient,
      tenantId: verified.tenantId,
      clientId: verified.clientId
    });
    return service.register(verified.body);
  };
}
