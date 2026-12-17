import { createHash, createHmac } from "node:crypto";

const IMDS_ROOT = "http://169.254.169.254";
const DEFAULT_ROLE_NAME = "MetaduskDIIProductionRuntimeRole";
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_REQUEST_BYTES = 32 * 1024;

function fail(code) {
  return Object.assign(new Error(code), { code });
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function hmac(key, value, encoding) {
  return createHmac("sha256", key).update(value, "utf8").digest(encoding);
}

function validCredentials(value, now) {
  if (!value || typeof value.accessKeyId !== "string" ||
      !/^[A-Z0-9]{16,128}$/.test(value.accessKeyId) ||
      typeof value.secretAccessKey !== "string" || value.secretAccessKey.length < 32 ||
      typeof value.sessionToken !== "string" || value.sessionToken.length < 16 ||
      !Number.isFinite(value.expiration) || value.expiration <= now + 60_000) {
    throw fail("AWS_INSTANCE_PROFILE_CREDENTIALS_INVALID");
  }
  return Object.freeze({ ...value });
}

async function boundedText(response, limit = 8192) {
  const declared = response.headers?.get?.("content-length");
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > limit)) {
    await response.body?.cancel?.();
    throw fail("AWS_INSTANCE_METADATA_RESPONSE_TOO_LARGE");
  }
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > limit) throw fail("AWS_INSTANCE_METADATA_RESPONSE_TOO_LARGE");
    return text;
  }
  const chunks = [];
  let size = 0;
  let complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      size += value.byteLength;
      if (size > limit) {
        value.fill(0);
        throw fail("AWS_INSTANCE_METADATA_RESPONSE_TOO_LARGE");
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } finally {
      bytes.fill(0);
    }
  } finally {
    if (!complete) try { await reader.cancel(); } catch {}
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}

export function createEc2InstanceProfileCredentialsProvider({
  fetchImpl = globalThis.fetch,
  expectedRoleName = DEFAULT_ROLE_NAME,
  clock = () => Date.now(),
  refreshSkewMs = 5 * 60_000
} = {}) {
  if (typeof fetchImpl !== "function" || typeof clock !== "function" ||
      typeof expectedRoleName !== "string" || !/^[A-Za-z0-9+=,.@_-]{1,128}$/.test(expectedRoleName)) {
    throw new TypeError("Invalid EC2 instance-profile credential provider configuration.");
  }
  let cached = null;
  let inFlight = null;

  return async function getCredentials() {
    const now = clock();
    if (cached && cached.expiration > now + refreshSkewMs) return cached;
    if (inFlight) return inFlight;
    inFlight = (async () => {
      const tokenResponse = await fetchImpl(IMDS_ROOT + "/latest/api/token", {
        method: "PUT",
        headers: { "X-aws-ec2-metadata-token-ttl-seconds": "21600" },
        redirect: "error",
        signal: AbortSignal.timeout(1500)
      });
      if (!tokenResponse.ok) throw fail("AWS_IMDSV2_TOKEN_UNAVAILABLE");
      const token = (await boundedText(tokenResponse, 4096)).trim();
      if (token.length < 16 || token.length > 4096) throw fail("AWS_IMDSV2_TOKEN_INVALID");
      const metadataHeaders = { "X-aws-ec2-metadata-token": token };
      const roleResponse = await fetchImpl(IMDS_ROOT + "/latest/meta-data/iam/security-credentials/", {
        method: "GET", headers: metadataHeaders, redirect: "error", signal: AbortSignal.timeout(1500)
      });
      if (!roleResponse.ok) throw fail("AWS_INSTANCE_METADATA_UNAVAILABLE");
      const roleName = (await boundedText(roleResponse, 1024)).trim();
      if (roleName !== expectedRoleName) throw fail("AWS_INSTANCE_PROFILE_ROLE_MISMATCH");
      const credentialsResponse = await fetchImpl(
        IMDS_ROOT + "/latest/meta-data/iam/security-credentials/" + encodeURIComponent(roleName),
        { method: "GET", headers: metadataHeaders, redirect: "error", signal: AbortSignal.timeout(1500) }
      );
      if (!credentialsResponse.ok) throw fail("AWS_INSTANCE_PROFILE_CREDENTIALS_UNAVAILABLE");
      let document;
      try { document = JSON.parse(await boundedText(credentialsResponse, 8192)); }
      catch { throw fail("AWS_INSTANCE_PROFILE_CREDENTIALS_INVALID"); }
      if (document.Code !== "Success") throw fail("AWS_INSTANCE_PROFILE_CREDENTIALS_UNAVAILABLE");
      const next = validCredentials({
        accessKeyId: document.AccessKeyId,
        secretAccessKey: document.SecretAccessKey,
        sessionToken: document.Token,
        expiration: Date.parse(document.Expiration)
      }, clock());
      cached = next;
      return next;
    })();
    try {
      return await inFlight;
    } finally {
      inFlight = null;
    }
  };
}

function isApprovedPrivateEndpoint(url) {
  return url instanceof URL &&
    url.protocol === "https:" &&
    !url.port &&
    /^vpce-[a-z0-9-]+\.execute-api\.eu-north-1\.vpce\.amazonaws\.com$/.test(url.hostname) &&
    url.pathname === "/prod/v1/identity-state" &&
    !url.search && !url.hash && !url.username && !url.password;
}

function canonicalUri(pathname) {
  if (typeof pathname !== "string" || !pathname.startsWith("/") ||
      /[\r\n?#]/.test(pathname) || /%(?![0-9A-Fa-f]{2})/.test(pathname)) {
    throw fail("IDENTITY_STATE_URL_INVALID");
  }
  return pathname;
}

function amzTimestamp(date) {
  return date.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

function signingKey(secret, date, region, service) {
  const kDate = hmac("AWS4" + secret, date);
  const kRegion = createHmac("sha256", kDate).update(region, "utf8").digest();
  const kService = createHmac("sha256", kRegion).update(service, "utf8").digest();
  return createHmac("sha256", kService).update("aws4_request", "utf8").digest();
}

export function signExecuteApiRequest({ url, apiId, region, body, credentials, date }) {
  if (!isApprovedPrivateEndpoint(url) || !/^[a-z0-9]{10}$/.test(apiId) ||
      region !== "eu-north-1" || typeof body !== "string" || !(date instanceof Date) ||
      !Number.isFinite(date.getTime())) {
    throw fail("IDENTITY_STATE_SIGNING_INPUT_INVALID");
  }
  credentials = validCredentials(credentials, date.getTime());
  const timestamp = amzTimestamp(date);
  const shortDate = timestamp.slice(0, 8);
  const payloadHash = sha256(body);
  const scope = shortDate + "/" + region + "/execute-api/aws4_request";
  const headerValues = {
    "content-type": "application/json",
    "host": url.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": timestamp,
    "x-apigw-api-id": apiId
  };
  if (credentials.sessionToken) headerValues["x-amz-security-token"] = credentials.sessionToken;
  const names = Object.keys(headerValues).sort();
  const canonicalHeaders = names.map(name =>
    name + ":" + String(headerValues[name]).trim().replace(/\s+/g, " ")
  ).join("\n") + "\n";
  const signedHeaders = names.join(";");
  const canonicalRequest = [
    "POST",
    canonicalUri(url.pathname),
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    timestamp,
    scope,
    sha256(canonicalRequest)
  ].join("\n");
  const signature = createHmac("sha256", signingKey(
    credentials.secretAccessKey, shortDate, region, "execute-api"
  )).update(stringToSign, "utf8").digest("hex");
  const authorization = "AWS4-HMAC-SHA256 Credential=" + credentials.accessKeyId + "/" + scope +
    ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
  return Object.freeze({ ...headerValues, authorization });
}

async function readJsonResponse(response) {
  const declared = response.headers?.get?.("content-length");
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > MAX_RESPONSE_BYTES)) {
    await response.body?.cancel?.();
    throw fail("IDENTITY_STATE_RESPONSE_TOO_LARGE");
  }
  const text = await boundedText(response, MAX_RESPONSE_BYTES);
  try { return JSON.parse(text); }
  catch { throw fail("IDENTITY_STATE_RESPONSE_INVALID"); }
}

export class DiiIdentityStateAuthorityError extends Error {
  constructor(statusCode, code) {
    super(code);
    this.name = "DiiIdentityStateAuthorityError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function createDiiIdentityStateAuthorityClient({
  url,
  apiId,
  region = "eu-north-1",
  fetchImpl = globalThis.fetch,
  credentialsProvider = createEc2InstanceProfileCredentialsProvider(),
  clock = () => new Date()
} = {}) {
  let endpoint;
  try { endpoint = new URL(url); } catch { throw new TypeError("IDENTITY_STATE_AUTHORITY_URL is required."); }
  if (!isApprovedPrivateEndpoint(endpoint) || typeof apiId !== "string" ||
      !/^[a-z0-9]{10}$/.test(apiId) || region !== "eu-north-1" ||
      typeof fetchImpl !== "function" || typeof credentialsProvider !== "function" ||
      typeof clock !== "function") {
    throw new TypeError("Invalid DII identity-state authority client configuration.");
  }

  async function request(payload) {
    const body = JSON.stringify(payload);
    if (Buffer.byteLength(body, "utf8") > MAX_REQUEST_BYTES) throw fail("IDENTITY_STATE_REQUEST_TOO_LARGE");
    const credentials = await credentialsProvider();
    const headers = signExecuteApiRequest({
      url: endpoint, apiId, region, body, credentials, date: clock()
    });
    const { host: _signedHost, ...wireHeaders } = headers;
    const response = await fetchImpl(endpoint, {
      method: "POST",
      headers: wireHeaders,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(8000)
    });
    const envelope = await readJsonResponse(response);
    if (!response.ok || envelope?.ok !== true) {
      const code = typeof envelope?.error?.code === "string" &&
        /^[A-Z0-9_]{2,64}$/.test(envelope.error.code)
        ? envelope.error.code : "IDENTITY_STATE_REQUEST_FAILED";
      throw new DiiIdentityStateAuthorityError(response.status, code);
    }
    return envelope.result;
  }

  return Object.freeze({
    contractVersion: "1.2.0",
    healthCheck: () => request({ operation: "healthCheck" }),
    registerIdentity: input => request({ ...input, operation: "registerIdentity" }),
    getIdentity: input => request({ ...input, operation: "getIdentity" }),
    getIdentityByIdentifier: input => request({ ...input, operation: "getIdentityByIdentifier" }),
    updateIdentityProfile: input => request({ ...input, operation: "updateIdentityProfile" }),
    setIdentityStatus: input => request({ ...input, operation: "setIdentityStatus" }),
    createOrganizationRelationship: input => request({ ...input, operation: "createOrganizationRelationship" }),
    listOrganizationRelationships: input => request({ ...input, operation: "listOrganizationRelationships" }),
    setOrganizationRelationshipState: input => request({ ...input, operation: "setOrganizationRelationshipState" }),
    recordProofingDecision: input => request({ ...input, operation: "recordProofingDecision" }),
    listProofingDecisions: input => request({ ...input, operation: "listProofingDecisions" }),
    createPrivacyRequest: input => request({ ...input, operation: "createPrivacyRequest" }),
    getPrivacyRequest: input => request({ ...input, operation: "getPrivacyRequest" }),
    setPrivacyRequestState: input => request({ ...input, operation: "setPrivacyRequestState" }),
    readAuditHistory: input => request({ ...input, operation: "readAuditHistory" })
  });
}
