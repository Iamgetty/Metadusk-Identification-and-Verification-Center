import { randomUUID } from "node:crypto";
import { KMSClient } from "@aws-sdk/client-kms";
import { createKmsMacProvider, parseKmsMacKeyring } from "./kms-mac.mjs";
import { deriveRegistrationAuthorityValues, deriveRegistrationRequestMacV02, deriveEmailFingerprintsV02, normalizeProfileForAuthorityV02 } from "./registration-authority-v02.mjs";
import {
  RDSDataClient,
  BeginTransactionCommand,
  ExecuteStatementCommand,
  CommitTransactionCommand,
  RollbackTransactionCommand
} from "@aws-sdk/client-rds-data";

const REGION = process.env.AWS_REGION ?? "eu-north-1";
const client = new RDSDataClient({ region: REGION });
const RESOURCE_ARN = process.env.DII_STATE_CLUSTER_ARN;
const SECRET_ARN = process.env.DII_STATE_RUNTIME_SECRET_ARN;
const DATABASE = process.env.DII_STATE_DATABASE ?? "dii_identity_state";
const KMS_KEYRING_JSON = process.env.DII_KMS_MAC_KEYRING_JSON;
let kmsMacProvider;
function getKmsMacProvider() {
  if (kmsMacProvider) return kmsMacProvider;
  if (typeof KMS_KEYRING_JSON !== "string" || KMS_KEYRING_JSON.length < 2) throw httpError(503, "IDENTITY_CRYPTO_UNAVAILABLE");
  try {
    kmsMacProvider = createKmsMacProvider({ client: new KMSClient({ region: REGION }), keyring: parseKmsMacKeyring(KMS_KEYRING_JSON) });
    return kmsMacProvider;
  } catch { throw httpError(503, "IDENTITY_CRYPTO_UNAVAILABLE"); }
}
const MAX_BODY_BYTES = 32 * 1024;
const TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REQUEST_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;
const HEX_256 = /^[a-f0-9]{64}$/;
const KEY_VERSION = /^[A-Za-z0-9._:-]{1,64}$/;
const IDENTIFIER_TYPES = new Set(["email", "phone", "government_id", "provider_subject"]);
const IDENTITY_STATES = new Set(["active", "suspended", "closed"]);
const OPERATION_SETS = {
  "dii-state-v1": new Set(["registerIdentity", "getIdentity", "setIdentityStatus", "readAuditHistory"]),
  "dii-state-readonly-v1": new Set(["getIdentity", "readAuditHistory"]),
  "dii-state-v1.2": new Set(["registerIdentity", "getIdentity", "getIdentityByIdentifier", "updateIdentityProfile", "setIdentityStatus", "createOrganizationRelationship", "listOrganizationRelationships", "setOrganizationRelationshipState", "recordProofingDecision", "listProofingDecisions", "createPrivacyRequest", "getPrivacyRequest", "setPrivacyRequestState", "readAuditHistory"]),
  "dii-state-readonly-v1.2": new Set(["getIdentity", "getIdentityByIdentifier", "listOrganizationRelationships", "listProofingDecisions", "getPrivacyRequest", "readAuditHistory"])
};

export function operationAllowed(operationSetVersion, operation) {
  return OPERATION_SETS[operationSetVersion]?.has(operation) === true;
}

function assertRuntimeConfiguration() {
  if (!RESOURCE_ARN || !/^arn:aws:rds:[a-z0-9-]+:\d{12}:cluster:[a-z0-9-]+$/.test(RESOURCE_ARN)) {
    throw new Error("STATE_AUTHORITY_CONFIGURATION_INVALID");
  }
  if (!SECRET_ARN || !SECRET_ARN.startsWith("arn:aws:secretsmanager:")) {
    throw new Error("STATE_AUTHORITY_CONFIGURATION_INVALID");
  }
}

function parameter(name, value) {
  if (typeof value === "string") return { name, value: { stringValue: value } };
  if (typeof value === "number" && Number.isSafeInteger(value)) return { name, value: { longValue: value } };
  if (typeof value === "boolean") return { name, value: { booleanValue: value } };
  if (Array.isArray(value) && value.every(item => typeof item === "string")) {
    return { name, value: { arrayValue: { stringValues: value } } };
  }
  if (value === null) return { name, value: { isNull: true } };
  throw new TypeError("UNSUPPORTED_SQL_PARAMETER");
}

function fieldValue(field) {
  if (!field || field.isNull) return null;
  if (Object.hasOwn(field, "stringValue")) return field.stringValue;
  if (Object.hasOwn(field, "longValue")) return field.longValue;
  if (Object.hasOwn(field, "doubleValue")) return field.doubleValue;
  if (Object.hasOwn(field, "booleanValue")) return field.booleanValue;
  if (Object.hasOwn(field, "blobValue")) return field.blobValue;
  if (Object.hasOwn(field, "arrayValue")) return field.arrayValue?.stringValues ?? [];
  return null;
}

function rowsOf(response) {
  return (response.records ?? []).map(record => record.map(fieldValue));
}

async function execute(sql, values = [], transactionId) {
  const response = await client.send(new ExecuteStatementCommand({
    resourceArn: RESOURCE_ARN,
    secretArn: SECRET_ARN,
    database: DATABASE,
    sql,
    parameters: values.map(([name, value]) => parameter(name, value)),
    transactionId,
    includeResultMetadata: true
  }));
  return rowsOf(response);
}

async function begin() {
  const response = await client.send(new BeginTransactionCommand({
    resourceArn: RESOURCE_ARN,
    secretArn: SECRET_ARN,
    database: DATABASE
  }));
  if (!response.transactionId) throw new Error("STATE_TRANSACTION_UNAVAILABLE");
  return response.transactionId;
}

async function commit(transactionId) {
  await client.send(new CommitTransactionCommand({
    resourceArn: RESOURCE_ARN,
    secretArn: SECRET_ARN,
    transactionId
  }));
}

async function rollback(transactionId) {
  try {
    await client.send(new RollbackTransactionCommand({
      resourceArn: RESOURCE_ARN,
      secretArn: SECRET_ARN,
      transactionId
    }));
  } catch {
    // Preserve the original failure. Data API expires abandoned transactions.
  }
}

async function inTransaction(operation) {
  const transactionId = await begin();
  try {
    const result = await operation(transactionId);
    await commit(transactionId);
    return result;
  } catch (error) {
    await rollback(transactionId);
    throw error;
  }
}

function validateIdentityAttributes(value) {
  try { return normalizeProfileForAuthorityV02(value); }
  catch (error) {
    if (error?.code === "DII_REGISTRATION_V02_INVALID_EMAIL") throw httpError(400, "INVALID_EMAIL");
    if (error?.code === "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME") throw httpError(400, "INVALID_DISPLAY_NAME");
    if (error?.field === "profile") throw httpError(400, "PROFILE_FIELD_NOT_ALLOWED");
    throw httpError(400, "INVALID_PROFILE");
  }
}

function validateIdentifierFingerprints(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) {
    throw httpError(400, "INVALID_IDENTIFIER_FINGERPRINTS");
  }
  const seen = new Set();
  const fingerprints = value.map(item => {
    if (!item || typeof item !== "object" || !IDENTIFIER_TYPES.has(item.type) ||
        typeof item.keyVersion !== "string" || !KEY_VERSION.test(item.keyVersion) ||
        typeof item.fingerprint !== "string" || !HEX_256.test(item.fingerprint)) {
      throw httpError(400, "INVALID_IDENTIFIER_FINGERPRINT");
    }
    const key = item.type + ":" + item.keyVersion;
    if (seen.has(key)) throw httpError(400, "DUPLICATE_IDENTIFIER_FINGERPRINT");
    seen.add(key);
    return { type: item.type, keyVersion: item.keyVersion, fingerprint: item.fingerprint };
  });
  if (!fingerprints.some(item => item.type === "email")) {
    throw httpError(400, "EMAIL_FINGERPRINT_REQUIRED");
  }
  return fingerprints;
}

export function validateRegistration(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw httpError(400, "INVALID_REQUEST");
  const allowed = new Set(["operation", "tenantId", "clientId", "registrationRequestRef", "profileSchemaVersion", "profileAttributes"]);
  if (Object.keys(input).some(key => !allowed.has(key))) throw httpError(400, "REQUEST_FIELD_NOT_ALLOWED");
  if (typeof input.tenantId !== "string" || !TENANT_ID.test(input.tenantId) ||
      typeof input.clientId !== "string" || !CLIENT_ID.test(input.clientId) ||
      typeof input.registrationRequestRef !== "string" || !REQUEST_REF.test(input.registrationRequestRef)) throw httpError(400, "INVALID_REGISTRATION_SCOPE");
  if (typeof input.profileSchemaVersion !== "string" || !KEY_VERSION.test(input.profileSchemaVersion)) throw httpError(400, "INVALID_PROFILE_SCHEMA_VERSION");
  return {
    tenantId: input.tenantId, clientId: input.clientId,
    registrationRequestRef: input.registrationRequestRef,
    profileSchemaVersion: input.profileSchemaVersion,
    profileAttributes: validateIdentityAttributes(input.profileAttributes)
  };
}

function httpError(statusCode, code) {
  return Object.assign(new Error(code), { statusCode, code });
}

function response(statusCode, body) {
  return {
    statusCode,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "pragma": "no-cache",
      "x-content-type-options": "nosniff"
    },
    body: JSON.stringify(body)
  };
}

function parseBody(event) {
  if (typeof event.body !== "string") throw httpError(400, "REQUEST_BODY_REQUIRED");
  const raw = event.isBase64Encoded
    ? Buffer.from(event.body, "base64")
    : Buffer.from(event.body, "utf8");
  if (raw.byteLength > MAX_BODY_BYTES) throw httpError(413, "REQUEST_BODY_TOO_LARGE");
  let value;
  try { value = JSON.parse(raw.toString("utf8")); }
  catch { throw httpError(400, "INVALID_JSON"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw httpError(400, "INVALID_REQUEST");
  return value;
}

export function stableRolePrincipalArn(userArn) {
  if (typeof userArn !== "string") throw httpError(401, "AWS_IAM_IDENTITY_REQUIRED");
  const assumed = /^arn:aws:sts::(\d{12}):assumed-role\/([^/]+)\/[^/]+$/.exec(userArn);
  if (assumed) return "arn:aws:iam::" + assumed[1] + ":role/" + assumed[2];
  if (/^arn:aws:iam::\d{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(userArn)) return userArn;
  throw httpError(401, "AWS_IAM_ROLE_REQUIRED");
}

async function bindCaller(transactionId, principalArn, tenantId, clientId, operation) {
  await execute(
    "SELECT set_config('app.principal_arn', :principal_arn, true)",
    [["principal_arn", principalArn]],
    transactionId
  );
  const binding = await execute(
    "SELECT binding_state, operation_set_version, valid_from, valid_until " +
    "FROM identity_state.tenant_client_binding " +
    "WHERE principal_arn = :principal_arn AND tenant_id = :tenant_id AND client_id = :client_id",
    [["principal_arn", principalArn], ["tenant_id", tenantId], ["client_id", clientId]],
    transactionId
  );
  const operationSet = binding.length ? OPERATION_SETS[binding[0][1]] : null;
  if (!binding.length || binding[0][0] !== "active" || !operationSet || !operationSet.has(operation) ||
      new Date(binding[0][2]).getTime() > Date.now() ||
      (binding[0][3] && new Date(binding[0][3]).getTime() <= Date.now())) {
    throw httpError(403, "CALLER_NOT_BOUND_TO_TENANT");
  }
  await execute(
    "SELECT set_config('app.tenant_id', :tenant_id, true)",
    [["tenant_id", tenantId]],
    transactionId
  );
  const tenant = await execute(
    "SELECT lifecycle_state FROM identity_state.tenant_registry WHERE tenant_id = :tenant_id",
    [["tenant_id", tenantId]],
    transactionId
  );
  if (!tenant.length || tenant[0][0] !== "active") throw httpError(403, "TENANT_NOT_ACTIVE");
  return { operationSetVersion: binding[0][1] };
}

async function appendAudit(transactionId, {
  tenantId, identityId, subjectRef, clientId, correlationRef, eventType, attributes
}) {
  await execute(
    "INSERT INTO identity_state.identity_audit_event " +
    "(tenant_id,event_id,identity_id,subject_ref,actor_client_id,correlation_ref,event_type,event_attributes) " +
    "VALUES (:tenant_id,CAST(:event_id AS uuid),CAST(:identity_id AS uuid),:subject_ref,:client_id,:correlation_ref,:event_type,CAST(:attributes AS jsonb))",
    [
      ["tenant_id", tenantId], ["event_id", randomUUID()],
      ["identity_id", identityId], ["subject_ref", subjectRef],
      ["client_id", clientId], ["correlation_ref", correlationRef ?? null],
      ["event_type", eventType], ["attributes", JSON.stringify(attributes ?? {})]
    ],
    transactionId
  );
}

async function registerIdentity(input, principalArn) {
  const validated = validateRegistration(input);
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, validated.tenantId, validated.clientId, "registerIdentity");
    let authorityValues;
    try {
      authorityValues = await deriveRegistrationAuthorityValues({
        input: { tenantId: validated.tenantId, clientId: validated.clientId,
          registrationRequestRef: validated.registrationRequestRef,
          email: validated.profileAttributes.email, displayName: validated.profileAttributes.displayName },
        provider: getKmsMacProvider()
      });
    } catch (error) {
      if (error?.statusCode) throw error;
      if (typeof error?.code === "string" && error.code.startsWith("DII_REGISTRATION_V02_INVALID")) throw httpError(400, "INVALID_REGISTRATION_PROFILE");
      throw httpError(503, "IDENTITY_CRYPTO_UNAVAILABLE");
    }
    const request = {
      ...validated,
      profileAttributes: { email: authorityValues.normalized.email, displayName: authorityValues.normalized.displayName },
      requestDigest: authorityValues.requestDigest,
      digestKeyVersion: authorityValues.digestKeyVersion,
      identifierFingerprints: authorityValues.identifierFingerprints
    };
    const reservation = await execute(
      "INSERT INTO identity_state.registration_request " +
      "(tenant_id,client_id,registration_request_ref,request_digest,digest_key_version,outcome) " +
      "VALUES (:tenant_id,:client_id,:request_ref,:request_digest,:digest_key_version,'reserved') " +
      "ON CONFLICT (tenant_id,client_id,registration_request_ref) DO NOTHING RETURNING registration_request_ref",
      [
        ["tenant_id", request.tenantId], ["client_id", request.clientId],
        ["request_ref", request.registrationRequestRef], ["request_digest", request.requestDigest],
        ["digest_key_version", request.digestKeyVersion]
      ],
      transactionId
    );
    if (!reservation.length) {
      const existing = await execute(
        "SELECT request_digest,digest_key_version,outcome,identity_id::text,subject_ref " +
        "FROM identity_state.registration_request " +
        "WHERE tenant_id=:tenant_id AND client_id=:client_id AND registration_request_ref=:request_ref FOR UPDATE",
        [
          ["tenant_id", request.tenantId], ["client_id", request.clientId],
          ["request_ref", request.registrationRequestRef]
        ],
        transactionId
      );
      const row = existing[0];
      if (!row) throw httpError(409, "REGISTRATION_REFERENCE_CONFLICT");
      let expectedDigest = request.requestDigest;
      if (row[1] !== request.digestKeyVersion) {
        try {
          const historical = await deriveRegistrationRequestMacV02({
            input: {
              tenantId: request.tenantId,
              clientId: request.clientId,
              registrationRequestRef: request.registrationRequestRef,
              email: request.profileAttributes.email,
              displayName: request.profileAttributes.displayName
            },
            provider: getKmsMacProvider(),
            version: row[1]
          });
          expectedDigest = historical.mac;
        } catch {
          throw httpError(503, "REGISTRATION_KEY_VERSION_UNAVAILABLE");
        }
      }
      if (row[0] !== expectedDigest) throw httpError(409, "REGISTRATION_REFERENCE_CONFLICT");
      if (row[2] !== "created" || !row[3] || !row[4]) throw httpError(503, "REGISTRATION_RECOVERY_REQUIRED");
      return { outcome: "already_processed", identityId: row[3], subjectRef: row[4] };
    }

    const identityId = randomUUID();
    const subjectRef = "mdi_sub_" + randomUUID().replaceAll("-", "");
    await execute(
      "INSERT INTO identity_state.identity " +
      "(tenant_id,identity_id,subject_ref,lifecycle_state,identity_version,profile_schema_version,profile_attributes) " +
      "VALUES (:tenant_id,CAST(:identity_id AS uuid),:subject_ref,'active',1,:profile_schema_version,CAST(:profile_attributes AS jsonb))",
      [
        ["tenant_id", request.tenantId], ["identity_id", identityId], ["subject_ref", subjectRef],
        ["profile_schema_version", request.profileSchemaVersion],
        ["profile_attributes", JSON.stringify(request.profileAttributes)]
      ],
      transactionId
    );

    for (const fingerprint of request.identifierFingerprints) {
      const indexed = await execute(
        "INSERT INTO identity_state.identity_identifier_index " +
        "(tenant_id,identity_id,identifier_type,fingerprint_key_version,identifier_fingerprint) " +
        "VALUES (:tenant_id,CAST(:identity_id AS uuid),:identifier_type,:key_version,:fingerprint) " +
        "ON CONFLICT (tenant_id,identifier_type,fingerprint_key_version,identifier_fingerprint) DO NOTHING " +
        "RETURNING identity_id::text",
        [
          ["tenant_id", request.tenantId], ["identity_id", identityId],
          ["identifier_type", fingerprint.type], ["key_version", fingerprint.keyVersion],
          ["fingerprint", fingerprint.fingerprint]
        ],
        transactionId
      );
      if (!indexed.length) throw httpError(409, "IDENTITY_ALREADY_EXISTS");
    }

    await appendAudit(transactionId, {
      tenantId: request.tenantId, identityId, subjectRef, clientId: request.clientId,
      correlationRef: request.registrationRequestRef, eventType: "identity.registered",
      attributes: { profileSchemaVersion: request.profileSchemaVersion }
    });
    await execute(
      "UPDATE identity_state.registration_request SET outcome='created',identity_id=CAST(:identity_id AS uuid)," +
      "subject_ref=:subject_ref,completed_at=now() WHERE tenant_id=:tenant_id AND client_id=:client_id " +
      "AND registration_request_ref=:request_ref AND outcome='reserved'",
      [
        ["identity_id", identityId], ["subject_ref", subjectRef], ["tenant_id", request.tenantId],
        ["client_id", request.clientId], ["request_ref", request.registrationRequestRef]
      ],
      transactionId
    );
    return { outcome: "created", identityId, subjectRef, lifecycleState: "active", identityVersion: 1 };
  });
}

async function getIdentity(input, principalArn) {
  const { tenantId, clientId, identityId } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      typeof identityId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(identityId)) {
    throw httpError(400, "INVALID_IDENTITY_LOOKUP");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "getIdentity");
    const rows = await execute(
      "SELECT identity_id::text,subject_ref,lifecycle_state,identity_version,profile_schema_version," +
      "profile_attributes::text,created_at::text,updated_at::text FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid)",
      [["tenant_id", tenantId], ["identity_id", identityId]],
      transactionId
    );
    if (!rows.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    const row = rows[0];
    return {
      identityId: row[0], subjectRef: row[1], lifecycleState: row[2],
      identityVersion: Number(row[3]), profileSchemaVersion: row[4],
      profileAttributes: JSON.parse(row[5]), createdAt: row[6], updatedAt: row[7]
    };
  });
}

async function getIdentityByIdentifier(input, principalArn) {
  const { tenantId, clientId, identifierType, identifierValue } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      identifierType !== "email" || typeof identifierValue !== "string") {
    throw httpError(400, "INVALID_IDENTIFIER_LOOKUP");
  }
  const normalized = validateIdentityAttributes({ email: identifierValue, displayName: "lookup" });
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "getIdentityByIdentifier");
    let fingerprints;
    try {
      fingerprints = await deriveEmailFingerprintsV02({
        tenantId, email: normalized.email, provider: getKmsMacProvider()
      });
    } catch {
      throw httpError(503, "IDENTITY_CRYPTO_UNAVAILABLE");
    }
    for (const fingerprint of fingerprints) {
      const rows = await execute(
        "SELECT i.identity_id::text,i.subject_ref,i.lifecycle_state,i.identity_version," +
        "i.profile_schema_version,i.profile_attributes::text,i.created_at::text,i.updated_at::text " +
        "FROM identity_state.identity_identifier_index x " +
        "JOIN identity_state.identity i ON i.tenant_id=x.tenant_id AND i.identity_id=x.identity_id " +
        "WHERE x.tenant_id=:tenant_id AND x.identifier_type='email' " +
        "AND x.fingerprint_key_version=:key_version AND x.identifier_fingerprint=:fingerprint",
        [["tenant_id", tenantId], ["key_version", fingerprint.keyVersion], ["fingerprint", fingerprint.fingerprint]],
        transactionId
      );
      if (rows.length) {
        const row = rows[0];
        return {
          identityId: row[0], subjectRef: row[1], lifecycleState: row[2],
          identityVersion: Number(row[3]), profileSchemaVersion: row[4],
          profileAttributes: JSON.parse(row[5]), createdAt: row[6], updatedAt: row[7]
        };
      }
    }
    throw httpError(404, "IDENTITY_NOT_FOUND");
  });
}

async function updateIdentityProfile(input, principalArn) {
  const { tenantId, clientId, identityId, expectedVersion, profileSchemaVersion, correlationRef } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      typeof identityId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(identityId) ||
      !Number.isSafeInteger(expectedVersion) || expectedVersion < 1 ||
      typeof profileSchemaVersion !== "string" || !KEY_VERSION.test(profileSchemaVersion) ||
      (correlationRef !== undefined && (typeof correlationRef !== "string" || !REQUEST_REF.test(correlationRef)))) {
    throw httpError(400, "INVALID_PROFILE_UPDATE");
  }
  const profileAttributes = validateIdentityAttributes(input.profileAttributes);
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "updateIdentityProfile");
    let identifierFingerprints;
    try {
      identifierFingerprints = await deriveEmailFingerprintsV02({
        tenantId, email: profileAttributes.email, provider: getKmsMacProvider()
      });
    } catch {
      throw httpError(503, "IDENTITY_CRYPTO_UNAVAILABLE");
    }
    const current = await execute(
      "SELECT lifecycle_state,identity_version,subject_ref FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["identity_id", identityId]],
      transactionId
    );
    if (!current.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    if (current[0][0] === "closed") throw httpError(409, "IDENTITY_CLOSED");
    if (Number(current[0][1]) !== expectedVersion) throw httpError(409, "IDENTITY_VERSION_CONFLICT");
    await execute(
      "DELETE FROM identity_state.identity_identifier_index WHERE tenant_id=:tenant_id " +
      "AND identity_id=CAST(:identity_id AS uuid)",
      [["tenant_id", tenantId], ["identity_id", identityId]],
      transactionId
    );
    for (const fingerprint of identifierFingerprints) {
      const indexed = await execute(
        "INSERT INTO identity_state.identity_identifier_index " +
        "(tenant_id,identity_id,identifier_type,fingerprint_key_version,identifier_fingerprint) " +
        "VALUES (:tenant_id,CAST(:identity_id AS uuid),:identifier_type,:key_version,:fingerprint) " +
        "ON CONFLICT (tenant_id,identifier_type,fingerprint_key_version,identifier_fingerprint) DO NOTHING " +
        "RETURNING identity_id::text",
        [
          ["tenant_id", tenantId], ["identity_id", identityId],
          ["identifier_type", fingerprint.type], ["key_version", fingerprint.keyVersion],
          ["fingerprint", fingerprint.fingerprint]
        ],
        transactionId
      );
      if (!indexed.length) throw httpError(409, "IDENTITY_ALREADY_EXISTS");
    }
    const updated = await execute(
      "UPDATE identity_state.identity SET profile_schema_version=:schema_version," +
      "profile_attributes=CAST(:profile_attributes AS jsonb),identity_version=identity_version+1," +
      "updated_at=now() WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) " +
      "AND identity_version=:expected_version RETURNING identity_version,updated_at::text",
      [
        ["schema_version", profileSchemaVersion],
        ["profile_attributes", JSON.stringify(profileAttributes)],
        ["tenant_id", tenantId], ["identity_id", identityId], ["expected_version", expectedVersion]
      ],
      transactionId
    );
    if (!updated.length) throw httpError(409, "IDENTITY_VERSION_CONFLICT");
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: current[0][2], clientId, correlationRef,
      eventType: "identity.profile_updated",
      attributes: { profileSchemaVersion, identifierFingerprintCount: identifierFingerprints.length, identityVersion: Number(updated[0][0]) }
    });
    return {
      identityId, identityVersion: Number(updated[0][0]),
      profileSchemaVersion, profileAttributes, updatedAt: updated[0][1]
    };
  });
}

async function setIdentityStatus(input, principalArn) {
  const { tenantId, clientId, identityId, expectedVersion, lifecycleState, reasonCode } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      typeof identityId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(identityId) ||
      !Number.isSafeInteger(expectedVersion) || expectedVersion < 1 ||
      !IDENTITY_STATES.has(lifecycleState) ||
      typeof reasonCode !== "string" || !/^[A-Z0-9_]{2,64}$/.test(reasonCode)) {
    throw httpError(400, "INVALID_LIFECYCLE_UPDATE");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "setIdentityStatus");
    const current = await execute(
      "SELECT lifecycle_state,identity_version,subject_ref FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["identity_id", identityId]],
      transactionId
    );
    if (!current.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    if (Number(current[0][1]) !== expectedVersion) throw httpError(409, "IDENTITY_VERSION_CONFLICT");
    const lifecycleTransitions = {
      active: ["suspended", "closed"],
      suspended: ["active", "closed"],
      closed: []
    };
    if (!lifecycleTransitions[current[0][0]]?.includes(lifecycleState)) {
      throw httpError(409, "IDENTITY_LIFECYCLE_TRANSITION_INVALID");
    }
    const updated = await execute(
      "UPDATE identity_state.identity SET lifecycle_state=:lifecycle_state,identity_version=identity_version+1," +
      "updated_at=now() WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) " +
      "AND identity_version=:expected_version RETURNING identity_version,updated_at::text",
      [
        ["lifecycle_state", lifecycleState], ["tenant_id", tenantId],
        ["identity_id", identityId], ["expected_version", expectedVersion]
      ],
      transactionId
    );
    if (!updated.length) throw httpError(409, "IDENTITY_VERSION_CONFLICT");
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: current[0][2], clientId,
      eventType: "identity.lifecycle_changed",
      attributes: { from: current[0][0], to: lifecycleState, reasonCode, identityVersion: Number(updated[0][0]) }
    });
    return { identityId, lifecycleState, identityVersion: Number(updated[0][0]), updatedAt: updated[0][1] };
  });
}

function validUuid(value) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function validateRoleRefs(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 20) {
    throw httpError(400, "INVALID_ORGANIZATION_ROLES");
  }
  const roles = value.map(role => {
    if (typeof role !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(role)) {
      throw httpError(400, "INVALID_ORGANIZATION_ROLE");
    }
    return role;
  });
  if (new Set(roles).size !== roles.length) throw httpError(400, "DUPLICATE_ORGANIZATION_ROLE");
  return roles;
}

async function createOrganizationRelationship(input, principalArn) {
  const { tenantId, clientId, relationshipId, identityId, organizationRef } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !validUuid(relationshipId) || !validUuid(identityId) ||
      typeof organizationRef !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(organizationRef)) {
    throw httpError(400, "INVALID_ORGANIZATION_RELATIONSHIP");
  }
  const roleRefs = validateRoleRefs(input.roleRefs);
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "createOrganizationRelationship");
    const identity = await execute(
      "SELECT lifecycle_state,subject_ref FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    if (!identity.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    const inserted = await execute(
      "INSERT INTO identity_state.organization_relationship " +
      "(tenant_id,relationship_id,identity_id,organization_ref,relationship_state,role_refs) " +
      "VALUES (:tenant_id,CAST(:relationship_id AS uuid),CAST(:identity_id AS uuid),:organization_ref,'active',:role_refs) " +
      "ON CONFLICT DO NOTHING RETURNING relationship_id::text",
      [
        ["tenant_id", tenantId], ["relationship_id", relationshipId], ["identity_id", identityId],
        ["organization_ref", organizationRef], ["role_refs", roleRefs]
      ], transactionId
    );
    if (!inserted.length) {
      const existing = await execute(
        "SELECT relationship_id::text,identity_id::text,organization_ref,relationship_state,role_refs,relationship_version " +
        "FROM identity_state.organization_relationship WHERE tenant_id=:tenant_id " +
        "AND (relationship_id=CAST(:relationship_id AS uuid) OR " +
        "(identity_id=CAST(:identity_id AS uuid) AND organization_ref=:organization_ref)) FOR UPDATE",
        [
          ["tenant_id", tenantId], ["relationship_id", relationshipId],
          ["identity_id", identityId], ["organization_ref", organizationRef]
        ], transactionId
      );
      if (existing.length !== 1) throw httpError(409, "ORGANIZATION_RELATIONSHIP_CONFLICT");
      const row = existing[0];
      if (!row || row[0] !== relationshipId || row[1] !== identityId ||
          row[2] !== organizationRef ||
          JSON.stringify(row[4]) !== JSON.stringify(roleRefs)) {
        throw httpError(409, "ORGANIZATION_RELATIONSHIP_CONFLICT");
      }
      return { outcome: "already_processed", relationshipId, identityId, organizationRef, roleRefs, relationshipState: row[3], relationshipVersion: Number(row[5]) };
    }
    if (identity[0][0] === "closed") throw httpError(409, "IDENTITY_CLOSED");
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: identity[0][1], clientId,
      eventType: "identity.organization_relationship_created",
      attributes: { relationshipId, roleCount: roleRefs.length }
    });
    return { outcome: "created", relationshipId, identityId, organizationRef, roleRefs, relationshipState: "active", relationshipVersion: 1 };
  });
}

async function listOrganizationRelationships(input, principalArn) {
  const { tenantId, clientId, identityId } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) || !validUuid(identityId)) {
    throw httpError(400, "INVALID_ORGANIZATION_QUERY");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "listOrganizationRelationships");
    const rows = await execute(
      "SELECT relationship_id::text,organization_ref,relationship_state,role_refs,relationship_version," +
      "created_at::text,updated_at::text FROM identity_state.organization_relationship " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) ORDER BY created_at ASC",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    return { relationships: rows.map(row => ({
      relationshipId: row[0], organizationRef: row[1], relationshipState: row[2],
      roleRefs: row[3], relationshipVersion: Number(row[4]), createdAt: row[5], updatedAt: row[6]
    })) };
  });
}

async function setOrganizationRelationshipState(input, principalArn) {
  const { tenantId, clientId, relationshipId, expectedVersion, relationshipState, reasonCode } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) || !validUuid(relationshipId) ||
      !Number.isSafeInteger(expectedVersion) || expectedVersion < 1 ||
      !["active","suspended","ended"].includes(relationshipState) ||
      typeof reasonCode !== "string" || !/^[A-Z0-9_]{2,64}$/.test(reasonCode)) {
    throw httpError(400, "INVALID_ORGANIZATION_RELATIONSHIP_UPDATE");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "setOrganizationRelationshipState");
    const current = await execute(
      "SELECT r.relationship_state,r.relationship_version,r.identity_id::text,i.subject_ref " +
      "FROM identity_state.organization_relationship r JOIN identity_state.identity i " +
      "ON i.tenant_id=r.tenant_id AND i.identity_id=r.identity_id " +
      "WHERE r.tenant_id=:tenant_id AND r.relationship_id=CAST(:relationship_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["relationship_id", relationshipId]], transactionId
    );
    if (!current.length) throw httpError(404, "ORGANIZATION_RELATIONSHIP_NOT_FOUND");
    if (Number(current[0][1]) !== expectedVersion) throw httpError(409, "ORGANIZATION_RELATIONSHIP_VERSION_CONFLICT");
    const relationshipTransitions = {
      active: ["suspended", "ended"],
      suspended: ["active", "ended"],
      ended: []
    };
    if (!relationshipTransitions[current[0][0]]?.includes(relationshipState)) {
      throw httpError(409, "ORGANIZATION_RELATIONSHIP_TRANSITION_INVALID");
    }
    const updated = await execute(
      "UPDATE identity_state.organization_relationship SET relationship_state=:state," +
      "relationship_version=relationship_version+1,updated_at=now() WHERE tenant_id=:tenant_id " +
      "AND relationship_id=CAST(:relationship_id AS uuid) AND relationship_version=:expected_version " +
      "RETURNING relationship_version,updated_at::text",
      [
        ["state", relationshipState], ["tenant_id", tenantId],
        ["relationship_id", relationshipId], ["expected_version", expectedVersion]
      ], transactionId
    );
    if (!updated.length) throw httpError(409, "ORGANIZATION_RELATIONSHIP_VERSION_CONFLICT");
    await appendAudit(transactionId, {
      tenantId, identityId: current[0][2], subjectRef: current[0][3], clientId,
      eventType: "identity.organization_relationship_changed",
      attributes: { relationshipId, from: current[0][0], to: relationshipState, reasonCode, relationshipVersion: Number(updated[0][0]) }
    });
    return { relationshipId, relationshipState, relationshipVersion: Number(updated[0][0]), updatedAt: updated[0][1] };
  });
}

async function recordProofingDecision(input, principalArn) {
  const { tenantId, clientId, decisionRefId, identityId, providerRef, decisionRef, outcome, decidedAt } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !validUuid(decisionRefId) || !validUuid(identityId) ||
      typeof providerRef !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(providerRef) ||
      typeof decisionRef !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(decisionRef) ||
      !["approved","rejected","review_required","expired"].includes(outcome) ||
      typeof decidedAt !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(decidedAt) || !Number.isFinite(Date.parse(decidedAt)) ||
      Date.parse(decidedAt) > Date.now() + 5 * 60_000) {
    throw httpError(400, "INVALID_PROOFING_DECISION");
  }
  const assuranceLevel = input.assuranceLevel ?? null;
  if (assuranceLevel !== null && (typeof assuranceLevel !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(assuranceLevel))) {
    throw httpError(400, "INVALID_ASSURANCE_LEVEL");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "recordProofingDecision");
    const identity = await execute(
      "SELECT lifecycle_state,subject_ref FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    if (!identity.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    const inserted = await execute(
      "INSERT INTO identity_state.proofing_decision_reference " +
      "(tenant_id,decision_ref_id,identity_id,provider_ref,decision_ref,outcome,assurance_level,decided_at) " +
      "VALUES (:tenant_id,CAST(:decision_ref_id AS uuid),CAST(:identity_id AS uuid),:provider_ref,:decision_ref,:outcome,:assurance_level,CAST(:decided_at AS timestamptz)) " +
      "ON CONFLICT DO NOTHING RETURNING decision_ref_id::text",
      [
        ["tenant_id", tenantId], ["decision_ref_id", decisionRefId], ["identity_id", identityId],
        ["provider_ref", providerRef], ["decision_ref", decisionRef], ["outcome", outcome],
        ["assurance_level", assuranceLevel], ["decided_at", new Date(Date.parse(decidedAt)).toISOString()]
      ], transactionId
    );
    if (!inserted.length) {
      const existing = await execute(
        "SELECT decision_ref_id::text,identity_id::text,provider_ref,decision_ref,outcome,assurance_level,decided_at::text " +
        "FROM identity_state.proofing_decision_reference WHERE tenant_id=:tenant_id AND " +
        "(decision_ref_id=CAST(:decision_ref_id AS uuid) OR (provider_ref=:provider_ref AND decision_ref=:decision_ref)) FOR UPDATE",
        [
          ["tenant_id", tenantId], ["decision_ref_id", decisionRefId],
          ["provider_ref", providerRef], ["decision_ref", decisionRef]
        ], transactionId
      );
      if (existing.length !== 1) throw httpError(409, "PROOFING_DECISION_CONFLICT");
      const row = existing[0];
      if (!row || row[0] !== decisionRefId || row[1] !== identityId || row[2] !== providerRef ||
          row[3] !== decisionRef || row[4] !== outcome || row[5] !== assuranceLevel ||
          Date.parse(row[6]) !== Date.parse(decidedAt)) {
        throw httpError(409, "PROOFING_DECISION_CONFLICT");
      }
      return { outcome: "already_processed", decisionRefId, identityId, decisionOutcome: outcome };
    }
    if (identity[0][0] === "closed") throw httpError(409, "IDENTITY_CLOSED");
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: identity[0][1], clientId,
      eventType: "identity.proofing_decision_recorded",
      attributes: { decisionRefId, outcome, assuranceLevel }
    });
    return { outcome: "recorded", decisionRefId, identityId, decisionOutcome: outcome, assuranceLevel };
  });
}

async function listProofingDecisions(input, principalArn) {
  const { tenantId, clientId, identityId } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) || !validUuid(identityId)) {
    throw httpError(400, "INVALID_PROOFING_QUERY");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "listProofingDecisions");
    const rows = await execute(
      "SELECT decision_ref_id::text,provider_ref,decision_ref,outcome,assurance_level,decided_at::text " +
      "FROM identity_state.proofing_decision_reference WHERE tenant_id=:tenant_id " +
      "AND identity_id=CAST(:identity_id AS uuid) ORDER BY decided_at DESC",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    return { decisions: rows.map(row => ({
      decisionRefId: row[0], providerRef: row[1], decisionRef: row[2],
      outcome: row[3], assuranceLevel: row[4], decidedAt: row[5]
    })) };
  });
}

async function createPrivacyRequest(input, principalArn) {
  const { tenantId, clientId, privacyRequestId, identityId, requestType } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !validUuid(privacyRequestId) || !validUuid(identityId) ||
      !["export","deletion","rectification"].includes(requestType)) {
    throw httpError(400, "INVALID_PRIVACY_REQUEST");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "createPrivacyRequest");
    const identity = await execute(
      "SELECT lifecycle_state,subject_ref FROM identity_state.identity " +
      "WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    if (!identity.length) throw httpError(404, "IDENTITY_NOT_FOUND");
    const inserted = await execute(
      "INSERT INTO identity_state.privacy_request " +
      "(tenant_id,privacy_request_id,identity_id,request_type,request_state) " +
      "VALUES (:tenant_id,CAST(:request_id AS uuid),CAST(:identity_id AS uuid),:request_type,'received') " +
      "ON CONFLICT DO NOTHING RETURNING privacy_request_id::text",
      [
        ["tenant_id", tenantId], ["request_id", privacyRequestId],
        ["identity_id", identityId], ["request_type", requestType]
      ], transactionId
    );
    if (!inserted.length) {
      const existing = await execute(
        "SELECT privacy_request_id::text,identity_id::text,request_type,request_state,request_version,requested_at::text " +
        "FROM identity_state.privacy_request WHERE tenant_id=:tenant_id AND privacy_request_id=CAST(:request_id AS uuid) FOR UPDATE",
        [["tenant_id", tenantId], ["request_id", privacyRequestId]], transactionId
      );
      const row = existing[0];
      if (!row || row[1] !== identityId || row[2] !== requestType) throw httpError(409, "PRIVACY_REQUEST_CONFLICT");
      return {
        outcome: "already_processed", privacyRequestId, identityId,
        requestType: row[2], requestState: row[3], requestVersion: Number(row[4]), requestedAt: row[5]
      };
    }
    if (identity[0][0] === "closed" && requestType !== "export") throw httpError(409, "IDENTITY_CLOSED");
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: identity[0][1], clientId,
      eventType: "identity.privacy_request_received",
      attributes: { privacyRequestId, requestType }
    });
    return { outcome: "created", privacyRequestId, identityId, requestType, requestState: "received", requestVersion: 1 };
  });
}

async function getPrivacyRequest(input, principalArn) {
  const { tenantId, clientId, privacyRequestId } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) || !validUuid(privacyRequestId)) {
    throw httpError(400, "INVALID_PRIVACY_REQUEST_LOOKUP");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "getPrivacyRequest");
    const rows = await execute(
      "SELECT privacy_request_id::text,identity_id::text,request_type,request_state,request_version," +
      "requested_at::text,completed_at::text,completion_ref FROM identity_state.privacy_request " +
      "WHERE tenant_id=:tenant_id AND privacy_request_id=CAST(:request_id AS uuid)",
      [["tenant_id", tenantId], ["request_id", privacyRequestId]], transactionId
    );
    if (!rows.length) throw httpError(404, "PRIVACY_REQUEST_NOT_FOUND");
    const row = rows[0];
    return {
      privacyRequestId: row[0], identityId: row[1], requestType: row[2], requestState: row[3],
      requestVersion: Number(row[4]), requestedAt: row[5], completedAt: row[6], completionRef: row[7]
    };
  });
}

async function setPrivacyRequestState(input, principalArn) {
  const { tenantId, clientId, privacyRequestId, expectedVersion, requestState } = input;
  const completionRef = input.completionRef ?? null;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !validUuid(privacyRequestId) || !Number.isSafeInteger(expectedVersion) || expectedVersion < 1 ||
      !["processing","completed","rejected","held"].includes(requestState) ||
      (completionRef !== null && (typeof completionRef !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(completionRef))) ||
      (requestState === "completed" && !completionRef)) {
    throw httpError(400, "INVALID_PRIVACY_REQUEST_STATE");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "setPrivacyRequestState");
    const current = await execute(
      "SELECT identity_id::text,request_type,request_state,request_version FROM identity_state.privacy_request " +
      "WHERE tenant_id=:tenant_id AND privacy_request_id=CAST(:request_id AS uuid) FOR UPDATE",
      [["tenant_id", tenantId], ["request_id", privacyRequestId]], transactionId
    );
    if (!current.length) throw httpError(404, "PRIVACY_REQUEST_NOT_FOUND");
    const [identityId, requestType, currentState, currentVersion] = current[0];
    if (Number(currentVersion) !== expectedVersion) throw httpError(409, "PRIVACY_REQUEST_VERSION_CONFLICT");
    const transitions = {
      received: ["processing","held","rejected"],
      processing: ["completed","held","rejected"],
      held: ["processing","rejected"],
      completed: [],
      rejected: []
    };
    if (!transitions[currentState]?.includes(requestState)) throw httpError(409, "PRIVACY_REQUEST_TRANSITION_INVALID");
    if (requestType === "deletion" && requestState === "completed") {
      throw httpError(409, "DELETION_REQUIRES_IDENTITY_ERASURE_OPERATION");
    }
    const updated = await execute(
      "UPDATE identity_state.privacy_request SET request_state=:state,request_version=request_version+1," +
      "completed_at=CASE WHEN :state IN ('completed','rejected') THEN now() ELSE NULL END," +
      "completion_ref=:completion_ref WHERE tenant_id=:tenant_id AND privacy_request_id=CAST(:request_id AS uuid) " +
      "AND request_version=:expected_version RETURNING request_version,completed_at::text",
      [
        ["state", requestState], ["completion_ref", completionRef], ["tenant_id", tenantId],
        ["request_id", privacyRequestId], ["expected_version", expectedVersion]
      ], transactionId
    );
    if (!updated.length) throw httpError(409, "PRIVACY_REQUEST_VERSION_CONFLICT");
    const identity = await execute(
      "SELECT subject_ref FROM identity_state.identity WHERE tenant_id=:tenant_id AND identity_id=CAST(:identity_id AS uuid)",
      [["tenant_id", tenantId], ["identity_id", identityId]], transactionId
    );
    await appendAudit(transactionId, {
      tenantId, identityId, subjectRef: identity[0]?.[0] ?? null, clientId,
      eventType: "identity.privacy_request_state_changed",
      attributes: { privacyRequestId, requestType, from: currentState, to: requestState, requestVersion: Number(updated[0][0]) }
    });
    return {
      privacyRequestId, requestState, requestVersion: Number(updated[0][0]), completedAt: updated[0][1],
      completionRef
    };
  });
}

async function readAuditHistory(input, principalArn) {
  const { tenantId, clientId, afterSequence = 0, limit = 50 } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !Number.isSafeInteger(afterSequence) || afterSequence < 0 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw httpError(400, "INVALID_AUDIT_QUERY");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "readAuditHistory");
    const rows = await execute(
      "SELECT event_sequence,event_id::text,identity_id::text,subject_ref,actor_client_id,correlation_ref," +
      "event_type,event_attributes::text,created_at::text FROM identity_state.identity_audit_event " +
      "WHERE tenant_id=:tenant_id AND event_sequence>:after_sequence ORDER BY event_sequence ASC LIMIT :limit",
      [["tenant_id", tenantId], ["after_sequence", afterSequence], ["limit", limit]],
      transactionId
    );
    return {
      events: rows.map(row => ({
        sequence: Number(row[0]), eventId: row[1], identityId: row[2], subjectRef: row[3],
        actorClientId: row[4], correlationRef: row[5], eventType: row[6],
        attributes: JSON.parse(row[7]), createdAt: row[8]
      }))
    };
  });
}

export function validateOperation(input) {
  if (!input || typeof input !== "object" || Array.isArray(input) || typeof input.operation !== "string") {
    throw httpError(400, "INVALID_OPERATION");
  }
  const allowed = {
    healthCheck: ["operation"],
    registerIdentity: ["operation","tenantId","clientId","registrationRequestRef","profileSchemaVersion","profileAttributes"],
    getIdentity: ["operation","tenantId","clientId","identityId"],
    getIdentityByIdentifier: ["operation","tenantId","clientId","identifierType","identifierValue"],
    updateIdentityProfile: ["operation","tenantId","clientId","identityId","expectedVersion","profileSchemaVersion","profileAttributes","correlationRef"],
    setIdentityStatus: ["operation","tenantId","clientId","identityId","expectedVersion","lifecycleState","reasonCode"],
    createOrganizationRelationship: ["operation","tenantId","clientId","relationshipId","identityId","organizationRef","roleRefs"],
    listOrganizationRelationships: ["operation","tenantId","clientId","identityId"],
    setOrganizationRelationshipState: ["operation","tenantId","clientId","relationshipId","expectedVersion","relationshipState","reasonCode"],
    recordProofingDecision: ["operation","tenantId","clientId","decisionRefId","identityId","providerRef","decisionRef","outcome","assuranceLevel","decidedAt"],
    listProofingDecisions: ["operation","tenantId","clientId","identityId"],
    createPrivacyRequest: ["operation","tenantId","clientId","privacyRequestId","identityId","requestType"],
    getPrivacyRequest: ["operation","tenantId","clientId","privacyRequestId"],
    setPrivacyRequestState: ["operation","tenantId","clientId","privacyRequestId","expectedVersion","requestState","completionRef"],
    readAuditHistory: ["operation","tenantId","clientId","afterSequence","limit"]
  };
  if (!Object.hasOwn(allowed, input.operation)) throw httpError(404, "OPERATION_NOT_FOUND");
  if (Object.keys(input).some(key => !allowed[input.operation].includes(key))) {
    throw httpError(400, "REQUEST_FIELD_NOT_ALLOWED");
  }
  return input.operation;
}

export async function handleOperation(input, principalArn) {
  const operation = validateOperation(input);
  if (operation !== "healthCheck" && typeof principalArn !== "string") {
    throw httpError(401, "AWS_IAM_IDENTITY_REQUIRED");
  }
  switch (operation) {
    case "healthCheck": {
      const schema = await execute(
        "SELECT version FROM identity_state.schema_migrations WHERE version='0001'"
      );
      if (!schema.length) throw httpError(503, "STATE_SCHEMA_NOT_READY");
      return { status: "ready", contractVersion: "1.2.0", schemaVersion: schema[0][0] };
    }
    case "registerIdentity": return registerIdentity(input, principalArn);
    case "getIdentity": return getIdentity(input, principalArn);
    case "getIdentityByIdentifier": return getIdentityByIdentifier(input, principalArn);
    case "updateIdentityProfile": return updateIdentityProfile(input, principalArn);
    case "setIdentityStatus": return setIdentityStatus(input, principalArn);
    case "createOrganizationRelationship": return createOrganizationRelationship(input, principalArn);
    case "listOrganizationRelationships": return listOrganizationRelationships(input, principalArn);
    case "setOrganizationRelationshipState": return setOrganizationRelationshipState(input, principalArn);
    case "recordProofingDecision": return recordProofingDecision(input, principalArn);
    case "listProofingDecisions": return listProofingDecisions(input, principalArn);
    case "createPrivacyRequest": return createPrivacyRequest(input, principalArn);
    case "getPrivacyRequest": return getPrivacyRequest(input, principalArn);
    case "setPrivacyRequestState": return setPrivacyRequestState(input, principalArn);
    case "readAuditHistory": return readAuditHistory(input, principalArn);
    default: throw httpError(404, "OPERATION_NOT_FOUND");
  }
}

export async function handler(event) {
  try {
    assertRuntimeConfiguration();
    const input = parseBody(event);
    const userArn = event?.requestContext?.identity?.userArn;
    const principalArn = userArn ? stableRolePrincipalArn(userArn) : null;
    const result = await handleOperation(input, principalArn);
    return response(200, { ok: true, result });
  } catch (error) {
    const statusCode = Number.isInteger(error?.statusCode) ? error.statusCode : 500;
    const code = typeof error?.code === "string" && /^[A-Z0-9_]{2,64}$/.test(error.code)
      ? error.code : "STATE_AUTHORITY_FAILURE";
    if (statusCode >= 500) {
      console.error(JSON.stringify({
        event: "identity_state_authority_failure",
        requestId: event?.requestContext?.requestId ?? "unknown",
        code
      }));
    }
    return response(statusCode, { ok: false, error: { code } });
  }
}
