import { randomUUID } from "node:crypto";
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
const MAX_BODY_BYTES = 32 * 1024;
const TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REQUEST_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;
const HEX_256 = /^[a-f0-9]{64}$/;
const KEY_VERSION = /^[A-Za-z0-9._:-]{1,64}$/;
const IDENTIFIER_TYPES = new Set(["email", "phone", "government_id", "provider_subject"]);
const IDENTITY_STATES = new Set(["active", "suspended", "closed"]);
const OPERATION_SETS = {
  "dii-state-v1": new Set(["registerIdentity", "getIdentity", "getIdentityByIdentifier", "updateIdentityProfile", "setIdentityStatus", "readAuditHistory"]),
  "dii-state-readonly-v1": new Set(["getIdentity", "getIdentityByIdentifier", "readAuditHistory"])
};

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
  if (!value || typeof value !== "object" || Array.isArray(value)) throw httpError(400, "INVALID_PROFILE");
  const keys = Object.keys(value);
  if (keys.some(key => !["email", "displayName"].includes(key))) throw httpError(400, "PROFILE_FIELD_NOT_ALLOWED");
  if (typeof value.email !== "string" || value.email.length < 3 || value.email.length > 254 ||
      /[\u0000-\u001f\u007f\s]/.test(value.email) ||
      !/^[^@]+@[^@]+\.[^@]+$/.test(value.email)) throw httpError(400, "INVALID_EMAIL");
  if (typeof value.displayName !== "string" || value.displayName.trim().length < 1 ||
      value.displayName.length > 100 || /[\u0000-\u001f\u007f]/.test(value.displayName)) {
    throw httpError(400, "INVALID_DISPLAY_NAME");
  }
  // Canonicalization is owned by the versioned DII/MAS registration contract.
  // The state authority stores the exact values supplied by DII; it does not
  // introduce a second normalizer.
  return { email: value.email, displayName: value.displayName };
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
  if (typeof input.tenantId !== "string" || !TENANT_ID.test(input.tenantId) ||
      typeof input.clientId !== "string" || !CLIENT_ID.test(input.clientId) ||
      typeof input.registrationRequestRef !== "string" || !REQUEST_REF.test(input.registrationRequestRef)) {
    throw httpError(400, "INVALID_REGISTRATION_SCOPE");
  }
  if (typeof input.requestDigest !== "string" || !HEX_256.test(input.requestDigest) ||
      typeof input.digestKeyVersion !== "string" || !KEY_VERSION.test(input.digestKeyVersion)) {
    throw httpError(400, "INVALID_REQUEST_BINDING");
  }
  if (typeof input.profileSchemaVersion !== "string" || !KEY_VERSION.test(input.profileSchemaVersion)) {
    throw httpError(400, "INVALID_PROFILE_SCHEMA_VERSION");
  }
  const profileAttributes = validateIdentityAttributes(input.profileAttributes);
  const identifierFingerprints = validateIdentifierFingerprints(input.identifierFingerprints);
  return {
    tenantId: input.tenantId,
    clientId: input.clientId,
    registrationRequestRef: input.registrationRequestRef,
    requestDigest: input.requestDigest,
    digestKeyVersion: input.digestKeyVersion,
    profileSchemaVersion: input.profileSchemaVersion,
    profileAttributes,
    identifierFingerprints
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
  const request = validateRegistration(input);
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, request.tenantId, request.clientId, "registerIdentity");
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
      if (!row || row[0] !== request.requestDigest || row[1] !== request.digestKeyVersion) {
        throw httpError(409, "REGISTRATION_REFERENCE_CONFLICT");
      }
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
  const { tenantId, clientId, identifierType, keyVersion, fingerprint } = input;
  if (typeof tenantId !== "string" || !TENANT_ID.test(tenantId) ||
      typeof clientId !== "string" || !CLIENT_ID.test(clientId) ||
      !IDENTIFIER_TYPES.has(identifierType) ||
      typeof keyVersion !== "string" || !KEY_VERSION.test(keyVersion) ||
      typeof fingerprint !== "string" || !HEX_256.test(fingerprint)) {
    throw httpError(400, "INVALID_IDENTIFIER_LOOKUP");
  }
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "getIdentityByIdentifier");
    const rows = await execute(
      "SELECT i.identity_id::text,i.subject_ref,i.lifecycle_state,i.identity_version," +
      "i.profile_schema_version,i.profile_attributes::text,i.created_at::text,i.updated_at::text " +
      "FROM identity_state.identity_identifier_index x " +
      "JOIN identity_state.identity i ON i.tenant_id=x.tenant_id AND i.identity_id=x.identity_id " +
      "WHERE x.tenant_id=:tenant_id AND x.identifier_type=:identifier_type " +
      "AND x.fingerprint_key_version=:key_version AND x.identifier_fingerprint=:fingerprint",
      [
        ["tenant_id", tenantId], ["identifier_type", identifierType],
        ["key_version", keyVersion], ["fingerprint", fingerprint]
      ],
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
  const identifierFingerprints = validateIdentifierFingerprints(input.identifierFingerprints);
  return inTransaction(async transactionId => {
    await bindCaller(transactionId, principalArn, tenantId, clientId, "updateIdentityProfile");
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
    registerIdentity: ["operation","tenantId","clientId","registrationRequestRef","requestDigest","digestKeyVersion","profileSchemaVersion","profileAttributes","identifierFingerprints"],
    getIdentity: ["operation","tenantId","clientId","identityId"],
    getIdentityByIdentifier: ["operation","tenantId","clientId","identifierType","keyVersion","fingerprint"],
    updateIdentityProfile: ["operation","tenantId","clientId","identityId","expectedVersion","profileSchemaVersion","profileAttributes","correlationRef"],
    setIdentityStatus: ["operation","tenantId","clientId","identityId","expectedVersion","lifecycleState","reasonCode"],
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
      return { status: "ready", contractVersion: "1.1.0", schemaVersion: schema[0][0] };
    }
    case "registerIdentity": return registerIdentity(input, principalArn);
    case "getIdentity": return getIdentity(input, principalArn);
    case "getIdentityByIdentifier": return getIdentityByIdentifier(input, principalArn);
    case "updateIdentityProfile": return updateIdentityProfile(input, principalArn);
    case "setIdentityStatus": return setIdentityStatus(input, principalArn);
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
