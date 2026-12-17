import { randomUUID } from "node:crypto";
import {
  RDSDataClient, BeginTransactionCommand, ExecuteStatementCommand,
  CommitTransactionCommand, RollbackTransactionCommand
} from "@aws-sdk/client-rds-data";

const region = process.env.AWS_REGION ?? "eu-north-1";
const client = new RDSDataClient({ region });
const resourceArn = process.env.DII_STATE_CLUSTER_ARN;
const secretArn = process.env.DII_STATE_MASTER_SECRET_ARN;
const database = process.env.DII_STATE_DATABASE ?? "dii_identity_state";
const tenantId = process.env.DII_STATE_TENANT_ID;
const clientId = process.env.DII_STATE_CLIENT_ID;
const principalArn = process.env.DII_STATE_PRINCIPAL_ARN;
const operationSetVersion = process.env.DII_STATE_OPERATION_SET_VERSION ?? "dii-state-v1.2";

function required(value, pattern, label) {
  if (typeof value !== "string" || !pattern.test(value)) throw new Error(label + "_INVALID");
  return value;
}

function param(name, value) {
  return { name, value: { stringValue: value } };
}

async function execute(sql, values, transactionId) {
  return client.send(new ExecuteStatementCommand({
    resourceArn, secretArn, database, sql, parameters: values, transactionId
  }));
}

async function main() {
  required(resourceArn, /^arn:aws:rds:eu-north-1:\d{12}:cluster:[a-z0-9-]+$/, "DII_STATE_CLUSTER_ARN");
  required(secretArn, /^arn:aws:secretsmanager:eu-north-1:\d{12}:secret:.+$/, "DII_STATE_MASTER_SECRET_ARN");
  required(tenantId, /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, "DII_STATE_TENANT_ID");
  required(clientId, /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, "DII_STATE_CLIENT_ID");
  required(principalArn, /^arn:aws:iam::\d{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/, "DII_STATE_PRINCIPAL_ARN");
  if (!["dii-state-v1", "dii-state-readonly-v1", "dii-state-v1.2", "dii-state-readonly-v1.2"].includes(operationSetVersion)) {
    throw new Error("DII_STATE_OPERATION_SET_VERSION_INVALID");
  }

  const started = await client.send(new BeginTransactionCommand({ resourceArn, secretArn, database }));
  if (!started.transactionId) throw new Error("DII_STATE_TRANSACTION_UNAVAILABLE");
  const transactionId = started.transactionId;
  try {
    await execute(
      "INSERT INTO identity_state.tenant_registry(tenant_id,lifecycle_state) VALUES(:tenant_id,'active') " +
      "ON CONFLICT (tenant_id) DO NOTHING",
      [param("tenant_id", tenantId)],
      transactionId
    );
    const tenant = await execute(
      "SELECT lifecycle_state FROM identity_state.tenant_registry WHERE tenant_id=:tenant_id",
      [param("tenant_id", tenantId)],
      transactionId
    );
    if (tenant.records?.[0]?.[0]?.stringValue !== "active") {
      throw new Error("DII_STATE_TENANT_NOT_ACTIVE");
    }
    const inserted = await execute(
      "INSERT INTO identity_state.tenant_client_binding " +
      "(tenant_id,client_id,principal_arn,binding_state,operation_set_version) " +
      "VALUES(:tenant_id,:client_id,:principal_arn,'active',:operation_set_version) " +
      "ON CONFLICT (tenant_id,client_id,principal_arn) DO NOTHING RETURNING client_id",
      [
        param("tenant_id", tenantId), param("client_id", clientId),
        param("principal_arn", principalArn), param("operation_set_version", operationSetVersion)
      ],
      transactionId
    );
    if (inserted.records?.length) {
      await execute(
        "INSERT INTO identity_state.tenant_control_audit " +
        "(tenant_id,control_event_id,client_id,principal_arn,action,operation_set_version) " +
        "VALUES(:tenant_id,CAST(:event_id AS uuid),:client_id,:principal_arn,'tenant_binding_created',:operation_set_version)",
        [
          param("tenant_id", tenantId), param("event_id", randomUUID()),
          param("client_id", clientId), param("principal_arn", principalArn),
          param("operation_set_version", operationSetVersion)
        ],
        transactionId
      );
    }
    if (!inserted.records?.length) {
      const existing = await execute(
        "SELECT binding_state,operation_set_version FROM identity_state.tenant_client_binding " +
        "WHERE tenant_id=:tenant_id AND client_id=:client_id AND principal_arn=:principal_arn",
        [
          param("tenant_id", tenantId), param("client_id", clientId),
          param("principal_arn", principalArn)
        ],
        transactionId
      );
      const row = existing.records?.[0] ?? [];
      if (row[0]?.stringValue !== "active" || row[1]?.stringValue !== operationSetVersion) {
        throw new Error("DII_STATE_BINDING_CONFLICT");
      }
    }
    await client.send(new CommitTransactionCommand({ resourceArn, secretArn, transactionId }));
    process.stdout.write(JSON.stringify({
      status: "provisioned",
      tenantId,
      clientId,
      principalArn,
      operationSetVersion
    }) + "\n");
  } catch (error) {
    try { await client.send(new RollbackTransactionCommand({ resourceArn, secretArn, transactionId })); }
    catch { /* Preserve the original failure. */ }
    throw error;
  }
}

main().catch(error => {
  process.stderr.write("DII_STATE_BINDING_PROVISION_FAILED\n");
  process.exitCode = 1;
});
