import {
  RDSDataClient, BeginTransactionCommand, ExecuteStatementCommand,
  CommitTransactionCommand, RollbackTransactionCommand
} from "@aws-sdk/client-rds-data";
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import { MIGRATIONS } from "./schema.mjs";

const region = process.env.AWS_REGION ?? "eu-north-1";
const data = new RDSDataClient({ region });
const secrets = new SecretsManagerClient({ region });

function quoteLiteral(value) {
  if (typeof value !== "string" || value.length > 256) throw new Error("RUNTIME_SECRET_INVALID");
  return "'" + value.replaceAll("'", "''") + "'";
}

function quoteIdentifier(value) {
  if (typeof value !== "string" || !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(value)) {
    throw new Error("MASTER_DATABASE_USERNAME_INVALID");
  }
  return '"' + value.replaceAll('"', '""') + '"';
}

async function getSecret(arn) {
  const result = await secrets.send(new GetSecretValueCommand({ SecretId: arn }));
  if (typeof result.SecretString !== "string") throw new Error("DATABASE_SECRET_INVALID");
  const value = JSON.parse(result.SecretString);
  if (!value || typeof value.username !== "string" || typeof value.password !== "string") {
    throw new Error("DATABASE_SECRET_INVALID");
  }
  return value;
}

async function execute(sql, secretArn, resourceArn, database, transactionId) {
  return data.send(new ExecuteStatementCommand({
    resourceArn, secretArn, database, sql, transactionId
  }));
}

export async function handler(event) {
  const requestType = event?.RequestType;
  const props = event?.ResourceProperties ?? {};
  const resourceArn = props.ClusterArn;
  const masterSecretArn = props.MasterSecretArn;
  const runtimeSecretArn = props.RuntimeSecretArn;
  const database = props.Database ?? "dii_identity_state";
  if (!resourceArn || !masterSecretArn || !runtimeSecretArn) {
    throw new Error("MIGRATION_CONFIGURATION_INVALID");
  }
  if (requestType === "Delete") {
    return { PhysicalResourceId: "dii-identity-state-schema-v1" };
  }

  const master = await getSecret(masterSecretArn);
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(master.username)) {
    throw new Error("MASTER_DATABASE_USERNAME_INVALID");
  }
  const runtime = await getSecret(runtimeSecretArn);
  if (runtime.username !== "dii_state_runtime" || !/^[A-Za-z0-9]{32,128}$/.test(runtime.password)) {
    throw new Error("RUNTIME_SECRET_INVALID");
  }

  const transaction = await data.send(new BeginTransactionCommand({
    resourceArn, secretArn: masterSecretArn, database
  }));
  if (!transaction.transactionId) throw new Error("MIGRATION_TRANSACTION_UNAVAILABLE");
  const transactionId = transaction.transactionId;

  try {
    await execute(
      "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dii_state_owner') " +
      "THEN CREATE ROLE dii_state_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT; END IF; END $$",
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "ALTER ROLE dii_state_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT",
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "DO $ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dii_state_runtime') " +
      "THEN CREATE ROLE dii_state_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT; END IF; END $",
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "ALTER ROLE dii_state_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD " +
      quoteLiteral(runtime.password),
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "GRANT CONNECT ON DATABASE " + database.replace(/[^A-Za-z0-9_]/g, "") + " TO dii_state_runtime",
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "GRANT dii_state_owner TO " + quoteIdentifier(master.username),
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute(
      "CREATE SCHEMA IF NOT EXISTS identity_state AUTHORIZATION dii_state_owner",
      masterSecretArn, resourceArn, database, transactionId
    );
    await execute("SET ROLE dii_state_owner", masterSecretArn, resourceArn, database, transactionId);
    await execute(
      "CREATE TABLE IF NOT EXISTS identity_state.schema_migrations " +
      "(version text PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())",
      masterSecretArn, resourceArn, database, transactionId
    );

    const applied = await data.send(new ExecuteStatementCommand({
      resourceArn, secretArn: masterSecretArn, database, transactionId,
      sql: "SELECT version FROM identity_state.schema_migrations"
    }));
    const versions = new Set((applied.records ?? []).map(row => row[0]?.stringValue).filter(Boolean));

    for (const migration of MIGRATIONS) {
      if (versions.has(migration.version)) continue;
      for (const statement of migration.statements) {
        await execute(statement, masterSecretArn, resourceArn, database, transactionId);
      }
      await execute(
        "INSERT INTO identity_state.schema_migrations(version,name) VALUES (" +
        quoteLiteral(migration.version) + "," + quoteLiteral(migration.name) + ")",
        masterSecretArn, resourceArn, database, transactionId
      );
    }
    await execute("RESET ROLE", masterSecretArn, resourceArn, database, transactionId);
    await data.send(new CommitTransactionCommand({
      resourceArn, secretArn: masterSecretArn, transactionId
    }));
    return { PhysicalResourceId: "dii-identity-state-schema-v1", Data: { SchemaVersion: "0001" } };
  } catch (error) {
    try {
      await data.send(new RollbackTransactionCommand({
        resourceArn, secretArn: masterSecretArn, transactionId
      }));
    } catch {
      // Preserve only a sanitized failure; never log SQL or credential-bearing values.
    }
    console.error(JSON.stringify({
      event: "dii_state_schema_migration_failed",
      errorType: typeof error?.name === "string" ? error.name : "UnknownError",
      httpStatusCode: error?.$metadata?.httpStatusCode ?? null
    }));
    throw new Error("DII_STATE_SCHEMA_MIGRATION_FAILED");
  }
}
