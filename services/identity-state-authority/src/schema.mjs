export const MIGRATIONS = [
  {
    version: "0001",
    name: "tenant-scoped-identity-state",
    statements: [
      `CREATE SCHEMA IF NOT EXISTS identity_state`,
      `CREATE TABLE IF NOT EXISTS identity_state.schema_migrations (
        version text PRIMARY KEY,
        name text NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now()
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_registry (
        tenant_id text PRIMARY KEY,
        lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','retired')),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        state_version bigint NOT NULL DEFAULT 1 CHECK (state_version > 0)
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_client_binding (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        client_id text NOT NULL,
        principal_arn text NOT NULL,
        binding_state text NOT NULL CHECK (binding_state IN ('active','suspended','retired')),
        operation_set_version text NOT NULL,
        valid_from timestamptz NOT NULL DEFAULT now(),
        valid_until timestamptz,
        binding_version bigint NOT NULL DEFAULT 1 CHECK (binding_version > 0),
        PRIMARY KEY (tenant_id, client_id, principal_arn),
        CHECK (length(tenant_id) BETWEEN 1 AND 128),
        CHECK (length(client_id) BETWEEN 1 AND 128),
        CHECK (length(principal_arn) BETWEEN 20 AND 512)
      )`,
      `CREATE INDEX IF NOT EXISTS tenant_client_binding_principal_idx
        ON identity_state.tenant_client_binding (principal_arn, binding_state)`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_control_audit (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        control_event_id uuid NOT NULL,
        client_id text NOT NULL,
        principal_arn text NOT NULL,
        action text NOT NULL CHECK (action IN ('tenant_binding_created','tenant_binding_suspended','tenant_binding_reactivated')),
        operation_set_version text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, control_event_id)
      )`,
      `CREATE INDEX IF NOT EXISTS tenant_control_audit_history_idx
        ON identity_state.tenant_control_audit (tenant_id, created_at DESC)`,

      `CREATE TABLE IF NOT EXISTS identity_state.identity (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        identity_id uuid NOT NULL,
        subject_ref text NOT NULL,
        lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','closed')),
        identity_version bigint NOT NULL DEFAULT 1 CHECK (identity_version > 0),
        profile_schema_version text NOT NULL,
        profile_attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, identity_id),
        UNIQUE (tenant_id, subject_ref),
        CHECK (jsonb_typeof(profile_attributes) = 'object')
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.registration_request (
        tenant_id text NOT NULL,
        client_id text NOT NULL,
        registration_request_ref text NOT NULL,
        request_digest char(64) NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
        digest_key_version text NOT NULL,
        outcome text NOT NULL CHECK (outcome IN ('reserved','created','rejected')),
        identity_id uuid,
        subject_ref text,
        created_at timestamptz NOT NULL DEFAULT now(),
        completed_at timestamptz,
        PRIMARY KEY (tenant_id, client_id, registration_request_ref),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id),
        CHECK ((outcome = 'created' AND identity_id IS NOT NULL AND subject_ref IS NOT NULL AND completed_at IS NOT NULL)
            OR (outcome IN ('reserved','rejected') AND identity_id IS NULL AND subject_ref IS NULL AND completed_at IS NULL))
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.identity_identifier_index (
        tenant_id text NOT NULL,
        identity_id uuid NOT NULL,
        identifier_type text NOT NULL CHECK (identifier_type IN ('email','phone','government_id','provider_subject')),
        fingerprint_key_version text NOT NULL,
        identifier_fingerprint char(64) NOT NULL CHECK (identifier_fingerprint ~ '^[a-f0-9]{64}$'),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, identifier_type, fingerprint_key_version, identifier_fingerprint),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id)
      )`,
      `CREATE INDEX IF NOT EXISTS identity_identifier_subject_idx
        ON identity_state.identity_identifier_index (tenant_id, identity_id)`,
      `CREATE TABLE IF NOT EXISTS identity_state.identity_audit_event (
        event_sequence bigserial NOT NULL,
        tenant_id text NOT NULL,
        event_id uuid NOT NULL,
        identity_id uuid,
        subject_ref text,
        actor_client_id text NOT NULL,
        correlation_ref text,
        event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9._-]{1,127}$'),
        event_attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, event_sequence),
        UNIQUE (tenant_id, event_id),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id),
        CHECK (jsonb_typeof(event_attributes) = 'object')
      )`,
      `CREATE INDEX IF NOT EXISTS identity_audit_subject_idx
        ON identity_state.identity_audit_event (tenant_id, identity_id, event_sequence DESC)`,
      `CREATE OR REPLACE FUNCTION identity_state.reject_audit_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $dii$
        BEGIN
          RAISE EXCEPTION 'identity audit events are append-only' USING ERRCODE = '55000';
        END;
        $diiexport const MIGRATIONS = [
  {
    version: "0001",
    name: "tenant-scoped-identity-state",
    statements: [
      `CREATE SCHEMA IF NOT EXISTS identity_state`,
      `CREATE TABLE IF NOT EXISTS identity_state.schema_migrations (
        version text PRIMARY KEY,
        name text NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now()
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_registry (
        tenant_id text PRIMARY KEY,
        lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','retired')),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        state_version bigint NOT NULL DEFAULT 1 CHECK (state_version > 0)
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_client_binding (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        client_id text NOT NULL,
        principal_arn text NOT NULL,
        binding_state text NOT NULL CHECK (binding_state IN ('active','suspended','retired')),
        operation_set_version text NOT NULL,
        valid_from timestamptz NOT NULL DEFAULT now(),
        valid_until timestamptz,
        binding_version bigint NOT NULL DEFAULT 1 CHECK (binding_version > 0),
        PRIMARY KEY (tenant_id, client_id, principal_arn),
        CHECK (length(tenant_id) BETWEEN 1 AND 128),
        CHECK (length(client_id) BETWEEN 1 AND 128),
        CHECK (length(principal_arn) BETWEEN 20 AND 512)
      )`,
      `CREATE INDEX IF NOT EXISTS tenant_client_binding_principal_idx
        ON identity_state.tenant_client_binding (principal_arn, binding_state)`,
      `CREATE TABLE IF NOT EXISTS identity_state.tenant_control_audit (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        control_event_id uuid NOT NULL,
        client_id text NOT NULL,
        principal_arn text NOT NULL,
        action text NOT NULL CHECK (action IN ('tenant_binding_created','tenant_binding_suspended','tenant_binding_reactivated')),
        operation_set_version text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, control_event_id)
      )`,
      `CREATE INDEX IF NOT EXISTS tenant_control_audit_history_idx
        ON identity_state.tenant_control_audit (tenant_id, created_at DESC)`,

      `CREATE TABLE IF NOT EXISTS identity_state.identity (
        tenant_id text NOT NULL REFERENCES identity_state.tenant_registry(tenant_id),
        identity_id uuid NOT NULL,
        subject_ref text NOT NULL,
        lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','closed')),
        identity_version bigint NOT NULL DEFAULT 1 CHECK (identity_version > 0),
        profile_schema_version text NOT NULL,
        profile_attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, identity_id),
        UNIQUE (tenant_id, subject_ref),
        CHECK (jsonb_typeof(profile_attributes) = 'object')
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.registration_request (
        tenant_id text NOT NULL,
        client_id text NOT NULL,
        registration_request_ref text NOT NULL,
        request_digest char(64) NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
        digest_key_version text NOT NULL,
        outcome text NOT NULL CHECK (outcome IN ('reserved','created','rejected')),
        identity_id uuid,
        subject_ref text,
        created_at timestamptz NOT NULL DEFAULT now(),
        completed_at timestamptz,
        PRIMARY KEY (tenant_id, client_id, registration_request_ref),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id),
        CHECK ((outcome = 'created' AND identity_id IS NOT NULL AND subject_ref IS NOT NULL AND completed_at IS NOT NULL)
            OR (outcome IN ('reserved','rejected') AND identity_id IS NULL AND subject_ref IS NULL AND completed_at IS NULL))
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.identity_identifier_index (
        tenant_id text NOT NULL,
        identity_id uuid NOT NULL,
        identifier_type text NOT NULL CHECK (identifier_type IN ('email','phone','government_id','provider_subject')),
        fingerprint_key_version text NOT NULL,
        identifier_fingerprint char(64) NOT NULL CHECK (identifier_fingerprint ~ '^[a-f0-9]{64}$'),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, identifier_type, fingerprint_key_version, identifier_fingerprint),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id)
      )`,
      `CREATE INDEX IF NOT EXISTS identity_identifier_subject_idx
        ON identity_state.identity_identifier_index (tenant_id, identity_id)`,
      `CREATE TABLE IF NOT EXISTS identity_state.identity_audit_event (
        event_sequence bigserial NOT NULL,
        tenant_id text NOT NULL,
        event_id uuid NOT NULL,
        identity_id uuid,
        subject_ref text,
        actor_client_id text NOT NULL,
        correlation_ref text,
        event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9._-]{1,127}$'),
        event_attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, event_sequence),
        UNIQUE (tenant_id, event_id),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id),
        CHECK (jsonb_typeof(event_attributes) = 'object')
      )`,
      `CREATE INDEX IF NOT EXISTS identity_audit_subject_idx
        ON identity_state.identity_audit_event (tenant_id, identity_id, event_sequence DESC)`,
      `CREATE OR REPLACE FUNCTION identity_state.reject_audit_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $dii$
        BEGIN
          RAISE EXCEPTION 'identity audit events are append-only' USING ERRCODE = '55000';
        END;,
      `REVOKE ALL ON FUNCTION identity_state.reject_audit_mutation() FROM PUBLIC`,
      `DROP TRIGGER IF EXISTS identity_audit_event_immutable ON identity_state.identity_audit_event`,
      `CREATE TRIGGER identity_audit_event_immutable
        BEFORE UPDATE OR DELETE ON identity_state.identity_audit_event
        FOR EACH ROW EXECUTE FUNCTION identity_state.reject_audit_mutation()`,
      `DROP TRIGGER IF EXISTS tenant_control_audit_immutable ON identity_state.tenant_control_audit`,
      `CREATE TRIGGER tenant_control_audit_immutable
        BEFORE UPDATE OR DELETE ON identity_state.tenant_control_audit
        FOR EACH ROW EXECUTE FUNCTION identity_state.reject_audit_mutation()`,
      `CREATE TABLE IF NOT EXISTS identity_state.organization_relationship (
        tenant_id text NOT NULL,
        relationship_id uuid NOT NULL,
        identity_id uuid NOT NULL,
        organization_ref text NOT NULL,
        relationship_state text NOT NULL CHECK (relationship_state IN ('active','suspended','ended')),
        role_refs text[] NOT NULL DEFAULT '{}',
        relationship_version bigint NOT NULL DEFAULT 1 CHECK (relationship_version > 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, relationship_id),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id)
      )`,
      `CREATE INDEX IF NOT EXISTS organization_relationship_identity_idx
        ON identity_state.organization_relationship (tenant_id, identity_id, relationship_state)`,
      `CREATE TABLE IF NOT EXISTS identity_state.proofing_decision_reference (
        tenant_id text NOT NULL,
        decision_ref_id uuid NOT NULL,
        identity_id uuid NOT NULL,
        provider_ref text NOT NULL,
        decision_ref text NOT NULL,
        outcome text NOT NULL CHECK (outcome IN ('approved','rejected','review_required','expired')),
        assurance_level text,
        decided_at timestamptz NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, decision_ref_id),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id),
        UNIQUE (tenant_id, provider_ref, decision_ref)
      )`,
      `CREATE TABLE IF NOT EXISTS identity_state.privacy_request (
        tenant_id text NOT NULL,
        privacy_request_id uuid NOT NULL,
        identity_id uuid NOT NULL,
        request_type text NOT NULL CHECK (request_type IN ('export','deletion','rectification')),
        request_state text NOT NULL CHECK (request_state IN ('received','processing','completed','rejected','held')),
        requested_at timestamptz NOT NULL DEFAULT now(),
        completed_at timestamptz,
        completion_ref text,
        PRIMARY KEY (tenant_id, privacy_request_id),
        FOREIGN KEY (tenant_id, identity_id)
          REFERENCES identity_state.identity(tenant_id, identity_id)
      )`,
      `CREATE INDEX IF NOT EXISTS privacy_request_identity_idx
        ON identity_state.privacy_request (tenant_id, identity_id, requested_at DESC)`,
      `ALTER TABLE identity_state.tenant_registry ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.tenant_registry FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.tenant_registry`,
      `CREATE POLICY tenant_isolation ON identity_state.tenant_registry USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.tenant_control_audit ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.tenant_control_audit FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.tenant_control_audit`,
      `CREATE POLICY tenant_isolation ON identity_state.tenant_control_audit USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.identity ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.identity FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.identity`,
      `CREATE POLICY tenant_isolation ON identity_state.identity USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.registration_request ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.registration_request FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.registration_request`,
      `CREATE POLICY tenant_isolation ON identity_state.registration_request USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.identity_identifier_index ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.identity_identifier_index FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.identity_identifier_index`,
      `CREATE POLICY tenant_isolation ON identity_state.identity_identifier_index USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.identity_audit_event ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.identity_audit_event FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.identity_audit_event`,
      `CREATE POLICY tenant_isolation ON identity_state.identity_audit_event USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.organization_relationship ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.organization_relationship FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.organization_relationship`,
      `CREATE POLICY tenant_isolation ON identity_state.organization_relationship USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.proofing_decision_reference ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.proofing_decision_reference FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.proofing_decision_reference`,
      `CREATE POLICY tenant_isolation ON identity_state.proofing_decision_reference USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.privacy_request ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.privacy_request FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS tenant_isolation ON identity_state.privacy_request`,
      `CREATE POLICY tenant_isolation ON identity_state.privacy_request USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
      `ALTER TABLE identity_state.tenant_client_binding ENABLE ROW LEVEL SECURITY`,
      `ALTER TABLE identity_state.tenant_client_binding FORCE ROW LEVEL SECURITY`,
      `DROP POLICY IF EXISTS caller_binding_isolation ON identity_state.tenant_client_binding`,
      `CREATE POLICY caller_binding_isolation ON identity_state.tenant_client_binding
        USING (principal_arn = current_setting('app.principal_arn', true))
        WITH CHECK (principal_arn = current_setting('app.principal_arn', true))`,
      `REVOKE ALL ON SCHEMA identity_state FROM PUBLIC`,
      `GRANT USAGE ON SCHEMA identity_state TO dii_state_runtime`,
      `GRANT SELECT ON identity_state.tenant_registry, identity_state.tenant_client_binding TO dii_state_runtime`,
      `GRANT SELECT, INSERT ON identity_state.identity TO dii_state_runtime`,
      `GRANT UPDATE (lifecycle_state,identity_version,updated_at) ON identity_state.identity TO dii_state_runtime`,
      `GRANT SELECT, INSERT ON identity_state.registration_request TO dii_state_runtime`,
      `GRANT UPDATE (outcome,identity_id,subject_ref,completed_at) ON identity_state.registration_request TO dii_state_runtime`,
      `GRANT SELECT, INSERT ON identity_state.identity_identifier_index TO dii_state_runtime`,
      `GRANT SELECT, INSERT ON identity_state.identity_audit_event TO dii_state_runtime`,
      `GRANT USAGE, SELECT ON SEQUENCE identity_state.identity_audit_event_event_sequence_seq TO dii_state_runtime`
    ]
  }
];
