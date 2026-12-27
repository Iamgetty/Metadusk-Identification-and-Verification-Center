-- Customer-applied schema for durable, tenant-scoped DII proofing decisions.
-- Stores references and evidence digests only; source evidence remains with its owner.
CREATE TABLE IF NOT EXISTS dii_proofing_decisions (
  tenant_id text NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  subject_ref text NOT NULL CHECK (length(subject_ref) BETWEEN 16 AND 256),
  decision_id text NOT NULL CHECK (length(decision_id) BETWEEN 16 AND 256),
  evidence_ref text NOT NULL CHECK (length(evidence_ref) BETWEEN 16 AND 256),
  evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
  decision text NOT NULL CHECK (decision IN ('approved','rejected','review')),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 128),
  assurance_level text NOT NULL CHECK (assurance_level IN ('low','substantial','high')),
  decided_at timestamptz NOT NULL,
  proofing_version bigint NOT NULL CHECK (proofing_version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, subject_ref),
  UNIQUE (tenant_id, decision_id)
);

CREATE INDEX IF NOT EXISTS dii_proofing_decisions_tenant_updated_idx
  ON dii_proofing_decisions (tenant_id, updated_at DESC);

-- A proofing reference resolves to at most one current subject per tenant.
CREATE UNIQUE INDEX IF NOT EXISTS dii_proofing_decisions_tenant_evidence_ref_uidx
  ON dii_proofing_decisions (tenant_id, evidence_ref);

CREATE TABLE IF NOT EXISTS dii_proofing_decision_idempotency (
  tenant_id text NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 256),
  request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
  result_json jsonb NOT NULL CHECK (jsonb_typeof(result_json) = 'object'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS dii_proofing_decision_idempotency_created_idx
  ON dii_proofing_decision_idempotency (created_at);

CREATE TABLE IF NOT EXISTS dii_proofing_decision_audit (
  audit_event_id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  subject_ref text NOT NULL,
  decision_id text NOT NULL,
  evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
  decision text NOT NULL CHECK (decision IN ('approved','rejected','review')),
  assurance_level text NOT NULL CHECK (assurance_level IN ('low','substantial','high')),
  proofing_version bigint NOT NULL CHECK (proofing_version >= 1),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, subject_ref)
    REFERENCES dii_proofing_decisions (tenant_id, subject_ref)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS dii_proofing_decision_audit_subject_idx
  ON dii_proofing_decision_audit (tenant_id, subject_ref, occurred_at DESC);
