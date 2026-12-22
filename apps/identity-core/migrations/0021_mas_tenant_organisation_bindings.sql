CREATE TABLE IF NOT EXISTS mas_tenant_organisation_bindings (
  id text PRIMARY KEY,
  tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 256),
  mas_authority_id text NOT NULL CHECK (length(mas_authority_id) BETWEEN 1 AND 128),
  organisation_id text NOT NULL REFERENCES organisations(id) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  bound_by_identity_id text REFERENCES identities(id) ON DELETE SET NULL,
  evidence_ref text NOT NULL CHECK (length(evidence_ref) BETWEEN 1 AND 512),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CONSTRAINT mas_tenant_organisation_binding_revocation_consistency
    CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR (status = 'active' AND revoked_at IS NULL)),
  CONSTRAINT mas_tenant_organisation_binding_tenant_authority_unique
    UNIQUE (tenant_id, mas_authority_id)
);
CREATE INDEX IF NOT EXISTS mas_tenant_organisation_binding_org_status_idx
  ON mas_tenant_organisation_bindings(organisation_id, status);
