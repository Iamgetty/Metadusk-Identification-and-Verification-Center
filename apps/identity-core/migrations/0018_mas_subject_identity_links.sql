CREATE TABLE IF NOT EXISTS mas_subject_identity_links (
  id text PRIMARY KEY,
  tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 256),
  mas_authority_id text NOT NULL CHECK (length(mas_authority_id) BETWEEN 1 AND 128),
  mas_subject_ref text NOT NULL CHECK (length(mas_subject_ref) BETWEEN 1 AND 512),
  identity_id text REFERENCES identities(id) ON DELETE RESTRICT,
  service_identity_id text REFERENCES service_identities(id) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  linked_by_identity_id text REFERENCES identities(id) ON DELETE SET NULL,
  evidence_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CONSTRAINT mas_subject_identity_links_exactly_one_principal
    CHECK ((identity_id IS NOT NULL)::integer + (service_identity_id IS NOT NULL)::integer = 1),
  CONSTRAINT mas_subject_identity_links_revocation_consistency
    CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR (status = 'active' AND revoked_at IS NULL)),
  CONSTRAINT mas_subject_identity_links_evidence_ref_length
    CHECK (evidence_ref IS NULL OR length(evidence_ref) BETWEEN 1 AND 512),
  CONSTRAINT mas_subject_identity_links_tenant_authority_subject_unique
    UNIQUE (tenant_id, mas_authority_id, mas_subject_ref)
);

CREATE UNIQUE INDEX IF NOT EXISTS mas_subject_identity_links_person_unique
  ON mas_subject_identity_links(tenant_id, mas_authority_id, identity_id)
  WHERE identity_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS mas_subject_identity_links_service_unique
  ON mas_subject_identity_links(tenant_id, mas_authority_id, service_identity_id)
  WHERE service_identity_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS mas_subject_identity_links_identity_status_idx
  ON mas_subject_identity_links(identity_id, status)
  WHERE identity_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS mas_subject_identity_links_service_status_idx
  ON mas_subject_identity_links(service_identity_id, status)
  WHERE service_identity_id IS NOT NULL;
