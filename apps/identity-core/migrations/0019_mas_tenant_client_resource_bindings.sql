CREATE TABLE IF NOT EXISTS mas_tenant_client_resource_bindings (
  id text PRIMARY KEY,
  tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 256),
  mas_authority_id text NOT NULL CHECK (length(mas_authority_id) BETWEEN 1 AND 128),
  client_id text NOT NULL REFERENCES applications(client_id) ON DELETE RESTRICT,
  organisation_id text NOT NULL REFERENCES organisations(id) ON DELETE RESTRICT,
  audience text NOT NULL CHECK (length(audience) BETWEEN 1 AND 512 AND audience LIKE 'https://%'),
  resource text NOT NULL CHECK (length(resource) BETWEEN 1 AND 512 AND resource LIKE 'https://%'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  bound_by_identity_id text REFERENCES identities(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CONSTRAINT mas_tenant_client_resource_binding_revocation_consistency
    CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR (status = 'active' AND revoked_at IS NULL)),
  CONSTRAINT mas_tenant_client_resource_binding_tuple_unique
    UNIQUE (tenant_id, mas_authority_id, client_id, audience, resource)
);
CREATE INDEX IF NOT EXISTS mas_tenant_client_resource_binding_org_status_idx
  ON mas_tenant_client_resource_bindings(organisation_id, status);
CREATE INDEX IF NOT EXISTS mas_tenant_client_resource_binding_client_status_idx
  ON mas_tenant_client_resource_bindings(client_id, status);
