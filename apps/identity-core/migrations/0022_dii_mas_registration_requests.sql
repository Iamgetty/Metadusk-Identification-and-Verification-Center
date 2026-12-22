CREATE TABLE IF NOT EXISTS dii_mas_registration_requests (
  mas_authority_id text NOT NULL,
  tenant_id text NOT NULL,
  client_id text NOT NULL,
  registration_request_ref text NOT NULL,
  request_fingerprint bytea NOT NULL CHECK(octet_length(request_fingerprint)=32),
  status text NOT NULL CHECK(status IN ('processing','complete')),
  principal_ref text REFERENCES identities(id) ON DELETE RESTRICT,
  subject_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT dii_mas_registration_once
    UNIQUE(mas_authority_id,tenant_id,client_id,registration_request_ref),
  CHECK(
    (status='processing' AND principal_ref IS NULL AND subject_ref IS NULL AND completed_at IS NULL)
    OR
    (status='complete' AND principal_ref IS NOT NULL AND subject_ref IS NOT NULL AND completed_at IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS dii_mas_registration_tenant_created_idx
  ON dii_mas_registration_requests(mas_authority_id,tenant_id,created_at DESC);
