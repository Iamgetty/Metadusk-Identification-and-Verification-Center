CREATE TABLE IF NOT EXISTS mas_request_replay_markers (
  mas_authority_id text NOT NULL CHECK (length(mas_authority_id) BETWEEN 1 AND 128),
  key_id text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 256),
  correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 256),
  signature_created_at timestamptz NOT NULL,
  signature_expires_at timestamptz NOT NULL,
  request_body_sha256 bytea NOT NULL CHECK (octet_length(request_body_sha256) = 32),
  consumed_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT mas_request_replay_signature_window CHECK (signature_expires_at > signature_created_at),
  CONSTRAINT mas_request_replay_once UNIQUE (mas_authority_id, key_id, correlation_id)
);
CREATE INDEX IF NOT EXISTS mas_request_replay_expiry_idx
  ON mas_request_replay_markers(signature_expires_at);
