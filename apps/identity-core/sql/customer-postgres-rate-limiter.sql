-- Optional customer-owned PostgreSQL table for DII's distributed account-security limiter.
-- Apply manually as the customer database owner. DII never runs this DDL.
CREATE TABLE IF NOT EXISTS identity_account_security_rate_limits (
  bucket_key bytea PRIMARY KEY CHECK (octet_length(bucket_key) = 32),
  window_started_at timestamptz NOT NULL,
  attempts integer NOT NULL CHECK (attempts BETWEEN 1 AND 1000000),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS identity_account_security_rate_limits_expiry_idx
  ON identity_account_security_rate_limits (expires_at);
