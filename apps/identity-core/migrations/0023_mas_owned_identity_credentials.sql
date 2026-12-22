-- MAS owns authentication credentials. DII identity principals created through
-- the authenticated MAS registration authority must not receive placeholder
-- password verifiers or synthetic DII login credentials.
--
-- Existing first-party DII accounts retain their hashes unchanged. New
-- credential-free principals store NULL and cannot authenticate through the
-- legacy DII password path (verifyPassword rejects non-string hashes).
ALTER TABLE identities
  ALTER COLUMN password_hash DROP NOT NULL;
