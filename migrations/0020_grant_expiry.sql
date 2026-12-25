-- Grants may carry an expiry date; expired grants stop counting immediately.
ALTER TABLE workspace_read_rule ADD COLUMN expires_at timestamptz;

ALTER TABLE governance_approval ADD COLUMN grant_expires_on text
    CHECK (grant_expires_on IS NULL OR grant_expires_on ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$');
