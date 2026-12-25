-- Audit retention is an installation setting; expiry is applied by a management
-- command, and exports carry a digest so a restore can be verified.
ALTER TABLE installation
    ADD COLUMN audit_retention_days integer NOT NULL DEFAULT 365
        CHECK (audit_retention_days >= 0);
