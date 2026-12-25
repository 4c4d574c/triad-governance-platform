ALTER TABLE person ADD COLUMN revocation_pending boolean NOT NULL DEFAULT false
    CHECK (NOT revocation_pending OR NOT active);

ALTER TABLE application ADD COLUMN revocation_pending boolean NOT NULL DEFAULT false
    CHECK (NOT revocation_pending OR NOT active);

ALTER TABLE settings_approval ADD COLUMN reconcile_after timestamptz NOT NULL DEFAULT clock_timestamp();

CREATE INDEX settings_approval_reconciliation ON settings_approval (application_id, reconcile_after, operation_id)
    WHERE status = 'executing';
