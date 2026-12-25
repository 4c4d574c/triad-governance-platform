ALTER TABLE settings_approval
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN reason text NOT NULL DEFAULT '',
    ADD COLUMN decision_reason text NOT NULL DEFAULT '',
    ADD COLUMN requested_close text CHECK (requested_close IN ('rejected', 'withdrawn')),
    DROP CONSTRAINT settings_approval_status_check,
    DROP CONSTRAINT settings_approval_check1,
    DROP CONSTRAINT settings_approval_check2,
    ADD CONSTRAINT settings_approval_status_check CHECK (status IN
        ('pending', 'approved', 'executing', 'applied', 'failed', 'rejected', 'withdrawn')),
    ADD CONSTRAINT settings_approval_actor_check CHECK (status = 'pending' OR
        requested_close IS NOT NULL OR (approver_id IS NOT NULL AND approver_subject IS NOT NULL AND expires_at IS NOT NULL)),
    ADD CONSTRAINT settings_approval_receipt_check CHECK (
        (status IN ('applied', 'failed', 'rejected', 'withdrawn')) = (receipt IS NOT NULL)
    );
