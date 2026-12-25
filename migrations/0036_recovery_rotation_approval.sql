-- Recovery credential rotation must be requested by a system administrator and
-- approved by a security administrator. Credentials are generated only on
-- approval and are never stored in plaintext.
CREATE TABLE recovery_credential_rotation (
    operation_id uuid PRIMARY KEY,
    requester_id uuid NOT NULL REFERENCES person (id),
    requester_role text NOT NULL CHECK (requester_role = 'system_admin'),
    status text NOT NULL CHECK (status IN ('pending', 'applied', 'rejected', 'withdrawn')),
    approver_id uuid REFERENCES person (id),
    approver_role text CHECK (approver_role = 'security_admin'),
    reason text NOT NULL DEFAULT '',
    decision_reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    executed_at timestamptz,
    executed_auth_version bigint,
    CHECK (status <> 'applied' OR (approver_id IS NOT NULL AND decided_at IS NOT NULL
        AND executed_at IS NOT NULL AND executed_auth_version IS NOT NULL)),
    CHECK (status NOT IN ('rejected') OR (approver_id IS NOT NULL AND decided_at IS NOT NULL))
);

CREATE UNIQUE INDEX recovery_credential_rotation_pending
    ON recovery_credential_rotation ((1)) WHERE status = 'pending';
CREATE INDEX recovery_credential_rotation_created
    ON recovery_credential_rotation (created_at DESC, operation_id);
