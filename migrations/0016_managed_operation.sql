CREATE TABLE managed_operation (
    operation_id uuid PRIMARY KEY,
    application_id text NOT NULL REFERENCES application (id),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 100),
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    target text NOT NULL CHECK (length(target) BETWEEN 1 AND 250),
    summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    expected_resource_version text,
    reason text NOT NULL DEFAULT '',
    requester_id uuid NOT NULL REFERENCES person (id),
    requester_role text NOT NULL CHECK (length(requester_role) BETWEEN 1 AND 100),
    approver_id uuid REFERENCES person (id),
    approver_role text CHECK (approver_role IN ('system_admin', 'security_admin', 'audit_admin')),
    same_person_cross_role boolean NOT NULL DEFAULT false,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'executing', 'applied', 'failed', 'rejected', 'withdrawn')),
    decision_reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    expires_at timestamptz,
    claimed_at timestamptz,
    receipt jsonb,
    receipt_at timestamptz,
    execution_error text NOT NULL DEFAULT '',
    submitted_auth_version bigint NOT NULL CHECK (submitted_auth_version > 0),
    executed_auth_version bigint,
    UNIQUE (application_id, idempotency_key),
    CHECK (status IN ('pending', 'withdrawn') OR (approver_id IS NOT NULL AND approver_role IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (NOT same_person_cross_role OR (approver_id = requester_id AND approver_role IS DISTINCT FROM requester_role)),
    CHECK (status NOT IN ('applied', 'failed') OR (receipt IS NOT NULL AND receipt_at IS NOT NULL))
);

CREATE INDEX managed_operation_queue ON managed_operation (status, created_at DESC, operation_id);
CREATE INDEX managed_operation_application ON managed_operation (application_id, created_at DESC);
