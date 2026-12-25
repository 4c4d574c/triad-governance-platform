CREATE TABLE mode_change (
    operation_id uuid PRIMARY KEY,
    from_mode text NOT NULL CHECK (from_mode IN ('strict', 'relaxed')),
    to_mode text NOT NULL CHECK (to_mode IN ('strict', 'relaxed')),
    before_state jsonb NOT NULL,
    after_state jsonb NOT NULL,
    reason text NOT NULL DEFAULT '',
    requester_id uuid NOT NULL REFERENCES person (id),
    requester_role text NOT NULL CHECK (requester_role IN ('system_admin', 'security_admin', 'audit_admin')),
    submitted_auth_version bigint NOT NULL CHECK (submitted_auth_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status text NOT NULL CHECK (status IN ('pending', 'applied', 'rejected', 'withdrawn')),
    approver_id uuid REFERENCES person (id),
    approver_role text CHECK (approver_role IN ('system_admin', 'security_admin', 'audit_admin')),
    same_person_cross_role boolean NOT NULL DEFAULT false,
    decision_reason text NOT NULL DEFAULT '',
    decided_at timestamptz,
    executed_at timestamptz,
    executed_auth_version bigint,
    CHECK (from_mode <> to_mode),
    CHECK (status IN ('pending', 'withdrawn') OR (approver_id IS NOT NULL AND approver_role IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (NOT same_person_cross_role OR (approver_id = requester_id AND approver_role IS DISTINCT FROM requester_role)),
    CHECK (status <> 'applied' OR (executed_at IS NOT NULL AND executed_auth_version IS NOT NULL))
);

CREATE UNIQUE INDEX mode_change_single_pending ON mode_change ((1)) WHERE status = 'pending';
CREATE INDEX mode_change_created ON mode_change (created_at DESC, operation_id);
