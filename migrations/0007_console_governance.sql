CREATE TABLE governance_approval (
    operation_id uuid PRIMARY KEY,
    action text NOT NULL CHECK (action IN ('workspace_rule.grant')),
    application_id text NOT NULL REFERENCES application (id),
    person_id uuid NOT NULL REFERENCES person (id),
    effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
    scope jsonb NOT NULL,
    before_state jsonb NOT NULL,
    after_state jsonb NOT NULL,
    reason text NOT NULL DEFAULT '',
    requester_id uuid NOT NULL REFERENCES person (id),
    requester_role text NOT NULL CHECK (requester_role IN ('system_admin', 'security_admin', 'audit_admin')),
    submitted_auth_version bigint NOT NULL CHECK (submitted_auth_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status text NOT NULL CHECK (status IN ('pending', 'applied', 'failed', 'rejected', 'withdrawn', 'revoked')),
    approver_id uuid REFERENCES person (id),
    approver_role text CHECK (approver_role IN ('system_admin', 'security_admin', 'audit_admin')),
    same_person_cross_role boolean NOT NULL DEFAULT false,
    decision_reason text NOT NULL DEFAULT '',
    decided_at timestamptz,
    rule_id uuid,
    executed_at timestamptz,
    executed_auth_version bigint,
    execution_error text NOT NULL DEFAULT '',
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    revoked_at timestamptz,
    revoked_by uuid REFERENCES person (id),
    revoked_role text CHECK (revoked_role IN ('system_admin', 'security_admin', 'audit_admin')),
    revoked_auth_version bigint,
    CHECK (status IN ('pending', 'withdrawn') OR (approver_id IS NOT NULL AND approver_role IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (NOT same_person_cross_role OR (approver_id = requester_id AND approver_role IS DISTINCT FROM requester_role)),
    CHECK (status NOT IN ('applied', 'revoked') OR (rule_id IS NOT NULL AND executed_at IS NOT NULL AND executed_auth_version IS NOT NULL)),
    CHECK (status <> 'revoked' OR (revoked_at IS NOT NULL AND revoked_auth_version IS NOT NULL))
);

CREATE INDEX governance_approval_created ON governance_approval (created_at DESC, operation_id);
CREATE INDEX governance_approval_status ON governance_approval (status, created_at DESC);
CREATE INDEX governance_approval_rule ON governance_approval (rule_id) WHERE rule_id IS NOT NULL;
CREATE INDEX audit_event_occurred ON audit_event (occurred_at DESC, id DESC);
CREATE INDEX audit_event_operation ON audit_event ((details->>'operation_id')) WHERE details ? 'operation_id';
CREATE INDEX audit_event_application ON audit_event ((details->>'application_id')) WHERE details ? 'application_id';
