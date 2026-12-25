CREATE TABLE authorization_level_change (
    operation_id uuid PRIMARY KEY,
    application_id text NOT NULL REFERENCES application (id),
    effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
    scope_kind text NOT NULL CHECK (scope_kind IN ('workspace', 'organization', 'owner', 'active_member')),
    level text NOT NULL CHECK (level IN ('standard', 'high_risk', 'core')),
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
    CHECK (status IN ('pending', 'withdrawn') OR (approver_id IS NOT NULL AND approver_role IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (NOT same_person_cross_role OR (approver_id = requester_id AND approver_role IS DISTINCT FROM requester_role)),
    CHECK (status <> 'applied' OR (executed_at IS NOT NULL AND executed_auth_version IS NOT NULL))
);

CREATE UNIQUE INDEX authorization_level_change_single_pending ON authorization_level_change ((1)) WHERE status = 'pending';
CREATE INDEX authorization_level_change_created ON authorization_level_change (created_at DESC, operation_id);

CREATE TABLE authorization_level_policy (
    application_id text NOT NULL REFERENCES application (id),
    effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
    scope_kind text NOT NULL CHECK (scope_kind IN ('workspace', 'organization', 'owner', 'active_member')),
    level text NOT NULL CHECK (level IN ('standard', 'high_risk', 'core')),
    operation_id uuid NOT NULL REFERENCES authorization_level_change (operation_id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, effect, scope_kind)
);
