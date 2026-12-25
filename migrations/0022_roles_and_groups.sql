-- Groups express cross-department membership; business roles bundle rules and
-- are granted to a person or a group, optionally scoped to an organization.
CREATE TABLE member_group (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE member_group_person (
    group_id uuid NOT NULL REFERENCES member_group (id) ON DELETE CASCADE,
    person_id uuid NOT NULL REFERENCES person (id),
    PRIMARY KEY (group_id, person_id)
);

CREATE TABLE business_role (
    application_id text NOT NULL REFERENCES application (id),
    id text NOT NULL CHECK (length(id) BETWEEN 1 AND 100),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, id)
);

CREATE TABLE business_role_rule (
    id uuid PRIMARY KEY,
    application_id text NOT NULL,
    role_id text NOT NULL,
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
    scope jsonb NOT NULL,
    FOREIGN KEY (application_id, role_id) REFERENCES business_role (application_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX business_role_rule_unique
    ON business_role_rule (application_id, role_id, action, effect, scope);

CREATE TABLE role_grant (
    id uuid PRIMARY KEY,
    application_id text NOT NULL,
    role_id text NOT NULL,
    subject_kind text NOT NULL CHECK (subject_kind IN ('person', 'group')),
    person_id uuid REFERENCES person (id),
    group_id uuid REFERENCES member_group (id),
    organization_id uuid REFERENCES organization (id),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (application_id, role_id) REFERENCES business_role (application_id, id) ON DELETE CASCADE,
    CHECK ((subject_kind = 'person' AND person_id IS NOT NULL AND group_id IS NULL)
        OR (subject_kind = 'group' AND group_id IS NOT NULL AND person_id IS NULL))
);

CREATE TABLE role_grant_change (
    operation_id uuid PRIMARY KEY,
    application_id text NOT NULL,
    role_id text NOT NULL,
    subject_kind text NOT NULL CHECK (subject_kind IN ('person', 'group')),
    person_id uuid REFERENCES person (id),
    group_id uuid REFERENCES member_group (id),
    organization_id uuid REFERENCES organization (id),
    expires_on text,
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
    grant_id uuid REFERENCES role_grant (id),
    CHECK (status IN ('pending', 'withdrawn') OR (approver_id IS NOT NULL AND approver_role IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (NOT same_person_cross_role OR (approver_id = requester_id AND approver_role IS DISTINCT FROM requester_role)),
    CHECK (status <> 'applied' OR (grant_id IS NOT NULL AND executed_at IS NOT NULL AND executed_auth_version IS NOT NULL))
);

CREATE UNIQUE INDEX role_grant_change_single_pending ON role_grant_change ((1)) WHERE status = 'pending';
