CREATE TABLE menu_item (
    application_id text NOT NULL REFERENCES application (id),
    id text NOT NULL CHECK (length(id) BETWEEN 1 AND 100),
    state text NOT NULL CHECK (state IN ('draft', 'published')),
    parent_id text,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    position integer NOT NULL CHECK (position >= 0),
    page text NOT NULL CHECK (length(page) BETWEEN 1 AND 250),
    visible_to text NOT NULL CHECK (visible_to IN ('all', 'organization')),
    organization_id uuid REFERENCES organization (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, id, state),
    FOREIGN KEY (application_id, parent_id, state)
        REFERENCES menu_item (application_id, id, state)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    CHECK ((visible_to = 'all' AND organization_id IS NULL)
        OR (visible_to = 'organization' AND organization_id IS NOT NULL))
);

CREATE INDEX menu_item_lookup ON menu_item (application_id, state, position, id);

CREATE TABLE menu_publication (
    application_id text PRIMARY KEY REFERENCES application (id),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    operation_id uuid,
    published_at timestamptz
);

CREATE TABLE menu_draft_state (
    application_id text PRIMARY KEY REFERENCES application (id),
    initialized_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE menu_change (
    operation_id uuid PRIMARY KEY,
    application_id text NOT NULL REFERENCES application (id),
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

CREATE UNIQUE INDEX menu_change_single_pending ON menu_change ((1)) WHERE status = 'pending';
CREATE INDEX menu_change_created ON menu_change (created_at DESC, operation_id);
