CREATE TABLE settings_approval (
    application_id text NOT NULL REFERENCES application (id),
    operation_id uuid NOT NULL,
    requester_id uuid NOT NULL REFERENCES person (id),
    requester_subject text NOT NULL,
    approver_id uuid REFERENCES person (id),
    approver_subject text,
    category text NOT NULL,
    expected_version bigint NOT NULL CHECK (expected_version >= 0),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    summary jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'executing', 'applied', 'failed', 'rejected')),
    expires_at timestamptz,
    receipt jsonb,
    PRIMARY KEY (application_id, operation_id),
    CHECK (approver_id IS DISTINCT FROM requester_id),
    CHECK (status = 'pending' OR (approver_id IS NOT NULL AND approver_subject IS NOT NULL AND expires_at IS NOT NULL)),
    CHECK ((status IN ('applied', 'failed', 'rejected')) = (receipt IS NOT NULL))
);

CREATE INDEX settings_approval_executing ON settings_approval (application_id, requester_id, approver_id)
    WHERE status = 'executing';
