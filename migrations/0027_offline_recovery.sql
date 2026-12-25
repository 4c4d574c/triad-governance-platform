-- Two recovery contacts confirm the same one-time request with credentials that
-- were issued offline; the credentials are consumed by each completed recovery.
CREATE TABLE recovery_credential (
    person_id uuid PRIMARY KEY REFERENCES person (id),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    used_at timestamptz
);

CREATE TABLE recovery_request (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('reset_login', 'appoint_role')),
    target_person_id uuid NOT NULL REFERENCES person (id),
    target_role text CHECK (target_role IN ('system_admin', 'security_admin', 'audit_admin')),
    reason text NOT NULL DEFAULT '',
    created_by uuid NOT NULL REFERENCES person (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    confirmed_by uuid REFERENCES person (id),
    confirmed_at timestamptz,
    status text NOT NULL CHECK (status IN ('pending', 'applied')),
    executed_at timestamptz,
    result text NOT NULL DEFAULT '',
    CHECK ((kind = 'appoint_role' AND target_role IS NOT NULL)
        OR (kind = 'reset_login' AND target_role IS NULL)),
    CHECK (status <> 'applied' OR (confirmed_by IS NOT NULL AND confirmed_at IS NOT NULL AND executed_at IS NOT NULL)),
    CHECK (confirmed_by IS NULL OR confirmed_by <> created_by)
);

CREATE INDEX recovery_request_pending ON recovery_request (status, expires_at);
