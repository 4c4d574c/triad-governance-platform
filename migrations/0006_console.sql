CREATE TABLE console_account (
    person_id uuid PRIMARY KEY REFERENCES person (id),
    password_salt bytea NOT NULL CHECK (octet_length(password_salt) = 16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32),
    attempt_minute timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);

CREATE TABLE console_session (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    person_id uuid NOT NULL REFERENCES console_account (person_id),
    role text NOT NULL CHECK (role IN ('system_admin', 'security_admin', 'audit_admin')),
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_session_expiry ON console_session (expires_at);
