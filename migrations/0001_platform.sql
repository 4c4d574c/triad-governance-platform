CREATE TABLE installation (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    name text NOT NULL,
    governance_mode text NOT NULL CHECK (governance_mode IN ('strict', 'relaxed')),
    authorization_version bigint NOT NULL DEFAULT 1 CHECK (authorization_version > 0)
);

CREATE TABLE organization (
    id uuid PRIMARY KEY,
    parent_id uuid REFERENCES organization (id),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160)
);

CREATE TABLE person (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 100),
    organization_id uuid REFERENCES organization (id),
    active boolean NOT NULL DEFAULT true
);

CREATE TABLE initial_appointment (
    role text PRIMARY KEY CHECK (role IN ('system_admin', 'security_admin', 'audit_admin')),
    person_id uuid NOT NULL REFERENCES person (id)
);

CREATE TABLE recovery_contact (
    person_id uuid PRIMARY KEY REFERENCES person (id)
);

CREATE TABLE application (
    id text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 100),
    active boolean NOT NULL DEFAULT true,
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 250),
    signing_public_key bytea NOT NULL CHECK (octet_length(signing_public_key) = 32),
    credential_digest bytea NOT NULL UNIQUE CHECK (octet_length(credential_digest) = 32)
);

CREATE TABLE identity_binding (
    application_id text NOT NULL REFERENCES application (id),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 250),
    person_id uuid NOT NULL REFERENCES person (id),
    PRIMARY KEY (application_id, subject)
);

CREATE TABLE workspace_read_rule (
    id uuid PRIMARY KEY,
    application_id text NOT NULL REFERENCES application (id),
    person_id uuid NOT NULL REFERENCES person (id),
    effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
    scope jsonb NOT NULL,
    UNIQUE (application_id, person_id, effect, scope)
);

CREATE TABLE audit_event (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    event_type text NOT NULL,
    target text NOT NULL,
    authorization_version bigint NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
