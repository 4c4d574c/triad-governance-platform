-- External identity sources push their users to the platform; bindings keep a
-- stable subject per source and can be rebound or merged under audit.
CREATE TABLE identity_source (
    id text PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 100),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE external_identity (
    source_id text NOT NULL REFERENCES identity_source (id),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 250),
    person_id uuid NOT NULL REFERENCES person (id),
    PRIMARY KEY (source_id, subject)
);
