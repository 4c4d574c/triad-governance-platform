-- Platform single sign-on: the console issues a one-time code for a registered
-- redirect URI, and the application exchanges it for the person's identity.
CREATE TABLE application_redirect (
    application_id text NOT NULL REFERENCES application (id) ON DELETE CASCADE,
    uri text NOT NULL CHECK (length(uri) BETWEEN 1 AND 250),
    PRIMARY KEY (application_id, uri)
);

CREATE TABLE sso_code (
    code_digest bytea PRIMARY KEY CHECK (octet_length(code_digest) = 32),
    application_id text NOT NULL REFERENCES application (id),
    person_id uuid NOT NULL REFERENCES person (id),
    redirect_uri text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
