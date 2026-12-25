-- Ordinary people sign in to the platform as the unified identity entry.
-- console_account holds the credential; person_session stays separate from the
-- three-admin console sessions so ordinary people never gain console access.
ALTER TABLE console_account
    ADD COLUMN must_change_password boolean NOT NULL DEFAULT false;

CREATE TABLE person_session (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    person_id uuid NOT NULL REFERENCES person (id),
    expires_at timestamptz NOT NULL
);

CREATE INDEX person_session_expiry ON person_session (expires_at);
CREATE INDEX person_session_person ON person_session (person_id);
