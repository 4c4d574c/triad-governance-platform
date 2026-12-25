-- Applications may rotate their Ed25519 signing key while the previous key
-- remains valid for a short transition window.
CREATE TABLE application_signing_key (
    application_id text NOT NULL REFERENCES application (id) ON DELETE CASCADE,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 250),
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    retired_at timestamptz,
    PRIMARY KEY (application_id, public_key)
);

CREATE INDEX application_signing_key_active
    ON application_signing_key (application_id, retired_at);

INSERT INTO application_signing_key (application_id, public_key, issuer, not_before)
SELECT id, signing_public_key, issuer, '-infinity'::timestamptz FROM application;
