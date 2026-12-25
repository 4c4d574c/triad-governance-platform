CREATE TABLE application_capability (
    application_id text NOT NULL REFERENCES application (id),
    version bigint NOT NULL CHECK (version > 0),
    manifest jsonb NOT NULL,
    published_by uuid NOT NULL REFERENCES person (id),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, version)
);

CREATE INDEX application_capability_latest ON application_capability (application_id, version DESC);
