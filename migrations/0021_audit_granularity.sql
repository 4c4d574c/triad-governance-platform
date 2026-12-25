-- Business access audit granularity is configured per application and action.
CREATE TABLE audit_policy (
    application_id text NOT NULL REFERENCES application (id),
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    granularity text NOT NULL CHECK (granularity IN ('full', 'denials', 'summary')),
    updated_by uuid NOT NULL REFERENCES person (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, action)
);

-- Counts kept instead of per-decision events when the granularity is summary.
CREATE TABLE audit_summary (
    application_id text NOT NULL,
    action text NOT NULL,
    outcome text NOT NULL,
    bucket timestamptz NOT NULL,
    count bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (application_id, action, outcome, bucket)
);
