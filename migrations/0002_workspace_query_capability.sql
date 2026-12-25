ALTER TABLE application
    ADD COLUMN workspace_query_capability smallint NOT NULL DEFAULT 1
    CHECK (workspace_query_capability IN (1, 2));
