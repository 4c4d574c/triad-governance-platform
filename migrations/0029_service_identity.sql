-- A service identity may call the actions the group granted to the application
-- itself; policy rules may target the service subject.
CREATE TABLE application_service_action (
    application_id text NOT NULL REFERENCES application (id) ON DELETE CASCADE,
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    PRIMARY KEY (application_id, action)
);

DO $$
DECLARE
    target text;
BEGIN
    FOR target IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'policy_rule'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%subject_kind%'
    LOOP
        EXECUTE format('ALTER TABLE policy_rule DROP CONSTRAINT %I', target);
    END LOOP;
END $$;

ALTER TABLE policy_rule
    ADD CONSTRAINT policy_rule_subject_kind_check
    CHECK (subject_kind IN ('all', 'organization', 'service'));
