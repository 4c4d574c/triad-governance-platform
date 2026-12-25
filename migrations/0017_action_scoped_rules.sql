-- Grants and policy rules become action-scoped so an application can be
-- onboarded by configuration for any action it declares.
ALTER TABLE workspace_read_rule
    ADD COLUMN action text NOT NULL DEFAULT 'workspace.read'
        CHECK (length(action) BETWEEN 1 AND 100);

DO $$
DECLARE
    target text;
BEGIN
    SELECT conname INTO target
    FROM pg_constraint
    WHERE conrelid = 'workspace_read_rule'::regclass
      AND contype = 'u'
      AND pg_get_constraintdef(oid) ILIKE '%application_id%person_id%effect%scope%';
    IF target IS NOT NULL THEN
        EXECUTE format('ALTER TABLE workspace_read_rule DROP CONSTRAINT %I', target);
    END IF;
END $$;

ALTER TABLE workspace_read_rule
    ADD CONSTRAINT workspace_read_rule_unique
    UNIQUE (application_id, person_id, action, effect, scope);

ALTER TABLE policy_rule
    ADD COLUMN action text NOT NULL DEFAULT 'workspace.read'
        CHECK (length(action) BETWEEN 1 AND 100);
ALTER TABLE policy_rule DROP CONSTRAINT policy_rule_pkey;
ALTER TABLE policy_rule ADD PRIMARY KEY (application_id, action, id, state);

ALTER TABLE governance_approval
    ADD COLUMN grant_action text NOT NULL DEFAULT 'workspace.read'
        CHECK (length(grant_action) BETWEEN 1 AND 100);

ALTER TABLE authorization_level_policy
    ADD COLUMN action text NOT NULL DEFAULT 'workspace.read'
        CHECK (length(action) BETWEEN 1 AND 100);
ALTER TABLE authorization_level_policy DROP CONSTRAINT authorization_level_policy_pkey;
ALTER TABLE authorization_level_policy ADD PRIMARY KEY (application_id, action, effect, scope_kind);

ALTER TABLE authorization_level_change
    ADD COLUMN action text NOT NULL DEFAULT 'workspace.read'
        CHECK (length(action) BETWEEN 1 AND 100);
