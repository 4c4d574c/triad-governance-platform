-- Single manifest-only protocol:
--   * drop the per-application query capability enum (no Courtier/version 1-2);
--   * grants are action-scoped: rename workspace_read_rule to action_grant;
--   * manifests carry optional pushdown hints instead of filter gating, and no
--     longer declare a query capability;
--   * authorization level routing keys on (application, action, effect).

ALTER TABLE application DROP COLUMN workspace_query_capability;

ALTER TABLE workspace_read_rule RENAME TO action_grant;

DO $$
DECLARE
    constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'action_grant'::regclass
          AND conname LIKE 'workspace_read_rule%'
    LOOP
        EXECUTE format(
            'ALTER TABLE action_grant RENAME CONSTRAINT %I TO %I',
            constraint_name,
            replace(constraint_name, 'workspace_read_rule', 'action_grant')
        );
    END LOOP;
END $$;

ALTER TABLE action_grant ALTER COLUMN action DROP DEFAULT;
ALTER TABLE policy_rule ALTER COLUMN action DROP DEFAULT;
ALTER TABLE governance_approval ALTER COLUMN grant_action DROP DEFAULT;
ALTER TABLE authorization_level_policy ALTER COLUMN action DROP DEFAULT;
ALTER TABLE authorization_level_change ALTER COLUMN action DROP DEFAULT;

UPDATE application_capability
SET manifest = jsonb_set(
    manifest - 'query_capability',
    '{actions}',
    coalesce(
        (
            SELECT jsonb_agg(
                CASE
                    WHEN action ? 'filter'
                    THEN (action - 'filter') || jsonb_build_object('pushdown', action -> 'filter')
                    ELSE action
                END
                ORDER BY ord
            )
            FROM jsonb_array_elements(manifest -> 'actions')
                 WITH ORDINALITY AS entries(action, ord)
        ),
        '[]'::jsonb
    ),
    false
)
WHERE manifest ? 'query_capability'
   OR EXISTS (
       SELECT 1
       FROM jsonb_array_elements(manifest -> 'actions') AS action
       WHERE action ? 'filter'
   );

ALTER TABLE authorization_level_change DROP COLUMN scope_kind;

ALTER TABLE authorization_level_policy DROP CONSTRAINT authorization_level_policy_pkey;
DELETE FROM authorization_level_policy older
USING authorization_level_policy newer
WHERE older.application_id = newer.application_id
  AND older.action = newer.action
  AND older.effect = newer.effect
  AND (older.updated_at, older.operation_id) < (newer.updated_at, newer.operation_id);
ALTER TABLE authorization_level_policy DROP COLUMN scope_kind;
ALTER TABLE authorization_level_policy
    ADD PRIMARY KEY (application_id, action, effect);

UPDATE governance_approval SET action = 'grant.create' WHERE action = 'workspace_rule.grant';
ALTER TABLE governance_approval DROP CONSTRAINT governance_approval_action_check;
