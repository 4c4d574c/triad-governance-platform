-- Conditions move from the workspace-only shape to attribute predicates over
-- the attributes an application declares for the resource type.
CREATE FUNCTION triad_convert_scope(raw jsonb) RETURNS jsonb AS $$
    SELECT CASE raw->>'kind'
        WHEN 'workspace' THEN jsonb_build_object('all', jsonb_build_array(
            jsonb_build_object('op', 'eq', 'attribute', 'id', 'value', raw->'id')))
        WHEN 'organization' THEN jsonb_build_object('all', jsonb_build_array(
            jsonb_build_object('op', 'eq', 'attribute', 'organization_id', 'value', raw->'id')))
        WHEN 'owner' THEN jsonb_build_object('all', jsonb_build_array(
            jsonb_build_object('op', 'eq_subject', 'attribute', 'owner_subject')))
        WHEN 'active_member' THEN jsonb_build_object('all', jsonb_build_array(
            jsonb_build_object('op', 'eq', 'attribute', 'active_member', 'value', to_jsonb(true))))
        ELSE raw
    END
$$ LANGUAGE sql IMMUTABLE;

UPDATE workspace_read_rule SET scope = triad_convert_scope(scope) WHERE scope ? 'kind';
UPDATE policy_rule SET scope = triad_convert_scope(scope) WHERE scope ? 'kind';
UPDATE governance_approval SET scope = triad_convert_scope(scope) WHERE scope ? 'kind';

UPDATE governance_approval
SET before_state = jsonb_set(before_state, '{existing_rules}',
    (SELECT coalesce(jsonb_agg(jsonb_set(rule, '{scope}', triad_convert_scope(rule->'scope'))), '[]'::jsonb)
     FROM jsonb_array_elements(before_state->'existing_rules') AS rule))
WHERE before_state ? 'existing_rules';

UPDATE governance_approval
SET after_state = jsonb_set(after_state, '{scope}', triad_convert_scope(after_state->'scope'))
WHERE after_state ? 'scope';

DROP FUNCTION triad_convert_scope(jsonb);

-- The authorization level key is now the condition's attribute set, so it is no
-- longer restricted to the four workspace scope kinds.
DO $$
DECLARE
    target text;
BEGIN
    FOR target IN
        SELECT conname FROM pg_constraint
        WHERE conrelid IN ('authorization_level_policy'::regclass, 'authorization_level_change'::regclass)
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%scope_kind%'
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',
            (SELECT relname FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid WHERE c.conname = target), target);
    END LOOP;
END $$;

ALTER TABLE authorization_level_policy
    ADD CONSTRAINT authorization_level_policy_scope_kind_check CHECK (length(scope_kind) BETWEEN 1 AND 100);
ALTER TABLE authorization_level_change
    ADD CONSTRAINT authorization_level_change_scope_kind_check CHECK (length(scope_kind) BETWEEN 1 AND 100);
