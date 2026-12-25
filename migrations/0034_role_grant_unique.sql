-- Cleanup indexes and role-grant invariants.
CREATE INDEX sso_code_expiry ON sso_code (expires_at) WHERE used_at IS NULL;
CREATE INDEX recovery_request_expiry ON recovery_request (expires_at) WHERE status = 'pending';
CREATE INDEX audit_summary_bucket ON audit_summary (bucket);

-- Remove exact duplicate grants before enforcing uniqueness. The newest row is
-- kept; grant semantics do not depend on which duplicate survives.
DELETE FROM role_grant a
USING role_grant b
WHERE a.ctid > b.ctid
  AND a.application_id = b.application_id
  AND a.role_id = b.role_id
  AND a.subject_kind = b.subject_kind
  AND a.person_id IS NOT DISTINCT FROM b.person_id
  AND a.group_id IS NOT DISTINCT FROM b.group_id
  AND a.organization_id IS NOT DISTINCT FROM b.organization_id;

CREATE UNIQUE INDEX role_grant_unique
    ON role_grant (
        application_id,
        role_id,
        subject_kind,
        COALESCE(person_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(group_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid)
    );

-- One pending grant change per application/role/scope instead of one globally.
DROP INDEX role_grant_change_single_pending;
CREATE UNIQUE INDEX role_grant_change_pending_scope
    ON role_grant_change (
        application_id,
        role_id,
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid)
    )
    WHERE status = 'pending';
