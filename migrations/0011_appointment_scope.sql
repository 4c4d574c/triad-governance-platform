ALTER TABLE initial_appointment RENAME TO appointment;

ALTER TABLE appointment ADD COLUMN id uuid;
UPDATE appointment SET id = md5(role || person_id::text || clock_timestamp()::text)::uuid;
ALTER TABLE appointment ALTER COLUMN id SET NOT NULL;
ALTER TABLE appointment ADD COLUMN organization_id uuid REFERENCES organization (id);
ALTER TABLE appointment DROP CONSTRAINT initial_appointment_pkey;
ALTER TABLE appointment ADD PRIMARY KEY (id);
CREATE UNIQUE INDEX appointment_group_role ON appointment (role) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX appointment_scoped_role ON appointment (role, organization_id) WHERE organization_id IS NOT NULL;

DELETE FROM console_session;
ALTER TABLE console_session ADD COLUMN appointment_id uuid NOT NULL REFERENCES appointment (id);

ALTER TABLE appointment_change
    ADD COLUMN kind text NOT NULL DEFAULT 'group_replace'
        CHECK (kind IN ('group_replace', 'org_appoint', 'org_revoke')),
    ADD COLUMN organization_id uuid REFERENCES organization (id),
    ALTER COLUMN from_person_id DROP NOT NULL,
    ALTER COLUMN to_person_id DROP NOT NULL;

DO $$
DECLARE
    target text;
BEGIN
    SELECT conname INTO target
    FROM pg_constraint
    WHERE conrelid = 'appointment_change'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) ILIKE '%from_person_id <> to_person_id%';
    IF target IS NOT NULL THEN
        EXECUTE format('ALTER TABLE appointment_change DROP CONSTRAINT %I', target);
    END IF;
END $$;

ALTER TABLE appointment_change ADD CONSTRAINT appointment_change_shape CHECK (
    (kind = 'group_replace' AND organization_id IS NULL
        AND from_person_id IS NOT NULL AND to_person_id IS NOT NULL AND from_person_id <> to_person_id)
    OR (kind = 'org_appoint' AND organization_id IS NOT NULL
        AND from_person_id IS NULL AND to_person_id IS NOT NULL)
    OR (kind = 'org_revoke' AND organization_id IS NOT NULL
        AND from_person_id IS NOT NULL AND to_person_id IS NULL)
);

DROP INDEX appointment_change_pending_role;
CREATE UNIQUE INDEX appointment_change_pending_target ON appointment_change (
    role, COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid)
) WHERE status = 'pending';
