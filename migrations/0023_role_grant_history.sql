-- Revoking a grant removes the grant row; the review record keeps the identifier
-- as history instead of blocking the delete.
DO $$
DECLARE
    target text;
BEGIN
    SELECT conname INTO target
    FROM pg_constraint
    WHERE conrelid = 'role_grant_change'::regclass
      AND contype = 'f'
      AND confrelid = 'role_grant'::regclass;
    IF target IS NOT NULL THEN
        EXECUTE format('ALTER TABLE role_grant_change DROP CONSTRAINT %I', target);
    END IF;
END $$;
