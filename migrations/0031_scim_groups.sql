-- SCIM groups are owned by the identity source that pushed them; groups created
-- in the console stay source-less.
ALTER TABLE member_group ADD COLUMN source_id text REFERENCES identity_source (id);
