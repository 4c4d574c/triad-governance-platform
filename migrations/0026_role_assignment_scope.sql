-- The group declares which organizations may assign a business role; a branch
-- session may only grant roles opened to its own organization.
CREATE TABLE business_role_scope (
    application_id text NOT NULL,
    role_id text NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization (id),
    PRIMARY KEY (application_id, role_id, organization_id),
    FOREIGN KEY (application_id, role_id) REFERENCES business_role (application_id, id) ON DELETE CASCADE
);
