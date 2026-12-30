-- tenant_id is the same TEXT identifier used by rbac_roles.tenant_id and api_keys.tenant_id.
-- It is immutable; membership changes lock the organization row and bump membership_epoch.
CREATE TABLE organizations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL UNIQUE CHECK (tenant_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    membership_epoch BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- RESTRICT: deleting a user or organization must not silently remove the last owner.
CREATE TABLE organization_memberships (
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    user_id BIGINT NOT NULL REFERENCES auth_users(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'manager', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, user_id)
);
CREATE INDEX organization_memberships_user_idx ON organization_memberships(user_id);
