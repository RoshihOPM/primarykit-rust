-- Row first, bytes second: every file under the store root has a row here.
-- Only 'ready' rows are served; storage::purge reclaims 'pending' and 'deleted'.
CREATE TABLE storage_files (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    owner_user_id BIGINT NOT NULL REFERENCES auth_users(id) ON DELETE RESTRICT,
    object_name TEXT NOT NULL UNIQUE CHECK (object_name ~ '^[0-9a-f]{64}$'),
    original_name TEXT NOT NULL CHECK (char_length(original_name) BETWEEN 1 AND 255),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ready', 'deleted')),
    content_type TEXT CHECK (content_type IN ('image/png', 'image/jpeg', 'image/webp', 'application/pdf')),
    size_bytes BIGINT CHECK (size_bytes > 0),
    sha256 TEXT CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    deleted_at TIMESTAMPTZ,
    CONSTRAINT storage_files_metadata CHECK (status = 'pending'
        OR (content_type IS NOT NULL AND size_bytes IS NOT NULL AND sha256 IS NOT NULL)),
    CONSTRAINT storage_files_deleted_at CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);
CREATE INDEX storage_files_owner_idx ON storage_files (tenant_id, owner_user_id, id) WHERE status = 'ready';
CREATE INDEX storage_files_purge_idx ON storage_files (id) WHERE status <> 'ready';
