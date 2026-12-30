-- A receipt commits or rolls back with the caller's business transaction.
-- Retention is application-owned: call idempotency::purge_older_than periodically.
CREATE TABLE idempotency_receipts (
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 160),
    idempotency_key TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
    request_hash CHAR(64) NOT NULL,
    response BYTEA CHECK (response IS NULL OR octet_length(response) <= 65536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ,
    PRIMARY KEY (scope, idempotency_key),
    CONSTRAINT idempotency_receipts_completion CHECK ((response IS NULL) = (completed_at IS NULL))
);
CREATE INDEX idempotency_receipts_created_idx ON idempotency_receipts(created_at);
