-- Fixed-window counters. key_hash is SHA-256 of scope and identity; identities are never stored.
-- Within a window only hits changes, so updates stay HOT despite the expiry index.
CREATE TABLE rate_limit_buckets (
    key_hash CHAR(64) PRIMARY KEY,
    hits INTEGER NOT NULL CHECK (hits >= 1),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX rate_limit_buckets_expires_idx ON rate_limit_buckets(expires_at);
