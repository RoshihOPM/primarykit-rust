//! PostgreSQL fixed-window rate limiter shared by all application instances.
//!
//! Invariants:
//! - **Atomic:** one upsert takes the row lock, so N concurrent [`check`] calls
//!   on one key with limit L yield exactly L `Allowed` in a window, across all
//!   instances sharing the database. Denied calls are counted too.
//! - **Fail closed:** every database failure is `Err(RateLimitError::Database)`.
//!   Callers must deny (HTTP 503). There is no in-memory fallback.
//! - `check` takes the pool, not a transaction: a hit must persist even when
//!   the caller's business transaction rolls back.
//! - Only the SHA-256 digest of scope and identity is stored. Do not log
//!   identities. Identity must come from trusted data, never from a raw
//!   `X-Forwarded-For` header.
//! - A window's expiry is fixed when it opens, so a changed `window_seconds`
//!   applies from the next window. After a window is shortened,
//!   `retry_after_seconds` is capped at the new length and can understate the
//!   wait until buckets opened with the old length expire.
//! - Fixed window: up to 2x the limit can pass across a window boundary. Each
//!   check writes a row, so this is not an edge or DDoS limiter.
//! - [`purge_expired`] may race with `check`; a deleted bucket is re-inserted.

use sha2::{Digest, Sha256};
use sqlx::PgPool;
use thiserror::Error;

pub const MAX_REQUESTS: u32 = 1_000_000;
pub const MAX_WINDOW_SECONDS: u32 = 86_400;

const MAX_SCOPE_BYTES: usize = 100;
const MAX_IDENTITY_BYTES: usize = 512;
const MAX_PURGE_BATCH: i64 = 10_000;

#[derive(Debug, Error)]
pub enum RateLimitError {
    #[error("invalid rate limit scope, identity or limit")]
    InvalidInput,
    /// Callers MUST treat this as a denial (HTTP 503), never as permission.
    #[error("rate limiter unavailable")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    max_requests: u32,
    window_seconds: u32,
}

impl Limit {
    /// Requires `1..=MAX_REQUESTS` requests per `1..=MAX_WINDOW_SECONDS` seconds.
    pub const fn new(max_requests: u32, window_seconds: u32) -> Result<Self, RateLimitError> {
        if max_requests == 0
            || max_requests > MAX_REQUESTS
            || window_seconds == 0
            || window_seconds > MAX_WINDOW_SECONDS
        {
            return Err(RateLimitError::InvalidInput);
        }
        Ok(Self {
            max_requests,
            window_seconds,
        })
    }

    pub const fn max_requests(self) -> u32 {
        self.max_requests
    }

    pub const fn window_seconds(self) -> u32 {
        self.window_seconds
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed { remaining: u32 },
    Limited { retry_after_seconds: u64 },
}

impl Decision {
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

fn valid_scope(scope: &str) -> bool {
    (1..=MAX_SCOPE_BYTES).contains(&scope.len())
        && scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_./-".contains(&b))
}

fn valid_identity(identity: &str) -> bool {
    (1..=MAX_IDENTITY_BYTES).contains(&identity.len())
}

/// A scope cannot contain a newline, so this encoding is unambiguous.
fn key_hash(scope: &str, identity: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("{scope}\n{identity}").as_bytes())
    )
}

/// Counts one attempt for `identity` within `scope` and decides whether it is
/// allowed. Never call this inside a business transaction.
pub async fn check(
    pool: &PgPool,
    scope: &str,
    identity: &str,
    limit: Limit,
) -> Result<Decision, RateLimitError> {
    if !valid_scope(scope) || !valid_identity(identity) {
        return Err(RateLimitError::InvalidInput);
    }
    // statement_timestamp() makes both CASE branches see the same instant.
    let (hits, seconds_left): (i32, i64) = sqlx::query_as(
        "INSERT INTO rate_limit_buckets AS b (key_hash, hits, expires_at) \
         VALUES ($1, 1, statement_timestamp() + ($2::BIGINT * INTERVAL '1 second')) \
         ON CONFLICT (key_hash) DO UPDATE SET \
           hits = CASE WHEN b.expires_at <= statement_timestamp() THEN 1 \
                       ELSE LEAST(b.hits, 2147483646) + 1 END, \
           expires_at = CASE WHEN b.expires_at <= statement_timestamp() \
                       THEN statement_timestamp() + ($2::BIGINT * INTERVAL '1 second') \
                       ELSE b.expires_at END \
         RETURNING b.hits, \
           GREATEST(1, CEIL(EXTRACT(EPOCH FROM (b.expires_at - statement_timestamp()))))::BIGINT",
    )
    .bind(key_hash(scope, identity))
    .bind(i64::from(limit.window_seconds))
    .fetch_one(pool)
    .await?;

    Ok(decide(hits, seconds_left, limit))
}

fn decide(hits: i32, seconds_left: i64, limit: Limit) -> Decision {
    let spare = i64::from(limit.max_requests) - i64::from(hits);
    match u32::try_from(spare) {
        Ok(remaining) => Decision::Allowed { remaining },
        // A statement that waited on the row lock can be older than the window
        // it joins, so the database value is bounded to the call's window. After
        // a window is shortened this understates an older bucket's real wait.
        Err(_) => Decision::Limited {
            retry_after_seconds: u64::try_from(seconds_left)
                .unwrap_or(1)
                .clamp(1, u64::from(limit.window_seconds)),
        },
    }
}

/// Deletes up to `batch` (`1..=10_000`) expired buckets, oldest first. The
/// application schedules this; buckets locked by a concurrent check are skipped.
pub async fn purge_expired(pool: &PgPool, batch: i64) -> Result<u64, RateLimitError> {
    if !(1..=MAX_PURGE_BATCH).contains(&batch) {
        return Err(RateLimitError::InvalidInput);
    }
    // MATERIALIZED runs the locking LIMIT once. As an IN subquery, stale planner
    // statistics can re-run it per row and delete more than `batch`.
    let result = sqlx::query(
        "WITH doomed AS MATERIALIZED (\
           SELECT key_hash FROM rate_limit_buckets \
           WHERE expires_at < statement_timestamp() \
           ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED) \
         DELETE FROM rate_limit_buckets AS b USING doomed WHERE b.key_hash = doomed.key_hash",
    )
    .bind(batch)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique(label: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        format!("{label}-{}-{nanos}", std::process::id())
    }

    async fn test_pool() -> Option<PgPool> {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return None;
        };
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .expect("test database");
        sqlx::migrate!().run(&pool).await.expect("migrations");
        Some(pool)
    }

    fn limit(max_requests: u32, window_seconds: u32) -> Limit {
        Limit::new(max_requests, window_seconds).expect("valid limit")
    }

    async fn attempt(pool: &PgPool, scope: &str, identity: &str, limit: Limit) -> Decision {
        check(pool, scope, identity, limit).await.expect("check")
    }

    async fn stored_hits(pool: &PgPool, scope: &str, identity: &str) -> Option<i32> {
        sqlx::query_scalar("SELECT hits FROM rate_limit_buckets WHERE key_hash = $1")
            .bind(key_hash(scope, identity))
            .fetch_optional(pool)
            .await
            .expect("hits")
    }

    /// The stored expiry as exact text, and the seconds left until it.
    async fn stored_expiry(pool: &PgPool, scope: &str, identity: &str) -> (String, f64) {
        sqlx::query_as(
            "SELECT expires_at::TEXT, \
             EXTRACT(EPOCH FROM (expires_at - statement_timestamp()))::DOUBLE PRECISION \
             FROM rate_limit_buckets WHERE key_hash = $1",
        )
        .bind(key_hash(scope, identity))
        .fetch_one(pool)
        .await
        .expect("expiry")
    }

    /// Purging is table-wide, so purge tests get a temporary table that shadows
    /// the shared one on their single connection. Autovacuum never analyzes it.
    async fn private_table_pool() -> Option<PgPool> {
        let shared = test_pool().await?;
        shared.close().await;
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect(&url)
            .await
            .expect("test database");
        sqlx::query(
            "CREATE TEMPORARY TABLE rate_limit_buckets (LIKE rate_limit_buckets INCLUDING ALL)",
        )
        .execute(&pool)
        .await
        .expect("private table");
        Some(pool)
    }

    /// Opens a bucket and moves its expiry to `day`, far in the past.
    async fn expired_bucket(pool: &PgPool, identity: &str, day: u32) {
        attempt(pool, "purge", identity, limit(5, 60)).await;
        sqlx::query(
            "UPDATE rate_limit_buckets \
             SET expires_at = TIMESTAMPTZ '2000-01-01' + $2 * INTERVAL '1 day' \
             WHERE key_hash = $1",
        )
        .bind(key_hash("purge", identity))
        .bind(i64::from(day))
        .execute(pool)
        .await
        .expect("expire");
    }

    #[test]
    fn limit_new_validates_bounds() {
        for (max, window) in [
            (0, 60),
            (1, 0),
            (MAX_REQUESTS + 1, 60),
            (1, MAX_WINDOW_SECONDS + 1),
        ] {
            assert!(matches!(
                Limit::new(max, window),
                Err(RateLimitError::InvalidInput)
            ));
        }
        for (max, window) in [(1, 1), (MAX_REQUESTS, MAX_WINDOW_SECONDS)] {
            let accepted = limit(max, window);
            assert_eq!(accepted.max_requests(), max);
            assert_eq!(accepted.window_seconds(), window);
        }
    }

    #[test]
    fn scope_and_identity_validation() {
        for scope in ["", &"s".repeat(101), "log in", "login\n"] {
            assert!(!valid_scope(scope), "{scope:?}");
        }
        for scope in ["login", "api:v1/orders.create", &"s".repeat(100)] {
            assert!(valid_scope(scope), "{scope:?}");
        }
        assert!(!valid_identity(""));
        assert!(!valid_identity(&"i".repeat(513)));
        assert!(valid_identity(&"i".repeat(512)));
        assert!(valid_identity("пользователь@example.test"));
    }

    #[test]
    fn key_hash_is_hex_digest_and_separates_scope_from_identity() {
        let hash = key_hash("login", "person@example.test");
        assert_eq!(hash.len(), 64);
        assert!(hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(!hash.contains("person"));
        assert_ne!(key_hash("a", "b:c"), key_hash("a:b", "c"));
        assert_eq!(hash, key_hash("login", "person@example.test"));
    }

    #[tokio::test]
    async fn check_rejects_invalid_input_without_writing() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let scope = format!("{} invalid", unique("scope"));
        let valid = unique("invalid-input");
        for (scope, identity) in [(scope.as_str(), valid.as_str()), (valid.as_str(), "")] {
            assert!(matches!(
                check(&pool, scope, identity, limit(1, 60)).await,
                Err(RateLimitError::InvalidInput)
            ));
            assert_eq!(stored_hits(&pool, scope, identity).await, None);
        }
    }

    #[tokio::test]
    async fn allows_up_to_limit_then_limits_with_retry_after() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("up-to-limit");
        let two = limit(2, 60);
        for remaining in [1, 0] {
            assert_eq!(
                attempt(&pool, "login", &identity, two).await,
                Decision::Allowed { remaining }
            );
        }
        for _ in 0..2 {
            let decision = attempt(&pool, "login", &identity, two).await;
            assert!(!decision.is_allowed());
            assert!(matches!(
                decision,
                Decision::Limited { retry_after_seconds } if (1..=60).contains(&retry_after_seconds)
            ));
        }
        assert_eq!(stored_hits(&pool, "login", &identity).await, Some(4));
    }

    #[tokio::test]
    async fn identity_is_not_stored_in_clear() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("ip:192.0.2.42");
        attempt(&pool, "login", &identity, limit(1, 60)).await;
        assert_eq!(stored_hits(&pool, "login", &identity).await, Some(1));
        let clear: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_buckets WHERE position($1 in key_hash) > 0",
        )
        .bind(&identity)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(clear, 0);
    }

    #[tokio::test]
    async fn scopes_and_identities_have_independent_buckets() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let x = unique("tenant-x");
        let y = unique("tenant-y");
        let one = limit(1, 60);
        assert!(attempt(&pool, "scope-a", &x, one).await.is_allowed());
        assert!(!attempt(&pool, "scope-a", &x, one).await.is_allowed());
        assert!(attempt(&pool, "scope-b", &x, one).await.is_allowed());
        assert!(attempt(&pool, "scope-a", &y, one).await.is_allowed());
    }

    #[tokio::test]
    async fn window_length_is_applied_and_expiry_is_fixed_when_opened() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("fixed-expiry");
        attempt(&pool, "login", &identity, limit(2, 60)).await;
        let (opened_until, seconds_left) = stored_expiry(&pool, "login", &identity).await;
        assert!(
            seconds_left > 50.0 && seconds_left <= 60.0,
            "{seconds_left}"
        );

        // One allowed and several denied calls, some with another window length.
        for window in [3600, 60, 3600] {
            attempt(&pool, "login", &identity, limit(2, window)).await;
            assert_eq!(
                stored_expiry(&pool, "login", &identity).await.0,
                opened_until
            );
        }
        // Documented caveat: a shortened window understates the real wait.
        assert_eq!(
            attempt(&pool, "login", &identity, limit(2, 1)).await,
            Decision::Limited {
                retry_after_seconds: 1
            }
        );
        let (still_until, seconds_left) = stored_expiry(&pool, "login", &identity).await;
        assert_eq!(still_until, opened_until);
        assert!(seconds_left > 50.0, "{seconds_left}");
    }

    #[tokio::test]
    async fn window_expiry_resets_counter() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("expiry");
        let two = limit(2, 60);
        for _ in 0..3 {
            attempt(&pool, "login", &identity, two).await;
        }
        sqlx::query(
            "UPDATE rate_limit_buckets \
             SET expires_at = statement_timestamp() - INTERVAL '1 second' WHERE key_hash = $1",
        )
        .bind(key_hash("login", &identity))
        .execute(&pool)
        .await
        .expect("expire");
        assert_eq!(
            attempt(&pool, "login", &identity, two).await,
            Decision::Allowed { remaining: 1 }
        );
        let (_, seconds_left) = stored_expiry(&pool, "login", &identity).await;
        assert!(
            seconds_left > 50.0 && seconds_left <= 60.0,
            "{seconds_left}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_checks_allow_exactly_the_limit() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("concurrent");
        let five = limit(5, 60);
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let pool = pool.clone();
                let identity = identity.clone();
                tokio::spawn(async move { attempt(&pool, "login", &identity, five).await })
            })
            .collect();
        let mut allowed = 0;
        let mut limited = 0;
        for task in tasks {
            if task.await.expect("task").is_allowed() {
                allowed += 1;
            } else {
                limited += 1;
            }
        }
        assert_eq!((allowed, limited), (5, 15));
        assert_eq!(stored_hits(&pool, "login", &identity).await, Some(20));
    }

    #[tokio::test]
    async fn fails_closed_when_database_is_unavailable() {
        let Some(pool) = test_pool().await else {
            return;
        };
        pool.close().await;
        let result = check(&pool, "login", &unique("closed"), limit(1, 60)).await;
        assert!(matches!(result, Err(RateLimitError::Database(_))));
    }

    #[tokio::test]
    async fn purge_validates_batch_and_removes_only_expired() {
        let Some(pool) = private_table_pool().await else {
            return;
        };
        for batch in [0, 10_001] {
            assert!(matches!(
                purge_expired(&pool, batch).await,
                Err(RateLimitError::InvalidInput)
            ));
        }
        let expired = unique("purge-expired");
        let live = unique("purge-live");
        expired_bucket(&pool, &expired, 0).await;
        attempt(&pool, "purge", &live, limit(5, 60)).await;
        assert_eq!(purge_expired(&pool, 1000).await.expect("purge"), 1);
        assert_eq!(stored_hits(&pool, "purge", &expired).await, None);
        assert_eq!(stored_hits(&pool, "purge", &live).await, Some(1));
    }

    #[tokio::test]
    async fn purge_deletes_at_most_batch_oldest_first() {
        let Some(pool) = private_table_pool().await else {
            return;
        };
        let newer = unique("purge-newer");
        let oldest = unique("purge-oldest");
        expired_bucket(&pool, &newer, 1).await;
        expired_bucket(&pool, &oldest, 0).await;
        assert_eq!(purge_expired(&pool, 1).await.expect("purge"), 1);
        assert_eq!(stored_hits(&pool, "purge", &oldest).await, None);
        assert_eq!(stored_hits(&pool, "purge", &newer).await, Some(1));
    }

    #[tokio::test]
    async fn purge_keeps_to_batch_with_stale_statistics() {
        let Some(pool) = private_table_pool().await else {
            return;
        };
        expired_bucket(&pool, &unique("stale-first"), 0).await;
        // The planner now believes the table holds a single row.
        sqlx::query("ANALYZE rate_limit_buckets")
            .execute(&pool)
            .await
            .expect("analyze");
        for day in 1..=20 {
            expired_bucket(&pool, &unique("stale-more"), day).await;
        }
        assert_eq!(purge_expired(&pool, 1).await.expect("purge"), 1);
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_buckets")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(left, 20);
    }

    #[tokio::test]
    async fn retry_after_never_exceeds_window_or_drops_below_one() {
        for seconds_left in [i64::MIN, 0, 1, 2, i64::MAX] {
            assert_eq!(
                decide(2, seconds_left, limit(1, 1)),
                Decision::Limited {
                    retry_after_seconds: 1
                }
            );
        }
        let Some(pool) = test_pool().await else {
            return;
        };
        let identity = unique("bounded-retry");
        attempt(&pool, "login", &identity, limit(1, 60)).await;
        assert!(matches!(
            attempt(&pool, "login", &identity, limit(1, 60)).await,
            Decision::Limited {
                retry_after_seconds: 1..=60
            }
        ));
    }
}
