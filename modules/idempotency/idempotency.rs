//! PostgreSQL command replay receipts inside the caller's transaction.
//!
//! Call [`begin`] in the transaction that performs the domain writes. On
//! [`Outcome::Fresh`] do the work, call [`Reservation::complete`] and commit.
//! On [`Outcome::Replayed`] return the stored bytes and perform no writes.
//!
//! Invariants and concurrency:
//! - The receipt, the response and the domain writes commit or roll back
//!   together; a rollback (or dropped transaction) releases the key.
//! - A concurrent `begin` for the same (scope, key) blocks on the primary key
//!   until the first transaction ends, then replays (commit) or runs
//!   (rollback). This requires READ COMMITTED, the PostgreSQL default. Under
//!   REPEATABLE READ or SERIALIZABLE the loser gets a serialization error
//!   (SQLSTATE 40001) and must retry the whole transaction.
//! - `scope` MUST be derived by trusted server code from the authenticated
//!   actor, tenant and action, never from a client header alone. `key` is the
//!   client-supplied idempotency key. Scopes never see each other's receipts.
//! - The module hashes request bytes; the caller chooses a canonical encoding.
//!   Hash comparison is plain equality because the hash is not a secret.
//! - Only database effects in the transaction are protected; external side
//!   effects need an outbox. Keep it short: waiters hold a connection.
//! - Responses are stored in plaintext: do not store secrets, restrict access.

use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use thiserror::Error;

/// Limit for both the request and the stored response.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MIN_RETENTION_SECONDS: i64 = 3600;
/// Ten years of 365 days.
pub const MAX_RETENTION_SECONDS: i64 = 10 * 365 * 24 * 60 * 60;

const MAX_SCOPE_BYTES: usize = 160;
const MAX_KEY_BYTES: usize = 128;
const MAX_PURGE_BATCH: i64 = 10_000;

#[derive(Debug, Error)]
pub enum IdempotencyError {
    #[error("invalid idempotency scope, key or payload")]
    InvalidInput,
    #[error("idempotency key reused with a different request")]
    Conflict,
    #[error("idempotency receipt is missing or incomplete")]
    Incomplete,
    #[error("idempotency database failure")]
    Database(#[from] sqlx::Error),
}

/// No Debug/Serialize: a stored response may contain business data.
pub enum Outcome {
    Fresh(Reservation),
    Replayed(Vec<u8>),
}

/// Proof that [`begin`] inserted the receipt. Complete it on that same
/// transaction, before committing.
#[must_use = "complete the reservation before committing"]
pub struct Reservation {
    scope: String,
    key: String,
}

fn valid_name(value: &str, max_bytes: usize, punctuation: &[u8]) -> bool {
    (1..=max_bytes).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

pub fn valid_scope(value: &str) -> bool {
    valid_name(value, MAX_SCOPE_BYTES, b":_./-")
}

pub fn valid_key(value: &str) -> bool {
    valid_name(value, MAX_KEY_BYTES, b":_-")
}

/// Lowercase hexadecimal SHA-256 of the exact request bytes.
pub fn fingerprint(request: &[u8]) -> String {
    format!("{:x}", Sha256::digest(request))
}

/// Reserve (scope, key) or return the response already committed for it.
pub async fn begin(
    tx: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &str,
    request: &[u8],
) -> Result<Outcome, IdempotencyError> {
    if !valid_scope(scope) || !valid_key(key) || request.len() > MAX_PAYLOAD_BYTES {
        return Err(IdempotencyError::InvalidInput);
    }
    let request_hash = fingerprint(request);
    let inserted = sqlx::query(
        "INSERT INTO idempotency_receipts (scope, idempotency_key, request_hash) \
         VALUES ($1,$2,$3) ON CONFLICT (scope, idempotency_key) DO NOTHING \
         RETURNING request_hash",
    )
    .bind(scope)
    .bind(key)
    .bind(&request_hash)
    .fetch_optional(&mut **tx)
    .await?;
    if inserted.is_some() {
        return Ok(Outcome::Fresh(Reservation {
            scope: scope.to_owned(),
            key: key.to_owned(),
        }));
    }
    let stored: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT request_hash, response FROM idempotency_receipts \
         WHERE scope = $1 AND idempotency_key = $2",
    )
    .bind(scope)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await?;
    match stored {
        // Purged between the two statements.
        None => Err(IdempotencyError::Incomplete),
        Some((hash, _)) if hash != request_hash => Err(IdempotencyError::Conflict),
        Some((_, None)) => Err(IdempotencyError::Incomplete),
        Some((_, Some(response))) => Ok(Outcome::Replayed(response)),
    }
}

impl Reservation {
    /// Store the response. On any error the caller must roll back.
    pub async fn complete(
        self,
        tx: &mut Transaction<'_, Postgres>,
        response: &[u8],
    ) -> Result<(), IdempotencyError> {
        if response.len() > MAX_PAYLOAD_BYTES {
            return Err(IdempotencyError::InvalidInput);
        }
        let updated = sqlx::query(
            "UPDATE idempotency_receipts SET response = $3, completed_at = clock_timestamp() \
             WHERE scope = $1 AND idempotency_key = $2 AND completed_at IS NULL",
        )
        .bind(&self.scope)
        .bind(&self.key)
        .bind(response)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(IdempotencyError::Incomplete);
        }
        Ok(())
    }
}

/// Delete at most `batch` receipts older than the retention period. A key that
/// has been purged runs again, so retain receipts longer than clients retry.
/// The retention must be within [`MIN_RETENTION_SECONDS`] and
/// [`MAX_RETENTION_SECONDS`], and `batch` within 1..=10000.
pub async fn purge_older_than(
    pool: &PgPool,
    retention_seconds: i64,
    batch: i64,
) -> Result<u64, IdempotencyError> {
    if !(MIN_RETENTION_SECONDS..=MAX_RETENTION_SECONDS).contains(&retention_seconds)
        || !(1..=MAX_PURGE_BATCH).contains(&batch)
    {
        return Err(IdempotencyError::InvalidInput);
    }
    // MATERIALIZED runs the locking subquery once. As an `IN` subquery the
    // planner may re-run it for every outer row and delete more than `batch`.
    let deleted = sqlx::query(
        "WITH expired AS MATERIALIZED (\
         SELECT scope, idempotency_key FROM idempotency_receipts \
         WHERE created_at < clock_timestamp() - ($1::BIGINT * INTERVAL '1 second') \
         ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED) \
         DELETE FROM idempotency_receipts AS receipt USING expired \
         WHERE receipt.scope = expired.scope \
         AND receipt.idempotency_key = expired.idempotency_key",
    )
    .bind(retention_seconds)
    .bind(batch)
    .execute(pool)
    .await?;
    Ok(deleted.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const REQUEST: &[u8] = br#"{"sku":"a-1"}"#;
    const RESPONSE: &[u8] = br#"{"order_id":12}"#;

    async fn pool() -> Option<PgPool> {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return None;
        };
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect(&url)
            .await
            .expect("connect");
        sqlx::migrate!().run(&pool).await.expect("migrate");
        Some(pool)
    }

    fn unique(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        format!("{prefix}:{}-{nanos}", std::process::id())
    }

    async fn start(pool: &PgPool) -> Transaction<'static, Postgres> {
        pool.begin().await.expect("transaction")
    }

    async fn fresh(
        tx: &mut Transaction<'_, Postgres>,
        scope: &str,
        key: &str,
        request: &[u8],
    ) -> Reservation {
        match begin(tx, scope, key, request).await.expect("begin") {
            Outcome::Fresh(reservation) => reservation,
            Outcome::Replayed(_) => panic!("expected a fresh reservation"),
        }
    }

    async fn commit_receipt(pool: &PgPool, scope: &str, key: &str, response: &[u8]) {
        let mut tx = start(pool).await;
        let reservation = fresh(&mut tx, scope, key, REQUEST).await;
        reservation
            .complete(&mut tx, response)
            .await
            .expect("complete");
        tx.commit().await.expect("commit");
    }

    async fn replay(pool: &PgPool, scope: &str, key: &str) -> Vec<u8> {
        let mut tx = start(pool).await;
        match begin(&mut tx, scope, key, REQUEST).await.expect("begin") {
            Outcome::Replayed(response) => response,
            Outcome::Fresh(_) => panic!("expected a replay"),
        }
    }

    async fn failure(pool: &PgPool, scope: &str, key: &str, request: &[u8]) -> IdempotencyError {
        let mut tx = start(pool).await;
        match begin(&mut tx, scope, key, request).await {
            Err(error) => error,
            Ok(_) => panic!("expected begin to fail"),
        }
    }

    async fn rows(pool: &PgPool, scope: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM idempotency_receipts WHERE scope = $1")
            .bind(scope)
            .fetch_one(pool)
            .await
            .expect("count")
    }

    #[test]
    fn valid_scope_and_key_reject_invalid_input() {
        assert!(valid_scope("tenant-a:user-7:orders.create"));
        assert!(valid_scope("tenant/orders"));
        assert!(valid_scope(&"s".repeat(160)));
        assert!(!valid_scope(""));
        assert!(!valid_scope(&"s".repeat(161)));
        assert!(!valid_scope("tenant a"));
        assert!(!valid_scope("tenant-\u{e9}"));
        assert!(valid_key("req_1-A:2"));
        assert!(valid_key(&"k".repeat(128)));
        assert!(!valid_key(""));
        assert!(!valid_key(&"k".repeat(129)));
        assert!(!valid_key("a b"));
        assert!(!valid_key("a/b"));
        assert!(!valid_key("a.b"));
    }

    #[test]
    fn fingerprint_is_stable_lowercase_sha256() {
        assert_eq!(
            fingerprint(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(fingerprint(REQUEST), fingerprint(REQUEST));
        assert_ne!(fingerprint(REQUEST), fingerprint(RESPONSE));
        assert_eq!(fingerprint(REQUEST).len(), 64);
    }

    #[tokio::test]
    async fn begin_rejects_invalid_input_without_writing() {
        let Some(pool) = pool().await else { return };
        let scope = unique("invalid");
        let oversized = vec![0; MAX_PAYLOAD_BYTES + 1];
        let mut tx = start(&pool).await;
        for (bad_scope, key, request) in [
            (format!("{scope} x"), "key", REQUEST),
            (scope.clone(), "bad key", REQUEST),
            (scope.clone(), "key", oversized.as_slice()),
        ] {
            assert!(matches!(
                begin(&mut tx, &bad_scope, key, request).await,
                Err(IdempotencyError::InvalidInput)
            ));
        }
        tx.commit().await.expect("commit");
        assert_eq!(rows(&pool, &scope).await, 0);
        assert_eq!(rows(&pool, &format!("{scope} x")).await, 0);

        let mut tx = start(&pool).await;
        let _reservation = fresh(&mut tx, &scope, "key", &oversized[1..]).await;
        tx.rollback().await.expect("rollback");
    }

    #[tokio::test]
    async fn fresh_then_replay_returns_stored_bytes() {
        let Some(pool) = pool().await else { return };
        let scope = unique("replay");
        commit_receipt(&pool, &scope, "key", RESPONSE).await;
        assert_eq!(replay(&pool, &scope, "key").await, RESPONSE);
        assert_eq!(rows(&pool, &scope).await, 1);
    }

    #[tokio::test]
    async fn different_request_same_key_is_conflict() {
        let Some(pool) = pool().await else { return };
        let scope = unique("conflict");
        commit_receipt(&pool, &scope, "key", RESPONSE).await;
        assert!(matches!(
            failure(&pool, &scope, "key", b"other").await,
            IdempotencyError::Conflict
        ));
        assert_eq!(replay(&pool, &scope, "key").await, RESPONSE);
    }

    #[tokio::test]
    async fn rollback_releases_key() {
        let Some(pool) = pool().await else { return };
        let scope = unique("rollback");
        let mut tx = start(&pool).await;
        let reservation = fresh(&mut tx, &scope, "key", REQUEST).await;
        reservation
            .complete(&mut tx, RESPONSE)
            .await
            .expect("complete");
        tx.rollback().await.expect("rollback");
        assert_eq!(rows(&pool, &scope).await, 0);

        let mut tx = start(&pool).await;
        let _reservation = fresh(&mut tx, &scope, "key", REQUEST).await;
        drop(tx);

        // Blocks until the dropped transaction has been rolled back.
        commit_receipt(&pool, &scope, "key", RESPONSE).await;
        assert_eq!(rows(&pool, &scope).await, 1);
    }

    #[tokio::test]
    async fn incomplete_receipt_is_reported() {
        let Some(pool) = pool().await else { return };
        let scope = unique("incomplete");
        let mut tx = start(&pool).await;
        let _reservation = fresh(&mut tx, &scope, "key", REQUEST).await;
        tx.commit().await.expect("commit");
        assert!(matches!(
            failure(&pool, &scope, "key", REQUEST).await,
            IdempotencyError::Incomplete
        ));
        assert!(matches!(
            failure(&pool, &scope, "key", b"other").await,
            IdempotencyError::Conflict
        ));
    }

    #[tokio::test]
    async fn begin_twice_in_same_transaction_is_incomplete() {
        let Some(pool) = pool().await else { return };
        let scope = unique("twice");
        let mut tx = start(&pool).await;
        let _reservation = fresh(&mut tx, &scope, "key", REQUEST).await;
        assert!(matches!(
            begin(&mut tx, &scope, "key", REQUEST).await,
            Err(IdempotencyError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn complete_rejects_oversized_response_and_wrong_transaction() {
        let Some(pool) = pool().await else { return };
        let scope = unique("complete");
        let mut tx = start(&pool).await;
        let reservation = fresh(&mut tx, &scope, "big", REQUEST).await;
        assert!(matches!(
            reservation
                .complete(&mut tx, &vec![0; MAX_PAYLOAD_BYTES + 1])
                .await,
            Err(IdempotencyError::InvalidInput)
        ));
        tx.rollback().await.expect("rollback");

        let mut tx = start(&pool).await;
        let reservation = fresh(&mut tx, &scope, "wrong", REQUEST).await;
        let mut other = start(&pool).await;
        assert!(matches!(
            reservation.complete(&mut other, RESPONSE).await,
            Err(IdempotencyError::Incomplete)
        ));
        other.rollback().await.expect("rollback");
        tx.rollback().await.expect("rollback");

        let largest = vec![7; MAX_PAYLOAD_BYTES];
        commit_receipt(&pool, &scope, "max", &largest).await;
        assert_eq!(replay(&pool, &scope, "max").await, largest);
    }

    #[tokio::test]
    async fn empty_response_round_trips() {
        let Some(pool) = pool().await else { return };
        let scope = unique("empty");
        commit_receipt(&pool, &scope, "key", b"").await;
        assert!(replay(&pool, &scope, "key").await.is_empty());
    }

    #[tokio::test]
    async fn scopes_are_isolated() {
        let Some(pool) = pool().await else { return };
        let (first, second) = (unique("tenant-a"), unique("tenant-b"));
        commit_receipt(&pool, &first, "key", b"first").await;
        commit_receipt(&pool, &second, "key", b"second").await;
        assert_eq!(replay(&pool, &first, "key").await, b"first");
        assert_eq!(replay(&pool, &second, "key").await, b"second");
    }

    /// Returns (ran the operation, response bytes).
    async fn execute(pool: &PgPool, scope: &str, runs: &AtomicUsize) -> (bool, Vec<u8>) {
        let mut tx = start(pool).await;
        match begin(&mut tx, scope, "key", REQUEST).await.expect("begin") {
            Outcome::Fresh(reservation) => {
                let run = runs.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
                let response = format!("run-{run}").into_bytes();
                reservation
                    .complete(&mut tx, &response)
                    .await
                    .expect("complete");
                tx.commit().await.expect("commit");
                (true, response)
            }
            Outcome::Replayed(response) => (false, response),
        }
    }

    #[tokio::test]
    async fn concurrent_same_key_runs_operation_once() {
        let Some(pool) = pool().await else { return };
        let scope = unique("concurrent");
        let runs = AtomicUsize::new(0);
        let (first, second) =
            tokio::join!(execute(&pool, &scope, &runs), execute(&pool, &scope, &runs));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_ne!(first.0, second.0);
        assert_eq!(first.1, second.1);
        assert_eq!(rows(&pool, &scope).await, 1);
    }

    /// Poll until PostgreSQL reports the backend as blocked on a lock.
    async fn wait_until_blocked(pool: &PgPool, backend: i32) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let blocked: bool =
                    sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                        .bind(backend)
                        .fetch_one(pool)
                        .await
                        .expect("lock state");
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the second begin never blocked");
    }

    #[tokio::test]
    async fn concurrent_loser_proceeds_after_winner_rollback() {
        let Some(pool) = pool().await else { return };
        let scope = unique("loser");
        let mut winner = start(&pool).await;
        let _reservation = fresh(&mut winner, &scope, "key", REQUEST).await;

        let mut loser = start(&pool).await;
        let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *loser)
            .await
            .expect("backend pid");
        let waiting = tokio::spawn(async move {
            let outcome = begin(&mut loser, &scope, "key", REQUEST).await;
            matches!(outcome, Ok(Outcome::Fresh(_)))
        });
        wait_until_blocked(&pool, backend).await;
        assert!(!waiting.is_finished());

        winner.rollback().await.expect("rollback");
        let ran_fresh = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("loser stayed blocked")
            .expect("join");
        assert!(ran_fresh);
    }

    #[tokio::test]
    async fn purge_validates_and_deletes_only_old_rows() {
        let Some(pool) = pool().await else { return };
        for (retention, batch) in [
            (MIN_RETENTION_SECONDS - 1, 100),
            (MAX_RETENTION_SECONDS + 1, 100),
            (i64::MAX, 100),
            (86_400, 0),
            (86_400, 10_001),
        ] {
            assert!(matches!(
                purge_older_than(&pool, retention, batch).await,
                Err(IdempotencyError::InvalidInput)
            ));
        }
        // Both limits are accepted by PostgreSQL; nothing is ten years old.
        assert_eq!(
            purge_older_than(&pool, MAX_RETENTION_SECONDS, 10_000)
                .await
                .expect("longest retention"),
            0
        );
        let scope = unique("purge");
        commit_receipt(&pool, &scope, "old", RESPONSE).await;
        commit_receipt(&pool, &scope, "new", RESPONSE).await;
        sqlx::query(
            "UPDATE idempotency_receipts SET created_at = clock_timestamp() - INTERVAL '2 days' \
             WHERE scope = $1 AND idempotency_key = 'old'",
        )
        .bind(&scope)
        .execute(&pool)
        .await
        .expect("age receipt");

        purge_older_than(&pool, 86_400, 100).await.expect("purge");

        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT idempotency_key FROM idempotency_receipts WHERE scope = $1")
                .bind(&scope)
                .fetch_all(&pool)
                .await
                .expect("remaining");
        assert_eq!(remaining, ["new"]);
    }

    /// Add receipts that are two days old, numbered `first..=last`.
    async fn add_expired(pool: &PgPool, first: i32, last: i32) {
        sqlx::query(
            "INSERT INTO idempotency_receipts (scope, idempotency_key, request_hash, created_at) \
             SELECT 'stale', n::text, repeat('0', 64), clock_timestamp() - INTERVAL '2 days' \
             FROM generate_series($1::int, $2::int) AS n",
        )
        .bind(first)
        .bind(last)
        .execute(pool)
        .await
        .expect("add expired receipts");
    }

    /// Statistics that predate most rows make the planner favour a nested loop.
    /// A private schema keeps the purge away from the other tests' receipts.
    #[tokio::test]
    async fn purge_honours_batch_with_stale_statistics() {
        let Some(shared) = pool().await else { return };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let schema = format!("purge_{}_{nanos}", std::process::id());
        for statement in [
            format!("CREATE SCHEMA {schema}"),
            format!(
                "CREATE TABLE {schema}.idempotency_receipts \
                 (LIKE public.idempotency_receipts INCLUDING ALL)"
            ),
            // Autovacuum must not refresh the statistics during the test.
            format!("ALTER TABLE {schema}.idempotency_receipts SET (autovacuum_enabled = false)"),
        ] {
            sqlx::query(&statement)
                .execute(&shared)
                .await
                .expect("isolated table");
        }
        let options: PgConnectOptions = std::env::var("DATABASE_URL")
            .expect("database url")
            .parse()
            .expect("options");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("connect");

        add_expired(&pool, 1, 1).await;
        sqlx::query("ANALYZE idempotency_receipts")
            .execute(&pool)
            .await
            .expect("analyze");
        add_expired(&pool, 2, 21).await;

        for (batch, remaining) in [(1, 20), (5, 15)] {
            let deleted = purge_older_than(&pool, 86_400, batch).await.expect("purge");
            assert_eq!(deleted, batch as u64);
            assert_eq!(rows(&pool, "stale").await, remaining);
        }

        pool.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&shared)
            .await
            .expect("drop schema");
    }
}
