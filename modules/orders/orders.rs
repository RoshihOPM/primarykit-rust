//! Tenant orders: immutable line snapshots, server-computed totals and
//! guarded status transitions.
//!
//! - An order belongs to one tenant and one owner. Every query filters by
//!   tenant; owner functions also filter by owner, so a foreign order behaves
//!   as absent.
//! - Membership and roles are not checked here. Derive `tenant_id` from trusted
//!   data and authorise before calling; `transition`, `get_in_tenant` and
//!   `list_in_tenant` are not owner-checked.
//! - Unit prices are snapshots supplied by the server. Line totals and the
//!   order total are computed with checked arithmetic, never clamped, so
//!   `total_minor` is the sum of the lines.
//! - Lines never change after insert (database trigger). This module never
//!   updates the currency or total of an order.
//! - Only `placed -> paid`, `paid -> fulfilled` and `placed -> cancelled` exist.
//!   Each status write is one UPDATE guarded by the source status, so a
//!   concurrent command waits on the row lock and then matches nothing.
//! - An inactive owner cannot place or cancel and reads nothing through the
//!   owner functions. Commands check this at their start; a deactivation
//!   committed while a command runs does not block it.
//! - Commands run in the caller's transaction (READ COMMITTED). Commit on
//!   `Ok`; roll back on any `Err`.
//! - There is no built-in idempotency: wrap retried requests with the
//!   `idempotency` module.

use super::auth::AuthenticatedUser;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::HashSet;
use thiserror::Error;

pub const MAX_LINES: usize = 100;
pub const MAX_QUANTITY: i64 = 1_000_000;
pub const MAX_UNIT_PRICE_MINOR: i64 = 1_000_000_000_000;
pub const MAX_TOTAL_MINOR: i64 = 9_000_000_000_000_000;

/// `$1` = order id, `$2` = tenant_id, `$3` = owner id.
const GET_FOR_OWNER_SQL: &str =
    "SELECT o.id, o.owner_user_id, o.status, o.currency, o.total_minor \
    FROM orders o JOIN auth_users u ON u.id = o.owner_user_id AND u.is_active \
    WHERE o.id = $1 AND o.tenant_id = $2 AND o.owner_user_id = $3";

/// `$1` = order id, `$2` = tenant_id.
const GET_IN_TENANT_SQL: &str = "SELECT id, owner_user_id, status, currency, total_minor \
    FROM orders WHERE id = $1 AND tenant_id = $2";

/// `$1` = tenant_id, `$2` = owner id, `$3` = before id, `$4` = limit.
const LIST_FOR_OWNER_SQL: &str =
    "SELECT o.id, o.owner_user_id, o.status, o.currency, o.total_minor \
    FROM orders o JOIN auth_users u ON u.id = o.owner_user_id AND u.is_active \
    WHERE o.tenant_id = $1 AND o.owner_user_id = $2 AND o.id < $3 \
    ORDER BY o.id DESC LIMIT $4";

/// `$1` = tenant_id, `$2` = before id, `$3` = limit.
const LIST_IN_TENANT_SQL: &str = "SELECT id, owner_user_id, status, currency, total_minor \
    FROM orders WHERE tenant_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3";

#[derive(Debug, Error)]
pub enum OrderError {
    #[error("invalid order input")]
    InvalidInput,
    /// The owner account is missing or inactive.
    #[error("account may not manage orders")]
    Forbidden,
    /// No such order for this tenant (and owner).
    #[error("order not found")]
    NotFound,
    /// Arithmetic overflow or a total above `MAX_TOTAL_MINOR`.
    #[error("order total is too large")]
    TotalTooLarge,
    #[error("order cannot move from {} to {}", .from.as_str(), .to.as_str())]
    InvalidTransition { from: Status, to: Status },
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Placed,
    Paid,
    Fulfilled,
    Cancelled,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Placed => "placed",
            Self::Paid => "paid",
            Self::Fulfilled => "fulfilled",
            Self::Cancelled => "cancelled",
        }
    }

    /// Exact lowercase match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "placed" => Some(Self::Placed),
            "paid" => Some(Self::Paid),
            "fulfilled" => Some(Self::Fulfilled),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// The only status from which `self` may be entered; `None` for `Placed`.
    pub const fn required_source(self) -> Option<Status> {
        match self {
            Self::Placed => None,
            Self::Paid | Self::Cancelled => Some(Self::Placed),
            Self::Fulfilled => Some(Self::Paid),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOrderLine {
    pub sku: String,
    pub title: String,
    pub quantity: i64,
    pub unit_price_minor: i64,
}

/// Deliberately not `Deserialize`: build it on the server from trusted prices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOrder {
    pub currency: String,
    pub lines: Vec<NewOrderLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub id: i64,
    pub owner_user_id: i64,
    pub status: Status,
    pub currency: String,
    pub total_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderLine {
    pub line_no: i32,
    pub sku: String,
    pub title: String,
    pub quantity: i64,
    pub unit_price_minor: i64,
    pub line_total_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderDetail {
    pub order: Order,
    pub lines: Vec<OrderLine>,
}

type OrderRow = (i64, i64, String, String, i64);
type LineRow = (i32, String, String, i64, i64, i64);

fn valid_tenant_id(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_currency(value: &str) -> bool {
    value.len() == 3 && value.bytes().all(|b| b.is_ascii_uppercase())
}

fn normalize_sku(value: &str) -> Option<String> {
    let sku = value.trim().to_ascii_uppercase();
    let valid = (1..=80).contains(&sku.len())
        && sku.starts_with(|c: char| c.is_ascii_alphanumeric())
        && sku
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some(sku)
}

/// Validate, normalise and price an order. No I/O.
pub fn price(new: &NewOrder) -> Result<(Vec<OrderLine>, i64), OrderError> {
    if !valid_currency(&new.currency) || !(1..=MAX_LINES).contains(&new.lines.len()) {
        return Err(OrderError::InvalidInput);
    }
    let mut skus = HashSet::new();
    let mut lines = Vec::with_capacity(new.lines.len());
    let mut total: i64 = 0;
    for (line_no, line) in (1..).zip(&new.lines) {
        let sku = normalize_sku(&line.sku).ok_or(OrderError::InvalidInput)?;
        let title = line.title.trim();
        if !(1..=200).contains(&title.chars().count())
            || title.chars().any(char::is_control)
            || !(1..=MAX_QUANTITY).contains(&line.quantity)
            || !(0..=MAX_UNIT_PRICE_MINOR).contains(&line.unit_price_minor)
            || !skus.insert(sku.clone())
        {
            return Err(OrderError::InvalidInput);
        }
        let line_total = line
            .quantity
            .checked_mul(line.unit_price_minor)
            .ok_or(OrderError::TotalTooLarge)?;
        total = total
            .checked_add(line_total)
            .filter(|total| *total <= MAX_TOTAL_MINOR)
            .ok_or(OrderError::TotalTooLarge)?;
        lines.push(OrderLine {
            line_no,
            sku,
            title: title.to_owned(),
            quantity: line.quantity,
            unit_price_minor: line.unit_price_minor,
            line_total_minor: line_total,
        });
    }
    Ok((lines, total))
}

fn decode_status(value: &str) -> Result<Status, sqlx::Error> {
    Status::parse(value).ok_or_else(|| sqlx::Error::Decode("unknown order status".into()))
}

fn decode_order(row: OrderRow) -> Result<Order, sqlx::Error> {
    let (id, owner_user_id, status, currency, total_minor) = row;
    Ok(Order {
        id,
        owner_user_id,
        status: decode_status(&status)?,
        currency,
        total_minor,
    })
}

async fn require_active(
    tx: &mut Transaction<'_, Postgres>,
    owner: AuthenticatedUser,
) -> Result<(), OrderError> {
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auth_users WHERE id = $1 AND is_active)")
            .bind(owner.user_id())
            .fetch_one(&mut **tx)
            .await?;
    if active {
        Ok(())
    } else {
        Err(OrderError::Forbidden)
    }
}

/// Place an order for `owner` with prices the server trusts.
pub async fn place(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    owner: AuthenticatedUser,
    new: &NewOrder,
) -> Result<OrderDetail, OrderError> {
    if !valid_tenant_id(tenant_id) {
        return Err(OrderError::InvalidInput);
    }
    let (lines, total_minor) = price(new)?;
    require_active(tx, owner).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO orders (tenant_id, owner_user_id, currency, total_minor) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(tenant_id)
    .bind(owner.user_id())
    .bind(&new.currency)
    .bind(total_minor)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO order_lines \
         (order_id, line_no, sku, title, quantity, unit_price_minor, line_total_minor) \
         SELECT $1, * FROM UNNEST($2::INTEGER[], $3::TEXT[], $4::TEXT[], \
         $5::BIGINT[], $6::BIGINT[], $7::BIGINT[])",
    )
    .bind(id)
    .bind(lines.iter().map(|l| l.line_no).collect::<Vec<_>>())
    .bind(lines.iter().map(|l| l.sku.as_str()).collect::<Vec<_>>())
    .bind(lines.iter().map(|l| l.title.as_str()).collect::<Vec<_>>())
    .bind(lines.iter().map(|l| l.quantity).collect::<Vec<_>>())
    .bind(lines.iter().map(|l| l.unit_price_minor).collect::<Vec<_>>())
    .bind(lines.iter().map(|l| l.line_total_minor).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    Ok(OrderDetail {
        order: Order {
            id,
            owner_user_id: owner.user_id(),
            status: Status::Placed,
            currency: new.currency.clone(),
            total_minor,
        },
        lines,
    })
}

/// The owner cancels their own `placed` order.
pub async fn cancel(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    owner: AuthenticatedUser,
    order_id: i64,
) -> Result<Order, OrderError> {
    if !valid_tenant_id(tenant_id) || order_id <= 0 {
        return Err(OrderError::InvalidInput);
    }
    require_active(tx, owner).await?;
    let row: Option<OrderRow> = sqlx::query_as(
        "UPDATE orders SET status = 'cancelled', updated_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $2 AND owner_user_id = $3 AND status = 'placed' \
         RETURNING id, owner_user_id, status, currency, total_minor",
    )
    .bind(order_id)
    .bind(tenant_id)
    .bind(owner.user_id())
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(row) = row {
        return Ok(decode_order(row)?);
    }
    // A later statement, so it sees whatever a concurrent winner committed.
    let stored: String = sqlx::query_scalar(
        "SELECT status FROM orders WHERE id = $1 AND tenant_id = $2 AND owner_user_id = $3",
    )
    .bind(order_id)
    .bind(tenant_id)
    .bind(owner.user_id())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(OrderError::NotFound)?;
    Err(OrderError::InvalidTransition {
        from: decode_status(&stored)?,
        to: Status::Cancelled,
    })
}

/// Tenant-scoped staff or system command (payment webhook, back office).
/// NOT owner-checked: the caller authorises. `Placed` is not a valid target.
pub async fn transition(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    order_id: i64,
    to: Status,
) -> Result<Order, OrderError> {
    let Some(from) = to.required_source() else {
        return Err(OrderError::InvalidInput);
    };
    if !valid_tenant_id(tenant_id) || order_id <= 0 {
        return Err(OrderError::InvalidInput);
    }
    let row: Option<OrderRow> = sqlx::query_as(
        "UPDATE orders SET status = $3, updated_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $2 AND status = $4 \
         RETURNING id, owner_user_id, status, currency, total_minor",
    )
    .bind(order_id)
    .bind(tenant_id)
    .bind(to.as_str())
    .bind(from.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(row) = row {
        return Ok(decode_order(row)?);
    }
    let stored: String =
        sqlx::query_scalar("SELECT status FROM orders WHERE id = $1 AND tenant_id = $2")
            .bind(order_id)
            .bind(tenant_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(OrderError::NotFound)?;
    Err(OrderError::InvalidTransition {
        from: decode_status(&stored)?,
        to,
    })
}

/// Attach lines to a header that already passed its tenant (and owner) filter.
async fn detail(pool: &PgPool, row: Option<OrderRow>) -> Result<Option<OrderDetail>, OrderError> {
    let Some(row) = row else {
        return Ok(None);
    };
    let order = decode_order(row)?;
    let rows: Vec<LineRow> = sqlx::query_as(
        "SELECT line_no, sku, title, quantity, unit_price_minor, line_total_minor \
         FROM order_lines WHERE order_id = $1 ORDER BY line_no",
    )
    .bind(order.id)
    .fetch_all(pool)
    .await?;
    let lines = rows
        .into_iter()
        .map(
            |(line_no, sku, title, quantity, unit_price_minor, line_total_minor)| OrderLine {
                line_no,
                sku,
                title,
                quantity,
                unit_price_minor,
                line_total_minor,
            },
        )
        .collect();
    Ok(Some(OrderDetail { order, lines }))
}

fn decode_orders(rows: Vec<OrderRow>) -> Result<Vec<Order>, OrderError> {
    Ok(rows
        .into_iter()
        .map(decode_order)
        .collect::<Result<_, _>>()?)
}

fn valid_page(tenant_id: &str, before_id: i64, limit: i64) -> bool {
    valid_tenant_id(tenant_id) && before_id >= 1 && (1..=100).contains(&limit)
}

/// `None` covers a missing order, another tenant's or owner's order and an
/// inactive owner alike: answer 404 for all.
pub async fn get_for_owner(
    pool: &PgPool,
    tenant_id: &str,
    owner: AuthenticatedUser,
    order_id: i64,
) -> Result<Option<OrderDetail>, OrderError> {
    if !valid_tenant_id(tenant_id) || order_id <= 0 {
        return Ok(None);
    }
    let row: Option<OrderRow> = sqlx::query_as(GET_FOR_OWNER_SQL)
        .bind(order_id)
        .bind(tenant_id)
        .bind(owner.user_id())
        .fetch_optional(pool)
        .await?;
    detail(pool, row).await
}

/// The owner's orders, newest first. Pass `i64::MAX` for the first page and the
/// last returned id for the next one.
pub async fn list_for_owner(
    pool: &PgPool,
    tenant_id: &str,
    owner: AuthenticatedUser,
    before_id: i64,
    limit: i64,
) -> Result<Vec<Order>, OrderError> {
    if !valid_page(tenant_id, before_id, limit) {
        return Err(OrderError::InvalidInput);
    }
    let rows: Vec<OrderRow> = sqlx::query_as(LIST_FOR_OWNER_SQL)
        .bind(tenant_id)
        .bind(owner.user_id())
        .bind(before_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    decode_orders(rows)
}

/// Staff view of any order in the tenant; the caller authorises.
pub async fn get_in_tenant(
    pool: &PgPool,
    tenant_id: &str,
    order_id: i64,
) -> Result<Option<OrderDetail>, OrderError> {
    if !valid_tenant_id(tenant_id) || order_id <= 0 {
        return Ok(None);
    }
    let row: Option<OrderRow> = sqlx::query_as(GET_IN_TENANT_SQL)
        .bind(order_id)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    detail(pool, row).await
}

/// Staff list of the tenant's orders, newest first; the caller authorises.
pub async fn list_in_tenant(
    pool: &PgPool,
    tenant_id: &str,
    before_id: i64,
    limit: i64,
) -> Result<Vec<Order>, OrderError> {
    if !valid_page(tenant_id, before_id, limit) {
        return Err(OrderError::InvalidInput);
    }
    let rows: Vec<OrderRow> = sqlx::query_as(LIST_IN_TENANT_SQL)
        .bind(tenant_id)
        .bind(before_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    decode_orders(rows)
}

#[cfg(test)]
mod tests {
    use super::super::auth::{authenticate_session, create_session};
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const STATUSES: [Status; 4] = [
        Status::Placed,
        Status::Paid,
        Status::Fulfilled,
        Status::Cancelled,
    ];

    #[derive(Clone, Copy)]
    struct User {
        id: i64,
        actor: AuthenticatedUser,
    }

    async fn pool() -> Option<PgPool> {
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

    fn unique() -> String {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        format!("{nanos}-{}-{n}", std::process::id())
    }

    fn tenant() -> String {
        format!("ord-{}", unique())
    }

    async fn user(pool: &PgPool) -> User {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO auth_users(email,password_hash) VALUES ($1,'test') RETURNING id",
        )
        .bind(format!("ord-{}@example.invalid", unique()))
        .fetch_one(pool)
        .await
        .expect("user");
        let session = create_session(pool, id, 600).await.expect("session");
        let actor = authenticate_session(pool, &session)
            .await
            .expect("session lookup")
            .expect("actor");
        User { id, actor }
    }

    async fn deactivate(pool: &PgPool, user: User) {
        sqlx::query("UPDATE auth_users SET is_active = FALSE WHERE id = $1")
            .bind(user.id)
            .execute(pool)
            .await
            .expect("deactivate");
    }

    async fn begin(pool: &PgPool) -> Transaction<'static, Postgres> {
        pool.begin().await.expect("begin")
    }

    async fn finish<T>(
        tx: Transaction<'static, Postgres>,
        result: Result<T, OrderError>,
    ) -> Result<T, OrderError> {
        if result.is_ok() {
            tx.commit().await.expect("commit");
        } else {
            tx.rollback().await.expect("rollback");
        }
        result
    }

    fn line(sku: &str, quantity: i64, unit_price_minor: i64) -> NewOrderLine {
        NewOrderLine {
            sku: sku.to_owned(),
            title: format!("Item {sku}"),
            quantity,
            unit_price_minor,
        }
    }

    fn order(lines: Vec<NewOrderLine>) -> NewOrder {
        NewOrder {
            currency: "EUR".to_owned(),
            lines,
        }
    }

    fn simple() -> NewOrder {
        order(vec![line("A-1", 2, 150)])
    }

    /// Commits even after an error, so a partial write would be visible.
    async fn try_place(
        pool: &PgPool,
        tenant: &str,
        owner: User,
        new: &NewOrder,
    ) -> Result<OrderDetail, OrderError> {
        let mut tx = begin(pool).await;
        let result = place(&mut tx, tenant, owner.actor, new).await;
        tx.commit().await.expect("commit");
        result
    }

    async fn placed(pool: &PgPool, tenant: &str, owner: User) -> i64 {
        try_place(pool, tenant, owner, &simple())
            .await
            .expect("place")
            .order
            .id
    }

    async fn do_cancel(
        pool: &PgPool,
        tenant: &str,
        owner: User,
        id: i64,
    ) -> Result<Order, OrderError> {
        let mut tx = begin(pool).await;
        let result = cancel(&mut tx, tenant, owner.actor, id).await;
        finish(tx, result).await
    }

    async fn advance(
        pool: &PgPool,
        tenant: &str,
        id: i64,
        to: Status,
    ) -> Result<Order, OrderError> {
        let mut tx = begin(pool).await;
        let result = transition(&mut tx, tenant, id, to).await;
        finish(tx, result).await
    }

    async fn stored_status(pool: &PgPool, id: i64) -> String {
        sqlx::query_scalar("SELECT status FROM orders WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("status")
    }

    /// `updated_at` in microseconds since the epoch.
    async fn updated_at(pool: &PgPool, id: i64) -> i64 {
        sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM updated_at) * 1000000)::BIGINT FROM orders WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("updated_at")
    }

    async fn set_status(pool: &PgPool, id: i64, status: Status) {
        sqlx::query("UPDATE orders SET status = $2 WHERE id = $1")
            .bind(id)
            .bind(status.as_str())
            .execute(pool)
            .await
            .expect("set status");
    }

    async fn order_count(pool: &PgPool, tenant: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM orders WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .expect("count")
    }

    fn ids(orders: &[Order]) -> Vec<i64> {
        orders.iter().map(|o| o.id).collect()
    }

    async fn backend_pid(tx: &mut Transaction<'_, Postgres>) -> i32 {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut **tx)
            .await
            .expect("pid")
    }

    /// Return once PostgreSQL reports `waiter` blocked by a lock of `holder`.
    async fn wait_until_blocked(pool: &PgPool, waiter: i32, holder: i32) {
        for _ in 0..500 {
            let blocked: bool = sqlx::query_scalar("SELECT $2 = ANY(pg_blocking_pids($1))")
                .bind(waiter)
                .bind(holder)
                .fetch_one(pool)
                .await
                .expect("lock state");
            if blocked {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected a lock wait");
    }

    #[test]
    fn price_computes_totals_and_normalises_lines() {
        let mut first = line("  ab.c_d-1 ", 3, 250);
        first.title = "  Blue mug  ".to_owned();
        let (lines, total) = price(&order(vec![first, line("z9", 2, 5)])).expect("price");
        assert_eq!(total, 760);
        assert_eq!(
            lines[0],
            OrderLine {
                line_no: 1,
                sku: "AB.C_D-1".to_owned(),
                title: "Blue mug".to_owned(),
                quantity: 3,
                unit_price_minor: 250,
                line_total_minor: 750,
            }
        );
        assert_eq!((lines[1].line_no, lines[1].sku.as_str()), (2, "Z9"));
        assert_eq!(lines[1].line_total_minor, 10);
    }

    fn numbered(count: usize, quantity: i64, unit_price: i64) -> NewOrder {
        order(
            (0..count)
                .map(|i| line(&format!("S{i}"), quantity, unit_price))
                .collect(),
        )
    }

    #[test]
    fn price_rejects_invalid_input() {
        let invalid = |new: NewOrder| {
            assert!(
                matches!(price(&new), Err(OrderError::InvalidInput)),
                "{new:?}"
            );
        };
        for currency in ["usd", "US", "USDD", "", " EUR", "E1R"] {
            let mut new = simple();
            new.currency = currency.to_owned();
            invalid(new);
        }
        invalid(order(Vec::new()));
        invalid(numbered(MAX_LINES + 1, 1, 1));
        for quantity in [0, -1, MAX_QUANTITY + 1, i64::MIN, i64::MAX] {
            invalid(order(vec![line("A", quantity, 1)]));
        }
        for unit_price in [-1, MAX_UNIT_PRICE_MINOR + 1, i64::MIN, i64::MAX] {
            invalid(order(vec![line("A", 1, unit_price)]));
        }
        let long_sku = "A".repeat(81);
        for sku in ["", "  ", "-A", ".A", "A B", "A/B", "Ä", long_sku.as_str()] {
            invalid(order(vec![line(sku, 1, 1)]));
        }
        let long_title = "t".repeat(201);
        for title in ["", "   ", long_title.as_str(), "a\u{0}b", "a\nb"] {
            let mut bad = line("A", 1, 1);
            bad.title = title.to_owned();
            invalid(order(vec![bad]));
        }
        invalid(order(vec![line("ab", 1, 1), line(" AB ", 1, 1)]));

        // The bounds themselves are accepted.
        assert!(price(&numbered(MAX_LINES, 1, 1)).is_ok());
        assert!(price(&order(vec![line("A", MAX_QUANTITY, 0)])).is_ok());
        assert!(price(&order(vec![line("A", 1, MAX_UNIT_PRICE_MINOR)])).is_ok());
        let mut widest = line(&"A".repeat(80), 1, 1);
        widest.title = "é".repeat(200);
        assert!(price(&order(vec![widest])).is_ok());
    }

    #[test]
    fn price_never_overflows_or_clamps_the_total() {
        let huge = numbered(MAX_LINES, MAX_QUANTITY, MAX_UNIT_PRICE_MINOR);
        assert!(matches!(price(&huge), Err(OrderError::TotalTooLarge)));
        let mut exact = order(vec![line("A", 9_000, MAX_UNIT_PRICE_MINOR)]);
        assert_eq!(price(&exact).expect("limit").1, MAX_TOTAL_MINOR);
        exact.lines.push(line("B", 1, 1));
        assert!(matches!(price(&exact), Err(OrderError::TotalTooLarge)));
    }

    #[test]
    fn status_round_trips_and_has_one_source() {
        for (status, text, source) in [
            (Status::Placed, "placed", None),
            (Status::Paid, "paid", Some(Status::Placed)),
            (Status::Fulfilled, "fulfilled", Some(Status::Paid)),
            (Status::Cancelled, "cancelled", Some(Status::Placed)),
        ] {
            assert_eq!(status.as_str(), text);
            assert_eq!(Status::parse(text), Some(status));
            assert_eq!(status.required_source(), source);
        }
        assert_eq!(Status::parse("Paid"), None);
        assert!(matches!(
            decode_status("refunded"),
            Err(sqlx::Error::Decode(_))
        ));
    }

    #[tokio::test]
    async fn place_stores_what_the_server_computed() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let new = order(vec![line(" ab-1 ", 3, 250), line("cd", 2, 5)]);
        let detail = try_place(&pool, &t, owner, &new).await.expect("place");
        let header: (String, i64, String, String, i64) = sqlx::query_as(
            "SELECT tenant_id, owner_user_id, status, currency, total_minor \
             FROM orders WHERE id = $1",
        )
        .bind(detail.order.id)
        .fetch_one(&pool)
        .await
        .expect("header");
        assert_eq!(
            header,
            (t.clone(), owner.id, "placed".into(), "EUR".into(), 760)
        );
        let lines: Vec<LineRow> = sqlx::query_as(
            "SELECT line_no, sku, title, quantity, unit_price_minor, line_total_minor \
             FROM order_lines WHERE order_id = $1 ORDER BY line_no",
        )
        .bind(detail.order.id)
        .fetch_all(&pool)
        .await
        .expect("lines");
        assert_eq!(
            lines,
            vec![
                (1, "AB-1".into(), "Item  ab-1".into(), 3, 250, 750),
                (2, "CD".into(), "Item cd".into(), 2, 5, 10),
            ]
        );
        assert_eq!(lines.iter().map(|l| l.5).sum::<i64>(), header.4);
        assert_eq!(detail.order.status, Status::Placed);
        for read in [
            get_for_owner(&pool, &t, owner.actor, detail.order.id).await,
            get_in_tenant(&pool, &t, detail.order.id).await,
        ] {
            assert_eq!(read.expect("get").as_ref(), Some(&detail));
        }
    }

    #[tokio::test]
    async fn place_accepts_zero_prices_and_a_full_order() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let detail = try_place(&pool, &t, owner, &numbered(MAX_LINES, 1, 0))
            .await
            .expect("place");
        let stored: (i64, i64) = sqlx::query_as(
            "SELECT o.total_minor, count(*) FROM orders o \
             JOIN order_lines l ON l.order_id = o.id WHERE o.id = $1 GROUP BY o.id",
        )
        .bind(detail.order.id)
        .fetch_one(&pool)
        .await
        .expect("stored");
        assert_eq!(stored, (0, 100));
    }

    #[tokio::test]
    async fn invalid_input_writes_nothing() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let duplicate = order(vec![line("a", 1, 1), line("A", 1, 1)]);
        assert!(matches!(
            try_place(&pool, &t, owner, &duplicate).await,
            Err(OrderError::InvalidInput)
        ));
        let large = order(vec![line("A", MAX_QUANTITY, MAX_UNIT_PRICE_MINOR)]);
        assert!(matches!(
            try_place(&pool, &t, owner, &large).await,
            Err(OrderError::TotalTooLarge)
        ));
        assert_eq!(order_count(&pool, &t).await, 0);
        for bad in ["", "Acme", "-a", "a_b"] {
            assert!(matches!(
                try_place(&pool, bad, owner, &simple()).await,
                Err(OrderError::InvalidInput)
            ));
        }
    }

    #[tokio::test]
    async fn inactive_owner_cannot_write_or_read() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let id = placed(&pool, &t, owner).await;
        deactivate(&pool, owner).await;
        assert!(matches!(
            try_place(&pool, &t, owner, &simple()).await,
            Err(OrderError::Forbidden)
        ));
        assert_eq!(order_count(&pool, &t).await, 1);
        assert!(matches!(
            do_cancel(&pool, &t, owner, id).await,
            Err(OrderError::Forbidden)
        ));
        assert_eq!(stored_status(&pool, id).await, "placed");
        let read = get_for_owner(&pool, &t, owner.actor, id).await;
        assert_eq!(read.expect("get"), None);
        let list = list_for_owner(&pool, &t, owner.actor, i64::MAX, 10).await;
        assert!(list.expect("list").is_empty());
        // Staff views do not depend on the owner's account.
        assert!(get_in_tenant(&pool, &t, id).await.expect("staff").is_some());
    }

    #[tokio::test]
    async fn another_owner_in_the_tenant_sees_and_cancels_nothing() {
        let Some(pool) = pool().await else { return };
        let (owner, other, t) = (user(&pool).await, user(&pool).await, tenant());
        let own = placed(&pool, &t, other).await;
        let id = placed(&pool, &t, owner).await;
        let read = get_for_owner(&pool, &t, other.actor, id).await;
        assert_eq!(read.expect("get"), None);
        let list = list_for_owner(&pool, &t, other.actor, i64::MAX, 100).await;
        assert_eq!(ids(&list.expect("list")), [own]);
        assert!(matches!(
            do_cancel(&pool, &t, other, id).await,
            Err(OrderError::NotFound)
        ));
        assert_eq!(stored_status(&pool, id).await, "placed");
        let all = list_in_tenant(&pool, &t, i64::MAX, 100).await;
        assert_eq!(ids(&all.expect("staff list")), [id, own]);
    }

    #[tokio::test]
    async fn an_order_is_invisible_from_another_tenant() {
        let Some(pool) = pool().await else { return };
        let (owner, t1, t2) = (user(&pool).await, tenant(), tenant());
        let in_t2 = placed(&pool, &t2, owner).await;
        // Newer than the t2 order, so a missing tenant filter would list it.
        let in_t1 = placed(&pool, &t1, owner).await;
        let read = get_for_owner(&pool, &t2, owner.actor, in_t1).await;
        assert_eq!(read.expect("get"), None);
        let read = get_in_tenant(&pool, &t2, in_t1).await;
        assert_eq!(read.expect("staff get"), None);
        assert!(matches!(
            do_cancel(&pool, &t2, owner, in_t1).await,
            Err(OrderError::NotFound)
        ));
        for to in [Status::Paid, Status::Fulfilled, Status::Cancelled] {
            assert!(matches!(
                advance(&pool, &t2, in_t1, to).await,
                Err(OrderError::NotFound)
            ));
        }
        let own = list_for_owner(&pool, &t2, owner.actor, i64::MAX, 100).await;
        assert_eq!(ids(&own.expect("list")), [in_t2]);
        let all = list_in_tenant(&pool, &t2, i64::MAX, 100).await;
        assert_eq!(ids(&all.expect("staff list")), [in_t2]);
        assert_eq!(stored_status(&pool, in_t1).await, "placed");
    }

    #[tokio::test]
    async fn transition_allows_only_the_three_moves() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let id = placed(&pool, &t, owner).await;
        for stored in STATUSES {
            for to in STATUSES {
                set_status(&pool, id, stored).await;
                let before = updated_at(&pool, id).await;
                let result = advance(&pool, &t, id, to).await;
                let allowed = matches!(
                    (stored, to),
                    (Status::Placed, Status::Paid)
                        | (Status::Paid, Status::Fulfilled)
                        | (Status::Placed, Status::Cancelled)
                );
                if allowed {
                    assert_eq!(result.expect("allowed").status, to);
                    assert_eq!(stored_status(&pool, id).await, to.as_str());
                    assert!(updated_at(&pool, id).await > before, "{stored:?} -> {to:?}");
                    continue;
                }
                match result {
                    Err(OrderError::InvalidInput) => assert_eq!(to, Status::Placed),
                    Err(OrderError::InvalidTransition { from, to: target }) => {
                        assert_eq!((from, target), (stored, to));
                        assert_ne!(to, Status::Placed);
                    }
                    other => panic!("{stored:?} -> {to:?}: {other:?}"),
                }
                assert_eq!(stored_status(&pool, id).await, stored.as_str());
                assert_eq!(updated_at(&pool, id).await, before, "{stored:?} -> {to:?}");
            }
        }
    }

    #[tokio::test]
    async fn cancel_succeeds_only_from_placed() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let id = placed(&pool, &t, owner).await;
        for stored in [Status::Paid, Status::Fulfilled, Status::Cancelled] {
            set_status(&pool, id, stored).await;
            let before = updated_at(&pool, id).await;
            let result = do_cancel(&pool, &t, owner, id).await;
            assert!(
                matches!(
                    result,
                    Err(OrderError::InvalidTransition { from, to: Status::Cancelled })
                        if from == stored
                ),
                "{result:?}"
            );
            assert_eq!(stored_status(&pool, id).await, stored.as_str());
            assert_eq!(updated_at(&pool, id).await, before, "{stored:?}");
        }
        set_status(&pool, id, Status::Placed).await;
        let before = updated_at(&pool, id).await;
        let cancelled = do_cancel(&pool, &t, owner, id).await.expect("cancel");
        assert_eq!(cancelled.status, Status::Cancelled);
        assert_eq!(cancelled.total_minor, 300);
        assert_eq!(stored_status(&pool, id).await, "cancelled");
        assert!(updated_at(&pool, id).await > before);
    }

    #[tokio::test]
    async fn unknown_and_non_positive_ids() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        assert!(matches!(
            do_cancel(&pool, &t, owner, i64::MAX).await,
            Err(OrderError::NotFound)
        ));
        assert!(matches!(
            advance(&pool, &t, i64::MAX, Status::Paid).await,
            Err(OrderError::NotFound)
        ));
        for id in [0, -1] {
            assert!(matches!(
                do_cancel(&pool, &t, owner, id).await,
                Err(OrderError::InvalidInput)
            ));
            assert!(matches!(
                advance(&pool, &t, id, Status::Paid).await,
                Err(OrderError::InvalidInput)
            ));
            let read = get_for_owner(&pool, &t, owner.actor, id).await;
            assert_eq!(read.expect("get"), None);
            assert_eq!(get_in_tenant(&pool, &t, id).await.expect("staff"), None);
        }
    }

    #[tokio::test]
    async fn order_lines_are_immutable_and_checked() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let id = placed(&pool, &t, owner).await;
        let code = |result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>| {
            result
                .expect_err("rejected")
                .as_database_error()
                .and_then(|e| e.code())
                .map(|c| c.into_owned())
        };
        for sql in [
            "UPDATE order_lines SET title = 'changed' WHERE order_id = $1",
            "DELETE FROM order_lines WHERE order_id = $1",
        ] {
            let mut tx = begin(&pool).await;
            let result = sqlx::query(sql).bind(id).execute(&mut *tx).await;
            assert_eq!(code(result).as_deref(), Some("42501"), "{sql}");
        }
        let mut tx = begin(&pool).await;
        let result = sqlx::query("TRUNCATE order_lines").execute(&mut *tx).await;
        assert_eq!(code(result).as_deref(), Some("42501"));
        tx.rollback().await.expect("rollback");
        let result = sqlx::query(
            "INSERT INTO order_lines \
             (order_id, line_no, sku, title, quantity, unit_price_minor, line_total_minor) \
             VALUES ($1, 2, 'B', 'B', 2, 10, 21)",
        )
        .bind(id)
        .execute(&pool)
        .await;
        assert_eq!(code(result).as_deref(), Some("23514"));
    }

    #[tokio::test]
    async fn lines_are_returned_by_line_number() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO orders (tenant_id, owner_user_id, currency, total_minor) \
             VALUES ($1, $2, 'EUR', 2) RETURNING id",
        )
        .bind(&t)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("header");
        for (line_no, sku) in [(2, "B"), (1, "A")] {
            sqlx::query("INSERT INTO order_lines VALUES ($1, $2, $3, $3, 1, 1, 1)")
                .bind(id)
                .bind(line_no)
                .bind(sku)
                .execute(&pool)
                .await
                .expect("line");
        }
        for read in [
            get_for_owner(&pool, &t, owner.actor, id).await,
            get_in_tenant(&pool, &t, id).await,
        ] {
            let lines = read.expect("get").expect("order").lines;
            assert_eq!(lines.iter().map(|l| l.line_no).collect::<Vec<_>>(), [1, 2]);
        }
    }

    #[tokio::test]
    async fn rolled_back_place_leaves_nothing() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        let mut tx = begin(&pool).await;
        let detail = place(&mut tx, &t, owner.actor, &simple())
            .await
            .expect("place");
        tx.rollback().await.expect("rollback");
        assert_eq!(order_count(&pool, &t).await, 0);
        let lines: i64 = sqlx::query_scalar("SELECT count(*) FROM order_lines WHERE order_id = $1")
            .bind(detail.order.id)
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(lines, 0);
    }

    #[tokio::test]
    async fn racing_cancel_and_payment_have_one_winner() {
        let Some(pool) = pool().await else { return };
        let (owner, t) = (user(&pool).await, tenant());
        for _ in 0..10 {
            let id = placed(&pool, &t, owner).await;
            let results = tokio::join!(
                do_cancel(&pool, &t, owner, id),
                advance(&pool, &t, id, Status::Paid)
            );
            match results {
                (Ok(_), Err(OrderError::InvalidTransition { from, to })) => {
                    assert_eq!((from, to), (Status::Cancelled, Status::Paid));
                    assert_eq!(stored_status(&pool, id).await, "cancelled");
                }
                (Err(OrderError::InvalidTransition { from, to }), Ok(_)) => {
                    assert_eq!((from, to), (Status::Paid, Status::Cancelled));
                    assert_eq!(stored_status(&pool, id).await, "paid");
                }
                other => panic!("expected one winner: {other:?}"),
            }
        }
    }

    /// Hold an uncommitted cancel, start `second` and prove that it waits for
    /// the row lock, then commit or roll back the cancel.
    async fn behind_a_cancel(
        commit: bool,
        second: Status,
    ) -> Option<(Result<Order, OrderError>, String)> {
        let pool = pool().await?;
        let (owner, t) = (user(&pool).await, tenant());
        let id = placed(&pool, &t, owner).await;
        let mut first = begin(&pool).await;
        let holder = backend_pid(&mut first).await;
        cancel(&mut first, &t, owner.actor, id)
            .await
            .expect("cancel");
        let mut tx = begin(&pool).await;
        let waiter = backend_pid(&mut tx).await;
        let task = tokio::spawn(async move {
            let result = if second == Status::Cancelled {
                cancel(&mut tx, &t, owner.actor, id).await
            } else {
                transition(&mut tx, &t, id, second).await
            };
            finish(tx, result).await
        });
        wait_until_blocked(&pool, waiter, holder).await;
        if commit {
            first.commit().await.expect("commit");
        } else {
            first.rollback().await.expect("rollback");
        }
        let result = task.await.expect("join");
        Some((result, stored_status(&pool, id).await))
    }

    #[tokio::test]
    async fn payment_waits_for_a_cancel_and_then_fails() {
        let Some((result, stored)) = behind_a_cancel(true, Status::Paid).await else {
            return;
        };
        assert!(
            matches!(
                result,
                Err(OrderError::InvalidTransition {
                    from: Status::Cancelled,
                    to: Status::Paid
                })
            ),
            "{result:?}"
        );
        assert_eq!(stored, "cancelled");
    }

    #[tokio::test]
    async fn payment_succeeds_after_a_cancel_rolls_back() {
        let Some((result, stored)) = behind_a_cancel(false, Status::Paid).await else {
            return;
        };
        assert_eq!(result.expect("paid").status, Status::Paid);
        assert_eq!(stored, "paid");
    }

    #[tokio::test]
    async fn concurrent_cancels_have_one_winner() {
        let Some((result, stored)) = behind_a_cancel(true, Status::Cancelled).await else {
            return;
        };
        assert!(
            matches!(
                result,
                Err(OrderError::InvalidTransition {
                    from: Status::Cancelled,
                    to: Status::Cancelled
                })
            ),
            "{result:?}"
        );
        assert_eq!(stored, "cancelled");
    }

    #[tokio::test]
    async fn lists_are_bounded_and_newest_first() {
        let Some(pool) = pool().await else { return };
        let (owner, other, t) = (user(&pool).await, user(&pool).await, tenant());
        let foreign = tenant();
        let mut own = Vec::new();
        for _ in 0..5 {
            own.push(placed(&pool, &t, owner).await);
        }
        let others = placed(&pool, &t, other).await;
        placed(&pool, &foreign, owner).await;
        own.reverse();

        for (before, limit) in [(i64::MAX, 0), (i64::MAX, 101), (0, 10), (-1, 10)] {
            assert!(matches!(
                list_for_owner(&pool, &t, owner.actor, before, limit).await,
                Err(OrderError::InvalidInput)
            ));
            assert!(matches!(
                list_in_tenant(&pool, &t, before, limit).await,
                Err(OrderError::InvalidInput)
            ));
        }
        let mut before = i64::MAX;
        let mut pages = Vec::new();
        for _ in 0..3 {
            let page = list_for_owner(&pool, &t, owner.actor, before, 2)
                .await
                .expect("page");
            before = page.last().expect("row").id;
            pages.push(ids(&page));
        }
        assert_eq!(pages, [&own[0..2], &own[2..4], &own[4..]]);

        let first = list_in_tenant(&pool, &t, i64::MAX, 2).await.expect("page");
        assert_eq!(ids(&first), [others, own[0]]);
        let rest = list_in_tenant(&pool, &t, own[0], 100).await.expect("page");
        assert_eq!(ids(&rest), own[1..]);
    }
}
