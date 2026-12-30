//! Tenant warehouses, stock balances, all-or-nothing reservations and an
//! append-only movement ledger.
//!
//! Invariants:
//! - For every balance `0 <= reserved <= on_hand <= MAX_ON_HAND`.
//! - `on_hand` and `reserved` equal the sums of the movement deltas, and
//!   `reserved` equals the line quantities of the active reservations.
//! - A reservation is closed (released or committed) exactly once, as a whole.
//! - Movements cannot be updated, deleted or truncated.
//! - Stock commands require an active actor. The check runs at the start of a
//!   command; a deactivation committed while it is in flight is not blocked.
//! - `tenant_id` is trusted input: derive it from authenticated data and
//!   authorise before calling. This module checks no membership or role.
//!
//! Commands run in the caller's transaction (READ COMMITTED) and never commit.
//! Commit on `Ok`; roll back on any `Err`, a failed command may have written.
//!
//! Lock order, the same in every command:
//! 1. reservation header (reserve: the INSERT; release/commit: `FOR UPDATE`);
//! 2. warehouses, ascending id, `FOR SHARE`;
//! 3. balances, ascending (warehouse_id, SKU bytes), `FOR UPDATE`, one
//!    statement per balance from a loop over sorted keys.
//!
//! Lock first, read in a later statement; a locking statement touches one table.
//! Run at most ONE inventory command per transaction: several can deadlock with
//! other transactions (SQLSTATE 40P01, retry the whole transaction).

use super::auth::AuthenticatedUser;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::BTreeSet;
use thiserror::Error;

/// Largest quantity of one command line.
pub const MAX_QUANTITY: i64 = 1_000_000_000_000;
/// Largest stock of one balance.
pub const MAX_ON_HAND: i64 = 1_000_000_000_000_000;
/// Largest number of lines in one reservation.
pub const MAX_LINES: usize = 100;
const MAX_PAGE: i64 = 100;

#[derive(Debug, Error)]
pub enum InventoryError {
    #[error("invalid inventory input")]
    InvalidInput,
    /// The actor account is missing or inactive.
    #[error("actor may not change inventory")]
    Forbidden,
    /// The warehouse or reservation is absent in this tenant.
    #[error("warehouse or reservation not found")]
    NotFound,
    #[error("warehouse code already in use")]
    CodeTaken,
    /// A reservation with this reference exists, whatever its status.
    #[error("reservation reference already in use")]
    ReferenceTaken,
    #[error("warehouse is inactive")]
    InactiveWarehouse,
    #[error("insufficient available stock")]
    Insufficient,
    #[error("stock limit exceeded")]
    LimitExceeded,
    #[error("reservation already closed")]
    AlreadyClosed,
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Warehouse {
    pub id: i64,
    pub code: String,
    pub name: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Balance {
    pub warehouse_id: i64,
    pub sku: String,
    pub on_hand: i64,
    pub reserved: i64,
}

impl Balance {
    pub const fn available(&self) -> i64 {
        self.on_hand - self.reserved
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockLine {
    pub warehouse_id: i64,
    pub sku: String,
    pub quantity: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationStatus {
    Active,
    Released,
    Committed,
}

impl ReservationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Released => "released",
            Self::Committed => "committed",
        }
    }

    /// Exact lowercase match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "released" => Some(Self::Released),
            "committed" => Some(Self::Committed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub id: i64,
    pub reference: String,
    pub status: ReservationStatus,
    pub lines: Vec<StockLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Movement {
    pub id: i64,
    pub kind: String,
    pub on_hand_delta: i64,
    pub reserved_delta: i64,
    pub reference: Option<String>,
    pub actor_user_id: i64,
}

/// Trim and upper-case a SKU; `None` unless the result is
/// `^[A-Z0-9][A-Z0-9._-]{0,79}$`.
pub fn normalize_sku(value: &str) -> Option<String> {
    let sku = value.trim().to_ascii_uppercase();
    let valid = (1..=80).contains(&sku.len())
        && sku.starts_with(|c: char| c.is_ascii_alphanumeric())
        && sku
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b"._-".contains(&b));
    valid.then_some(sku)
}

fn valid_tenant_id(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Warehouse codes share the tenant identifier alphabet.
fn valid_code(value: &str) -> bool {
    valid_tenant_id(value)
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= 200 && !value.chars().any(char::is_control)
}

fn valid_reference(value: &str) -> bool {
    (1..=120).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_./-".contains(&b))
}

fn valid_quantity(value: i64) -> bool {
    (1..=MAX_QUANTITY).contains(&value)
}

fn valid_page(limit: i64) -> bool {
    (1..=MAX_PAGE).contains(&limit)
}

/// Validated input of `receive` and `issue`: the normalised SKU.
fn stock_input(
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
    quantity: i64,
) -> Result<String, InventoryError> {
    if !valid_tenant_id(tenant_id) || warehouse_id <= 0 || !valid_quantity(quantity) {
        return Err(InventoryError::InvalidInput);
    }
    normalize_sku(sku).ok_or(InventoryError::InvalidInput)
}

/// Validated reservation lines with normalised SKUs, in lock order.
fn sorted_lines(lines: &[StockLine]) -> Result<Vec<StockLine>, InventoryError> {
    if lines.is_empty() || lines.len() > MAX_LINES {
        return Err(InventoryError::InvalidInput);
    }
    let mut sorted = Vec::with_capacity(lines.len());
    for line in lines {
        if line.warehouse_id <= 0 || !valid_quantity(line.quantity) {
            return Err(InventoryError::InvalidInput);
        }
        sorted.push(StockLine {
            warehouse_id: line.warehouse_id,
            sku: normalize_sku(&line.sku).ok_or(InventoryError::InvalidInput)?,
            quantity: line.quantity,
        });
    }
    sort_by_key(&mut sorted);
    if sorted
        .windows(2)
        .any(|w| w[0].warehouse_id == w[1].warehouse_id && w[0].sku == w[1].sku)
    {
        return Err(InventoryError::InvalidInput);
    }
    Ok(sorted)
}

/// The balance lock order: warehouse id, then SKU bytes.
fn sort_by_key(lines: &mut [StockLine]) {
    lines.sort_by(|a, b| (a.warehouse_id, &a.sku).cmp(&(b.warehouse_id, &b.sku)));
}

async fn require_active(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
) -> Result<(), InventoryError> {
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auth_users WHERE id = $1 AND is_active)")
            .bind(actor.user_id())
            .fetch_one(&mut **tx)
            .await?;
    if active {
        Ok(())
    } else {
        Err(InventoryError::Forbidden)
    }
}

/// Share-lock an active warehouse until the transaction ends.
async fn lock_warehouse(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    warehouse_id: i64,
) -> Result<(), InventoryError> {
    let active: bool = sqlx::query_scalar(
        "SELECT is_active FROM inventory_warehouses \
         WHERE id = $1 AND tenant_id = $2 FOR SHARE",
    )
    .bind(warehouse_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(InventoryError::NotFound)?;
    if !active {
        return Err(InventoryError::InactiveWarehouse);
    }
    Ok(())
}

/// `(on_hand, reserved)` of a balance, locked until the transaction ends.
async fn lock_balance(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
) -> Result<Option<(i64, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT on_hand, reserved FROM inventory_balances \
         WHERE tenant_id = $1 AND warehouse_id = $2 AND sku = $3 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(sku)
    .fetch_optional(&mut **tx)
    .await
}

/// Whether `quantity` of a locked balance is not reserved.
fn covers(on_hand: i64, reserved: i64, quantity: i64) -> Result<(), InventoryError> {
    let available = on_hand
        .checked_sub(reserved)
        .ok_or(InventoryError::LimitExceeded)?;
    if available < quantity {
        return Err(InventoryError::Insufficient);
    }
    Ok(())
}

fn balance_from((warehouse_id, sku, on_hand, reserved): (i64, String, i64, i64)) -> Balance {
    Balance {
        warehouse_id,
        sku,
        on_hand,
        reserved,
    }
}

/// Add relative deltas to a balance that is already locked and checked.
async fn apply(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
    on_hand_delta: i64,
    reserved_delta: i64,
) -> Result<Balance, sqlx::Error> {
    let row = sqlx::query_as(
        "UPDATE inventory_balances SET on_hand = on_hand + $4, reserved = reserved + $5 \
         WHERE tenant_id = $1 AND warehouse_id = $2 AND sku = $3 \
         RETURNING warehouse_id, sku, on_hand, reserved",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(sku)
    .bind(on_hand_delta)
    .bind(reserved_delta)
    .fetch_one(&mut **tx)
    .await?;
    Ok(balance_from(row))
}

#[allow(clippy::too_many_arguments)]
async fn record(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
    kind: &str,
    on_hand_delta: i64,
    reserved_delta: i64,
    reference: Option<&str>,
    actor: AuthenticatedUser,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO inventory_movements (tenant_id, warehouse_id, sku, kind, \
         on_hand_delta, reserved_delta, reference, actor_user_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(sku)
    .bind(kind)
    .bind(on_hand_delta)
    .bind(reserved_delta)
    .bind(reference)
    .bind(actor.user_id())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn warehouse_from((id, code, name, is_active): (i64, String, String, bool)) -> Warehouse {
    Warehouse {
        id,
        code,
        name,
        is_active,
    }
}

/// Create an active warehouse. A taken code leaves the transaction usable.
pub async fn create_warehouse(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    code: &str,
    name: &str,
) -> Result<Warehouse, InventoryError> {
    if !valid_tenant_id(tenant_id) || !valid_code(code) || !valid_name(name) {
        return Err(InventoryError::InvalidInput);
    }
    let row = sqlx::query_as(
        "INSERT INTO inventory_warehouses (tenant_id, code, name) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, code) DO NOTHING RETURNING id, code, name, is_active",
    )
    .bind(tenant_id)
    .bind(code)
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(warehouse_from).ok_or(InventoryError::CodeTaken)
}

/// Waits for in-flight stock commands that hold the warehouse.
pub async fn set_warehouse_active(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    warehouse_id: i64,
    active: bool,
) -> Result<(), InventoryError> {
    if !valid_tenant_id(tenant_id) || warehouse_id <= 0 {
        return Err(InventoryError::InvalidInput);
    }
    let updated = sqlx::query(
        "UPDATE inventory_warehouses SET is_active = $3 WHERE id = $1 AND tenant_id = $2",
    )
    .bind(warehouse_id)
    .bind(tenant_id)
    .bind(active)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(InventoryError::NotFound);
    }
    Ok(())
}

/// Warehouses with `id > after_id`, ascending.
pub async fn list_warehouses(
    pool: &PgPool,
    tenant_id: &str,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Warehouse>, InventoryError> {
    if !valid_tenant_id(tenant_id) || after_id < 0 || !valid_page(limit) {
        return Err(InventoryError::InvalidInput);
    }
    let rows = sqlx::query_as(
        "SELECT id, code, name, is_active FROM inventory_warehouses \
         WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(tenant_id)
    .bind(after_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(warehouse_from).collect())
}

/// Add stock to an active warehouse, creating the balance on first use.
pub async fn receive(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    warehouse_id: i64,
    sku: &str,
    quantity: i64,
) -> Result<Balance, InventoryError> {
    let sku = stock_input(tenant_id, warehouse_id, sku, quantity)?;
    require_active(tx, actor).await?;
    lock_warehouse(tx, tenant_id, warehouse_id).await?;
    sqlx::query(
        "INSERT INTO inventory_balances (tenant_id, warehouse_id, sku) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(&sku)
    .execute(&mut **tx)
    .await?;
    let (on_hand, _) = lock_balance(tx, tenant_id, warehouse_id, &sku)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;
    if on_hand
        .checked_add(quantity)
        .is_none_or(|total| total > MAX_ON_HAND)
    {
        return Err(InventoryError::LimitExceeded);
    }
    let balance = apply(tx, tenant_id, warehouse_id, &sku, quantity, 0).await?;
    record(
        tx,
        tenant_id,
        warehouse_id,
        &sku,
        "receive",
        quantity,
        0,
        None,
        actor,
    )
    .await?;
    Ok(balance)
}

/// Remove unreserved stock from an active warehouse.
pub async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    warehouse_id: i64,
    sku: &str,
    quantity: i64,
) -> Result<Balance, InventoryError> {
    let sku = stock_input(tenant_id, warehouse_id, sku, quantity)?;
    require_active(tx, actor).await?;
    lock_warehouse(tx, tenant_id, warehouse_id).await?;
    let (on_hand, reserved) = lock_balance(tx, tenant_id, warehouse_id, &sku)
        .await?
        .ok_or(InventoryError::Insufficient)?;
    covers(on_hand, reserved, quantity)?;
    let balance = apply(tx, tenant_id, warehouse_id, &sku, -quantity, 0).await?;
    record(
        tx,
        tenant_id,
        warehouse_id,
        &sku,
        "issue",
        -quantity,
        0,
        None,
        actor,
    )
    .await?;
    Ok(balance)
}

/// Hold stock for every line or for none. `reference` is unique per tenant, so a
/// repeated call gets `ReferenceTaken` instead of holding stock twice.
pub async fn reserve(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    reference: &str,
    lines: &[StockLine],
) -> Result<Reservation, InventoryError> {
    if !valid_tenant_id(tenant_id) || !valid_reference(reference) {
        return Err(InventoryError::InvalidInput);
    }
    let lines = sorted_lines(lines)?;
    require_active(tx, actor).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO inventory_reservations (tenant_id, reference, created_by) \
         VALUES ($1, $2, $3) ON CONFLICT (tenant_id, reference) DO NOTHING RETURNING id",
    )
    .bind(tenant_id)
    .bind(reference)
    .bind(actor.user_id())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(InventoryError::ReferenceTaken)?;
    let warehouses: BTreeSet<i64> = lines.iter().map(|line| line.warehouse_id).collect();
    for warehouse_id in warehouses {
        lock_warehouse(tx, tenant_id, warehouse_id).await?;
    }
    let mut stock = Vec::with_capacity(lines.len());
    for line in &lines {
        stock.push(
            lock_balance(tx, tenant_id, line.warehouse_id, &line.sku)
                .await?
                .ok_or(InventoryError::Insufficient)?,
        );
    }
    // Every line is verified before any balance is written.
    for (line, (on_hand, reserved)) in lines.iter().zip(stock) {
        covers(on_hand, reserved, line.quantity)?;
    }
    for line in &lines {
        apply(
            tx,
            tenant_id,
            line.warehouse_id,
            &line.sku,
            0,
            line.quantity,
        )
        .await?;
        sqlx::query(
            "INSERT INTO inventory_reservation_lines \
             (tenant_id, reservation_id, warehouse_id, sku, quantity) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(line.warehouse_id)
        .bind(&line.sku)
        .bind(line.quantity)
        .execute(&mut **tx)
        .await?;
        record(
            tx,
            tenant_id,
            line.warehouse_id,
            &line.sku,
            "reserve",
            0,
            line.quantity,
            Some(reference),
            actor,
        )
        .await?;
    }
    Ok(Reservation {
        id,
        reference: reference.to_owned(),
        status: ReservationStatus::Active,
        lines,
    })
}

/// Lines of a reservation, in lock order.
async fn read_lines<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    tenant_id: &str,
    reservation_id: i64,
) -> Result<Vec<StockLine>, sqlx::Error> {
    let rows: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT warehouse_id, sku, quantity FROM inventory_reservation_lines \
         WHERE tenant_id = $1 AND reservation_id = $2",
    )
    .bind(tenant_id)
    .bind(reservation_id)
    .fetch_all(executor)
    .await?;
    let mut lines: Vec<StockLine> = rows
        .into_iter()
        .map(|(warehouse_id, sku, quantity)| StockLine {
            warehouse_id,
            sku,
            quantity,
        })
        .collect();
    sort_by_key(&mut lines);
    Ok(lines)
}

/// Close an active reservation as `Released` or `Committed`.
async fn close(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    reference: &str,
    status: ReservationStatus,
) -> Result<Reservation, InventoryError> {
    if !valid_tenant_id(tenant_id) || !valid_reference(reference) {
        return Err(InventoryError::InvalidInput);
    }
    require_active(tx, actor).await?;
    let (id, current): (i64, String) = sqlx::query_as(
        "SELECT id, status FROM inventory_reservations \
         WHERE tenant_id = $1 AND reference = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(reference)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(InventoryError::NotFound)?;
    if current != ReservationStatus::Active.as_str() {
        return Err(InventoryError::AlreadyClosed);
    }
    let lines = read_lines(&mut **tx, tenant_id, id).await?;
    // All locks before the first write, as in every command.
    for line in &lines {
        lock_balance(tx, tenant_id, line.warehouse_id, &line.sku)
            .await?
            .ok_or(sqlx::Error::RowNotFound)?;
    }
    let commit = status == ReservationStatus::Committed;
    let kind = if commit { "commit" } else { "release" };
    for line in &lines {
        let on_hand_delta = if commit { -line.quantity } else { 0 };
        apply(
            tx,
            tenant_id,
            line.warehouse_id,
            &line.sku,
            on_hand_delta,
            -line.quantity,
        )
        .await?;
        record(
            tx,
            tenant_id,
            line.warehouse_id,
            &line.sku,
            kind,
            on_hand_delta,
            -line.quantity,
            Some(reference),
            actor,
        )
        .await?;
    }
    sqlx::query(
        "UPDATE inventory_reservations SET status = $2, closed_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $3",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(tenant_id)
    .execute(&mut **tx)
    .await?;
    Ok(Reservation {
        id,
        reference: reference.to_owned(),
        status,
        lines,
    })
}

/// Return the held stock to available. Works in an inactive warehouse.
pub async fn release_reservation(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    reference: &str,
) -> Result<Reservation, InventoryError> {
    close(tx, tenant_id, actor, reference, ReservationStatus::Released).await
}

/// Ship the held stock: it leaves both `on_hand` and `reserved`. Works in an
/// inactive warehouse.
pub async fn commit_reservation(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor: AuthenticatedUser,
    reference: &str,
) -> Result<Reservation, InventoryError> {
    close(
        tx,
        tenant_id,
        actor,
        reference,
        ReservationStatus::Committed,
    )
    .await
}

/// `None` for an unknown balance and for invalid identifiers.
pub async fn balance(
    pool: &PgPool,
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
) -> Result<Option<Balance>, InventoryError> {
    let Some(sku) = normalize_sku(sku) else {
        return Ok(None);
    };
    if !valid_tenant_id(tenant_id) || warehouse_id <= 0 {
        return Ok(None);
    }
    let row = sqlx::query_as(
        "SELECT warehouse_id, sku, on_hand, reserved FROM inventory_balances \
         WHERE tenant_id = $1 AND warehouse_id = $2 AND sku = $3",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(sku)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(balance_from))
}

/// Balances of a warehouse in SKU byte order, after `after_sku` (empty for the
/// first page).
pub async fn list_balances(
    pool: &PgPool,
    tenant_id: &str,
    warehouse_id: i64,
    after_sku: &str,
    limit: i64,
) -> Result<Vec<Balance>, InventoryError> {
    if !valid_tenant_id(tenant_id) || warehouse_id <= 0 || !valid_page(limit) {
        return Err(InventoryError::InvalidInput);
    }
    let after = if after_sku.is_empty() {
        String::new()
    } else {
        normalize_sku(after_sku).ok_or(InventoryError::InvalidInput)?
    };
    let rows = sqlx::query_as(
        "SELECT warehouse_id, sku, on_hand, reserved FROM inventory_balances \
         WHERE tenant_id = $1 AND warehouse_id = $2 AND sku > $3 ORDER BY sku LIMIT $4",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(balance_from).collect())
}

/// `None` for an unknown reservation and for invalid identifiers.
pub async fn reservation(
    pool: &PgPool,
    tenant_id: &str,
    reference: &str,
) -> Result<Option<Reservation>, InventoryError> {
    if !valid_tenant_id(tenant_id) || !valid_reference(reference) {
        return Ok(None);
    }
    let header: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, status FROM inventory_reservations WHERE tenant_id = $1 AND reference = $2",
    )
    .bind(tenant_id)
    .bind(reference)
    .fetch_optional(pool)
    .await?;
    let Some((id, status)) = header else {
        return Ok(None);
    };
    let status = ReservationStatus::parse(&status)
        .ok_or_else(|| sqlx::Error::Decode("unknown reservation status".into()))?;
    Ok(Some(Reservation {
        id,
        reference: reference.to_owned(),
        status,
        lines: read_lines(pool, tenant_id, id).await?,
    }))
}

/// Ledger of one balance with `id > after_id`, ascending.
pub async fn list_movements(
    pool: &PgPool,
    tenant_id: &str,
    warehouse_id: i64,
    sku: &str,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Movement>, InventoryError> {
    if !valid_tenant_id(tenant_id) || warehouse_id <= 0 || after_id < 0 || !valid_page(limit) {
        return Err(InventoryError::InvalidInput);
    }
    let sku = normalize_sku(sku).ok_or(InventoryError::InvalidInput)?;
    let rows: Vec<(i64, String, i64, i64, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, kind, on_hand_delta, reserved_delta, reference, actor_user_id \
         FROM inventory_movements \
         WHERE tenant_id = $1 AND warehouse_id = $2 AND sku = $3 AND id > $4 \
         ORDER BY id LIMIT $5",
    )
    .bind(tenant_id)
    .bind(warehouse_id)
    .bind(sku)
    .bind(after_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, kind, on_hand_delta, reserved_delta, reference, actor_user_id)| Movement {
                id,
                kind,
                on_hand_delta,
                reserved_delta,
                reference,
                actor_user_id,
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::auth::{authenticate_session, create_session};
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use InventoryError as E;
    use ReservationStatus as S;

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
        format!("inv-{}", unique())
    }

    async fn user(pool: &PgPool) -> User {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO auth_users(email,password_hash) VALUES ($1,'test') RETURNING id",
        )
        .bind(format!("inv-{}@example.invalid", unique()))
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

    async fn begin(pool: &PgPool) -> Transaction<'static, Postgres> {
        pool.begin().await.expect("begin")
    }

    async fn finish<T>(tx: Transaction<'static, Postgres>, result: Result<T, E>) -> Result<T, E> {
        if result.is_ok() {
            tx.commit().await.expect("commit");
        } else {
            tx.rollback().await.expect("rollback");
        }
        result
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

    fn sqlstate(error: &sqlx::Error) -> Option<String> {
        error
            .as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.into_owned())
    }

    fn line(warehouse_id: i64, sku: &str, quantity: i64) -> StockLine {
        StockLine {
            warehouse_id,
            sku: sku.to_owned(),
            quantity,
        }
    }

    async fn warehouse(pool: &PgPool, tenant: &str, code: &str) -> i64 {
        let mut tx = begin(pool).await;
        let result = create_warehouse(&mut tx, tenant, code, "Main").await;
        finish(tx, result).await.expect("warehouse").id
    }

    /// A fresh tenant with one warehouse and one user.
    async fn setup(pool: &PgPool) -> (String, i64, User) {
        let tenant = tenant();
        let id = warehouse(pool, &tenant, "main").await;
        (tenant, id, user(pool).await)
    }

    async fn set_active(pool: &PgPool, tenant: &str, id: i64, active: bool) -> Result<(), E> {
        let mut tx = begin(pool).await;
        let result = set_warehouse_active(&mut tx, tenant, id, active).await;
        finish(tx, result).await
    }

    async fn put(
        pool: &PgPool,
        tenant: &str,
        who: User,
        warehouse: i64,
        sku: &str,
        quantity: i64,
    ) -> Result<Balance, E> {
        let mut tx = begin(pool).await;
        let result = receive(&mut tx, tenant, who.actor, warehouse, sku, quantity).await;
        finish(tx, result).await
    }

    async fn take(
        pool: &PgPool,
        tenant: &str,
        who: User,
        warehouse: i64,
        sku: &str,
        quantity: i64,
    ) -> Result<Balance, E> {
        let mut tx = begin(pool).await;
        let result = issue(&mut tx, tenant, who.actor, warehouse, sku, quantity).await;
        finish(tx, result).await
    }

    async fn hold(
        pool: &PgPool,
        tenant: &str,
        who: User,
        reference: &str,
        lines: &[StockLine],
    ) -> Result<Reservation, E> {
        let mut tx = begin(pool).await;
        let result = reserve(&mut tx, tenant, who.actor, reference, lines).await;
        finish(tx, result).await
    }

    async fn release(
        pool: &PgPool,
        tenant: &str,
        who: User,
        reference: &str,
    ) -> Result<Reservation, E> {
        let mut tx = begin(pool).await;
        let result = release_reservation(&mut tx, tenant, who.actor, reference).await;
        finish(tx, result).await
    }

    async fn ship(
        pool: &PgPool,
        tenant: &str,
        who: User,
        reference: &str,
    ) -> Result<Reservation, E> {
        let mut tx = begin(pool).await;
        let result = commit_reservation(&mut tx, tenant, who.actor, reference).await;
        finish(tx, result).await
    }

    /// Stored `(on_hand, reserved)`, read without the module.
    async fn stored(pool: &PgPool, warehouse: i64, sku: &str) -> Option<(i64, i64)> {
        sqlx::query_as(
            "SELECT on_hand, reserved FROM inventory_balances \
             WHERE warehouse_id = $1 AND sku = $2",
        )
        .bind(warehouse)
        .bind(sku)
        .fetch_optional(pool)
        .await
        .expect("balance")
    }

    /// Stored (movements, reservations, lines) of a tenant.
    async fn counts(pool: &PgPool, tenant: &str) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM inventory_movements WHERE tenant_id = $1), \
             (SELECT count(*) FROM inventory_reservations WHERE tenant_id = $1), \
             (SELECT count(*) FROM inventory_reservation_lines WHERE tenant_id = $1)",
        )
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("counts")
    }

    /// Stored (status, closed_at is set).
    async fn header(pool: &PgPool, tenant: &str, reference: &str) -> (String, bool) {
        sqlx::query_as(
            "SELECT status, closed_at IS NOT NULL FROM inventory_reservations \
             WHERE tenant_id = $1 AND reference = $2",
        )
        .bind(tenant)
        .bind(reference)
        .fetch_one(pool)
        .await
        .expect("reservation")
    }

    #[test]
    fn sku_and_status_round_trip() {
        assert_eq!(normalize_sku("  ab-1._x "), Some("AB-1._X".to_owned()));
        let longest = "A".repeat(80);
        assert_eq!(normalize_sku(&longest), Some(longest.clone()));
        for bad in ["", "  ", "-A", ".A", "_A", "A B", "A/B", "ß", "Ä"] {
            assert_eq!(normalize_sku(bad), None, "{bad}");
        }
        assert_eq!(normalize_sku(&"A".repeat(81)), None);
        for status in [S::Active, S::Released, S::Committed] {
            assert_eq!(S::parse(status.as_str()), Some(status));
        }
        assert_eq!(S::parse("Active"), None);
        assert_eq!(S::parse(""), None);
    }

    #[test]
    fn validators_reject_bad_input() {
        for bad in ["", "-a", "A", "a_b", "a b", &"a".repeat(81)] {
            assert!(!valid_tenant_id(bad), "{bad}");
            assert!(!valid_code(bad), "{bad}");
        }
        assert!(valid_reference("order:42/a_b.c-D"));
        assert!(valid_reference(&"r".repeat(120)));
        for bad in ["", "a b", "ref!", &"r".repeat(121)] {
            assert!(!valid_reference(bad), "{bad}");
        }
        assert!(valid_quantity(1) && valid_quantity(MAX_QUANTITY));
        for bad in [0, -1, MAX_QUANTITY + 1, i64::MIN] {
            assert!(!valid_quantity(bad), "{bad}");
        }
        assert!(valid_name(&"é".repeat(200)));
        for bad in ["", "  ", "a\nb", &"n".repeat(201)] {
            assert!(!valid_name(bad), "{bad}");
        }

        let many = |n: i64| {
            (0..n)
                .map(|i| line(1, &format!("S{i}"), 1))
                .collect::<Vec<_>>()
        };
        assert_eq!(sorted_lines(&many(100)).expect("100").len(), 100);
        for bad in [
            many(0),
            many(101),
            vec![line(1, "a", 1), line(1, " A ", 1)],
            vec![line(0, "A", 1)],
            vec![line(1, "A", 0)],
            vec![line(1, "A", -1)],
            vec![line(1, "A", MAX_QUANTITY + 1)],
            vec![line(1, "A B", 1)],
        ] {
            assert!(
                matches!(sorted_lines(&bad), Err(E::InvalidInput)),
                "{bad:?}"
            );
        }
        let sorted =
            sorted_lines(&[line(2, "a", 1), line(1, "b", 1), line(1, "a_", 1)]).expect("sorted");
        assert_eq!(sorted, [line(1, "A_", 1), line(1, "B", 1), line(2, "A", 1)]);
    }

    #[tokio::test]
    async fn commands_reject_invalid_input() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        for (t, id, sku, quantity) in [
            ("Bad", w, "A", 1),
            (tenant.as_str(), 0, "A", 1),
            (tenant.as_str(), w, "A B", 1),
            (tenant.as_str(), w, "A", 0),
            (tenant.as_str(), w, "A", -1),
            (tenant.as_str(), w, "A", MAX_QUANTITY + 1),
        ] {
            assert!(matches!(
                put(&pool, t, who, id, sku, quantity).await,
                Err(E::InvalidInput)
            ));
            assert!(matches!(
                take(&pool, t, who, id, sku, quantity).await,
                Err(E::InvalidInput)
            ));
        }
        for reference in ["a b", "", &"r".repeat(121)] {
            assert!(matches!(
                hold(&pool, &tenant, who, reference, &[line(w, "A", 1)]).await,
                Err(E::InvalidInput)
            ));
            assert!(matches!(
                release(&pool, &tenant, who, reference).await,
                Err(E::InvalidInput)
            ));
            assert!(matches!(
                ship(&pool, &tenant, who, reference).await,
                Err(E::InvalidInput)
            ));
        }
        assert!(matches!(
            hold(&pool, &tenant, who, "r", &[]).await,
            Err(E::InvalidInput)
        ));
        let mut tx = begin(&pool).await;
        for (code, name) in [("Bad Code", "ok"), ("ok", " ")] {
            assert!(matches!(
                create_warehouse(&mut tx, &tenant, code, name).await,
                Err(E::InvalidInput)
            ));
        }
        assert!(matches!(
            set_warehouse_active(&mut tx, &tenant, 0, true).await,
            Err(E::InvalidInput)
        ));
        tx.rollback().await.expect("rollback");
        assert_eq!(stored(&pool, w, "A").await, Some((5, 0)));
        assert_eq!(counts(&pool, &tenant).await, (1, 0, 0));

        for (t, id, sku) in [
            ("Bad", w, "A"),
            (tenant.as_str(), 0, "A"),
            (&tenant, w, "!"),
        ] {
            assert_eq!(balance(&pool, t, id, sku).await.expect("read"), None);
        }
        assert_eq!(
            reservation(&pool, &tenant, "a b").await.expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn receive_and_issue_store_balances() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        let received = put(&pool, &tenant, who, w, " a-1 ", 7)
            .await
            .expect("receive");
        assert_eq!((received.sku.as_str(), received.available()), ("A-1", 7));
        assert_eq!(stored(&pool, w, "A-1").await, Some((7, 0)));
        let issued = take(&pool, &tenant, who, w, "A-1", 3).await.expect("issue");
        assert_eq!((issued.on_hand, issued.reserved), (4, 0));
        assert_eq!(stored(&pool, w, "A-1").await, Some((4, 0)));
        assert!(matches!(
            take(&pool, &tenant, who, w, "A-1", 5).await,
            Err(E::Insufficient)
        ));
        assert_eq!(stored(&pool, w, "A-1").await, Some((4, 0)));
        assert_eq!(counts(&pool, &tenant).await.0, 2);
    }

    #[tokio::test]
    async fn limits_and_missing_balances() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        assert!(matches!(
            take(&pool, &tenant, who, w, "NONE", 1).await,
            Err(E::Insufficient)
        ));
        // Verify before rolling back: a failed command must not create a row.
        let mut tx = begin(&pool).await;
        assert!(matches!(
            reserve(&mut tx, &tenant, who.actor, "r", &[line(w, "NONE", 1)]).await,
            Err(E::Insufficient)
        ));
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM inventory_balances WHERE warehouse_id = $1")
                .bind(w)
                .fetch_one(&mut *tx)
                .await
                .expect("count");
        assert_eq!(rows, 0);
        tx.rollback().await.expect("rollback");
        assert_eq!(stored(&pool, w, "NONE").await, None);

        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        sqlx::query("UPDATE inventory_balances SET on_hand = $2 WHERE warehouse_id = $1")
            .bind(w)
            .bind(MAX_ON_HAND - 2)
            .execute(&pool)
            .await
            .expect("fill");
        put(&pool, &tenant, who, w, "A", 2)
            .await
            .expect("to the limit");
        assert!(matches!(
            put(&pool, &tenant, who, w, "A", 1).await,
            Err(E::LimitExceeded)
        ));
        assert_eq!(stored(&pool, w, "A").await, Some((MAX_ON_HAND, 0)));
    }

    #[tokio::test]
    async fn reserve_release_and_commit() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 10).await.expect("receive");
        let held = hold(&pool, &tenant, who, "one", &[line(w, "a", 3)])
            .await
            .expect("reserve");
        assert_eq!(held.status, S::Active);
        assert_eq!(held.lines, [line(w, "A", 3)]);
        assert_eq!(stored(&pool, w, "A").await, Some((10, 3)));
        assert_eq!(
            header(&pool, &tenant, "one").await,
            ("active".into(), false)
        );
        assert_eq!(
            reservation(&pool, &tenant, "one").await.expect("read"),
            Some(held.clone())
        );

        let released = release(&pool, &tenant, who, "one").await.expect("release");
        assert_eq!((released.id, released.status), (held.id, S::Released));
        assert_eq!(stored(&pool, w, "A").await, Some((10, 0)));
        assert_eq!(
            header(&pool, &tenant, "one").await,
            ("released".into(), true)
        );

        hold(&pool, &tenant, who, "two", &[line(w, "A", 4)])
            .await
            .expect("reserve");
        assert_eq!(stored(&pool, w, "A").await, Some((10, 4)));
        let shipped = ship(&pool, &tenant, who, "two").await.expect("commit");
        assert_eq!(shipped.status, S::Committed);
        assert_eq!(stored(&pool, w, "A").await, Some((6, 0)));
        assert_eq!(
            header(&pool, &tenant, "two").await,
            ("committed".into(), true)
        );

        // Keep some stock held so a second close would have something to take.
        hold(&pool, &tenant, who, "rest", &[line(w, "A", 6)])
            .await
            .expect("reserve");
        let before = counts(&pool, &tenant).await;
        for reference in ["one", "two"] {
            assert!(matches!(
                release(&pool, &tenant, who, reference).await,
                Err(E::AlreadyClosed)
            ));
            assert!(matches!(
                ship(&pool, &tenant, who, reference).await,
                Err(E::AlreadyClosed)
            ));
        }
        assert_eq!(stored(&pool, w, "A").await, Some((6, 6)));
        assert_eq!(counts(&pool, &tenant).await, before);
        assert_eq!(
            header(&pool, &tenant, "two").await,
            ("committed".into(), true)
        );
        assert!(matches!(
            release(&pool, &tenant, who, "missing").await,
            Err(E::NotFound)
        ));

        assert!(matches!(
            take(&pool, &tenant, who, w, "A", 1).await,
            Err(E::Insufficient)
        ));
        assert!(matches!(
            hold(&pool, &tenant, who, "over", &[line(w, "A", 1)]).await,
            Err(E::Insufficient)
        ));
        assert_eq!(stored(&pool, w, "A").await, Some((6, 6)));
    }

    #[tokio::test]
    async fn multi_line_reserve_is_all_or_nothing() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        put(&pool, &tenant, who, w, "B", 1).await.expect("receive");
        let mut tx = begin(&pool).await;
        assert!(matches!(
            reserve(
                &mut tx,
                &tenant,
                who.actor,
                "r",
                &[line(w, "A", 2), line(w, "B", 2)]
            )
            .await,
            Err(E::Insufficient)
        ));
        let reserved: i64 = sqlx::query_scalar(
            "SELECT sum(reserved)::BIGINT FROM inventory_balances WHERE warehouse_id = $1",
        )
        .bind(w)
        .fetch_one(&mut *tx)
        .await
        .expect("sum");
        assert_eq!(reserved, 0, "verification precedes writes");
        tx.rollback().await.expect("rollback");
        assert_eq!(counts(&pool, &tenant).await, (2, 0, 0));
        assert_eq!(stored(&pool, w, "A").await, Some((5, 0)));
    }

    #[tokio::test]
    async fn reference_is_unique_per_tenant() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        let other = self::tenant();
        let other_w = warehouse(&pool, &other, "main").await;
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        put(&pool, &other, who, other_w, "A", 5)
            .await
            .expect("receive");
        let lines = [line(w, "A", 1)];
        hold(&pool, &tenant, who, "order:1", &lines)
            .await
            .expect("first");
        assert!(matches!(
            hold(&pool, &tenant, who, "order:1", &lines).await,
            Err(E::ReferenceTaken)
        ));
        release(&pool, &tenant, who, "order:1")
            .await
            .expect("release");
        assert!(matches!(
            hold(&pool, &tenant, who, "order:1", &lines).await,
            Err(E::ReferenceTaken)
        ));
        hold(&pool, &other, who, "order:1", &[line(other_w, "A", 2)])
            .await
            .expect("other tenant");
        assert_eq!(stored(&pool, w, "A").await, Some((5, 0)));
        assert_eq!(stored(&pool, other_w, "A").await, Some((5, 2)));
    }

    #[tokio::test]
    async fn ledger_matches_balances() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        let second = warehouse(&pool, &tenant, "second").await;
        put(&pool, &tenant, who, w, "A", 20).await.expect("receive");
        put(&pool, &tenant, who, w, "B", 9).await.expect("receive");
        put(&pool, &tenant, who, second, "A", 8)
            .await
            .expect("receive");
        take(&pool, &tenant, who, w, "A", 2).await.expect("issue");
        let lines = [line(second, "A", 3), line(w, "B", 2), line(w, "A", 5)];
        hold(&pool, &tenant, who, "x", &lines)
            .await
            .expect("reserve");
        hold(&pool, &tenant, who, "y", &lines)
            .await
            .expect("reserve");
        hold(&pool, &tenant, who, "z", &[line(w, "A", 1)])
            .await
            .expect("reserve");
        release(&pool, &tenant, who, "x").await.expect("release");
        ship(&pool, &tenant, who, "y").await.expect("commit");

        let rows: Vec<(i64, String, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT b.warehouse_id, b.sku, b.on_hand, b.reserved, \
             (SELECT coalesce(sum(on_hand_delta), 0)::BIGINT FROM inventory_movements m \
              WHERE (m.tenant_id, m.warehouse_id, m.sku) = (b.tenant_id, b.warehouse_id, b.sku)), \
             (SELECT coalesce(sum(reserved_delta), 0)::BIGINT FROM inventory_movements m \
              WHERE (m.tenant_id, m.warehouse_id, m.sku) = (b.tenant_id, b.warehouse_id, b.sku)), \
             (SELECT coalesce(sum(l.quantity), 0)::BIGINT FROM inventory_reservation_lines l \
              JOIN inventory_reservations r ON r.id = l.reservation_id AND r.status = 'active' \
              WHERE (l.tenant_id, l.warehouse_id, l.sku) = (b.tenant_id, b.warehouse_id, b.sku)) \
             FROM inventory_balances b WHERE b.tenant_id = $1 ORDER BY b.warehouse_id, b.sku",
        )
        .bind(&tenant)
        .fetch_all(&pool)
        .await
        .expect("ledger");
        let state: Vec<(i64, &str, i64, i64)> =
            rows.iter().map(|r| (r.0, r.1.as_str(), r.2, r.3)).collect();
        assert_eq!(
            state,
            [(w, "A", 13, 1), (w, "B", 7, 0), (second, "A", 5, 0)]
        );
        for row in &rows {
            assert_eq!((row.2, row.3, row.3), (row.4, row.5, row.6), "{row:?}");
        }

        let movements = list_movements(&pool, &tenant, w, "a", 0, 100)
            .await
            .expect("movements");
        let kinds: Vec<(&str, i64, i64, Option<&str>)> = movements
            .iter()
            .map(|m| {
                (
                    m.kind.as_str(),
                    m.on_hand_delta,
                    m.reserved_delta,
                    m.reference.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("receive", 20, 0, None),
                ("issue", -2, 0, None),
                ("reserve", 0, 5, Some("x")),
                ("reserve", 0, 5, Some("y")),
                ("reserve", 0, 1, Some("z")),
                ("release", 0, -5, Some("x")),
                ("commit", -5, -5, Some("y")),
            ]
        );
        assert!(movements.iter().all(|m| m.actor_user_id == who.id));
    }

    #[tokio::test]
    async fn movements_are_append_only() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        for sql in [
            "UPDATE inventory_movements SET on_hand_delta = 2 WHERE tenant_id = $1",
            "DELETE FROM inventory_movements WHERE tenant_id = $1",
        ] {
            let error = sqlx::query(sql)
                .bind(&tenant)
                .execute(&pool)
                .await
                .expect_err(sql);
            assert_eq!(sqlstate(&error).as_deref(), Some("42501"), "{sql}");
        }
        // Rolled back whatever happens, so a missing trigger cannot wipe the table.
        let mut tx = begin(&pool).await;
        let error = sqlx::query("TRUNCATE inventory_movements")
            .execute(&mut *tx)
            .await
            .expect_err("truncate");
        assert_eq!(sqlstate(&error).as_deref(), Some("42501"));
        tx.rollback().await.expect("rollback");
        assert_eq!(counts(&pool, &tenant).await.0, 1);
    }

    #[tokio::test]
    async fn tenants_are_isolated() {
        let Some(pool) = pool().await else { return };
        // The same user, code, SKU and reference in both tenants.
        let (a, wa, who) = setup(&pool).await;
        let b = tenant();
        let wb = warehouse(&pool, &b, "main").await;
        put(&pool, &a, who, wa, "S", 10).await.expect("receive");
        put(&pool, &b, who, wb, "S", 3).await.expect("receive");
        hold(&pool, &a, who, "only-a", &[line(wa, "S", 2)])
            .await
            .expect("reserve");
        hold(&pool, &a, who, "both", &[line(wa, "S", 1)])
            .await
            .expect("reserve");
        hold(&pool, &b, who, "both", &[line(wb, "S", 2)])
            .await
            .expect("reserve");
        assert_eq!(stored(&pool, wa, "S").await, Some((10, 3)));
        assert_eq!(stored(&pool, wb, "S").await, Some((3, 2)));

        let before = counts(&pool, &a).await;
        assert!(matches!(
            put(&pool, &b, who, wa, "S", 1).await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            put(&pool, &b, who, wa, "NEW", 1).await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            take(&pool, &b, who, wa, "S", 1).await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            hold(&pool, &b, who, "steal", &[line(wa, "S", 1)]).await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            set_active(&pool, &b, wa, false).await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            release(&pool, &b, who, "only-a").await,
            Err(E::NotFound)
        ));
        assert!(matches!(
            ship(&pool, &b, who, "only-a").await,
            Err(E::NotFound)
        ));
        assert_eq!(stored(&pool, wa, "S").await, Some((10, 3)));
        assert_eq!(stored(&pool, wa, "NEW").await, None);
        assert_eq!(counts(&pool, &a).await, before);
        assert_eq!(header(&pool, &a, "only-a").await, ("active".into(), false));
        let active: bool =
            sqlx::query_scalar("SELECT is_active FROM inventory_warehouses WHERE id = $1")
                .bind(wa)
                .fetch_one(&pool)
                .await
                .expect("warehouse");
        assert!(active);

        assert_eq!(balance(&pool, &b, wa, "S").await.expect("read"), None);
        assert!(list_balances(&pool, &b, wa, "", 100)
            .await
            .expect("read")
            .is_empty());
        assert!(list_movements(&pool, &b, wa, "S", 0, 100)
            .await
            .expect("read")
            .is_empty());
        assert_eq!(reservation(&pool, &b, "only-a").await.expect("read"), None);
        let mine = reservation(&pool, &b, "both")
            .await
            .expect("read")
            .expect("own");
        assert_eq!(mine.lines, [line(wb, "S", 2)]);
        let listed = list_warehouses(&pool, &b, 0, 100).await.expect("read");
        assert_eq!(listed.iter().map(|w| w.id).collect::<Vec<_>>(), [wb]);

        // Releasing B's "both" leaves A's untouched.
        release(&pool, &b, who, "both").await.expect("release");
        assert_eq!(stored(&pool, wa, "S").await, Some((10, 3)));
        assert_eq!(header(&pool, &a, "both").await, ("active".into(), false));
    }

    #[tokio::test]
    async fn foreign_keys_bind_rows_to_the_warehouse_tenant() {
        let Some(pool) = pool().await else { return };
        let (a, wa, who) = setup(&pool).await;
        let b = tenant();
        put(&pool, &a, who, wa, "S", 1).await.expect("receive");
        let balance_error = sqlx::query(
            "INSERT INTO inventory_balances (tenant_id, warehouse_id, sku) VALUES ($1, $2, 'T')",
        )
        .bind(&b)
        .bind(wa)
        .execute(&pool)
        .await
        .expect_err("foreign tenant balance");
        let movement_error = sqlx::query(
            "INSERT INTO inventory_movements (tenant_id, warehouse_id, sku, kind, \
             on_hand_delta, reserved_delta, actor_user_id) \
             VALUES ($1, $2, 'S', 'receive', 1, 0, $3)",
        )
        .bind(&b)
        .bind(wa)
        .bind(who.id)
        .execute(&pool)
        .await
        .expect_err("foreign tenant movement");
        for error in [balance_error, movement_error] {
            assert_eq!(sqlstate(&error).as_deref(), Some("23503"));
        }
    }

    #[tokio::test]
    async fn inactive_actor_writes_nothing() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        hold(&pool, &tenant, who, "r", &[line(w, "A", 1)])
            .await
            .expect("reserve");
        sqlx::query("UPDATE auth_users SET is_active = FALSE WHERE id = $1")
            .bind(who.id)
            .execute(&pool)
            .await
            .expect("deactivate");
        let before = counts(&pool, &tenant).await;
        let results = [
            put(&pool, &tenant, who, w, "A", 1).await.err(),
            take(&pool, &tenant, who, w, "A", 1).await.err(),
            hold(&pool, &tenant, who, "s", &[line(w, "A", 1)])
                .await
                .err(),
            release(&pool, &tenant, who, "r").await.err(),
            ship(&pool, &tenant, who, "r").await.err(),
        ];
        for result in results {
            assert!(matches!(result, Some(E::Forbidden)), "{result:?}");
        }
        assert_eq!(stored(&pool, w, "A").await, Some((5, 1)));
        assert_eq!(counts(&pool, &tenant).await, before);
    }

    #[tokio::test]
    async fn inactive_warehouse_only_allows_closing() {
        let Some(pool) = pool().await else { return };
        let (tenant, open, who) = setup(&pool).await;
        let w = warehouse(&pool, &tenant, "closing").await;
        put(&pool, &tenant, who, open, "A", 1)
            .await
            .expect("receive");
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        for reference in ["r", "s"] {
            hold(&pool, &tenant, who, reference, &[line(w, "A", 1)])
                .await
                .expect("reserve");
        }
        set_active(&pool, &tenant, w, false)
            .await
            .expect("deactivate");
        let results = [
            put(&pool, &tenant, who, w, "A", 1).await.err(),
            take(&pool, &tenant, who, w, "A", 1).await.err(),
            hold(&pool, &tenant, who, "t", &[line(w, "A", 1)])
                .await
                .err(),
            // The inactive warehouse is not the first one locked.
            hold(
                &pool,
                &tenant,
                who,
                "u",
                &[line(open, "A", 1), line(w, "A", 1)],
            )
            .await
            .err(),
        ];
        for result in results {
            assert!(matches!(result, Some(E::InactiveWarehouse)), "{result:?}");
        }
        assert_eq!(stored(&pool, w, "A").await, Some((5, 2)));
        assert_eq!(stored(&pool, open, "A").await, Some((1, 0)));
        release(&pool, &tenant, who, "r").await.expect("release");
        ship(&pool, &tenant, who, "s").await.expect("commit");
        assert_eq!(stored(&pool, w, "A").await, Some((4, 0)));
        assert!(matches!(
            set_active(&pool, &tenant, i64::MAX, true).await,
            Err(E::NotFound)
        ));
        set_active(&pool, &tenant, w, true).await.expect("activate");
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
    }

    #[tokio::test]
    async fn duplicate_code_keeps_the_transaction_usable() {
        let Some(pool) = pool().await else { return };
        let tenant = tenant();
        let mut tx = begin(&pool).await;
        let first = create_warehouse(&mut tx, &tenant, "main", "Main")
            .await
            .expect("create");
        assert!(first.is_active);
        assert!(matches!(
            create_warehouse(&mut tx, &tenant, "main", "Again").await,
            Err(E::CodeTaken)
        ));
        create_warehouse(&mut tx, &tenant, "next", "Next")
            .await
            .expect("still usable");
        tx.commit().await.expect("commit");
        let listed = list_warehouses(&pool, &tenant, 0, 100).await.expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], first);
    }

    #[tokio::test]
    async fn lists_are_validated_and_bounded() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        let second = warehouse(&pool, &tenant, "second").await;
        let third = warehouse(&pool, &tenant, "third").await;
        // Byte order: digits, then '-', '.', letters, '_' (collations differ).
        for sku in ["A_", "AB", "A1", "A.", "A-"] {
            put(&pool, &tenant, who, w, sku, 1).await.expect("receive");
        }
        for _ in 0..2 {
            put(&pool, &tenant, who, w, "A1", 1).await.expect("receive");
        }

        for limit in [0, 101] {
            assert!(matches!(
                list_warehouses(&pool, &tenant, 0, limit).await,
                Err(E::InvalidInput)
            ));
            assert!(matches!(
                list_balances(&pool, &tenant, w, "", limit).await,
                Err(E::InvalidInput)
            ));
            assert!(matches!(
                list_movements(&pool, &tenant, w, "A1", 0, limit).await,
                Err(E::InvalidInput)
            ));
        }
        assert!(matches!(
            list_warehouses(&pool, &tenant, -1, 1).await,
            Err(E::InvalidInput)
        ));
        assert!(matches!(
            list_movements(&pool, &tenant, w, "A1", -1, 1).await,
            Err(E::InvalidInput)
        ));
        assert!(matches!(
            list_balances(&pool, &tenant, w, "a b", 1).await,
            Err(E::InvalidInput)
        ));

        let mut seen = Vec::new();
        let mut after = String::new();
        for expected in [2, 2, 1] {
            let page = list_balances(&pool, &tenant, w, &after, 2)
                .await
                .expect("page");
            assert_eq!(page.len(), expected);
            after = page[page.len() - 1].sku.clone();
            seen.extend(page.into_iter().map(|b| b.sku));
        }
        assert_eq!(seen, ["A-", "A.", "A1", "AB", "A_"]);

        let first = list_movements(&pool, &tenant, w, "A1", 0, 2)
            .await
            .expect("page");
        assert_eq!(first.len(), 2);
        assert!(first[0].id < first[1].id);
        let rest = list_movements(&pool, &tenant, w, "A1", first[1].id, 2)
            .await
            .expect("page");
        assert_eq!(rest.len(), 1);
        assert!(rest[0].id > first[1].id);

        let page = list_warehouses(&pool, &tenant, 0, 2).await.expect("page");
        assert_eq!(page.iter().map(|x| x.id).collect::<Vec<_>>(), [w, second]);
        let page = list_warehouses(&pool, &tenant, second, 2)
            .await
            .expect("page");
        assert_eq!(page.iter().map(|x| x.id).collect::<Vec<_>>(), [third]);
    }

    #[tokio::test]
    async fn deactivation_waits_for_a_reserve() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        let mut holder = begin(&pool).await;
        reserve(&mut holder, &tenant, who.actor, "r", &[line(w, "A", 1)])
            .await
            .expect("reserve");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let result = set_warehouse_active(&mut waiter, &tenant, w, false).await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        holder.commit().await.expect("commit");
        task.await.expect("join").expect("deactivate");
    }

    #[tokio::test]
    async fn reserve_waits_for_a_deactivation() {
        let Some(pool) = pool().await else { return };
        for commit in [true, false] {
            let (tenant, w, who) = setup(&pool).await;
            put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
            let mut holder = begin(&pool).await;
            set_warehouse_active(&mut holder, &tenant, w, false)
                .await
                .expect("deactivate");
            let holder_pid = backend_pid(&mut holder).await;
            let mut waiter = begin(&pool).await;
            let waiter_pid = backend_pid(&mut waiter).await;
            let task = tokio::spawn({
                let tenant = tenant.clone();
                async move {
                    let lines = [line(w, "A", 1)];
                    let result = reserve(&mut waiter, &tenant, who.actor, "r", &lines).await;
                    finish(waiter, result).await
                }
            });
            wait_until_blocked(&pool, waiter_pid, holder_pid).await;
            if commit {
                holder.commit().await.expect("commit");
                let result = task.await.expect("join");
                assert!(matches!(result, Err(E::InactiveWarehouse)), "{result:?}");
                assert_eq!(stored(&pool, w, "A").await, Some((1, 0)));
            } else {
                holder.rollback().await.expect("rollback");
                task.await.expect("join").expect("reserve");
                assert_eq!(stored(&pool, w, "A").await, Some((1, 1)));
            }
        }
    }

    /// A second stock command on a locked balance waits and sees the new value.
    #[tokio::test]
    async fn stock_commands_serialise_on_the_balance() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        let mut holder = begin(&pool).await;
        issue(&mut holder, &tenant, who.actor, w, "A", 1)
            .await
            .expect("issue");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let result =
                    reserve(&mut waiter, &tenant, who.actor, "r", &[line(w, "A", 1)]).await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        holder.commit().await.expect("commit");
        let result = task.await.expect("join");
        assert!(matches!(result, Err(E::Insufficient)), "{result:?}");
        assert_eq!(stored(&pool, w, "A").await, Some((0, 0)));
    }

    #[tokio::test]
    async fn a_second_close_waits_for_the_first() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 5).await.expect("receive");
        for reference in ["r", "other"] {
            hold(&pool, &tenant, who, reference, &[line(w, "A", 2)])
                .await
                .expect("reserve");
        }
        let mut holder = begin(&pool).await;
        release_reservation(&mut holder, &tenant, who.actor, "r")
            .await
            .expect("release");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let result = commit_reservation(&mut waiter, &tenant, who.actor, "r").await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        holder.commit().await.expect("commit");
        let result = task.await.expect("join");
        assert!(matches!(result, Err(E::AlreadyClosed)), "{result:?}");
        assert_eq!(stored(&pool, w, "A").await, Some((5, 2)));
        assert_eq!(header(&pool, &tenant, "r").await, ("released".into(), true));
    }

    #[tokio::test]
    async fn concurrent_duplicate_reference_waits() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        put(&pool, &tenant, who, w, "B", 1).await.expect("receive");
        let mut holder = begin(&pool).await;
        reserve(&mut holder, &tenant, who.actor, "r", &[line(w, "A", 1)])
            .await
            .expect("reserve");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let result =
                    reserve(&mut waiter, &tenant, who.actor, "r", &[line(w, "B", 1)]).await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        holder.commit().await.expect("commit");
        let result = task.await.expect("join");
        assert!(matches!(result, Err(E::ReferenceTaken)), "{result:?}");
        assert_eq!(stored(&pool, w, "A").await, Some((1, 1)));
        assert_eq!(stored(&pool, w, "B").await, Some((1, 0)));
    }

    /// While the first balance in lock order is held elsewhere, a command
    /// listing it last must not have locked any later balance.
    #[tokio::test]
    async fn balances_are_locked_in_sorted_order() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1).await.expect("receive");
        put(&pool, &tenant, who, w, "B", 1).await.expect("receive");
        let lock = "SELECT on_hand FROM inventory_balances \
                    WHERE warehouse_id = $1 AND sku = $2 FOR UPDATE NOWAIT";
        let mut holder = begin(&pool).await;
        sqlx::query(lock)
            .bind(w)
            .bind("A")
            .execute(&mut *holder)
            .await
            .expect("hold A");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let lines = [line(w, "B", 1), line(w, "A", 1)];
                let result = reserve(&mut waiter, &tenant, who.actor, "r", &lines).await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        let mut probe = begin(&pool).await;
        sqlx::query(lock)
            .bind(w)
            .bind("B")
            .execute(&mut *probe)
            .await
            .expect("B must still be free");
        probe.rollback().await.expect("rollback");
        holder.commit().await.expect("commit");
        task.await.expect("join").expect("reserve");
    }

    /// While the lowest warehouse is held elsewhere, a command listing it last
    /// must not have locked any later warehouse.
    #[tokio::test]
    async fn warehouses_are_locked_in_ascending_order() {
        let Some(pool) = pool().await else { return };
        let (tenant, low, who) = setup(&pool).await;
        let high = warehouse(&pool, &tenant, "second").await;
        assert!(low < high);
        put(&pool, &tenant, who, low, "A", 1)
            .await
            .expect("receive");
        put(&pool, &tenant, who, high, "A", 1)
            .await
            .expect("receive");
        let mut holder = begin(&pool).await;
        set_warehouse_active(&mut holder, &tenant, low, true)
            .await
            .expect("hold low");
        let holder_pid = backend_pid(&mut holder).await;
        let mut waiter = begin(&pool).await;
        let waiter_pid = backend_pid(&mut waiter).await;
        let task = tokio::spawn({
            let tenant = tenant.clone();
            async move {
                let lines = [line(high, "A", 1), line(low, "A", 1)];
                let result = reserve(&mut waiter, &tenant, who.actor, "r", &lines).await;
                finish(waiter, result).await
            }
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        let mut probe = begin(&pool).await;
        sqlx::query("SELECT id FROM inventory_warehouses WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(high)
            .execute(&mut *probe)
            .await
            .expect("the higher warehouse must still be free");
        probe.rollback().await.expect("rollback");
        holder.commit().await.expect("commit");
        task.await.expect("join").expect("reserve");
    }

    #[tokio::test]
    async fn concurrent_reservations_never_oversell() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 4).await.expect("receive");
        let tasks: Vec<_> = (0..10)
            .map(|i| {
                let (pool, tenant) = (pool.clone(), tenant.clone());
                tokio::spawn(async move {
                    hold(&pool, &tenant, who, &format!("r{i}"), &[line(w, "A", 1)]).await
                })
            })
            .collect();
        let (mut ok, mut short) = (0, 0);
        for task in tasks {
            match task.await.expect("join") {
                Ok(_) => ok += 1,
                Err(E::Insufficient) => short += 1,
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!((ok, short), (4, 6));
        assert_eq!(stored(&pool, w, "A").await, Some((4, 4)));
    }

    #[tokio::test]
    async fn reserve_and_issue_race_for_the_last_unit() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        for i in 0..10 {
            let sku = format!("S{i}");
            put(&pool, &tenant, who, w, &sku, 1).await.expect("receive");
            let reference = format!("r{i}");
            let lines = [line(w, &sku, 1)];
            let (held, issued) = tokio::join!(
                hold(&pool, &tenant, who, &reference, &lines),
                take(&pool, &tenant, who, w, &sku, 1),
            );
            let expected = match (held, issued) {
                (Ok(_), Err(E::Insufficient)) => (1, 1),
                (Err(E::Insufficient), Ok(_)) => (0, 0),
                other => panic!("{other:?}"),
            };
            assert_eq!(stored(&pool, w, &sku).await, Some(expected));
        }
    }

    #[tokio::test]
    async fn release_and_commit_race() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 100)
            .await
            .expect("receive");
        let mut on_hand = 100;
        for i in 0..10 {
            let reference = format!("r{i}");
            hold(&pool, &tenant, who, &reference, &[line(w, "A", 2)])
                .await
                .expect("reserve");
            let (released, shipped) = tokio::join!(
                release(&pool, &tenant, who, &reference),
                ship(&pool, &tenant, who, &reference),
            );
            match (released, shipped) {
                (Ok(_), Err(E::AlreadyClosed)) => {}
                (Err(E::AlreadyClosed), Ok(_)) => on_hand -= 2,
                other => panic!("{other:?}"),
            }
            assert_eq!(stored(&pool, w, "A").await, Some((on_hand, 0)));
        }
    }

    #[tokio::test]
    async fn concurrent_first_receives_share_one_balance() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        let (first, second) = tokio::join!(
            put(&pool, &tenant, who, w, "NEW", 2),
            put(&pool, &tenant, who, w, "new", 3),
        );
        first.expect("first");
        second.expect("second");
        let rows = list_balances(&pool, &tenant, w, "", 100)
            .await
            .expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(stored(&pool, w, "NEW").await, Some((5, 0)));
    }

    #[tokio::test]
    async fn opposite_line_orders_do_not_deadlock() {
        let Some(pool) = pool().await else { return };
        let (tenant, w, who) = setup(&pool).await;
        put(&pool, &tenant, who, w, "A", 1000)
            .await
            .expect("receive");
        put(&pool, &tenant, who, w, "B", 1000)
            .await
            .expect("receive");
        let forward = [line(w, "A", 1), line(w, "B", 1)];
        let backward = [line(w, "B", 1), line(w, "A", 1)];
        hold(&pool, &tenant, who, "seed", &forward)
            .await
            .expect("seed");
        let mut previous = "seed".to_owned();
        for i in 0..20 {
            let (first, second) = (format!("f{i}"), format!("b{i}"));
            let results = tokio::join!(
                hold(&pool, &tenant, who, &first, &forward),
                hold(&pool, &tenant, who, &second, &backward),
                release(&pool, &tenant, who, &previous),
            );
            results.0.expect("forward");
            results.1.expect("backward");
            results.2.expect("release");
            release(&pool, &tenant, who, &second)
                .await
                .expect("release");
            previous = first;
        }
        // Only the last forward reservation is still held.
        assert_eq!(stored(&pool, w, "A").await, Some((1000, 1)));
        assert_eq!(stored(&pool, w, "B").await, Some((1000, 1)));
    }
}
