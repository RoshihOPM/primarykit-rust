//! Tenant-scoped categories and SKU products with integer minor-unit prices.
//!
//! - Every statement is constrained by `tenant_id`. The module checks no
//!   membership or role: the application derives `tenant_id` from trusted data
//!   (e.g. `organizations::access_in_tx`), decides who may write, and decides
//!   who may see inactive entries (`get_product*` and `active_only = false`
//!   return them).
//! - A product's category belongs to the product's tenant: the insert filters
//!   the category by tenant and a composite foreign key enforces it.
//! - A SKU is unique per tenant ignoring ASCII case (stored uppercase) and
//!   immutable, as is the product's category. It is the cross-module key.
//! - Prices are integers in `0..=MAX_PRICE_MINOR`; no floats. The currency is
//!   checked for shape only.
//! - Lists are bounded (at most 100), keyset-paged and ordered by id.
//! - `quote` fails closed: it returns a price for every requested SKU or
//!   `NotFound`. It takes no row locks, so a price may be superseded right
//!   after it is read; copy it as a snapshot.
//! - Commands run in the caller's transaction and never commit. Commit on `Ok`;
//!   roll back on any `Err`. Designed for READ COMMITTED.

use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

pub const MAX_PRICE_MINOR: i64 = 1_000_000_000_000;
pub const MAX_QUOTE_SKUS: usize = 100;
const MAX_PAGE: i64 = 100;

macro_rules! product_columns {
    () => {
        "id, category_id, sku, name, description, price_minor, currency, is_active"
    };
}

type CategoryRow = (i64, String, String, bool);
type ProductRow = (i64, i64, String, String, String, i64, String, bool);

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("invalid catalog input")]
    InvalidInput,
    /// Category or product absent in this tenant; for `quote` also inactive.
    #[error("category or product not found")]
    NotFound,
    #[error("category slug already in use")]
    SlugTaken,
    #[error("product SKU already in use")]
    SkuTaken,
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Category {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Product {
    pub id: i64,
    pub category_id: i64,
    pub sku: String,
    pub name: String,
    pub description: String,
    pub price_minor: i64,
    pub currency: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct NewProduct<'a> {
    pub category_id: i64,
    pub sku: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub price_minor: i64,
    pub currency: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub struct ProductUpdate<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub price_minor: i64,
    pub currency: &'a str,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProductFilter {
    pub category_id: Option<i64>,
    pub active_only: bool,
}

/// Price snapshot for one SKU, to copy into an order line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub product_id: i64,
    pub sku: String,
    pub name: String,
    pub price_minor: i64,
    pub currency: String,
}

/// 1..=80 bytes of `a-z`, `0-9` or `-`, not starting with `-`.
fn valid_tenant_id(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Category slugs share the tenant identifier's alphabet.
fn valid_slug(value: &str) -> bool {
    valid_tenant_id(value)
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= 200 && !value.chars().any(char::is_control)
}

fn valid_details(name: &str, description: &str, price_minor: i64, currency: &str) -> bool {
    valid_name(name)
        && description.chars().count() <= 2000
        && !description.contains('\0')
        && (0..=MAX_PRICE_MINOR).contains(&price_minor)
        && currency.len() == 3
        && currency.bytes().all(|b| b.is_ascii_uppercase())
}

fn valid_page(after_id: i64, limit: i64) -> bool {
    after_id >= 0 && (1..=MAX_PAGE).contains(&limit)
}

/// trim + ASCII uppercase; `None` unless the result matches
/// `^[A-Z0-9][A-Z0-9._-]{0,79}$`.
pub fn normalize_sku(value: &str) -> Option<String> {
    let sku = value.trim().to_ascii_uppercase();
    let alphanumeric = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    let valid = sku.len() <= 80
        && sku.bytes().next().is_some_and(alphanumeric)
        && sku
            .bytes()
            .all(|b| alphanumeric(b) || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some(sku)
}

/// Normalised SKUs for a quote: 1..=100 entries, all valid and distinct.
fn quote_skus(skus: &[&str]) -> Option<Vec<String>> {
    if !(1..=MAX_QUOTE_SKUS).contains(&skus.len()) {
        return None;
    }
    let mut seen = HashSet::new();
    skus.iter()
        .map(|sku| normalize_sku(sku).filter(|sku| seen.insert(sku.clone())))
        .collect()
}

fn category((id, slug, name, is_active): CategoryRow) -> Category {
    Category {
        id,
        slug,
        name,
        is_active,
    }
}

fn product(row: ProductRow) -> Product {
    let (id, category_id, sku, name, description, price_minor, currency, is_active) = row;
    Product {
        id,
        category_id,
        sku,
        name,
        description,
        price_minor,
        currency,
        is_active,
    }
}

/// `SlugTaken` leaves the caller's transaction usable.
pub async fn create_category(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    slug: &str,
    name: &str,
) -> Result<Category, CatalogError> {
    if !valid_tenant_id(tenant_id) || !valid_slug(slug) || !valid_name(name) {
        return Err(CatalogError::InvalidInput);
    }
    let row: Option<CategoryRow> = sqlx::query_as(
        "INSERT INTO catalog_categories (tenant_id, slug, name) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, slug) DO NOTHING RETURNING id, slug, name, is_active",
    )
    .bind(tenant_id)
    .bind(slug)
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(category).ok_or(CatalogError::SlugTaken)
}

pub async fn set_category_active(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    category_id: i64,
    active: bool,
) -> Result<(), CatalogError> {
    if !valid_tenant_id(tenant_id) || category_id <= 0 {
        return Err(CatalogError::InvalidInput);
    }
    let updated = sqlx::query(
        "UPDATE catalog_categories SET is_active = $3 WHERE id = $1 AND tenant_id = $2",
    )
    .bind(category_id)
    .bind(tenant_id)
    .bind(active)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(CatalogError::NotFound);
    }
    Ok(())
}

/// Keyset page ordered by id; pass the last id as the next `after_id`.
pub async fn list_categories(
    pool: &PgPool,
    tenant_id: &str,
    active_only: bool,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Category>, CatalogError> {
    if !valid_tenant_id(tenant_id) || !valid_page(after_id, limit) {
        return Err(CatalogError::InvalidInput);
    }
    let rows: Vec<CategoryRow> = sqlx::query_as(
        "SELECT id, slug, name, is_active FROM catalog_categories \
         WHERE tenant_id = $1 AND id > $2 AND (NOT $3 OR is_active) ORDER BY id LIMIT $4",
    )
    .bind(tenant_id)
    .bind(after_id)
    .bind(active_only)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(category).collect())
}

/// Stores the normalised SKU. An inactive category is allowed. `SkuTaken` and
/// `NotFound` leave the caller's transaction usable.
pub async fn create_product(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    new: NewProduct<'_>,
) -> Result<Product, CatalogError> {
    let sku = normalize_sku(new.sku).ok_or(CatalogError::InvalidInput)?;
    if !valid_tenant_id(tenant_id)
        || new.category_id <= 0
        || !valid_details(new.name, new.description, new.price_minor, new.currency)
    {
        return Err(CatalogError::InvalidInput);
    }
    let row: Option<ProductRow> = sqlx::query_as(concat!(
        "INSERT INTO catalog_products \
         (tenant_id, category_id, sku, name, description, price_minor, currency) \
         SELECT c.tenant_id, c.id, $3, $4, $5, $6, $7 FROM catalog_categories c \
         WHERE c.id = $2 AND c.tenant_id = $1 \
         ON CONFLICT (tenant_id, sku) DO NOTHING RETURNING ",
        product_columns!()
    ))
    .bind(tenant_id)
    .bind(new.category_id)
    .bind(sku)
    .bind(new.name)
    .bind(new.description)
    .bind(new.price_minor)
    .bind(new.currency)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(row) = row {
        return Ok(product(row));
    }
    let category_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM catalog_categories WHERE id = $2 AND tenant_id = $1)",
    )
    .bind(tenant_id)
    .bind(new.category_id)
    .fetch_one(&mut **tx)
    .await?;
    Err(if category_exists {
        CatalogError::SkuTaken
    } else {
        CatalogError::NotFound
    })
}

/// Replaces the mutable fields. Concurrent updates: last committed write wins.
pub async fn update_product(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    product_id: i64,
    update: ProductUpdate<'_>,
) -> Result<Product, CatalogError> {
    if !valid_tenant_id(tenant_id)
        || product_id <= 0
        || !valid_details(
            update.name,
            update.description,
            update.price_minor,
            update.currency,
        )
    {
        return Err(CatalogError::InvalidInput);
    }
    let row: Option<ProductRow> = sqlx::query_as(concat!(
        "UPDATE catalog_products SET name = $3, description = $4, price_minor = $5, \
         currency = $6, updated_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $2 RETURNING ",
        product_columns!()
    ))
    .bind(product_id)
    .bind(tenant_id)
    .bind(update.name)
    .bind(update.description)
    .bind(update.price_minor)
    .bind(update.currency)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(product).ok_or(CatalogError::NotFound)
}

pub async fn set_product_active(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    product_id: i64,
    active: bool,
) -> Result<(), CatalogError> {
    if !valid_tenant_id(tenant_id) || product_id <= 0 {
        return Err(CatalogError::InvalidInput);
    }
    let updated = sqlx::query(
        "UPDATE catalog_products SET is_active = $3, updated_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $2",
    )
    .bind(product_id)
    .bind(tenant_id)
    .bind(active)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(CatalogError::NotFound);
    }
    Ok(())
}

/// Returns inactive products too; the caller decides visibility.
pub async fn get_product(
    pool: &PgPool,
    tenant_id: &str,
    product_id: i64,
) -> Result<Option<Product>, CatalogError> {
    if !valid_tenant_id(tenant_id) || product_id <= 0 {
        return Ok(None);
    }
    let row: Option<ProductRow> = sqlx::query_as(concat!(
        "SELECT ",
        product_columns!(),
        " FROM catalog_products WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(product_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(product))
}

/// Like `get_product`, by SKU in any letter case.
pub async fn get_product_by_sku(
    pool: &PgPool,
    tenant_id: &str,
    sku: &str,
) -> Result<Option<Product>, CatalogError> {
    let Some(sku) = normalize_sku(sku).filter(|_| valid_tenant_id(tenant_id)) else {
        return Ok(None);
    };
    let row: Option<ProductRow> = sqlx::query_as(concat!(
        "SELECT ",
        product_columns!(),
        " FROM catalog_products WHERE tenant_id = $1 AND sku = $2"
    ))
    .bind(tenant_id)
    .bind(sku)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(product))
}

/// Keyset page ordered by id. `active_only` hides inactive products and every
/// product of an inactive category.
pub async fn list_products(
    pool: &PgPool,
    tenant_id: &str,
    filter: ProductFilter,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Product>, CatalogError> {
    if !valid_tenant_id(tenant_id)
        || !valid_page(after_id, limit)
        || filter.category_id.is_some_and(|id| id <= 0)
    {
        return Err(CatalogError::InvalidInput);
    }
    let rows: Vec<ProductRow> = sqlx::query_as(
        "SELECT p.id, p.category_id, p.sku, p.name, p.description, p.price_minor, \
         p.currency, p.is_active FROM catalog_products p \
         JOIN catalog_categories c ON c.tenant_id = p.tenant_id AND c.id = p.category_id \
         WHERE p.tenant_id = $1 AND p.id > $2 \
         AND ($3::BIGINT IS NULL OR p.category_id = $3) \
         AND (NOT $4 OR (p.is_active AND c.is_active)) ORDER BY p.id LIMIT $5",
    )
    .bind(tenant_id)
    .bind(after_id)
    .bind(filter.category_id)
    .bind(filter.active_only)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(product).collect())
}

/// Current prices of active products in active categories, in the order of
/// `skus`. Takes `tx` to run on the order transaction's connection. It does not
/// check that the currencies agree; the caller must.
pub async fn quote(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    skus: &[&str],
) -> Result<Vec<Quote>, CatalogError> {
    let skus = quote_skus(skus)
        .filter(|_| valid_tenant_id(tenant_id))
        .ok_or(CatalogError::InvalidInput)?;
    let rows: Vec<(i64, String, String, i64, String)> = sqlx::query_as(
        "SELECT p.id, p.sku, p.name, p.price_minor, p.currency FROM catalog_products p \
         JOIN catalog_categories c ON c.tenant_id = p.tenant_id AND c.id = p.category_id \
         WHERE p.tenant_id = $1 AND p.sku = ANY($2::TEXT[]) AND p.is_active AND c.is_active",
    )
    .bind(tenant_id)
    .bind(&skus)
    .fetch_all(&mut **tx)
    .await?;
    let mut found: HashMap<String, Quote> = rows
        .into_iter()
        .map(|(product_id, sku, name, price_minor, currency)| {
            let quote = Quote {
                product_id,
                sku: sku.clone(),
                name,
                price_minor,
                currency,
            };
            (sku, quote)
        })
        .collect();
    skus.iter()
        .map(|sku| found.remove(sku).ok_or(CatalogError::NotFound))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
        format!("cat-{}", unique())
    }

    async fn begin(pool: &PgPool) -> Transaction<'static, Postgres> {
        pool.begin().await.expect("begin")
    }

    async fn commit(tx: Transaction<'static, Postgres>) {
        tx.commit().await.expect("commit");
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

    fn new_product<'a>(category_id: i64, sku: &'a str, price_minor: i64) -> NewProduct<'a> {
        NewProduct {
            category_id,
            sku,
            name: "Tea",
            description: "Loose leaf",
            price_minor,
            currency: "EUR",
        }
    }

    fn change(price_minor: i64) -> ProductUpdate<'static> {
        ProductUpdate {
            name: "Green tea",
            description: "New harvest",
            price_minor,
            currency: "USD",
        }
    }

    async fn category_in(pool: &PgPool, tenant: &str, slug: &str) -> Category {
        let mut tx = begin(pool).await;
        let category = create_category(&mut tx, tenant, slug, "Drinks")
            .await
            .expect("category");
        commit(tx).await;
        category
    }

    async fn product_in(
        pool: &PgPool,
        tenant: &str,
        category_id: i64,
        sku: &str,
        price: i64,
    ) -> Product {
        let mut tx = begin(pool).await;
        let product = create_product(&mut tx, tenant, new_product(category_id, sku, price))
            .await
            .expect("product");
        commit(tx).await;
        product
    }

    async fn product_active(pool: &PgPool, tenant: &str, id: i64, active: bool) {
        let mut tx = begin(pool).await;
        set_product_active(&mut tx, tenant, id, active)
            .await
            .expect("set product");
        commit(tx).await;
    }

    async fn category_active(pool: &PgPool, tenant: &str, id: i64, active: bool) {
        let mut tx = begin(pool).await;
        set_category_active(&mut tx, tenant, id, active)
            .await
            .expect("set category");
        commit(tx).await;
    }

    type Stored = (String, i64, String, String, String, i64, String, bool);

    /// tenant, category, sku, name, description, price, currency, is_active.
    async fn stored(pool: &PgPool, id: i64) -> Stored {
        sqlx::query_as(
            "SELECT tenant_id, category_id, sku, name, description, price_minor, currency, \
             is_active FROM catalog_products WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("stored product")
    }

    async fn product_count(pool: &PgPool, tenant: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM catalog_products WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .expect("count")
    }

    async fn quoted(
        pool: &PgPool,
        tenant: &str,
        skus: &[&str],
    ) -> Result<Vec<Quote>, CatalogError> {
        let mut tx = begin(pool).await;
        let result = quote(&mut tx, tenant, skus).await;
        tx.rollback().await.expect("rollback");
        result
    }

    fn ids(products: &[Product]) -> Vec<i64> {
        products.iter().map(|p| p.id).collect()
    }

    #[test]
    fn normalize_sku_trims_uppercases_and_rejects() {
        assert_eq!(normalize_sku("  tea-1 ").as_deref(), Some("TEA-1"));
        assert_eq!(normalize_sku("9a._-").as_deref(), Some("9A._-"));
        let longest = "a".repeat(80);
        assert_eq!(normalize_sku(&longest), Some("A".repeat(80)));
        let too_long = "a".repeat(81);
        for value in [
            "", "   ", "-tea", ".tea", "_tea", "te a", "té", "ß1", "a/b", "a\0", &too_long,
        ] {
            assert_eq!(normalize_sku(value), None, "{value:?}");
        }
    }

    #[test]
    fn validators_reject_bad_input() {
        let longest = "a".repeat(80);
        let too_long = "a".repeat(81);
        for value in ["acme", "0-shop", &longest] {
            assert!(valid_tenant_id(value) && valid_slug(value), "{value}");
        }
        for value in ["", "-a", "Acme", "a b", "a_b", "é", &too_long] {
            assert!(!valid_tenant_id(value) && !valid_slug(value), "{value:?}");
        }
        assert!(valid_details("x", "", 0, "EUR"));
        let name = "é".repeat(200);
        let description = "é".repeat(2000);
        assert!(valid_details(&name, &description, MAX_PRICE_MINOR, "EUR"));
        let long_name = "a".repeat(201);
        for name in ["", "   ", "a\nb", "a\0", &long_name] {
            assert!(!valid_details(name, "", 0, "EUR"), "{name:?}");
        }
        let long_description = "a".repeat(2001);
        for description in [long_description.as_str(), "a\0b"] {
            assert!(!valid_details("x", description, 0, "EUR"));
        }
        for price in [-1, MAX_PRICE_MINOR + 1, i64::MIN, i64::MAX] {
            assert!(!valid_details("x", "", price, "EUR"), "{price}");
        }
        for currency in ["", "usd", "US", "USDD", "U1D", "É1"] {
            assert!(!valid_details("x", "", 0, currency), "{currency}");
        }
    }

    #[tokio::test]
    async fn commands_and_lists_reject_invalid_input() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let mut tx = begin(&pool).await;
        for (tenant, slug, name) in [("Bad", "a", "A"), (&*t, "A", "A"), (&*t, "a", " ")] {
            assert!(matches!(
                create_category(&mut tx, tenant, slug, name).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        let ok = new_product(1, "A", 1);
        for (tenant, new) in [
            ("Bad", ok),
            (
                &*t,
                NewProduct {
                    category_id: 0,
                    ..ok
                },
            ),
            (&*t, NewProduct { sku: "-", ..ok }),
            (&*t, NewProduct { name: " ", ..ok }),
            (
                &*t,
                NewProduct {
                    price_minor: -1,
                    ..ok
                },
            ),
            (
                &*t,
                NewProduct {
                    currency: "usd",
                    ..ok
                },
            ),
        ] {
            assert!(matches!(
                create_product(&mut tx, tenant, new).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        let over = change(MAX_PRICE_MINOR + 1);
        for (tenant, id, update) in [("Bad", 1, change(1)), (&*t, 0, change(1)), (&*t, 1, over)] {
            assert!(matches!(
                update_product(&mut tx, tenant, id, update).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        for (tenant, id) in [("Bad", 1), (&*t, 0), (&*t, -1)] {
            assert!(matches!(
                set_product_active(&mut tx, tenant, id, true).await,
                Err(CatalogError::InvalidInput)
            ));
            assert!(matches!(
                set_category_active(&mut tx, tenant, id, true).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        drop(tx);

        let all = ProductFilter::default();
        for (tenant, after, limit) in [("Bad", 0, 1), (&*t, -1, 1), (&*t, 0, 0), (&*t, 0, 101)] {
            assert!(matches!(
                list_categories(&pool, tenant, false, after, limit).await,
                Err(CatalogError::InvalidInput)
            ));
            assert!(matches!(
                list_products(&pool, tenant, all, after, limit).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        let bad_category = ProductFilter {
            category_id: Some(0),
            active_only: false,
        };
        assert!(matches!(
            list_products(&pool, &t, bad_category, 0, 1).await,
            Err(CatalogError::InvalidInput)
        ));
        assert!(list_products(&pool, &t, all, 0, 100).await.is_ok());
    }

    #[tokio::test]
    async fn create_and_read_back_stores_normalised_values() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        assert_eq!(
            (category.slug.as_str(), category.name.as_str()),
            ("drinks", "Drinks")
        );
        assert!(category.is_active);
        let row: (String, String, String, bool) = sqlx::query_as(
            "SELECT tenant_id, slug, name, is_active FROM catalog_categories WHERE id = $1",
        )
        .bind(category.id)
        .fetch_one(&pool)
        .await
        .expect("stored category");
        assert_eq!(row, (t.clone(), "drinks".into(), "Drinks".into(), true));

        let product = product_in(&pool, &t, category.id, " tea-1 ", 250).await;
        assert_eq!(
            stored(&pool, product.id).await,
            (
                t.clone(),
                category.id,
                "TEA-1".into(),
                "Tea".into(),
                "Loose leaf".into(),
                250,
                "EUR".into(),
                true
            )
        );
        assert_eq!(
            get_product(&pool, &t, product.id).await.expect("get"),
            Some(product.clone())
        );
        assert_eq!(
            get_product_by_sku(&pool, &t, "Tea-1").await.expect("get"),
            Some(product)
        );
        for (sku, price) in [("FREE", 0), ("MAX", MAX_PRICE_MINOR)] {
            let product = product_in(&pool, &t, category.id, sku, price).await;
            assert_eq!(stored(&pool, product.id).await.5, price);
        }
        // With several products in the tenant, the lookup must select by SKU.
        let max = get_product_by_sku(&pool, &t, "max").await.expect("get");
        assert_eq!(
            max.map(|p| (p.sku, p.price_minor)),
            Some(("MAX".to_string(), MAX_PRICE_MINOR))
        );
        assert_eq!(
            get_product_by_sku(&pool, &t, "MISSING").await.expect("get"),
            None
        );
    }

    #[tokio::test]
    async fn duplicates_leave_the_transaction_usable() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        product_in(&pool, &t, category.id, "TEA-1", 1).await;

        let mut tx = begin(&pool).await;
        assert!(matches!(
            create_category(&mut tx, &t, "drinks", "Other").await,
            Err(CatalogError::SlugTaken)
        ));
        create_category(&mut tx, &t, "food", "Food")
            .await
            .expect("transaction still usable");
        assert!(matches!(
            create_product(&mut tx, &t, new_product(category.id, "tea-1", 2)).await,
            Err(CatalogError::SkuTaken)
        ));
        let after = create_product(&mut tx, &t, new_product(category.id, "TEA-2", 2))
            .await
            .expect("transaction still usable");
        commit(tx).await;
        assert_eq!(stored(&pool, after.id).await.5, 2);
        assert_eq!(product_count(&pool, &t).await, 2);
    }

    #[tokio::test]
    async fn unknown_category_writes_nothing() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let mut tx = begin(&pool).await;
        assert!(matches!(
            create_product(&mut tx, &t, new_product(i64::MAX, "TEA", 1)).await,
            Err(CatalogError::NotFound)
        ));
        commit(tx).await;
        assert_eq!(product_count(&pool, &t).await, 0);
    }

    #[tokio::test]
    async fn tenants_are_isolated() {
        let Some(pool) = pool().await else { return };
        let (a, b) = (tenant(), tenant());
        let in_a = category_in(&pool, &a, "drinks").await;
        let in_b = category_in(&pool, &b, "drinks").await;
        let product_a = product_in(&pool, &a, in_a.id, "TEA", 100).await;
        let product_b = product_in(&pool, &b, in_b.id, "TEA", 900).await;
        let before = stored(&pool, product_a.id).await;

        let mut tx = begin(&pool).await;
        // A free and a taken SKU must not reveal or use A's category.
        for sku in ["NEW", "TEA"] {
            assert!(matches!(
                create_product(&mut tx, &b, new_product(in_a.id, sku, 1)).await,
                Err(CatalogError::NotFound)
            ));
        }
        assert!(matches!(
            update_product(&mut tx, &b, product_a.id, change(1)).await,
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            set_product_active(&mut tx, &b, product_a.id, false).await,
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            set_category_active(&mut tx, &b, in_a.id, false).await,
            Err(CatalogError::NotFound)
        ));
        commit(tx).await;

        assert_eq!(product_count(&pool, &a).await, 1);
        assert_eq!(product_count(&pool, &b).await, 1);
        assert_eq!(stored(&pool, product_a.id).await, before);
        let active: bool =
            sqlx::query_scalar("SELECT is_active FROM catalog_categories WHERE id = $1")
                .bind(in_a.id)
                .fetch_one(&pool)
                .await
                .expect("category");
        assert!(active);
        assert_eq!(
            get_product(&pool, &b, product_a.id).await.expect("get"),
            None
        );
        for (tenant, product) in [(&a, &product_a), (&b, &product_b)] {
            assert_eq!(
                get_product_by_sku(&pool, tenant, "tea").await.expect("get"),
                Some(product.clone())
            );
            let quotes = quoted(&pool, tenant, &["TEA"]).await.expect("quote");
            assert_eq!(quotes[0].product_id, product.id);
            assert_eq!(quotes[0].price_minor, product.price_minor);
        }
    }

    #[tokio::test]
    async fn foreign_key_rejects_a_cross_tenant_category() {
        let Some(pool) = pool().await else { return };
        let (a, b) = (tenant(), tenant());
        let in_a = category_in(&pool, &a, "drinks").await;
        let error = sqlx::query(
            "INSERT INTO catalog_products (tenant_id, category_id, sku, name, price_minor, currency) \
             VALUES ($1, $2, 'TEA', 'Tea', 1, 'EUR')",
        )
        .bind(&b)
        .bind(in_a.id)
        .execute(&pool)
        .await
        .expect_err("foreign key");
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("23503"));
    }

    #[tokio::test]
    async fn update_changes_only_mutable_fields() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        let product = product_in(&pool, &t, category.id, "TEA", 100).await;
        let other = product_in(&pool, &t, category.id, "OTHER", 5).await;
        let untouched = stored(&pool, other.id).await;

        let mut tx = begin(&pool).await;
        let updated = update_product(&mut tx, &t, product.id, change(175))
            .await
            .expect("update");
        assert!(matches!(
            update_product(&mut tx, &t, i64::MAX, change(1)).await,
            Err(CatalogError::NotFound)
        ));
        commit(tx).await;

        assert_eq!(
            stored(&pool, product.id).await,
            (
                t.clone(),
                category.id,
                "TEA".into(),
                "Green tea".into(),
                "New harvest".into(),
                175,
                "USD".into(),
                true
            )
        );
        assert_eq!(
            get_product(&pool, &t, product.id).await.expect("get"),
            Some(updated)
        );
        assert_eq!(stored(&pool, other.id).await, untouched);
        let moved: bool = sqlx::query_scalar(
            "SELECT updated_at > created_at FROM catalog_products WHERE id = $1",
        )
        .bind(product.id)
        .fetch_one(&pool)
        .await
        .expect("timestamps");
        assert!(moved);
    }

    #[tokio::test]
    async fn activation_is_idempotent() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        let product = product_in(&pool, &t, category.id, "TEA", 1).await;
        for active in [false, false, true, true] {
            product_active(&pool, &t, product.id, active).await;
            category_active(&pool, &t, category.id, active).await;
            assert_eq!(stored(&pool, product.id).await.7, active);
            let listed = list_categories(&pool, &t, false, 0, 10)
                .await
                .expect("list");
            assert_eq!(listed[0].is_active, active);
        }
        let mut tx = begin(&pool).await;
        assert!(matches!(
            set_product_active(&mut tx, &t, i64::MAX, true).await,
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            set_category_active(&mut tx, &t, i64::MAX, true).await,
            Err(CatalogError::NotFound)
        ));
    }

    #[tokio::test]
    async fn activation_changes_set_updated_at() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        let product = product_in(&pool, &t, category.id, "TEA", 1).await;
        for active in [false, true] {
            // Backdate, so the check does not depend on clock resolution.
            sqlx::query("UPDATE catalog_products SET updated_at = 'epoch' WHERE id = $1")
                .bind(product.id)
                .execute(&pool)
                .await
                .expect("backdate");
            product_active(&pool, &t, product.id, active).await;
            let touched: bool = sqlx::query_scalar(
                "SELECT updated_at >= created_at FROM catalog_products WHERE id = $1",
            )
            .bind(product.id)
            .fetch_one(&pool)
            .await
            .expect("updated_at");
            assert!(touched, "set_product_active({active}) must set updated_at");
        }
    }

    #[tokio::test]
    async fn product_pages_are_bounded_ordered_and_tenant_filtered() {
        let Some(pool) = pool().await else { return };
        let (t, other) = (tenant(), tenant());
        let category = category_in(&pool, &t, "drinks").await;
        let foreign = category_in(&pool, &other, "drinks").await;
        let mut expected = Vec::new();
        for n in 0..5 {
            let sku = format!("SKU-{n}");
            expected.push(product_in(&pool, &t, category.id, &sku, n).await.id);
            product_in(&pool, &other, foreign.id, &sku, n).await;
        }
        let all = ProductFilter::default();
        let mut after = 0;
        let mut pages = Vec::new();
        for size in [2, 2, 1] {
            let page = list_products(&pool, &t, all, after, 2).await.expect("page");
            assert_eq!(page.len(), size);
            after = page[size - 1].id;
            pages.extend(ids(&page));
        }
        assert_eq!(pages, expected);
        assert!(list_products(&pool, &t, all, after, 2)
            .await
            .expect("end")
            .is_empty());
        // Another tenant's category id selects nothing.
        let filter = ProductFilter {
            category_id: Some(foreign.id),
            active_only: false,
        };
        assert!(list_products(&pool, &t, filter, 0, 100)
            .await
            .expect("foreign")
            .is_empty());
    }

    #[tokio::test]
    async fn product_filters_by_category_and_activity() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let drinks = category_in(&pool, &t, "drinks").await;
        let food = category_in(&pool, &t, "food").await;
        let tea = product_in(&pool, &t, drinks.id, "TEA", 1).await.id;
        let hidden = product_in(&pool, &t, drinks.id, "HIDDEN", 1).await.id;
        let bread = product_in(&pool, &t, food.id, "BREAD", 1).await.id;
        product_active(&pool, &t, hidden, false).await;
        category_active(&pool, &t, food.id, false).await;

        for (category_id, active_only, expected) in [
            (None, false, vec![tea, hidden, bread]),
            (None, true, vec![tea]),
            (Some(drinks.id), false, vec![tea, hidden]),
            (Some(drinks.id), true, vec![tea]),
            (Some(food.id), false, vec![bread]),
            (Some(food.id), true, vec![]),
        ] {
            let filter = ProductFilter {
                category_id,
                active_only,
            };
            let page = list_products(&pool, &t, filter, 0, 100)
                .await
                .expect("list");
            assert_eq!(ids(&page), expected, "{filter:?}");
        }
        // Creating in an inactive category is allowed.
        product_in(&pool, &t, food.id, "CAKE", 1).await;
    }

    #[tokio::test]
    async fn category_pages_are_bounded_ordered_and_tenant_filtered() {
        let Some(pool) = pool().await else { return };
        let (t, other) = (tenant(), tenant());
        let mut expected = Vec::new();
        for slug in ["c", "a", "b"] {
            expected.push(category_in(&pool, &t, slug).await.id);
            category_in(&pool, &other, slug).await;
        }
        category_active(&pool, &t, expected[1], false).await;
        let list = |active_only, after, limit| {
            let (pool, t) = (&pool, &t);
            async move {
                list_categories(pool, t, active_only, after, limit)
                    .await
                    .expect("list")
                    .iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(list(false, 0, 2).await, expected[..2]);
        assert_eq!(list(false, expected[1], 2).await, expected[2..]);
        assert_eq!(list(false, 0, 100).await, expected);
        assert_eq!(list(true, 0, 100).await, [expected[0], expected[2]]);
    }

    #[tokio::test]
    async fn quote_returns_current_prices_in_input_order() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        let a = product_in(&pool, &t, category.id, "A", 10).await;
        let b = product_in(&pool, &t, category.id, "B", 20).await;
        let c = product_in(&pool, &t, category.id, "C", 30).await;
        let quotes = quoted(&pool, &t, &[" c ", "a", "B"]).await.expect("quote");
        let expected = [&c, &a, &b].map(|p| Quote {
            product_id: p.id,
            sku: p.sku.clone(),
            name: p.name.clone(),
            price_minor: p.price_minor,
            currency: p.currency.clone(),
        });
        assert_eq!(quotes, expected);

        let mut tx = begin(&pool).await;
        update_product(&mut tx, &t, a.id, change(99))
            .await
            .expect("update");
        let quotes = quote(&mut tx, &t, &["A"]).await.expect("quote");
        assert_eq!(
            (quotes[0].price_minor, quotes[0].currency.as_str()),
            (99, "USD")
        );
        assert_eq!(quotes[0].name, "Green tea");
    }

    #[tokio::test]
    async fn quote_fails_closed() {
        let Some(pool) = pool().await else { return };
        let (t, other) = (tenant(), tenant());
        let drinks = category_in(&pool, &t, "drinks").await;
        let food = category_in(&pool, &t, "food").await;
        let foreign = category_in(&pool, &other, "drinks").await;
        product_in(&pool, &t, drinks.id, "OK", 1).await;
        let off = product_in(&pool, &t, drinks.id, "OFF", 1).await;
        product_in(&pool, &t, food.id, "BREAD", 1).await;
        product_in(&pool, &other, foreign.id, "THEIRS", 1).await;
        product_active(&pool, &t, off.id, false).await;
        category_active(&pool, &t, food.id, false).await;

        assert!(quoted(&pool, &t, &["OK"]).await.is_ok());
        for sku in ["MISSING", "OFF", "BREAD", "THEIRS"] {
            assert!(
                matches!(
                    quoted(&pool, &t, &["OK", sku]).await,
                    Err(CatalogError::NotFound)
                ),
                "{sku}"
            );
        }
    }

    #[tokio::test]
    async fn quote_rejects_invalid_requests() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let skus: Vec<String> = (0..101).map(|n| format!("S{n}")).collect();
        let skus: Vec<&str> = skus.iter().map(String::as_str).collect();
        for request in [&[][..], &skus, &["OK", "-bad"], &["tea", " TEA"]] {
            assert!(matches!(
                quoted(&pool, &t, request).await,
                Err(CatalogError::InvalidInput)
            ));
        }
        assert!(matches!(
            quoted(&pool, "Bad", &["OK"]).await,
            Err(CatalogError::InvalidInput)
        ));
        // Exactly the maximum passes validation.
        assert!(matches!(
            quoted(&pool, &t, &skus[..MAX_QUOTE_SKUS]).await,
            Err(CatalogError::NotFound)
        ));
    }

    #[tokio::test]
    async fn gets_return_none_for_invalid_keys() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        for (tenant, id) in [("Bad", 1), (&*t, 0), (&*t, -1)] {
            assert_eq!(get_product(&pool, tenant, id).await.expect("get"), None);
        }
        for (tenant, sku) in [("Bad", "TEA"), (&*t, "-bad"), (&*t, "a\0")] {
            let found = get_product_by_sku(&pool, tenant, sku).await.expect("get");
            assert_eq!(found, None);
        }
    }

    #[tokio::test]
    async fn concurrent_creates_of_one_sku_yield_one_row() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category_id = category_in(&pool, &t, "drinks").await.id;

        let mut first = begin(&pool).await;
        create_product(&mut first, &t, new_product(category_id, "TEA", 1))
            .await
            .expect("first");
        let mut second = begin(&pool).await;
        let holder = backend_pid(&mut first).await;
        let waiter = backend_pid(&mut second).await;
        let tenant = t.clone();
        let task = tokio::spawn(async move {
            let result =
                create_product(&mut second, &tenant, new_product(category_id, "tea", 2)).await;
            second.rollback().await.expect("rollback");
            result
        });
        wait_until_blocked(&pool, waiter, holder).await;
        commit(first).await;
        assert!(matches!(
            task.await.expect("join"),
            Err(CatalogError::SkuTaken)
        ));
        assert_eq!(product_count(&pool, &t).await, 1);
    }

    #[tokio::test]
    async fn concurrent_updates_do_not_mix_fields() {
        let Some(pool) = pool().await else { return };
        let t = tenant();
        let category = category_in(&pool, &t, "drinks").await;
        let id = product_in(&pool, &t, category.id, "TEA", 1).await.id;

        let mut first = begin(&pool).await;
        update_product(&mut first, &t, id, change(10))
            .await
            .expect("first");
        let mut second = begin(&pool).await;
        let holder = backend_pid(&mut first).await;
        let waiter = backend_pid(&mut second).await;
        let tenant = t.clone();
        let task = tokio::spawn(async move {
            let update = ProductUpdate {
                name: "Black tea",
                description: "Second",
                price_minor: 20,
                currency: "GBP",
            };
            update_product(&mut second, &tenant, id, update)
                .await
                .expect("second");
            commit(second).await;
        });
        wait_until_blocked(&pool, waiter, holder).await;
        commit(first).await;
        task.await.expect("join");
        let row = stored(&pool, id).await;
        assert_eq!(
            (row.3.as_str(), row.4.as_str(), row.5, row.6.as_str()),
            ("Black tea", "Second", 20, "GBP")
        );
    }
}
