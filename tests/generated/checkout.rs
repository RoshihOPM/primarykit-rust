//! Cross-module contract check. CI copies this file into the generated
//! `db_api` project: it is not part of the generator or of any module.
//! One transaction covers idempotency, catalog, orders and inventory.

use db_api::modules::auth::{authenticate_session, create_session, AuthenticatedUser};
use db_api::modules::catalog::{self, NewProduct, ProductUpdate};
use db_api::modules::idempotency::{self, Outcome};
use db_api::modules::inventory::{self, InventoryError, ReservationStatus, StockLine};
use db_api::modules::orders::{self, NewOrder, NewOrderLine, Status};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::{SystemTime, UNIX_EPOCH};

const SKU: &str = "TEA-1";
const PRICE: i64 = 1_250;

struct Shop {
    pool: PgPool,
    tenant: String,
    actor: AuthenticatedUser,
    warehouse: i64,
}

async fn shop(label: &str, stock: i64) -> Option<Shop> {
    let url = std::env::var("DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .expect("test database");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let tenant = format!("{label}-{}-{nanos}", std::process::id());
    let user: i64 = sqlx::query_scalar(
        "INSERT INTO auth_users(email, password_hash) VALUES ($1, 'test') RETURNING id",
    )
    .bind(format!("{tenant}@example.invalid"))
    .fetch_one(&pool)
    .await
    .expect("user");
    let session = create_session(&pool, user, 60).await.expect("session");
    let actor = authenticate_session(&pool, &session)
        .await
        .expect("lookup")
        .expect("actor");

    let mut tx = pool.begin().await.expect("begin");
    let category = catalog::create_category(&mut tx, &tenant, "tea", "Tea")
        .await
        .expect("category");
    let product = NewProduct {
        category_id: category.id,
        sku: SKU,
        name: "Green tea",
        description: "",
        price_minor: PRICE,
        currency: "KZT",
    };
    catalog::create_product(&mut tx, &tenant, product)
        .await
        .expect("product");
    let warehouse = inventory::create_warehouse(&mut tx, &tenant, "main", "Main")
        .await
        .expect("warehouse")
        .id;
    inventory::receive(&mut tx, &tenant, actor, warehouse, SKU, stock)
        .await
        .expect("receive");
    tx.commit().await.expect("commit");
    Some(Shop {
        pool,
        tenant,
        actor,
        warehouse,
    })
}

/// Returns the order id, or `None` when stock is insufficient.
async fn checkout(shop: &Shop, key: &str, quantity: i64) -> Option<i64> {
    let (tenant, actor) = (shop.tenant.as_str(), shop.actor);
    let mut tx = shop.pool.begin().await.expect("begin");
    let scope = format!("{tenant}:{}:orders.create", actor.user_id());
    let request = format!("{SKU}:{quantity}");
    let receipt = match idempotency::begin(&mut tx, &scope, key, request.as_bytes())
        .await
        .expect("receipt")
    {
        Outcome::Fresh(receipt) => receipt,
        Outcome::Replayed(response) => {
            let id = String::from_utf8(response).expect("utf-8");
            return Some(id.parse().expect("order id"));
        }
    };

    let quotes = catalog::quote(&mut tx, tenant, &[SKU])
        .await
        .expect("quote");
    let new_order = NewOrder {
        currency: quotes[0].currency.clone(),
        lines: quotes
            .iter()
            .map(|quote| NewOrderLine {
                sku: quote.sku.clone(),
                title: quote.name.clone(),
                quantity,
                unit_price_minor: quote.price_minor,
            })
            .collect(),
    };
    let placed = orders::place(&mut tx, tenant, actor, &new_order)
        .await
        .expect("order");
    let lines = [StockLine {
        warehouse_id: shop.warehouse,
        sku: SKU.to_owned(),
        quantity,
    }];
    let id = placed.order.id;
    match inventory::reserve(&mut tx, tenant, actor, &reference(id), &lines).await {
        Ok(_) => {}
        Err(InventoryError::Insufficient) => {
            tx.rollback().await.expect("rollback");
            return None;
        }
        Err(error) => panic!("unexpected reservation failure: {error}"),
    }
    receipt
        .complete(&mut tx, id.to_string().as_bytes())
        .await
        .expect("complete");
    tx.commit().await.expect("commit");
    Some(id)
}

fn reference(order_id: i64) -> String {
    format!("order:{order_id}")
}

async fn stock(shop: &Shop) -> (i64, i64) {
    let balance = inventory::balance(&shop.pool, &shop.tenant, shop.warehouse, SKU)
        .await
        .expect("balance")
        .expect("stocked");
    (balance.on_hand, balance.reserved)
}

async fn order_count(shop: &Shop) -> usize {
    orders::list_in_tenant(&shop.pool, &shop.tenant, i64::MAX, 100)
        .await
        .expect("orders")
        .len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_checkouts_never_oversell_or_leave_partial_orders() {
    let Some(shop) = shop("oversell", 5).await else {
        return;
    };
    let shop = std::sync::Arc::new(shop);
    let attempts: Vec<_> = (0..8)
        .map(|n| {
            let shop = shop.clone();
            tokio::spawn(async move { checkout(&shop, &format!("key-{n}"), 1).await })
        })
        .collect();
    let mut sold = 0;
    for attempt in attempts {
        sold += usize::from(attempt.await.expect("task").is_some());
    }
    assert_eq!(sold, 5);
    assert_eq!(order_count(&shop).await, 5);
    assert_eq!(stock(&shop).await, (5, 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_retries_of_one_request_create_one_order() {
    let Some(shop) = shop("retry", 10).await else {
        return;
    };
    let shop = std::sync::Arc::new(shop);
    let attempts: Vec<_> = (0..4)
        .map(|_| {
            let shop = shop.clone();
            tokio::spawn(async move { checkout(&shop, "same-key", 2).await })
        })
        .collect();
    let mut ids = Vec::new();
    for attempt in attempts {
        ids.push(attempt.await.expect("task").expect("order"));
    }
    ids.dedup();
    assert_eq!(ids.len(), 1);
    assert_eq!(order_count(&shop).await, 1);
    assert_eq!(stock(&shop).await, (10, 2));
}

#[tokio::test]
async fn order_keeps_its_price_and_stock_follows_cancel_and_fulfilment() {
    let Some(shop) = shop("lifecycle", 10).await else {
        return;
    };
    let (tenant, actor) = (shop.tenant.as_str(), shop.actor);
    let cancelled = checkout(&shop, "first", 3).await.expect("first order");
    let fulfilled = checkout(&shop, "second", 4).await.expect("second order");
    assert_eq!(stock(&shop).await, (10, 7));

    let product = catalog::get_product_by_sku(&shop.pool, tenant, SKU)
        .await
        .expect("lookup")
        .expect("product");
    let mut tx = shop.pool.begin().await.expect("begin");
    let update = ProductUpdate {
        name: "Renamed",
        description: "",
        price_minor: PRICE * 2,
        currency: "KZT",
    };
    catalog::update_product(&mut tx, tenant, product.id, update)
        .await
        .expect("reprice");
    orders::cancel(&mut tx, tenant, actor, cancelled)
        .await
        .expect("cancel");
    inventory::release_reservation(&mut tx, tenant, actor, &reference(cancelled))
        .await
        .expect("release");
    tx.commit().await.expect("commit");
    assert_eq!(stock(&shop).await, (10, 4));

    let mut tx = shop.pool.begin().await.expect("begin");
    for status in [Status::Paid, Status::Fulfilled] {
        orders::transition(&mut tx, tenant, fulfilled, status)
            .await
            .expect("transition");
    }
    let closed = inventory::commit_reservation(&mut tx, tenant, actor, &reference(fulfilled))
        .await
        .expect("commit reservation");
    tx.commit().await.expect("commit");
    assert!(matches!(closed.status, ReservationStatus::Committed));
    assert_eq!(stock(&shop).await, (6, 0));

    let detail = orders::get_for_owner(&shop.pool, tenant, actor, fulfilled)
        .await
        .expect("read")
        .expect("order");
    assert_eq!(detail.order.total_minor, PRICE * 4);
    assert_eq!(detail.lines[0].title, "Green tea");
}
