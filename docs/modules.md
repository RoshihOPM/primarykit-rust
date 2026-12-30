# PrimaryKit Rust portable modules

Modules are copied into the target project under src/modules and registered
as public library exports. Generated projects are independent from PrimaryKit.

## Commands

    cargo run -p primarykit -- modules
    cargo run -p primarykit -- add api_errors --project ./inventory_api
    cargo run -p primarykit -- add pagination --project ./inventory_api
    cargo run -p primarykit -- add audit --project ./db_api

Dependencies are resolved automatically. Installing pagination also installs
api_errors. audit is only valid with the PostgreSQL template.

## Module inventory

| Module | Template | Dependencies | Functionality |
|---|---|---|---|
| api_errors | basic / postgres | none | Typed safe JSON HTTP error responses |
| pagination | basic / postgres | api_errors | Validated page/per_page and SQL offsets |
| feature_flags | basic / postgres | none | Deployment-local typed flags from FEATURE_FLAGS, off by default |
| audit | postgres | none | Transactional audit writer with append-only PostgreSQL triggers |
| auth | postgres | none | Argon2id passwords, opaque revocable/rotating sessions |
| permissions | postgres | auth | Tenant-scoped deny-by-default RBAC |
| api_keys | postgres | permissions | One-time opaque tenant keys with live RBAC |
| inventory | postgres | auth | Warehouses, append-only stock movements, non-negative balances, reservations |
| auth_http | postgres | auth | Identity API with encrypted transactional outbox |
| auth_smtp | postgres | auth_http | TLS-only SMTP delivery callback |
| rate_limit | postgres | none | Shared fixed-window limiter with hashed keys, fail closed |
| orders | postgres | auth | Owner-scoped order snapshots, server-computed integer totals, guarded transitions |
| owned_records | postgres | permissions | Tenant and owner-aware SQL access |
| organizations | postgres | auth | Tenants, role memberships, tenant access check, last-owner protection |
| webhooks | postgres | none | Signed inbound webhook receipts and durable outbound delivery |
| storage | postgres | auth | Private local-disk files: metadata in PostgreSQL, size limit, sniffed type allow-list |
| idempotency | postgres | none | Command replay receipts committed with the caller's transaction |
| tasks | basic / postgres | none | Durable RabbitMQ worker with retries, DLQ and shutdown |
| catalog | postgres | none | Tenant categories and SKU products, integer minor-unit prices, keyset lists |

In a generated application's Rust code, import items through the library
crate's public modules, for example:

    use inventory_api::modules::pagination::Pagination;
    use inventory_api::modules::api_errors::ApiError;

The installer does not inject HTTP routes or run arbitrary module scripts.
Applications wire exported functions into their own business logic.

For the audit module, business changes and audit writes must share an SQLx
transaction. Run both versioned SQLx migrations before using audit, and commit
only when both writes succeed. The resource-history index supports lookups;
the second migration rejects UPDATE, DELETE and TRUNCATE with SQLSTATE 42501.

This is **append-only protection, not tamper-proof storage**: PostgreSQL table
owners and superusers can disable/drop triggers, and a compromised privileged
connection can modify history. Use separate migration and application database
roles, prohibit application DDL, audit privileged changes externally, and define
a retention/partitioning policy before the table grows without bound. Existing
deployments must apply the additive migration; never rewrite an applied SQLx
migration checksum.

The additive `20261104000011_audit_actor_context.sql` migration adds `actor_kind`
(`user`, `service`, `system`, or `legacy`), optional `tenant_id`, and
`request_id` for correlation. Use `audit::record_with_context` with a trusted
`AuditContext` in the **same SQLx transaction** as the domain write. IDs must
come from validated sessions, service authentication and server-side request
context, not unsigned request headers. A user/service actor requires a
non-empty bounded actor ID; old `record` calls and existing rows remain
`legacy` for compatibility. Tenant and request IDs are limited to 128
characters by database constraints. Do not put passwords, session tokens,
authorization headers or other secrets in audit identifiers. Restrict
audit-table SELECT grants and define data retention. The generator does not
automatically patch previously copied projects: apply this new migration and
port the writer explicitly to existing deployments.

### Audit event distribution

The optional audit module also installs an additive PostgreSQL outbox,
worker source and integration tests. Use `audit::record_and_enqueue` inside
the originating business transaction to persist the audit event and queue
its notification atomically. A separate supervised worker sends the event
to a trusted configured destination, with leases, fencing, retries and
terminal failure records. Legacy `record()` and `record_with_context()`
do **not** enqueue automatically. Delivery is **at least once**; downstream
consumers must deduplicate on the destination and stable audit event ID.
See [audit outbox operations](audit-outbox.md) before deploying.


## Safety policy

- Only catalog modules may be installed; no remote template code is fetched.
- Reject incompatible templates, unknown modules, edited registration blocks,
  modified provenance schemas, and pre-existing destination files.
- Preserve user code outside the managed module-registration markers.
- Resolve dependencies before changing any files; avoid partial installs
  for standard errors.
- No arbitrary replacement of application files or migrations.
- Installation is not fully crash-atomic; if a process is interrupted during
  a write, inspect and reconcile the project before retrying.
- Generator provenance is local metadata, not a cryptographic attestation.

For production systems, security review and integration testing are required
before deploying generated modules.


## Feature flags

`feature_flags` provides deployment-local boolean flags. It needs no database,
network access or migration, and works in the `basic` template.

- Set `FEATURE_FLAGS` to a comma-separated list of `name=true` or `name=false`,
  for example `FEATURE_FLAGS=beta_checkout=true,new_ui=false`. Names are lowercase
  ASCII, start with a letter, and are at most 64 characters.
- Every flag is off unless the deployment explicitly sets `name=true`.
- Declare flags as `const` items with `Flag::new`, so an invalid name fails at
  compile time: `const BETA_CHECKOUT: Flag = Flag::new("beta_checkout");`.
- Load the configuration once at startup with `FeatureFlags::from_env()`. Fail
  startup on error: invalid configuration is never partially applied or treated
  as enabled.
- Share the immutable `FeatureFlags` through `Arc` or `Clone` in application state.
  Values never change at runtime, so changing a flag requires a restart.
- Configured names the binary does not know are ignored. This lets old and new
  binaries share one environment during rolling deploys.
- Flags are deployment-wide. Never use them for authentication, authorization or
  tenant isolation decisions. Use the permissions and auth modules for those.

## Authentication and authorization (initial modules)

    cargo run -p primarykit -- add permissions --project ./db_api

Installs both \`auth\` and \`permissions\`, their migrations and module-local
dependencies in the generated project's managed Cargo dependency block.
Old projects without this block must be migrated deliberately: the installer
refuses to edit an unmarked Cargo manifest.

The \`auth\` module supplies Argon2id password hashing/verification and 256-bit
random, opaque sessions (only SHA-256 token digests are stored). Sessions are
revocable, expire in PostgreSQL and can be rotated in a single transaction.
Password verification must run via \`tokio::task::spawn_blocking\`, with throttling
and consistent error handling on login attempts. Raw tokens are secrets: never
include them in logs, URLs or analytics.

The \`permissions\` module checks a user's ACTIVE status and explicit role
assignments in a specific tenant. A missing role or permission denies access,
and database errors must never be converted into allow decisions. The caller
must derive the tenant scope from trusted resource data and additionally
constrain business queries by tenant and object identifiers.

These are **code modules**, not a complete identity product. This release
does not supply login/register HTTP endpoints, recovery, MFA, tenant provisioning,
distributed rate limiting, cleanup workers or a full account-management UI.
Review the business flow and threat model before exposing authentication publicly.

For RBAC, `has_permission` accepts an `AuthenticatedUser` obtained from
`auth::authenticate_session`, not an arbitrary user ID. The principal's
identity field cannot be initialized from outside the auth module. After
authentication, business queries still need to enforce actual tenant and
resource ownership. Sessions must be revalidated for each incoming request.


Installing `auth` also appends `opt-level = 3` development profiles for `argon2`
and `blake2` to `Cargo.toml`, unless you already define them. This speeds up
tests and local logins only: hashing parameters and release builds are
unchanged. Projects that installed `auth` earlier can add the same
`[profile.dev.package.argon2]` and `[profile.dev.package.blake2]` entries by hand.

Database tests return early when `DATABASE_URL` is unset, so a green
`cargo test` without it does **not** cover PostgreSQL behavior.

## Optional HTTP identity flows

Install the portable Axum module in a PostgreSQL project:

    primarykit add auth_http --project ./db_api

It depends on \`auth\` and exposes an **opt-in** router. You must construct an
\`auth_http::IdentityState\` with a PostgreSQL pool and a \`TokenDelivery\`
callback, then merge \`auth_http::routes(state)\` into the app router.
No routes are exposed automatically by the generator.

Routes: POST /auth/register, /auth/verify-email, /auth/login,
/auth/logout, /auth/me, /auth/password-reset/request,
/auth/password-reset/confirm. Only verification activates a new user.
Password reset revokes all active sessions. Tokens for verification and
password reset are 256-bit opaque secrets, hashed in PostgreSQL and single-use.
No token is included in a public verification/reset-request response.
The host application's token delivery callback must construct a trusted HTTPS
URL and send email; the module does not bundle SMTP credentials or a mail worker.

The database-backed identity limiter allows five attempts per 15-minute
window per normalized email and operation. **It is not an edge/IP limiter.**
In production use TLS and additional per-IP/network limits at an ingress
or reverse proxy. Do not trust spoofable X-Forwarded-For headers without
explicit proxy trust configuration. Password hashing/verification is moved
to Tokio's blocking thread pool. Keep its concurrency bounded by operational
policy to avoid CPU and memory exhaustion.

Identity emails are committed to an encrypted PostgreSQL transactional outbox
at the same time as the one-time token. Delivery happens **after commit**, not
inside HTTP requests. The generated project's IdentityState requires an
\`outbox_keys: Arc<OutboxKeyring>\` loaded from a deployment secret manager. Use
independently generated random 32-byte keys (never hard-code test keys in
production); share them with all HTTP replicas and delivery workers. Keys
are not stored in PostgreSQL. All messages are tagged with a key ID and previous keys can decrypt outstanding
backlog. Existing pre-versioned messages are tagged `legacy` during migration.
Read `docs/identity-key-rotation.md` before changing the active key.

Run \`auth_http::identity_outbox::run_worker(pool, key, deliver, shutdown)\` as
a separate long-lived Tokio task/process. The callback is still provided
by the host application and must send the mail with a trusted HTTPS reset/
verify URL and bounded network timeouts. The queue uses row leases with
\`FOR UPDATE SKIP LOCKED\`, bounded exponential retries and dead-letter
states. **Delivery is at least once:** if a worker crashes after the provider
accepted an email but before acknowledgement, the email can be delivered
again. The provider integration should support idempotency where available.
After successful delivery the encrypted token payload is erased from its
outbox row; the one-time token hash remains until retention cleanup.

The worker also invokes \`cleanup_once\` to remove stale counters, expired
tokens, and old sessions in bounded batches. Monitor dead rows, lag, retry
counts, missing email deliveries, and key validity.

This module remains **not fully production-ready**: configure TLS, network
edge/IP rate limiting, email retry policies, operational alerts and a threat
model before exposing it publicly.

## Example object-level authorization

Install \`owned_records\` in a PostgreSQL service. It also installs
\`auth\` and \`permissions\`.

    primarykit add owned_records --project ./db_api

The module supplies an example \`owned_records\` table and typed Rust
functions \`get(pool, validated_principal, id)\` and
\`update(pool, validated_principal, id, body)\`.

It deliberately derives the tenant from the **stored resource**, not an
untrusted tenant header. Both actions enforce user activation, explicit
tenant RBAC grants and resource ownership in the **same SQL statement**.
Missing resources, wrong owners and denied grants all return absence or
false to avoid exposing cross-tenant existence. Integration tests exercise
legitimate access, intruders in the same tenant, missing write permission
and deactivated users.

This is a reference implementation: real applications must embed equivalent
predicates into their own domain queries and decide whether a role grants
access beyond the owner. Do not treat a separate \`has_permission\` call
followed by an unguarded resource update as safe.


### Memory and password-reset concurrency

Argon2 password operations are bounded to four concurrent blocking workers
per server process. Workers retain semaphore permits until hashing completes,
even when HTTP requests are cancelled. Deploy independent network-edge
throttling and measure queue latency before exposing login publicly.

After verifying a password, session creation rechecks the exact verified
password hash under a PostgreSQL row lock. A concurrent password reset either
revokes the newly committed session or changes the password first, preventing
issuance of a session using superseded credentials.

## Production SMTP adapter

Install `auth_smtp` into an Axum/PostgreSQL project to add an optional
TLS-only SMTP provider callback compatible with the transactional identity
outbox:

    primarykit add auth_smtp --project ./db_api

Configure `SMTP_RELAY_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`,
`SMTP_FROM`, `IDENTITY_PUBLIC_ORIGIN` (HTTPS origin without a path), and
`IDENTITY_OUTBOX_KEY_HEX` (active 32-byte key encoded as
64 hexadecimal characters; never commit this secret). The adapter requires
SMTP TLS via certificate-verified SMTPS on port 465. No plaintext or
opportunistic SMTP downgrade is permitted.

Call `auth_smtp::SmtpConfig::from_env()?.delivery()?` to construct the
`TokenDelivery` callback. Call `auth_smtp::outbox_keys_from_env()?` to
load the encryption key. Pass both to `auth_http::IdentityState` for
HTTP routes and to `auth_http::identity_outbox::run_worker` in a **separate
long-running worker process**. Do not run the worker as part of each request.

The email contains a verification or reset link with the token in the URL
**fragment**, not the HTTP query string. Your frontend must read that fragment,
POST the token to `/auth/verify-email` or
`/auth/password-reset/confirm`, then immediately clear it from browser
history. Do not log the full URL or leak it to third-party scripts.

Run one to a few worker replicas initially; the PostgreSQL leases avoid
simultaneous claims. Delivery is at-least-once: if the SMTP server accepts a
message and the worker crashes before acknowledgement, it might be delivered
again. Test how your provider handles this and keep the mail content
idempotent.

`identity_outbox::stats(pool)` reports queued, due, dead-letter counts and
oldest pending age. Monitor them in an authenticated operations service;
alert on increasing dead letters or delivery age beyond expected latency.
`identity_outbox::cleanup_once` scrubs expired/used pending secrets and
purges old metadata in bounded batches. Rotate using
`IDENTITY_OUTBOX_KEY_ID` and `IDENTITY_OUTBOX_PREVIOUS_KEYS` and retain
previous keys until no encrypted pending rows use them. Read
`docs/identity-key-rotation.md` for safe rollout and rollback.

See `docs/identity-operations.md` for a worker integration example and
Nginx ingress rules. SMTP provider credentials must be provisioned separately;
this adapter never registers with or configures an external provider.


## Shared rate limiting

Install in a generated PostgreSQL application:

    primarykit add rate_limit --project ./db_api

All application instances sharing the database share the same counters; no
Redis or other new infrastructure is needed. Build a limit once and check it
before the protected action:

    use inventory_api::modules::rate_limit::{self, Decision, Limit};

    let limit = Limit::new(5, 900)?;
    match rate_limit::check(&pool, "login", &account_id, limit).await {
        Ok(Decision::Allowed { .. }) => { /* continue */ }
        Ok(Decision::Limited { retry_after_seconds }) => { /* 429 + Retry-After */ }
        Err(_) => { /* deny with 503 */ }
    }

**Fail closed:** treat every error as a denial, never as permission. A scope
is 1-100 ASCII letters, digits or `: _ . / -`; an identity is 1-512 bytes.
Only the SHA-256 digest of scope and identity is stored; do not log identities.
The identity must come from trusted data such as an authenticated account or
a verified peer address. Never use a raw `X-Forwarded-For` header without
explicit proxy trust configuration.

Call `check` with the pool, outside business transactions, so that an attempt
still counts when the business work rolls back. Denied calls count too. A
window's expiry is fixed when it opens; a changed window length applies from
the next window.
After you shorten a window, `retry_after_seconds` is capped at the new length,
so it can understate the wait until buckets opened with the old length expire.

This is a fixed window: a client can spend up to **2x the limit** across a
window boundary. Each check is one database write, so use it for account and
abuse limits. It is **not an edge or DDoS limiter**; keep ingress limits.

Schedule `rate_limit::purge_expired(&pool, batch)` (batch 1-10000) from an
application-owned periodic job, or expired rows accumulate. The module runs no
background worker and mounts no middleware or routes.

The built-in identity limiter of `auth_http` is independent: it keeps its own
table and limits, and installing this module does not change it.

## Portable webhooks

Install in a generated PostgreSQL application:

    primarykit add webhooks --project ./db_api

Incoming webhook handlers must obtain a **per-source secret of at least 32
bytes** from a secret manager and derive source identity from trusted route
configuration, not an arbitrary unsigned request header. Use
webhooks::verify(secret, source, event_id, signature, exact_body, now_unix)
before JSON parsing or any business mutation. The signature header uses
t=unix_seconds,v1=HMAC-SHA256 and authenticates the timestamp, source ID,
event ID and the exact request bytes. Reject timestamps outside +/- 5 minutes
and enforce a 256 KiB body-size limit at the reverse proxy as well as in code.

On successful verification, open a SQLx transaction and call
webhooks::reserve_inbound(&mut tx, &verified). Only for Inserted should the
handler perform its domain writes; commit the receipt and all business writes
in the **same transaction**. A duplicate receipt means already processed.
An event ID reused for different bytes is a Conflict, not a duplicate.
If the transaction rolls back, replay protection rolls back with it.
Retention of inbox receipts defaults to 30 days; increase it if any provider
retries longer. Duplicate external deliveries are expected.

For outgoing events, call webhooks::outbox::enqueue(tx, configured_destination,
event_id, raw_body) within the originating domain transaction. This stores
the payload and stable event ID, **not the destination URL or signing key**.
Run webhooks::outbox::run_worker as an independent supervised process with
DeliverySecrets loaded from a secret manager and a WebhookDelivery callback.

The delivery callback receives the configured destination identifier,
event ID, signed timestamp header and original body. It must resolve the
destination ID to a **fixed HTTPS allowlist** with DNS/private-address
protection, avoid redirects, use bounded timeouts and treat only successful
2xx responses as accepted. Never allow arbitrary user-supplied destination
URLs. The worker uses PostgreSQL SKIP LOCKED, attempt fencing and bounded
backoff, scrubs payloads after success or terminal failure, and exposes
operational counters through outbox::stats. Delivery is **at least once**,
not exactly once: the receiver must deduplicate event IDs.

A missing destination key pauses delivery without consuming retry budget.
Alert on dead-letter growth, oldest pending age, wrong credentials,
connection failures and queue lag. The queue stores **unencrypted payload
bytes** until completion; restrict PostgreSQL read access and avoid putting
unnecessary secrets or personal information in messages.

A full HTTP transport, production secret provisioning, broker setup and
per-provider authentication policies are intentionally application-owned.
The module never exposes HTTP routes automatically.

## Command idempotency

Install in a generated PostgreSQL application and apply its migration:

    primarykit add idempotency --project ./db_api

Usage sequence, all in one SQLx transaction:

1. Call `idempotency::begin(&mut tx, scope, key, request_bytes)`.
2. On `Outcome::Fresh(reservation)`, perform the domain writes, then call
   `reservation.complete(&mut tx, response_bytes)` and commit. If any step
   fails, roll back.
3. On `Outcome::Replayed(bytes)`, return the bytes and perform **no** domain
   writes.

`Conflict` means the key was reused with a different request. `Incomplete`
means a receipt exists without a response: an earlier transaction committed
without completing, `begin` was called twice in one transaction, or the
receipt was purged while being read. Complete a reservation only on the
transaction that began it.

**Scope derivation:** trusted server code must build `scope` from the
authenticated actor, tenant and action (for example
`tenant-a:user-7:orders.create`), never from a client header alone. `key` is
the client-supplied idempotency key. Scopes are limited to 160 bytes and keys
to 128 bytes of ASCII; requests and responses to 64 KiB each. The module
hashes the request bytes as given, so choose a canonical encoding.

**Only database effects** inside the transaction are protected. External side
effects need an outbox. A concurrent duplicate blocks until the first
transaction ends, holding a connection, so keep the transaction short.

Use **READ COMMITTED** (the PostgreSQL default). Under REPEATABLE READ or
SERIALIZABLE the waiting caller receives a serialization error (SQLSTATE
40001) and must retry the whole transaction.

**Retention and purge** are application-owned. Schedule
`purge_older_than(&pool, retention_seconds, batch)` (retention from one hour to
ten years, batch 1 to 10000; other values are `InvalidInput`). One call deletes
at most `batch` receipts. A purged key runs again, so keep receipts longer than
any client retries. Responses are stored unencrypted: do not store secrets, and restrict
table access.

This is **not an HTTP middleware**: it adds no routes, does not read an
`Idempotency-Key` header and does not record status codes.

## Orders (snapshots and status transitions)

```console
primarykit add orders --project my_app   # postgres template; installs auth
```

An order belongs to one tenant (`tenant_id`, same format as
`organizations.tenant_id`) and one owner. Its lines (SKU, title, quantity,
unit price) are immutable snapshots.

- Pure: `price(&NewOrder)` validates, normalises and totals without I/O.
- Commands (your transaction): `place`, `cancel`, `transition`.
- Reads: `get_for_owner`, `list_for_owner`, `get_in_tenant`, `list_in_tenant`.
  Lists are newest first; pass `i64::MAX`, then the last id; `limit` 1..=100.

Limits: 1..=100 lines, no duplicate SKU, quantity 1..=1,000,000, unit price
0..=1,000,000,000,000 minor units, order total at most
9,000,000,000,000,000 minor units (`TotalTooLarge`, never clamped).

| From | To | Through |
| --- | --- | --- |
| `placed` | `paid` | `transition` |
| `paid` | `fulfilled` | `transition` |
| `placed` | `cancelled` | `cancel` or `transition` |

Every other move is `InvalidTransition`; `placed` is not a target. A paid order
cannot be cancelled (refunds are out of scope).

The module checks no membership or roles. `cancel` and the `_for_owner` reads
are owner-scoped. `transition`, `get_in_tenant` and `list_in_tenant` are
tenant-scoped only: authorise the caller before using them.

Prices are snapshots your server supplies; the module never reads a catalog and
computes only line and order totals. `NewOrder` is deliberately not
`Deserialize`: never accept unit prices from a client.

There is no built-in idempotency key. Wrap retried requests with the
`idempotency` module. The modules do not depend on each other; join catalog,
orders and inventory in one transaction by tenant id and SKU:

```rust
let mut tx = pool.begin().await?;
// authorise: e.g. organizations::access_in_tx(&mut tx, actor, tenant); optional idempotency::begin
let quotes = catalog::quote(&mut tx, tenant, &skus).await?;            // no locks; check one currency
let order = orders::place(&mut tx, tenant, actor, &new_order).await?;   // unit prices copied from quotes
inventory::reserve(&mut tx, tenant, actor, &format!("order:{}", order.order.id), &stock_lines).await?;
tx.commit().await?;                                                     // any Err: roll back everything
```

Cancel: `orders::cancel`, then `inventory::release_reservation` for
`order:<id>`. Fulfil: `orders::transition(.., Status::Fulfilled)`, then
`inventory::commit_reservation`. Keep one lock order: organization row,
idempotency receipt, order row, then inventory (reservation header, warehouses
ascending, balances ascending). Use READ COMMITTED, commit on `Ok` and roll
back on any `Err`.

A trigger rejects UPDATE, DELETE and TRUNCATE of `order_lines`. Database owners
can disable it, and direct SQL can still edit order headers or append lines. An
account deactivated while a command is running does not stop that command.

Not included: a pricing engine (catalog lookup, discounts, taxes, shipping,
currency conversion), stock reservation, payments, refunds, cancelling paid
orders, returns, partial fulfilment, editing or deleting orders, custom
statuses, database-enforced transitions, role checks, audit events, status
history, returned timestamps, status filters, total counts, tenant-less orders,
HTTP routes and price deserialisation.

## API keys (tenant-scoped)

The optional `api_keys` module depends on `permissions` and `auth`:

    primarykit add api_keys --project ./db_api

An authenticated user may issue a 256-bit opaque API key for a tenant only
when current RBAC grants `api_keys.create` AND each requested scope.
The returned bearer token is disclosed once; PostgreSQL stores only its
SHA-256 digest. Scopes must be distinct, cannot contain wildcards, and must
match explicit tenant permissions. Key expiry is capped at 90 days.

`authenticate(pool, token)` resolves a typed, non-forgeable principal.
`allows(pool, &principal, permission)` rechecks the saved scopes, live RBAC,
expiry, revocation and user activation on every use. Revoking a role therefore
removes key access immediately. Simply checking the token once and trusting
a requested permission is unsafe.

The owner may revoke a key while active. Other users need `api_keys.revoke`
in the same tenant. Do not include API tokens in URLs, logs or analytics;
use an Authorization header behind TLS, and implement client-level limits.

This is a portable backend module, not a complete HTTP key-management API.
Applications must build their own audit trail, authorization middleware and
administration UX; do not grant tenant-wide access based solely on key format.

## Inventory (warehouses, stock and reservations)

    primarykit add inventory --project ./db_api

Installs `auth` if needed. No HTTP route is generated.

API: `create_warehouse`, `set_warehouse_active`, `list_warehouses`, `receive`,
`issue`, `reserve`, `release_reservation`, `commit_reservation`, `balance`,
`list_balances`, `reservation`, `list_movements`, `normalize_sku`. Commands take
the caller's transaction and never commit; reads take the pool and return at
most 100 rows. **Roll back on any `Err`**: a failed command may already have
written rows.

Each warehouse holds one balance per SKU with `on_hand` and `reserved`
(available = `on_hand - reserved`). SKUs are trimmed and upper-cased, and are
not checked against any catalog. Quantities are whole units: at most 10^12 per
line, 10^15 per balance, 100 lines per reservation.

`tenant_id` (`^[a-z0-9][a-z0-9-]{0,79}$`) is trusted input. The module checks
that the actor account is active, but no membership or role: derive the tenant
from trusted data and authorise before calling.

A reservation is identified by a caller-chosen `reference` such as `order:42`,
unique per tenant for ever. That makes `reserve` naturally idempotent: a repeat
gets `ReferenceTaken`, even after the first one was closed. It is released or
committed as a whole, exactly once; closing also works after the warehouse was
deactivated. `receive` and `issue` are not idempotent; wrap them with the
`idempotency` module if requests can be retried.

Invariants:

- `0 <= reserved <= on_hand` for every balance, checked under a row lock and by
  a table constraint. Reserved stock cannot be issued.
- Balances equal the sums of their movements. Movements cannot be updated,
  deleted or truncated (SQLSTATE 42501; table owners can disable the triggers).
- Composite foreign keys keep balances, lines and movements in the tenant of
  their warehouse or reservation.
- An actor deactivated while a command is in flight is not blocked.

Concurrency (designed for READ COMMITTED). Every command locks in one order:
reservation header, then warehouses by ascending id (shared), then balances by
ascending warehouse id and SKU bytes. Run **at most one inventory command per
transaction**: several can deadlock with other transactions, in which case
PostgreSQL aborts one with SQLSTATE 40P01 and the whole transaction should be
retried.

The modules do not depend on each other. An application that also installs
`catalog` and `orders` joins them by tenant id and SKU:

```rust
let mut tx = pool.begin().await?;
// authorise: e.g. organizations::access_in_tx(&mut tx, actor, tenant); optional idempotency::begin
let quotes = catalog::quote(&mut tx, tenant, &skus).await?;            // no locks; check one currency
let order = orders::place(&mut tx, tenant, actor, &new_order).await?;   // unit prices copied from quotes
inventory::reserve(&mut tx, tenant, actor, &format!("order:{}", order.id), &stock_lines).await?;
tx.commit().await?;                                                     // any Err: roll back everything
```

Cancel with `orders::cancel` then
`inventory::release_reservation(.., "order:<id>")`; fulfil with
`orders::transition(.., Fulfilled)` then `inventory::commit_reservation`. Lock
order across modules: organization row, idempotency receipt, order row, then
inventory.

Left out: transfers between warehouses (one `issue` plus one `receive` in one
transaction is not deadlock-safe; retry on 40P01), idempotency keys for
`receive`/`issue`, partial release or commit, changing lines, reservation
expiry, catalog checks, branches, per-warehouse grants and role checks,
stocktake adjustments, lots, serial numbers, units, costs and valuation,
backorders, audit events beyond the ledger, timestamps in returned structs,
deletion of warehouses, balances or reservations, HTTP routes and statistics.

## RabbitMQ tasks (opt-in)

Install `tasks` in an independent basic or PostgreSQL Axum project:

    primarykit add tasks --project ./app_api

The host constructs `tasks::TaskConfig::new("orders")`, creates a RabbitMQ
connection with `tasks::connect(url, false)`, then creates separate AMQP
channels for publishing and consuming. Run `tasks::declare(&channel, &config)`
on each channel before using `tasks::enqueue` or `tasks::run_worker`.
Only `amqps://` connections are accepted by default. The `true` option
permits **only loopback** plaintext `amqp://` for local integration tests.

The module declares durable `orders`, `orders.retry` and `orders.dead`
queues. Messages use delivery mode 2 and **mandatory publisher confirms**:
unroutable or unconfirmed publications are errors, not successes. A worker
acknowledges only after handler success or broker-confirmed retry enqueue.
Transient failures and timeouts get up to five attempts by default, via a
30-second TTL retry queue. Malformed messages, permanent failures and exhausted
retries are rejected into a dead-letter queue. A failed retry publication
requeues the original delivery and fails the worker so its supervisor can
restart it rather than spinning indefinitely.

Each message has a stable UUID across retries. Processing is **at least once**:
ack loss, reconnects or confirmed retry republishing can duplicate side
effects. The application MUST apply an idempotency key in the same PostgreSQL
transaction as its business writes, or implement equivalent transactional
deduplication in its own storage. A publisher call is **not** atomic with
PostgreSQL commits; use a transactional outbox when both need to succeed.
Do not assume that a RabbitMQ publish after a database write cannot be lost.

`run_worker` processes one task at a time per AMQP channel with bounded
payloads (128 KiB), configurable handler timeout and graceful shutdown after
the active task. Scale with additional worker channels/processes. Supervise
workers, alert on DLQ depth and stale queues, ensure termination grace exceeds
the configured handler timeout, and use dedicated broker permissions/vhosts.
Message bodies are plaintext within RabbitMQ; apply TLS, least privilege and
data minimization. Retry queue topology (TTL/DLX) cannot be silently modified
after declaration: plan migration when changing it.

A generated project does not automatically run a consumer or configure a
RabbitMQ account. Deployment must provide broker credentials, TLS validation,
queue monitoring and worker lifecycle management. Integration tests run
against `AMQP_URL` when set; CI provisions an ephemeral RabbitMQ instance.

## Private file storage (local disk)

    primarykit add storage --project ./db_api

Files live in a local directory and their metadata in `storage_files`. Only the
owner (an active account) can see, download or delete a file, within one tenant.
The module adds no routes and trusts the caller's `tenant_id`: derive it from
trusted data (for example `organizations::access_in_tx`) and authorise first.

Create the store once at startup with `LocalStore::new(root, max_file_bytes)`.
Use one root per database, private to the service user and never served by a web
server. Upload like this:

1. `begin_upload(pool, &store, tenant_id, user, client_name)`;
2. loop `upload.write(chunk)`; if it fails, call `upload.abort(pool)`;
3. `upload.finish(&mut tx)`, link your business row in the same transaction,
   then commit.

`begin_upload` commits a `pending` row before any byte reaches disk, so every
file has a row, and only `ready` rows are served. Disk and database are not
updated atomically: a crash, a dropped `Upload`, a failed `finish` or a rollback
leaves a `pending` row and perhaps a partial file. `delete` only marks the row,
so the bytes of deleted files remain on disk until purged. **Schedule `purge`**:
it is the only reclaimer, removes the file before the row and is safe to repeat.
It runs in its own task, so a timeout or `select!` around it does not interrupt
it. On unix it and `abort` sync the root directory before deleting rows. A lost
database connection (or runtime shutdown) during removal can still release the
row locks early, which only endangers uploads that outlived the grace.
An upload must finish within the pending grace (at least one hour). `purge`
counts a missing file as removed, so do not run it while the root is unmounted
or pointed elsewhere. A file it cannot remove keeps its row and is logged; such
rows occupy batch slots until the cause is fixed.

Accepted types are PNG, JPEG, WEBP and PDF, detected from magic bytes; the
extension must agree, and a client-declared type is never used. Magic bytes do
not prove that a file is harmless. Serve downloads with
`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and
`Cache-Control: private, no-store`.

Not included: S3 or any object store and any storage trait, tenant-administrator
access or sharing, HTTP routes and multipart parsing, quotas (rate limit uploads
in your application), antivirus or image processing, a configurable allow-list
(edit the copied module and migration), resumable or ranged transfers,
deduplication, encryption at rest, signed URLs, audit events, timestamps in
returned values, blocking account deactivation during an upload, and a scan for
files placed in the root by anything else.

## Organizations (tenants)

    primarykit add organizations --project ./db_api

Installs `auth` if needed. Provides `create`, `add_member`, `change_role`,
`remove_member`, `list_members`, `access` and `access_in_tx` with four fixed
roles: `owner`, `admin`, `manager`, `member`. No HTTP route is generated.

An organization's `tenant_id` matches `^[a-z0-9][a-z0-9-]{0,79}$` and is the
same string used by `rbac_roles.tenant_id` and `api_keys.tenant_id`. It is
immutable and never reused (no delete API). The module creates no rbac roles;
fine-grained permissions stay in `permissions` under the same identifier.

Invariants and concurrency:

- Deny by default: no membership, an inactive user or an inactive organization
  means no access. `access` returns `None` for all of them and for an unknown
  tenant, so answer 404 and leak no existence information.
- Derive `tenant_id` from trusted route or resource data and still filter
  business SQL by tenant. `TenantAccess` proves membership, not object
  ownership.
- Admins manage only manager/member targets and assign only those roles; only
  owners touch owner/admin; managers and members manage nobody. Any member may
  leave. Any member may list members.
- Membership commands lock the organization row `FOR UPDATE`, so they are
  serialised per organization and two owners cannot concurrently leave it with
  no active owner: one succeeds, the other gets `LastOwner`.
- `access_in_tx` locks the organization row `FOR SHARE` and then reads the
  role, so role changes wait until your transaction ends. Use it to authorise
  and write business data in one transaction. Do not call it before a
  membership command in the same transaction (commands authorise themselves;
  the lock upgrade can deadlock).
- Designed for READ COMMITTED. A stale REPEATABLE READ or SERIALIZABLE
  transaction fails with SQLSTATE 40001 instead of using old roles; retry it.
- Commands run in your transaction, so audit records or idempotency receipts
  commit atomically. Commit on `Ok`, roll back on any `Err`.
- `create` makes the actor the sole owner. A tenant id is a permanent global
  claim that rbac roles or API keys may already reference, so decide in your
  application who may create tenants.

Known limits: `add_member` adds a user without their consent; deactivating the
sole owner's account in `auth_users`, or direct SQL, bypasses last-owner
protection; `organizations.is_active` is enforced on every check but can only
be toggled by operator SQL.

Not included: branches and branch access, invitations, soft-deactivated
memberships (removal deletes the row), rename/delete/deactivate APIs, HTTP
routes and extractors, automatic audit events, queryset-style scoping helpers,
rbac role synchronisation, listing a user's organizations, statistics, UUID
identifiers, a database trigger for the last-owner rule and custom roles.

## Catalog (categories and products)

```sh
primarykit add catalog --project ./my-service
```

Tenant-scoped categories and products. One product is one SKU with one current
list price. The module has no module dependencies and no HTTP routes.

API: `create_category`, `set_category_active`, `list_categories`,
`create_product`, `update_product`, `set_product_active`, `get_product`,
`get_product_by_sku`, `list_products`, `quote` and `normalize_sku`. Commands
take your transaction and never commit: commit on `Ok`, roll back on any `Err`
(`SlugTaken` and `SkuTaken` leave the transaction usable). Lists return at most
100 rows ordered by id; pass the last id to get the next page.

- A SKU is trimmed and ASCII-uppercased, then must match
  `^[A-Z0-9][A-Z0-9._-]{0,79}$`. It is unique per tenant and immutable, and is
  the key shared with inventory and orders.
- Money is an `i64` in minor units, `0..=MAX_PRICE_MINOR`. The currency is
  checked for shape only (three uppercase letters), not against ISO 4217.
- The module checks no membership or role. Derive `tenant_id` from trusted data
  and decide who may write. `active_only` is your authorisation decision, and
  `get_product*` also return inactive products.
- `update_product` and `set_product_active` set the product's `updated_at`
  column (not returned by the API). `set_category_active` does not change the
  `updated_at` of the category's products.
- `quote` returns current prices of active products in active categories, in
  input order, for 1 to 100 distinct SKUs. It fails closed: one unavailable SKU
  makes the whole call `NotFound`. It takes no locks, and you must check that
  all lines use one currency.

With inventory and orders (the modules do not depend on each other; your
application joins them by tenant id and SKU):

```rust
let mut tx = pool.begin().await?;
// authorise: e.g. organizations::access_in_tx(&mut tx, actor, tenant); optional idempotency::begin
let quotes = catalog::quote(&mut tx, tenant, &skus).await?;            // no locks; check one currency
let order = orders::place(&mut tx, tenant, actor, &new_order).await?;   // unit prices copied from quotes
inventory::reserve(&mut tx, tenant, actor, &format!("order:{}", order.id), &stock_lines).await?;
tx.commit().await?;                                                     // any Err: roll back everything
```

Cancel with `orders::cancel`, then
`inventory::release_reservation(.., "order:<id>")`. Fulfil with
`orders::transition(.., Fulfilled)`, then `inventory::commit_reservation`. Lock
order across modules: organization row, idempotency receipt, order row, then
inventory (reservation header, warehouses ascending, balances ascending).
Catalog takes no locks in this flow.

Not included: typed attributes, variants, multiple prices or price lists,
discounts, taxes, price history, currency conversion or ISO 4217 validation,
changing a SKU or category, deletion (deactivate instead), per-user catalogs
(use a tenant id per scope), role checks and audit events, search, other sort
orders, totals and offset pagination, images and attachments, HTTP routes and
request serializers, stock levels, order creation, and optimistic concurrency.
