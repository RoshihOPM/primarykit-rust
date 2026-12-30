//! Tenant organizations, fixed-role memberships, tenant access checks and
//! last-owner protection.
//!
//! - Deny by default: no membership row, an inactive user or an inactive
//!   organization means no access. A role in one tenant is never visible in
//!   another; every query is constrained by organization and user.
//! - Derive `tenant_id` from trusted route or resource data and still filter
//!   business SQL by tenant. `TenantAccess` proves membership, not object
//!   ownership.
//! - Membership commands lock the organization row `FOR UPDATE` first, so they
//!   are serialised per organization and cannot concurrently remove every
//!   active owner.
//! - Designed for READ COMMITTED. Every membership change also updates the
//!   organization row (`membership_epoch`), so a REPEATABLE READ or
//!   SERIALIZABLE transaction with a stale snapshot fails with SQLSTATE 40001
//!   when it locks the row. Retry the whole transaction.
//! - Commands run in the caller's transaction, so audit records can be written
//!   atomically. Commit on `Ok`; roll back on any `Err`.
//! - Commands authorise the actor themselves. Do not call `access_in_tx` before
//!   a membership command in the same transaction: upgrading the shared lock
//!   can deadlock with a concurrent transaction doing the same.
//! - Admins manage only manager/member targets and assign only those roles;
//!   only owners touch owner/admin; managers and members manage nobody.
//! - `create` makes the actor the sole owner. A `tenant_id` is a global,
//!   permanent claim; the application decides who may create tenants.
//! - Limits: `add_member` needs no consent from the added user; deactivating
//!   the sole owner's account, or direct SQL, bypasses last-owner protection;
//!   `organizations.is_active` has no toggle API.

use super::auth::AuthenticatedUser;
use sqlx::{PgPool, Postgres, Transaction};
use thiserror::Error;

/// `$1` = tenant_id, `$2` = user id.
const ACCESS_SQL: &str = "SELECT m.role FROM organizations o \
    JOIN organization_memberships m ON m.organization_id = o.id \
    JOIN auth_users u ON u.id = m.user_id \
    WHERE o.tenant_id = $1 AND o.is_active AND m.user_id = $2 AND u.is_active";

#[derive(Debug, Error)]
pub enum OrgError {
    #[error("invalid organization input")]
    InvalidInput,
    /// Missing or inactive organization, caller is not an active member, or
    /// target is not a member.
    #[error("organization or membership not found")]
    NotFound,
    #[error("insufficient organization role")]
    Forbidden,
    #[error("tenant identifier already in use")]
    TenantTaken,
    #[error("user is already a member")]
    AlreadyMember,
    #[error("an organization must keep an active owner")]
    LastOwner,
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Admin,
    Manager,
    Member,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Manager => "manager",
            Self::Member => "member",
        }
    }

    /// Exact lowercase match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "manager" => Some(Self::Manager),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub const fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Manager)
    }

    pub const fn is_privileged(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Evidence of a verified active membership, built only by `access` and
/// `access_in_tx`.
#[derive(Debug, Clone)]
pub struct TenantAccess {
    tenant_id: String,
    user_id: i64,
    role: Role,
}

impl TenantAccess {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub const fn user_id(&self) -> i64 {
        self.user_id
    }
    pub const fn role(&self) -> Role {
        self.role
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberEntry {
    pub user_id: i64,
    pub role: Role,
}

/// 1..=80 bytes of `a-z`, `0-9` or `-`, not starting with `-`.
pub fn valid_tenant_id(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= 200 && !value.chars().any(char::is_control)
}

fn may_manage(actor: Role, target: Role, new_role: Option<Role>) -> bool {
    match actor {
        Role::Owner => true,
        Role::Admin => !target.is_privileged() && !new_role.is_some_and(Role::is_privileged),
        Role::Manager | Role::Member => false,
    }
}

fn decode_role(value: &str) -> Result<Role, sqlx::Error> {
    Role::parse(value).ok_or_else(|| sqlx::Error::Decode("unknown organization role".into()))
}

fn tenant_access(
    principal: AuthenticatedUser,
    tenant_id: &str,
    role: Option<String>,
) -> Result<Option<TenantAccess>, sqlx::Error> {
    role.map(|role| {
        Ok(TenantAccess {
            tenant_id: tenant_id.to_owned(),
            user_id: principal.user_id(),
            role: decode_role(&role)?,
        })
    })
    .transpose()
}

/// Current membership of `principal`. `None` covers a missing or inactive
/// organization, a non-member and an inactive user alike: answer 404 for all.
pub async fn access(
    pool: &PgPool,
    principal: AuthenticatedUser,
    tenant_id: &str,
) -> Result<Option<TenantAccess>, sqlx::Error> {
    if !valid_tenant_id(tenant_id) {
        return Ok(None);
    }
    let role: Option<String> = sqlx::query_scalar(ACCESS_SQL)
        .bind(tenant_id)
        .bind(principal.user_id())
        .fetch_optional(pool)
        .await?;
    tenant_access(principal, tenant_id, role)
}

/// Like `access`, but membership changes in this organization wait until the
/// caller's transaction ends. Use it to authorise and write atomically.
pub async fn access_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: AuthenticatedUser,
    tenant_id: &str,
) -> Result<Option<TenantAccess>, sqlx::Error> {
    if !valid_tenant_id(tenant_id) {
        return Ok(None);
    }
    // Lock first, read second. A single joined `FOR SHARE OF o` statement that
    // waits on a concurrent command would recheck only the organization row
    // and still return the role from its old snapshot.
    sqlx::query("SELECT id FROM organizations WHERE tenant_id = $1 FOR SHARE")
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?;
    let role: Option<String> = sqlx::query_scalar(ACCESS_SQL)
        .bind(tenant_id)
        .bind(principal.user_id())
        .fetch_optional(&mut **tx)
        .await?;
    tenant_access(principal, tenant_id, role)
}

/// Keyset page of members ordered by user id. Any active member may list.
pub async fn list_members(
    pool: &PgPool,
    principal: AuthenticatedUser,
    tenant_id: &str,
    after_user_id: i64,
    limit: i64,
) -> Result<Vec<MemberEntry>, OrgError> {
    if !(1..=100).contains(&limit) || after_user_id < 0 || !valid_tenant_id(tenant_id) {
        return Err(OrgError::InvalidInput);
    }
    if access(pool, principal, tenant_id).await?.is_none() {
        return Err(OrgError::NotFound);
    }
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT m.user_id, m.role FROM organization_memberships m \
         JOIN organizations o ON o.id = m.organization_id \
         WHERE o.tenant_id = $1 AND m.user_id > $2 ORDER BY m.user_id LIMIT $3",
    )
    .bind(tenant_id)
    .bind(after_user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(user_id, role)| {
            Ok(MemberEntry {
                user_id,
                role: decode_role(&role)?,
            })
        })
        .collect()
}

/// Create an organization and its owner membership in one statement.
pub async fn create(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
    tenant_id: &str,
    name: &str,
) -> Result<(), OrgError> {
    if !valid_tenant_id(tenant_id) || !valid_name(name) {
        return Err(OrgError::InvalidInput);
    }
    let created: Option<i64> = sqlx::query_scalar(
        "WITH org AS ( \
           INSERT INTO organizations (tenant_id, name) \
           SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM auth_users WHERE id = $3 AND is_active) \
           ON CONFLICT (tenant_id) DO NOTHING RETURNING id) \
         INSERT INTO organization_memberships (organization_id, user_id, role) \
         SELECT org.id, $3, 'owner' FROM org RETURNING organization_id",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(actor.user_id())
    .fetch_optional(&mut **tx)
    .await?;
    if created.is_some() {
        return Ok(());
    }
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE tenant_id = $1)")
            .bind(tenant_id)
            .fetch_one(&mut **tx)
            .await?;
    Err(if taken {
        OrgError::TenantTaken
    } else {
        OrgError::Forbidden
    })
}

/// Lock the organization, then read the actor's role in a later statement so
/// it reflects every command committed before the lock was granted.
async fn lock_for_command(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
    tenant_id: &str,
    user_id: i64,
) -> Result<(i64, Role), OrgError> {
    if !valid_tenant_id(tenant_id) || user_id <= 0 {
        return Err(OrgError::InvalidInput);
    }
    let organization: i64 = sqlx::query_scalar(
        "SELECT id FROM organizations WHERE tenant_id = $1 AND is_active FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(OrgError::NotFound)?;
    let role: String = sqlx::query_scalar(
        "SELECT m.role FROM organization_memberships m \
         JOIN auth_users u ON u.id = m.user_id \
         WHERE m.organization_id = $1 AND m.user_id = $2 AND u.is_active",
    )
    .bind(organization)
    .bind(actor.user_id())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(OrgError::NotFound)?;
    Ok((organization, decode_role(&role)?))
}

async fn member_role(
    tx: &mut Transaction<'_, Postgres>,
    organization: i64,
    user_id: i64,
) -> Result<Role, OrgError> {
    let role: String = sqlx::query_scalar(
        "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(OrgError::NotFound)?;
    Ok(decode_role(&role)?)
}

/// Another owner with an active account must remain besides `user_id`.
async fn require_other_owner(
    tx: &mut Transaction<'_, Postgres>,
    organization: i64,
    user_id: i64,
) -> Result<(), OrgError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_memberships m \
         JOIN auth_users u ON u.id = m.user_id \
         WHERE m.organization_id = $1 AND m.role = 'owner' AND m.user_id <> $2 AND u.is_active)",
    )
    .bind(organization)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    if exists {
        Ok(())
    } else {
        Err(OrgError::LastOwner)
    }
}

async fn bump_epoch(
    tx: &mut Transaction<'_, Postgres>,
    organization: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE organizations SET membership_epoch = membership_epoch + 1 WHERE id = $1")
        .bind(organization)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Add an active user with a non-owner role. Ownership is granted only through
/// `change_role`.
pub async fn add_member(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
    tenant_id: &str,
    user_id: i64,
    role: Role,
) -> Result<(), OrgError> {
    if role == Role::Owner {
        return Err(OrgError::InvalidInput);
    }
    let (organization, actor_role) = lock_for_command(tx, actor, tenant_id, user_id).await?;
    if !may_manage(actor_role, role, Some(role)) {
        return Err(OrgError::Forbidden);
    }
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_memberships \
         WHERE organization_id = $1 AND user_id = $2)",
    )
    .bind(organization)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    if member {
        return Err(OrgError::AlreadyMember);
    }
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO organization_memberships (organization_id, user_id, role) \
         SELECT $1, u.id, $3 FROM auth_users u WHERE u.id = $2 AND u.is_active \
         RETURNING user_id",
    )
    .bind(organization)
    .bind(user_id)
    .bind(role.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    if inserted.is_none() {
        return Err(OrgError::InvalidInput);
    }
    bump_epoch(tx, organization).await?;
    Ok(())
}

pub async fn change_role(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
    tenant_id: &str,
    user_id: i64,
    new_role: Role,
) -> Result<(), OrgError> {
    let (organization, actor_role) = lock_for_command(tx, actor, tenant_id, user_id).await?;
    let target = member_role(tx, organization, user_id).await?;
    if !may_manage(actor_role, target, Some(new_role)) {
        return Err(OrgError::Forbidden);
    }
    if target == Role::Owner && new_role != Role::Owner {
        require_other_owner(tx, organization, user_id).await?;
    }
    sqlx::query(
        "UPDATE organization_memberships SET role = $3 \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization)
    .bind(user_id)
    .bind(new_role.as_str())
    .execute(&mut **tx)
    .await?;
    bump_epoch(tx, organization).await?;
    Ok(())
}

/// Remove a member. Every member may remove themself (leave), except the last
/// active owner.
pub async fn remove_member(
    tx: &mut Transaction<'_, Postgres>,
    actor: AuthenticatedUser,
    tenant_id: &str,
    user_id: i64,
) -> Result<(), OrgError> {
    let (organization, actor_role) = lock_for_command(tx, actor, tenant_id, user_id).await?;
    let target = member_role(tx, organization, user_id).await?;
    if user_id != actor.user_id() && !may_manage(actor_role, target, None) {
        return Err(OrgError::Forbidden);
    }
    if target == Role::Owner {
        require_other_owner(tx, organization, user_id).await?;
    }
    sqlx::query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2")
        .bind(organization)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    bump_epoch(tx, organization).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::auth::{authenticate_session, create_session};
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const ROLES: [Role; 4] = [Role::Owner, Role::Admin, Role::Manager, Role::Member];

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
        format!("org-{}", unique())
    }

    async fn user(pool: &PgPool) -> User {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO auth_users(email,password_hash) VALUES ($1,'test') RETURNING id",
        )
        .bind(format!("org-{}@example.invalid", unique()))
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

    async fn finish(
        tx: Transaction<'static, Postgres>,
        result: Result<(), OrgError>,
    ) -> Result<(), OrgError> {
        if result.is_ok() {
            tx.commit().await.expect("commit");
        } else {
            tx.rollback().await.expect("rollback");
        }
        result
    }

    async fn new_org(pool: &PgPool, actor: User, tenant: &str, name: &str) -> Result<(), OrgError> {
        let mut tx = begin(pool).await;
        let result = create(&mut tx, actor.actor, tenant, name).await;
        finish(tx, result).await
    }

    async fn add(
        pool: &PgPool,
        actor: User,
        tenant: &str,
        target: i64,
        role: Role,
    ) -> Result<(), OrgError> {
        let mut tx = begin(pool).await;
        let result = add_member(&mut tx, actor.actor, tenant, target, role).await;
        finish(tx, result).await
    }

    async fn change(
        pool: &PgPool,
        actor: User,
        tenant: &str,
        target: i64,
        role: Role,
    ) -> Result<(), OrgError> {
        let mut tx = begin(pool).await;
        let result = change_role(&mut tx, actor.actor, tenant, target, role).await;
        finish(tx, result).await
    }

    async fn remove(pool: &PgPool, actor: User, tenant: &str, target: i64) -> Result<(), OrgError> {
        let mut tx = begin(pool).await;
        let result = remove_member(&mut tx, actor.actor, tenant, target).await;
        finish(tx, result).await
    }

    /// A new organization and its owner.
    async fn org(pool: &PgPool) -> (String, User) {
        let owner = user(pool).await;
        let tenant = tenant();
        new_org(pool, owner, &tenant, "Acme").await.expect("create");
        (tenant, owner)
    }

    async fn member(pool: &PgPool, tenant: &str, owner: User, role: Role) -> User {
        let target = user(pool).await;
        if role == Role::Owner {
            add(pool, owner, tenant, target.id, Role::Member)
                .await
                .expect("add");
            change(pool, owner, tenant, target.id, Role::Owner)
                .await
                .expect("promote");
        } else {
            add(pool, owner, tenant, target.id, role)
                .await
                .expect("add");
        }
        target
    }

    async fn role_of(pool: &PgPool, user: User, tenant: &str) -> Option<Role> {
        access(pool, user.actor, tenant)
            .await
            .expect("access")
            .map(|a| a.role())
    }

    /// Membership rows and epoch, read directly so tests see the stored state.
    async fn state(pool: &PgPool, tenant: &str) -> (Vec<(i64, String)>, i64) {
        let rows = sqlx::query_as(
            "SELECT m.user_id, m.role FROM organization_memberships m \
             JOIN organizations o ON o.id = m.organization_id \
             WHERE o.tenant_id = $1 ORDER BY m.user_id",
        )
        .bind(tenant)
        .fetch_all(pool)
        .await
        .expect("memberships");
        let epoch =
            sqlx::query_scalar("SELECT membership_epoch FROM organizations WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_one(pool)
                .await
                .expect("epoch");
        (rows, epoch)
    }

    async fn owners(pool: &PgPool, tenant: &str) -> usize {
        let (rows, _) = state(pool, tenant).await;
        rows.iter().filter(|(_, role)| role == "owner").count()
    }

    async fn organization_count(pool: &PgPool, tenant: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .expect("count")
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
    fn valid_tenant_id_is_strict_and_rbac_compatible() {
        let longest = "a".repeat(80);
        for value in ["acme", "a", "0-shop", longest.as_str()] {
            assert!(valid_tenant_id(value), "{value}");
            assert!(value.len() <= 200);
            assert!(value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
        }
        let too_long = "a".repeat(81);
        for value in [
            "",
            too_long.as_str(),
            "Acme",
            "a b",
            "a_b",
            "a.b",
            "-abc",
            "caf\u{e9}",
            "abc\n",
        ] {
            assert!(!valid_tenant_id(value), "{value}");
        }
    }

    #[test]
    fn role_round_trip_and_capabilities() {
        for role in ROLES {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        for value in ["OWNER", "", "superuser"] {
            assert_eq!(Role::parse(value), None);
        }
        assert_eq!(ROLES.map(Role::can_write), [true, true, true, false]);
        assert_eq!(ROLES.map(Role::is_privileged), [true, true, false, false]);
    }

    #[test]
    fn may_manage_matrix() {
        for target in ROLES {
            for new_role in std::iter::once(None).chain(ROLES.map(Some)) {
                assert!(may_manage(Role::Owner, target, new_role));
                let low = |r: Role| matches!(r, Role::Manager | Role::Member);
                assert_eq!(
                    may_manage(Role::Admin, target, new_role),
                    low(target) && new_role.is_none_or(low),
                    "{target:?} {new_role:?}"
                );
                assert!(!may_manage(Role::Manager, target, new_role));
                assert!(!may_manage(Role::Member, target, new_role));
            }
        }
    }

    #[tokio::test]
    async fn create_makes_actor_sole_owner() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let found = access(&pool, owner.actor, &tenant)
            .await
            .expect("access")
            .expect("owner");
        assert_eq!(found.role(), Role::Owner);
        assert_eq!(found.tenant_id(), tenant);
        assert_eq!(found.user_id(), owner.id);
        let members = list_members(&pool, owner.actor, &tenant, 0, 100)
            .await
            .expect("list");
        assert_eq!(
            members,
            [MemberEntry {
                user_id: owner.id,
                role: Role::Owner
            }]
        );

        let abandoned = self::tenant();
        let mut tx = begin(&pool).await;
        create(&mut tx, owner.actor, &abandoned, "Draft")
            .await
            .expect("create");
        tx.rollback().await.expect("rollback");
        assert_eq!(organization_count(&pool, &abandoned).await, 0);
    }

    #[tokio::test]
    async fn create_rejects_invalid_input() {
        let Some(pool) = pool().await else { return };
        let actor = user(&pool).await;
        let long_tenant = "a".repeat(81);
        for bad in ["Bad", "", long_tenant.as_str()] {
            assert!(matches!(
                new_org(&pool, actor, bad, "Name").await,
                Err(OrgError::InvalidInput)
            ));
            assert_eq!(organization_count(&pool, bad).await, 0);
        }
        let tenant = tenant();
        let long_name = "n".repeat(201);
        for bad in ["", "   ", long_name.as_str(), "a\u{0}b", "a\nb"] {
            let mut tx = begin(&pool).await;
            let result = create(&mut tx, actor.actor, &tenant, bad).await;
            assert!(matches!(result, Err(OrgError::InvalidInput)));
            tx.commit().await.expect("commit");
        }
        assert_eq!(organization_count(&pool, &tenant).await, 0);
        new_org(&pool, actor, &tenant, &"\u{e9}".repeat(200))
            .await
            .expect("200 characters are allowed");
    }

    #[tokio::test]
    async fn create_duplicate_tenant_is_tenant_taken() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let other = user(&pool).await;
        let before = state(&pool, &tenant).await;
        assert!(matches!(
            new_org(&pool, other, &tenant, "Copy").await,
            Err(OrgError::TenantTaken)
        ));
        assert_eq!(state(&pool, &tenant).await, before);
        assert_eq!(role_of(&pool, owner, &tenant).await, Some(Role::Owner));
        assert_eq!(role_of(&pool, other, &tenant).await, None);
    }

    #[tokio::test]
    async fn create_by_inactive_user_is_forbidden_and_writes_nothing() {
        let Some(pool) = pool().await else { return };
        let actor = user(&pool).await;
        deactivate(&pool, actor).await;
        let tenant = tenant();
        let mut tx = begin(&pool).await;
        let result = create(&mut tx, actor.actor, &tenant, "Acme").await;
        assert!(matches!(result, Err(OrgError::Forbidden)));
        tx.commit().await.expect("commit");
        assert_eq!(organization_count(&pool, &tenant).await, 0);
    }

    #[tokio::test]
    async fn access_denies_by_default() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let stranger = user(&pool).await;
        assert_eq!(role_of(&pool, stranger, &tenant).await, None);
        assert_eq!(role_of(&pool, owner, &self::tenant()).await, None);
        for bad in ["Acme", ""] {
            assert_eq!(role_of(&pool, owner, bad).await, None);
            let mut tx = begin(&pool).await;
            assert!(access_in_tx(&mut tx, owner.actor, bad)
                .await
                .expect("no error")
                .is_none());
        }
        let inactive = member(&pool, &tenant, owner, Role::Admin).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;
        deactivate(&pool, inactive).await;
        assert_eq!(role_of(&pool, inactive, &tenant).await, None);

        // A principal obtained before deactivation cannot run commands either.
        let before = state(&pool, &tenant).await;
        assert!(matches!(
            add(&pool, inactive, &tenant, stranger.id, Role::Member).await,
            Err(OrgError::NotFound)
        ));
        assert!(matches!(
            change(&pool, inactive, &tenant, plain.id, Role::Manager).await,
            Err(OrgError::NotFound)
        ));
        assert!(matches!(
            remove(&pool, inactive, &tenant, plain.id).await,
            Err(OrgError::NotFound)
        ));
        assert_eq!(state(&pool, &tenant).await, before);

        sqlx::query("UPDATE organizations SET is_active = FALSE WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .expect("disable");
        assert_eq!(role_of(&pool, owner, &tenant).await, None);
        let mut tx = begin(&pool).await;
        assert!(access_in_tx(&mut tx, owner.actor, &tenant)
            .await
            .expect("access")
            .is_none());
        tx.rollback().await.expect("rollback");
        assert!(matches!(
            add(&pool, owner, &tenant, stranger.id, Role::Member).await,
            Err(OrgError::NotFound)
        ));
    }

    #[tokio::test]
    async fn tenant_isolation() {
        let Some(pool) = pool().await else { return };
        let (_, owner_a) = org(&pool).await;
        let (tenant_b, owner_b) = org(&pool).await;
        let member_b = member(&pool, &tenant_b, owner_b, Role::Member).await;
        let before = state(&pool, &tenant_b).await;

        assert_eq!(role_of(&pool, owner_a, &tenant_b).await, None);
        assert!(matches!(
            list_members(&pool, owner_a.actor, &tenant_b, 0, 10).await,
            Err(OrgError::NotFound)
        ));
        assert!(matches!(
            add(&pool, owner_a, &tenant_b, owner_a.id, Role::Admin).await,
            Err(OrgError::NotFound)
        ));
        for target in [owner_b.id, member_b.id] {
            assert!(matches!(
                change(&pool, owner_a, &tenant_b, target, Role::Admin).await,
                Err(OrgError::NotFound)
            ));
            assert!(matches!(
                remove(&pool, owner_a, &tenant_b, target).await,
                Err(OrgError::NotFound)
            ));
        }
        assert_eq!(state(&pool, &tenant_b).await, before);
    }

    /// A user of two organizations: commands in one never read or write the
    /// membership in the other.
    #[tokio::test]
    async fn membership_commands_are_scoped_to_one_tenant() {
        let Some(pool) = pool().await else { return };
        let (tenant_a, owner_a) = org(&pool).await;
        let (tenant_b, owner_b) = org(&pool).await;
        let shared = member(&pool, &tenant_b, owner_b, Role::Admin).await;
        let before = state(&pool, &tenant_b).await;

        // Not yet a member of A, whatever their role in B.
        assert!(matches!(
            change(&pool, owner_a, &tenant_a, shared.id, Role::Member).await,
            Err(OrgError::NotFound)
        ));
        assert!(matches!(
            remove(&pool, owner_a, &tenant_a, shared.id).await,
            Err(OrgError::NotFound)
        ));
        assert_eq!(state(&pool, &tenant_b).await, before);

        add(&pool, owner_a, &tenant_a, shared.id, Role::Member)
            .await
            .expect("membership in B does not make them a member of A");
        assert_eq!(role_of(&pool, shared, &tenant_a).await, Some(Role::Member));
        assert_eq!(state(&pool, &tenant_b).await, before);
        let candidate = user(&pool).await;
        assert!(matches!(
            add(&pool, shared, &tenant_a, candidate.id, Role::Member).await,
            Err(OrgError::Forbidden)
        ));

        change(&pool, owner_a, &tenant_a, shared.id, Role::Manager)
            .await
            .expect("change in A");
        assert_eq!(role_of(&pool, shared, &tenant_a).await, Some(Role::Manager));
        assert_eq!(state(&pool, &tenant_b).await, before);

        remove(&pool, owner_a, &tenant_a, shared.id)
            .await
            .expect("remove from A");
        assert_eq!(role_of(&pool, shared, &tenant_a).await, None);
        assert_eq!(state(&pool, &tenant_b).await, before);
    }

    #[tokio::test]
    async fn add_member_rules() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let admin = member(&pool, &tenant, owner, Role::Admin).await;
        let manager = member(&pool, &tenant, owner, Role::Manager).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;
        for (who, role) in [
            (admin, Role::Admin),
            (manager, Role::Manager),
            (plain, Role::Member),
        ] {
            assert_eq!(role_of(&pool, who, &tenant).await, Some(role));
        }
        let candidate = user(&pool).await;
        assert!(matches!(
            add(&pool, owner, &tenant, candidate.id, Role::Owner).await,
            Err(OrgError::InvalidInput)
        ));
        assert!(matches!(
            add(&pool, owner, &tenant, plain.id, Role::Manager).await,
            Err(OrgError::AlreadyMember)
        ));
        let inactive = user(&pool).await;
        deactivate(&pool, inactive).await;
        for target in [i64::MAX, 0, -1, inactive.id] {
            assert!(matches!(
                add(&pool, owner, &tenant, target, Role::Member).await,
                Err(OrgError::InvalidInput)
            ));
        }
        assert!(matches!(
            add(&pool, admin, &tenant, candidate.id, Role::Admin).await,
            Err(OrgError::Forbidden)
        ));
        for actor in [manager, plain] {
            assert!(matches!(
                add(&pool, actor, &tenant, candidate.id, Role::Member).await,
                Err(OrgError::Forbidden)
            ));
        }
        assert!(matches!(
            add(&pool, candidate, &tenant, candidate.id, Role::Member).await,
            Err(OrgError::NotFound)
        ));
        add(&pool, admin, &tenant, candidate.id, Role::Manager)
            .await
            .expect("admin adds manager");
        let another = user(&pool).await;
        add(&pool, admin, &tenant, another.id, Role::Member)
            .await
            .expect("admin adds member");
    }

    #[tokio::test]
    async fn change_role_rules() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let admin = member(&pool, &tenant, owner, Role::Admin).await;
        let other_admin = member(&pool, &tenant, owner, Role::Admin).await;
        let manager = member(&pool, &tenant, owner, Role::Manager).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;
        let before = state(&pool, &tenant).await;

        for (target, role) in [
            (owner.id, Role::Member),
            (other_admin.id, Role::Member),
            (plain.id, Role::Admin),
            (plain.id, Role::Owner),
            (admin.id, Role::Owner),
            (admin.id, Role::Member),
        ] {
            assert!(matches!(
                change(&pool, admin, &tenant, target, role).await,
                Err(OrgError::Forbidden)
            ));
        }
        for actor in [manager, plain] {
            for target in [owner, admin, manager, plain] {
                assert!(matches!(
                    change(&pool, actor, &tenant, target.id, Role::Member).await,
                    Err(OrgError::Forbidden)
                ));
            }
        }
        let stranger = user(&pool).await;
        assert!(matches!(
            change(&pool, owner, &tenant, stranger.id, Role::Member).await,
            Err(OrgError::NotFound)
        ));
        assert_eq!(state(&pool, &tenant).await, before);

        change(&pool, admin, &tenant, plain.id, Role::Manager)
            .await
            .expect("admin promotes member to manager");
        change(&pool, owner, &tenant, plain.id, Role::Manager)
            .await
            .expect("same role");
        change(&pool, owner, &tenant, owner.id, Role::Owner)
            .await
            .expect("sole owner keeping their role");
        for role in [Role::Admin, Role::Owner] {
            change(&pool, owner, &tenant, plain.id, role)
                .await
                .expect("owner promotes");
            assert_eq!(role_of(&pool, plain, &tenant).await, Some(role));
        }
    }

    #[tokio::test]
    async fn remove_member_rules() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let second = member(&pool, &tenant, owner, Role::Owner).await;
        let admin = member(&pool, &tenant, owner, Role::Admin).await;
        let other_admin = member(&pool, &tenant, owner, Role::Admin).await;
        let manager = member(&pool, &tenant, owner, Role::Manager).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;

        for target in [owner.id, other_admin.id] {
            assert!(matches!(
                remove(&pool, admin, &tenant, target).await,
                Err(OrgError::Forbidden)
            ));
        }
        assert!(matches!(
            remove(&pool, manager, &tenant, plain.id).await,
            Err(OrgError::Forbidden)
        ));
        let stranger = user(&pool).await;
        assert!(matches!(
            remove(&pool, owner, &tenant, stranger.id).await,
            Err(OrgError::NotFound)
        ));

        remove(&pool, admin, &tenant, manager.id)
            .await
            .expect("admin removes manager");
        remove(&pool, admin, &tenant, plain.id)
            .await
            .expect("admin removes member");
        let manager = member(&pool, &tenant, owner, Role::Manager).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;
        for leaver in [plain, manager, admin] {
            remove(&pool, leaver, &tenant, leaver.id)
                .await
                .expect("leave");
            assert_eq!(role_of(&pool, leaver, &tenant).await, None);
        }
        for target in [other_admin, second] {
            remove(&pool, owner, &tenant, target.id)
                .await
                .expect("owner removes anyone");
            assert_eq!(role_of(&pool, target, &tenant).await, None);
        }
    }

    #[tokio::test]
    async fn last_owner_cannot_leave_or_be_demoted() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        member(&pool, &tenant, owner, Role::Admin).await;
        let before = state(&pool, &tenant).await;
        assert!(matches!(
            change(&pool, owner, &tenant, owner.id, Role::Member).await,
            Err(OrgError::LastOwner)
        ));
        assert!(matches!(
            remove(&pool, owner, &tenant, owner.id).await,
            Err(OrgError::LastOwner)
        ));
        assert_eq!(state(&pool, &tenant).await, before);
    }

    #[tokio::test]
    async fn second_owner_allows_transfer() {
        let Some(pool) = pool().await else { return };
        let (tenant, first) = org(&pool).await;
        let second = member(&pool, &tenant, first, Role::Owner).await;
        change(&pool, first, &tenant, first.id, Role::Member)
            .await
            .expect("step down");
        assert!(matches!(
            change(&pool, first, &tenant, second.id, Role::Member).await,
            Err(OrgError::Forbidden)
        ));
        assert_eq!(owners(&pool, &tenant).await, 1);
        assert_eq!(role_of(&pool, second, &tenant).await, Some(Role::Owner));
    }

    #[tokio::test]
    async fn deactivated_co_owner_does_not_count() {
        let Some(pool) = pool().await else { return };
        let (tenant, first) = org(&pool).await;
        let second = member(&pool, &tenant, first, Role::Owner).await;
        deactivate(&pool, second).await;
        assert!(matches!(
            change(&pool, first, &tenant, first.id, Role::Member).await,
            Err(OrgError::LastOwner)
        ));
        assert!(matches!(
            remove(&pool, first, &tenant, first.id).await,
            Err(OrgError::LastOwner)
        ));
    }

    fn assert_one_winner(first: Result<(), OrgError>, second: Result<(), OrgError>) {
        assert!(
            matches!(
                (&first, &second),
                (Ok(()), Err(OrgError::LastOwner)) | (Err(OrgError::LastOwner), Ok(()))
            ),
            "{first:?} {second:?}"
        );
    }

    #[tokio::test]
    async fn concurrent_owner_demotions_keep_one_owner() {
        let Some(pool) = pool().await else { return };
        for _ in 0..5 {
            let (tenant, first) = org(&pool).await;
            let second = member(&pool, &tenant, first, Role::Owner).await;
            let (a, b) = tokio::join!(
                change(&pool, first, &tenant, first.id, Role::Member),
                change(&pool, second, &tenant, second.id, Role::Member),
            );
            assert_one_winner(a, b);
            assert_eq!(owners(&pool, &tenant).await, 1);

            let (tenant, first) = org(&pool).await;
            let second = member(&pool, &tenant, first, Role::Owner).await;
            let (a, b) = tokio::join!(
                remove(&pool, first, &tenant, first.id),
                remove(&pool, second, &tenant, second.id),
            );
            assert_one_winner(a, b);
            assert_eq!(owners(&pool, &tenant).await, 1);
        }
    }

    #[tokio::test]
    async fn access_in_tx_blocks_concurrent_role_change() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let target = member(&pool, &tenant, owner, Role::Manager).await;

        let mut holder = begin(&pool).await;
        let holder_pid = backend_pid(&mut holder).await;
        let found = access_in_tx(&mut holder, target.actor, &tenant)
            .await
            .expect("access")
            .expect("manager");
        assert_eq!(found.role(), Role::Manager);
        assert!(found.role().can_write());

        let mut tx = begin(&pool).await;
        let waiter_pid = backend_pid(&mut tx).await;
        let name = tenant.clone();
        let mut command = tokio::spawn(async move {
            let result = change_role(&mut tx, owner.actor, &name, target.id, Role::Member).await;
            finish(tx, result).await
        });
        wait_until_blocked(&pool, waiter_pid, holder_pid).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut command)
                .await
                .is_err()
        );
        holder.commit().await.expect("commit");
        command.await.expect("join").expect("demotion");
        assert_eq!(role_of(&pool, target, &tenant).await, Some(Role::Member));
    }

    /// A check that has to wait for an uncommitted command must not answer
    /// with the role it could see before waiting.
    #[tokio::test]
    async fn access_in_tx_waiting_on_change_sees_new_role() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let target = member(&pool, &tenant, owner, Role::Manager).await;

        for expected in [Some(Role::Member), None] {
            let mut command = begin(&pool).await;
            let holder_pid = backend_pid(&mut command).await;
            match expected {
                Some(role) => {
                    change_role(&mut command, owner.actor, &tenant, target.id, role).await
                }
                None => remove_member(&mut command, owner.actor, &tenant, target.id).await,
            }
            .expect("uncommitted command");

            let mut tx = begin(&pool).await;
            let waiter_pid = backend_pid(&mut tx).await;
            let name = tenant.clone();
            let check = tokio::spawn(async move {
                access_in_tx(&mut tx, target.actor, &name)
                    .await
                    .map(|found| found.map(|a| a.role()))
            });
            wait_until_blocked(&pool, waiter_pid, holder_pid).await;
            command.commit().await.expect("commit");
            assert_eq!(check.await.expect("join").expect("access"), expected);
        }
    }

    #[tokio::test]
    async fn access_in_tx_sees_committed_demotion() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let target = member(&pool, &tenant, owner, Role::Manager).await;
        change(&pool, owner, &tenant, target.id, Role::Member)
            .await
            .expect("demote");
        let mut tx = begin(&pool).await;
        let found = access_in_tx(&mut tx, target.actor, &tenant)
            .await
            .expect("access")
            .expect("member");
        assert_eq!(found.role(), Role::Member);
        tx.commit().await.expect("commit");
        remove(&pool, owner, &tenant, target.id)
            .await
            .expect("remove");
        let mut tx = begin(&pool).await;
        assert!(access_in_tx(&mut tx, target.actor, &tenant)
            .await
            .expect("access")
            .is_none());
    }

    fn sqlstate(error: &sqlx::Error) -> Option<String> {
        error
            .as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.into_owned())
    }

    #[tokio::test]
    async fn repeatable_read_stale_snapshot_fails_closed() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let target = member(&pool, &tenant, owner, Role::Manager).await;

        for use_command in [true, false] {
            let mut stale = begin(&pool).await;
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *stale)
                .await
                .expect("isolation");
            sqlx::query("SELECT 1")
                .execute(&mut *stale)
                .await
                .expect("snapshot");
            change(&pool, owner, &tenant, target.id, Role::Manager)
                .await
                .expect("concurrent change");
            let error = if use_command {
                match change_role(&mut stale, owner.actor, &tenant, target.id, Role::Member).await {
                    Err(OrgError::Database(error)) => error,
                    other => panic!("expected serialization failure, got {other:?}"),
                }
            } else {
                access_in_tx(&mut stale, target.actor, &tenant)
                    .await
                    .expect_err("serialization failure")
            };
            assert_eq!(sqlstate(&error).as_deref(), Some("40001"));
        }
    }

    #[tokio::test]
    async fn errors_leave_no_partial_writes() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let admin = member(&pool, &tenant, owner, Role::Admin).await;
        let plain = member(&pool, &tenant, owner, Role::Member).await;
        let fresh = user(&pool).await;
        let inactive = user(&pool).await;
        deactivate(&pool, inactive).await;
        let before = state(&pool, &tenant).await;

        // Commit even after an error: nothing may have been written.
        let mut tx = begin(&pool).await;
        let result = add_member(&mut tx, admin.actor, &tenant, fresh.id, Role::Admin).await;
        assert!(matches!(result, Err(OrgError::Forbidden)));
        tx.commit().await.expect("commit");
        let mut tx = begin(&pool).await;
        let result = add_member(&mut tx, owner.actor, &tenant, plain.id, Role::Admin).await;
        assert!(matches!(result, Err(OrgError::AlreadyMember)));
        tx.commit().await.expect("commit");
        let mut tx = begin(&pool).await;
        let result = add_member(&mut tx, owner.actor, &tenant, inactive.id, Role::Member).await;
        assert!(matches!(result, Err(OrgError::InvalidInput)));
        tx.commit().await.expect("commit");
        let mut tx = begin(&pool).await;
        let result = change_role(&mut tx, owner.actor, &tenant, owner.id, Role::Admin).await;
        assert!(matches!(result, Err(OrgError::LastOwner)));
        tx.commit().await.expect("commit");
        let mut tx = begin(&pool).await;
        let result = remove_member(&mut tx, owner.actor, &tenant, owner.id).await;
        assert!(matches!(result, Err(OrgError::LastOwner)));
        tx.commit().await.expect("commit");
        let mut tx = begin(&pool).await;
        let result = remove_member(&mut tx, admin.actor, &tenant, owner.id).await;
        assert!(matches!(result, Err(OrgError::Forbidden)));
        tx.commit().await.expect("commit");
        assert_eq!(state(&pool, &tenant).await, before);

        let epoch = before.1;
        add(&pool, owner, &tenant, fresh.id, Role::Member)
            .await
            .expect("add");
        assert_eq!(state(&pool, &tenant).await.1, epoch + 1);
        change(&pool, owner, &tenant, fresh.id, Role::Manager)
            .await
            .expect("change");
        assert_eq!(state(&pool, &tenant).await.1, epoch + 2);
        remove(&pool, owner, &tenant, fresh.id)
            .await
            .expect("remove");
        assert_eq!(state(&pool, &tenant).await.1, epoch + 3);
    }

    #[tokio::test]
    async fn list_members_is_paginated_and_bounded() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let second = member(&pool, &tenant, owner, Role::Admin).await;
        let third = member(&pool, &tenant, owner, Role::Member).await;
        for (after, limit) in [(0, 0), (0, 101), (-1, 10)] {
            assert!(matches!(
                list_members(&pool, owner.actor, &tenant, after, limit).await,
                Err(OrgError::InvalidInput)
            ));
        }
        assert!(matches!(
            list_members(&pool, owner.actor, "Bad", 0, 10).await,
            Err(OrgError::InvalidInput)
        ));
        let mut ids = [owner.id, second.id, third.id];
        ids.sort_unstable();
        // Any role may list.
        let page = list_members(&pool, third.actor, &tenant, 0, 2)
            .await
            .expect("first page");
        assert_eq!(page.iter().map(|m| m.user_id).collect::<Vec<_>>(), ids[..2]);
        let rest = list_members(&pool, third.actor, &tenant, ids[1], 2)
            .await
            .expect("second page");
        assert_eq!(rest.iter().map(|m| m.user_id).collect::<Vec<_>>(), ids[2..]);
        let stranger = user(&pool).await;
        assert!(matches!(
            list_members(&pool, stranger.actor, &tenant, 0, 10).await,
            Err(OrgError::NotFound)
        ));
    }

    #[tokio::test]
    async fn user_delete_is_restricted() {
        let Some(pool) = pool().await else { return };
        let (tenant, owner) = org(&pool).await;
        let error = sqlx::query("DELETE FROM auth_users WHERE id = $1")
            .bind(owner.id)
            .execute(&pool)
            .await
            .expect_err("membership must block deletion");
        // PostgreSQL 18 reports RESTRICT as 23001; earlier versions use 23503.
        assert!(matches!(
            sqlstate(&error).as_deref(),
            Some("23503" | "23001")
        ));
        assert_eq!(owners(&pool, &tenant).await, 1);
    }
}
