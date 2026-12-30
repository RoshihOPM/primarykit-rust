//! Private files on local disk with PostgreSQL metadata, a size limit and a
//! content-type allow-list sniffed from magic bytes.
//!
//! - The row is committed before any byte touches disk, so every file under the
//!   store root has a row. States: `pending -> ready -> deleted`. Only `ready`
//!   rows of an active owner in the given tenant are returned or opened.
//! - Disk and database are not updated atomically. A crash, a dropped
//!   [`Upload`] or a rolled-back `finish` leaves a `pending` row; `delete` only
//!   marks the row. [`purge`] is the single reclaimer (file first, then row)
//!   and must be scheduled. Cancelling its caller does not interrupt it.
//! - On unix the root directory is synced after files are created (`finish`)
//!   or removed (`purge`, `abort`), before the database records that change.
//! - No path component comes from the client; size, SHA-256 and content type
//!   are what the server measured. Uploads never exceed the configured limit
//!   and downloads never yield more than the recorded size.
//! - One store root per database, private to the service user. `purge` treats a
//!   missing file as already removed, so never run it against another root.
//! - The module does not check tenant membership or roles: derive `tenant_id`
//!   from trusted data and authorise before calling. Commands taking a
//!   transaction never commit: commit on `Ok`, roll back on any `Err`.
//!   Designed for READ COMMITTED.

use super::auth::AuthenticatedUser;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const HARD_MAX_FILE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const MIN_PENDING_GRACE_SECONDS: i64 = 3600;
pub const MAX_RETENTION_SECONDS: i64 = 10 * 365 * 24 * 60 * 60;
const HEAD_BYTES: usize = 12;
const READ_CHUNK_BYTES: u64 = 64 * 1024;
const MAX_PURGE_BATCH: i64 = 100;
const MAX_LIST_LIMIT: i64 = 100;
const MAX_NAME_CHARS: usize = 255;
const OBJECT_NAME_BYTES: usize = 32;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("invalid storage input")]
    InvalidInput,
    /// Actor account missing or inactive (commands).
    #[error("account is not allowed to perform this operation")]
    Forbidden,
    /// No ready file for this tenant and owner, or the pending row vanished
    /// before `finish`.
    #[error("file not found")]
    NotFound,
    /// Extension or magic bytes not allow-listed, or they disagree.
    #[error("unsupported file type")]
    UnsupportedType,
    #[error("file is too large")]
    TooLarge,
    #[error("file is empty")]
    Empty,
    /// This `Upload` already failed; call `abort`.
    #[error("upload was aborted by an earlier failure")]
    Aborted,
    /// Stored bytes missing, wrong length, not a regular file, or a bad object
    /// name.
    #[error("stored file is corrupt")]
    Corrupt,
    #[error("cryptographic randomness unavailable")]
    Randomness,
    #[error("file operation failed")]
    Io(#[from] io::Error),
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Png,
    Jpeg,
    Webp,
    Pdf,
}

impl ContentType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Pdf => "application/pdf",
        }
    }

    /// Exact match only.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "image/png" => Some(Self::Png),
            "image/jpeg" => Some(Self::Jpeg),
            "image/webp" => Some(Self::Webp),
            "application/pdf" => Some(Self::Pdf),
            _ => None,
        }
    }

    /// The allow-list: edit this, `sniff`, `clean_name` and the migration
    /// together.
    const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Png => &["png"],
            Self::Jpeg => &["jpg", "jpeg"],
            Self::Webp => &["webp"],
            Self::Pdf => &["pdf"],
        }
    }
}

fn sniff(head: &[u8]) -> Option<ContentType> {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ContentType::Png)
    } else if head.starts_with(b"\xff\xd8\xff") {
        Some(ContentType::Jpeg)
    } else if head.starts_with(b"%PDF-") {
        Some(ContentType::Pdf)
    } else if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP".as_slice()) {
        Some(ContentType::Webp)
    } else {
        None
    }
}

fn check_type(head: &[u8], extension: &str) -> Result<ContentType, StorageError> {
    sniff(head)
        .filter(|kind| kind.extensions().contains(&extension))
        .ok_or(StorageError::UnsupportedType)
}

fn valid_tenant_id(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns the client name without any directory part, and its lowercase
/// extension. The result is metadata only and never part of a path.
fn clean_name(value: &str) -> Result<(String, String), StorageError> {
    let name = value.rsplit(['/', '\\']).next().unwrap_or(value).trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(StorageError::InvalidInput);
    }
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_lowercase())
        .ok_or(StorageError::UnsupportedType)?;
    if !matches!(extension.as_str(), "png" | "jpg" | "jpeg" | "webp" | "pdf") {
        return Err(StorageError::UnsupportedType);
    }
    Ok((name.to_owned(), extension))
}

fn new_object_name() -> Result<String, StorageError> {
    let mut bytes = [0_u8; OBJECT_NAME_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| StorageError::Randomness)?;
    Ok(hex::encode(bytes))
}

/// The only way a name read from the database becomes a path.
fn object_path(root: &Path, object_name: &str) -> Result<PathBuf, StorageError> {
    let valid = object_name.len() == 2 * OBJECT_NAME_BYTES
        && object_name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if valid {
        Ok(root.join(object_name))
    } else {
        Err(StorageError::Corrupt)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, StorageError> {
    let result = tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?;
    Ok(result?)
}

fn create_object(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// A regular file (not a symlink) of exactly `size` bytes.
fn is_intact(path: &Path, size: u64) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file() && metadata.len() == size),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Makes entries created or removed directly under `root` durable (unix only).
fn sync_directory(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(root)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone)]
pub struct LocalStore {
    root: PathBuf,
    max_file_bytes: u64,
}

impl LocalStore {
    /// Call once at startup (blocking filesystem calls). `root` must be an
    /// absolute, existing directory and `max_file_bytes` within
    /// `1..=HARD_MAX_FILE_BYTES`.
    pub fn new(root: impl Into<PathBuf>, max_file_bytes: u64) -> Result<Self, StorageError> {
        let root = root.into();
        if !root.is_absolute() || !(1..=HARD_MAX_FILE_BYTES).contains(&max_file_bytes) {
            return Err(StorageError::InvalidInput);
        }
        let root = fs::canonicalize(root).map_err(|_| StorageError::InvalidInput)?;
        if !root.is_dir() {
            return Err(StorageError::InvalidInput);
        }
        Ok(Self {
            root,
            max_file_bytes,
        })
    }
}

/// Metadata of a ready file. The on-disk object name is deliberately private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub id: i64,
    pub owner_user_id: i64,
    pub original_name: String,
    pub content_type: ContentType,
    pub size_bytes: i64,
    pub sha256: String,
}

type FileRow = (i64, i64, String, String, i64, String);

fn stored_file(row: FileRow) -> Result<StoredFile, StorageError> {
    let (id, owner_user_id, original_name, content_type, size_bytes, sha256) = row;
    let content_type = ContentType::parse(&content_type)
        .ok_or_else(|| sqlx::Error::Decode("unknown stored content type".into()))?;
    Ok(StoredFile {
        id,
        owner_user_id,
        original_name,
        content_type,
        size_bytes,
        sha256,
    })
}

/// An upload in progress. Dropping it leaves a `pending` row for [`purge`].
pub struct Upload {
    id: i64,
    tenant_id: String,
    owner_user_id: i64,
    root: PathBuf,
    path: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    head: Vec<u8>,
    written: u64,
    max: u64,
    extension: String,
    detected: Option<ContentType>,
    failed: bool,
}

/// Commits the `pending` row on the pool and then creates the empty file.
/// Uploads must complete within the pending grace passed to [`purge`].
pub async fn begin_upload(
    pool: &PgPool,
    store: &LocalStore,
    tenant_id: &str,
    owner: AuthenticatedUser,
    original_name: &str,
) -> Result<Upload, StorageError> {
    if !valid_tenant_id(tenant_id) {
        return Err(StorageError::InvalidInput);
    }
    let (name, extension) = clean_name(original_name)?;
    let object_name = new_object_name()?;
    let path = object_path(&store.root, &object_name)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO storage_files (tenant_id, owner_user_id, object_name, original_name) \
         SELECT $1, u.id, $3, $4 FROM auth_users u WHERE u.id = $2 AND u.is_active \
         RETURNING id",
    )
    .bind(tenant_id)
    .bind(owner.user_id())
    .bind(&object_name)
    .bind(&name)
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::Forbidden)?;
    let target = path.clone();
    let file = match blocking(move || create_object(&target)).await {
        Ok(file) => file,
        Err(error) => {
            // Best effort: purge reclaims the row if this fails too.
            let _ = sqlx::query("DELETE FROM storage_files WHERE id = $1 AND status = 'pending'")
                .bind(id)
                .execute(pool)
                .await;
            return Err(error);
        }
    };
    Ok(Upload {
        id,
        tenant_id: tenant_id.to_owned(),
        owner_user_id: owner.user_id(),
        root: store.root.clone(),
        path,
        file: Some(file),
        hasher: Sha256::new(),
        head: Vec::with_capacity(HEAD_BYTES),
        written: 0,
        max: store.max_file_bytes,
        extension,
        detected: None,
        failed: false,
    })
}

impl Upload {
    pub fn file_id(&self) -> i64 {
        self.id
    }

    /// Memory use is bounded by the caller's chunk. After any error, or if this
    /// future is cancelled, the upload only accepts `abort`.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        if self.failed {
            return Err(StorageError::Aborted);
        }
        if chunk.is_empty() {
            return Ok(());
        }
        // Set until the bytes are on disk, so every early exit is sticky.
        self.failed = true;
        let length = chunk.len() as u64;
        if length > self.max - self.written {
            return Err(StorageError::TooLarge);
        }
        if self.detected.is_none() {
            let wanted = chunk.len().min(HEAD_BYTES - self.head.len());
            self.head.extend_from_slice(&chunk[..wanted]);
            if self.head.len() == HEAD_BYTES {
                self.detected = Some(check_type(&self.head, &self.extension)?);
            }
        }
        self.hasher.update(chunk);
        let mut file = self.file.take().ok_or(StorageError::Aborted)?;
        let owned = chunk.to_vec();
        let file = blocking(move || {
            file.write_all(&owned)?;
            Ok(file)
        })
        .await?;
        self.file = Some(file);
        self.written += length;
        self.failed = false;
        Ok(())
    }

    /// Syncs the bytes and marks the row `ready` in the caller's transaction,
    /// so a business row can link the file atomically. Nothing is deleted on
    /// error or rollback: [`purge`] reclaims the pending upload.
    pub async fn finish(
        mut self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<StoredFile, StorageError> {
        if self.failed {
            return Err(StorageError::Aborted);
        }
        if self.written == 0 {
            return Err(StorageError::Empty);
        }
        let content_type = match self.detected {
            Some(kind) => kind,
            None => check_type(&self.head, &self.extension)?,
        };
        let file = self.file.take().ok_or(StorageError::Aborted)?;
        let root = self.root.clone();
        blocking(move || {
            file.sync_all()?;
            sync_directory(&root)
        })
        .await?;

        // Lock the row before looking at the file: purge removes files while
        // holding this lock, in a task that outlives a cancelled caller. A purge
        // that removed the file and then failed to commit leaves a pending row
        // that must not become ready. Residual case: if purge loses its database
        // connection (or its runtime shuts down) during removal, the lock is
        // released early. Only uploads older than the pending grace are exposed.
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM storage_files WHERE id = $1 AND tenant_id = $2 \
             AND owner_user_id = $3 AND status = 'pending' FOR UPDATE",
        )
        .bind(self.id)
        .bind(&self.tenant_id)
        .bind(self.owner_user_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(StorageError::NotFound)?;
        let (path, written) = (self.path.clone(), self.written);
        if !blocking(move || is_intact(&path, written)).await? {
            tracing::error!(file_id = self.id, "uploaded bytes are missing or damaged");
            return Err(StorageError::Corrupt);
        }
        let size = i64::try_from(self.written).map_err(|_| StorageError::TooLarge)?;
        let row: FileRow = sqlx::query_as(
            "UPDATE storage_files f SET status = 'ready', content_type = $4, size_bytes = $5, \
             sha256 = $6 WHERE f.id = $1 AND f.tenant_id = $2 AND f.owner_user_id = $3 \
             AND f.status = 'pending' \
             AND EXISTS (SELECT 1 FROM auth_users u WHERE u.id = $3 AND u.is_active) \
             RETURNING f.id, f.owner_user_id, f.original_name, f.content_type, f.size_bytes, \
             f.sha256",
        )
        .bind(self.id)
        .bind(&self.tenant_id)
        .bind(self.owner_user_id)
        .bind(content_type.as_str())
        .bind(size)
        .bind(hex::encode(self.hasher.finalize()))
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(StorageError::NotFound)?;
        stored_file(row)
    }

    /// Removes the partial file, then the row. Call it when `write` fails.
    pub async fn abort(self, pool: &PgPool) -> Result<(), StorageError> {
        let Self {
            id,
            root,
            path,
            file,
            ..
        } = self;
        drop(file);
        blocking(move || {
            remove_if_present(&path)?;
            sync_directory(&root)
        })
        .await?;
        sqlx::query("DELETE FROM storage_files WHERE id = $1 AND status = 'pending'")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(())
    }
}

/// The ready file of an active owner, with its private object name.
async fn find(
    pool: &PgPool,
    tenant_id: &str,
    owner: AuthenticatedUser,
    file_id: i64,
) -> Result<Option<(StoredFile, String)>, StorageError> {
    if !valid_tenant_id(tenant_id) || file_id <= 0 {
        return Ok(None);
    }
    let row: Option<(i64, i64, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT f.id, f.owner_user_id, f.original_name, f.content_type, f.size_bytes, \
         f.sha256, f.object_name FROM storage_files f \
         JOIN auth_users u ON u.id = f.owner_user_id AND u.is_active \
         WHERE f.tenant_id = $1 AND f.owner_user_id = $2 AND f.status = 'ready' AND f.id = $3",
    )
    .bind(tenant_id)
    .bind(owner.user_id())
    .bind(file_id)
    .fetch_optional(pool)
    .await?;
    row.map(|(id, user, name, kind, size, sha256, object_name)| {
        Ok((
            stored_file((id, user, name, kind, size, sha256))?,
            object_name,
        ))
    })
    .transpose()
}

pub async fn get(
    pool: &PgPool,
    tenant_id: &str,
    owner: AuthenticatedUser,
    file_id: i64,
) -> Result<Option<StoredFile>, StorageError> {
    Ok(find(pool, tenant_id, owner, file_id)
        .await?
        .map(|(file, _)| file))
}

/// The owner's ready files with `id > after_id`, ascending, at most `limit`
/// (1..=100).
pub async fn list(
    pool: &PgPool,
    tenant_id: &str,
    owner: AuthenticatedUser,
    after_id: i64,
    limit: i64,
) -> Result<Vec<StoredFile>, StorageError> {
    if !valid_tenant_id(tenant_id) || after_id < 0 || !(1..=MAX_LIST_LIMIT).contains(&limit) {
        return Err(StorageError::InvalidInput);
    }
    let rows: Vec<FileRow> = sqlx::query_as(
        "SELECT f.id, f.owner_user_id, f.original_name, f.content_type, f.size_bytes, f.sha256 \
         FROM storage_files f \
         JOIN auth_users u ON u.id = f.owner_user_id AND u.is_active \
         WHERE f.tenant_id = $1 AND f.owner_user_id = $2 AND f.status = 'ready' AND f.id > $3 \
         ORDER BY f.id LIMIT $4",
    )
    .bind(tenant_id)
    .bind(owner.user_id())
    .bind(after_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(stored_file).collect()
}

/// An open file that yields exactly the recorded number of bytes.
pub struct Download {
    meta: StoredFile,
    file: Option<File>,
    remaining: u64,
}

/// `Ok(None)` if there is no such ready file for this tenant and owner.
pub async fn open(
    pool: &PgPool,
    store: &LocalStore,
    tenant_id: &str,
    owner: AuthenticatedUser,
    file_id: i64,
) -> Result<Option<Download>, StorageError> {
    let Some((meta, object_name)) = find(pool, tenant_id, owner, file_id).await? else {
        return Ok(None);
    };
    let path = object_path(&store.root, &object_name)?;
    let size = u64::try_from(meta.size_bytes).map_err(|_| StorageError::Corrupt)?;
    let file = blocking(move || {
        if !is_intact(&path, size)? {
            return Ok(None);
        }
        match File::open(&path) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    })
    .await?;
    let Some(file) = file else {
        tracing::error!(file_id, "stored file is missing or damaged");
        return Err(StorageError::Corrupt);
    };
    Ok(Some(Download {
        meta,
        file: Some(file),
        remaining: size,
    }))
}

impl Download {
    pub fn meta(&self) -> &StoredFile {
        &self.meta
    }

    /// At most 64 KiB; `Ok(None)` after exactly `size_bytes` bytes. After an
    /// error or a cancelled call, open the file again.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, StorageError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut file = self
            .file
            .take()
            .ok_or_else(|| io::Error::other("download was interrupted"))?;
        // Bounded by READ_CHUNK_BYTES, so the cast cannot truncate.
        let wanted = self.remaining.min(READ_CHUNK_BYTES) as usize;
        let (file, chunk) = blocking(move || {
            let mut chunk = vec![0; wanted];
            let read = loop {
                match file.read(&mut chunk) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    result => break result?,
                }
            };
            chunk.truncate(read);
            Ok((file, chunk))
        })
        .await?;
        if chunk.is_empty() {
            tracing::error!(file_id = self.meta.id, "stored file ended early");
            return Err(StorageError::Corrupt);
        }
        self.file = Some(file);
        self.remaining -= chunk.len() as u64;
        Ok(Some(chunk))
    }
}

/// Marks a ready file deleted. The bytes stay on disk until [`purge`].
pub async fn delete(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    owner: AuthenticatedUser,
    file_id: i64,
) -> Result<(), StorageError> {
    if !valid_tenant_id(tenant_id) || file_id <= 0 {
        return Err(StorageError::InvalidInput);
    }
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auth_users WHERE id = $1 AND is_active)")
            .bind(owner.user_id())
            .fetch_one(&mut **tx)
            .await?;
    if !active {
        return Err(StorageError::Forbidden);
    }
    let result = sqlx::query(
        "UPDATE storage_files SET status = 'deleted', deleted_at = clock_timestamp() \
         WHERE id = $1 AND tenant_id = $2 AND owner_user_id = $3 AND status = 'ready'",
    )
    .bind(file_id)
    .bind(tenant_id)
    .bind(owner.user_id())
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(StorageError::NotFound);
    }
    Ok(())
}

/// Reclaims at most `batch` (1..=100) abandoned uploads and deleted files and
/// returns how many rows were removed. Safe to run concurrently and to repeat
/// after a crash. A row whose file cannot be removed is kept and logged.
///
/// The work runs in its own task: dropping this future (timeout, `select!`)
/// does not stop it, so row locks are not released while files are being
/// removed.
pub async fn purge(
    pool: &PgPool,
    store: &LocalStore,
    pending_grace_seconds: i64,
    deleted_retention_seconds: i64,
    batch: i64,
) -> Result<u64, StorageError> {
    if !(MIN_PENDING_GRACE_SECONDS..=MAX_RETENTION_SECONDS).contains(&pending_grace_seconds)
        || !(0..=MAX_RETENTION_SECONDS).contains(&deleted_retention_seconds)
        || !(1..=MAX_PURGE_BATCH).contains(&batch)
    {
        return Err(StorageError::InvalidInput);
    }
    let (pool, store) = (pool.clone(), store.clone());
    tokio::spawn(async move {
        reclaim(
            &pool,
            &store,
            pending_grace_seconds,
            deleted_retention_seconds,
            batch,
        )
        .await
    })
    .await
    .map_err(io::Error::other)?
}

/// One purge transaction. Its future must not be dropped by a caller: see
/// [`purge`].
async fn reclaim(
    pool: &PgPool,
    store: &LocalStore,
    pending_grace_seconds: i64,
    deleted_retention_seconds: i64,
    batch: i64,
) -> Result<u64, StorageError> {
    let mut tx = pool.begin().await?;
    // A plain locking SELECT, so LIMIT bounds the locked rows.
    let doomed: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, object_name FROM storage_files \
         WHERE (status = 'pending' \
                AND created_at < clock_timestamp() - ($1::BIGINT * INTERVAL '1 second')) \
            OR (status = 'deleted' \
                AND deleted_at < clock_timestamp() - ($2::BIGINT * INTERVAL '1 second')) \
         ORDER BY id LIMIT $3 FOR UPDATE SKIP LOCKED",
    )
    .bind(pending_grace_seconds)
    .bind(deleted_retention_seconds)
    .bind(batch)
    .fetch_all(&mut *tx)
    .await?;
    let root = store.root.clone();
    let removed: Vec<i64> = blocking(move || {
        let mut removed = Vec::with_capacity(doomed.len());
        for (id, object_name) in doomed {
            let Ok(path) = object_path(&root, &object_name) else {
                tracing::warn!(file_id = id, "purge skipped an invalid object name");
                continue;
            };
            match remove_if_present(&path) {
                Ok(()) => removed.push(id),
                Err(error) => {
                    tracing::warn!(file_id = id, %error, "purge could not remove a file");
                }
            }
        }
        // A failure keeps every row, so a later purge retries.
        if !removed.is_empty() {
            sync_directory(&root)?;
        }
        Ok(removed)
    })
    .await?;
    let result = sqlx::query("DELETE FROM storage_files WHERE id = ANY($1)")
        .bind(&removed)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::super::auth::{authenticate_session, create_session};
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Mutex;

    /// Held by every test that deletes, backdates or purges. Each test has its
    /// own store root, so a concurrent purge would orphan another test's files.
    /// Other tests only create fresh pending and ready rows, which purge skips.
    static PURGE: Mutex<()> = Mutex::const_new(());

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
        format!("files-{}", unique())
    }

    /// `base/root` is the store, so tests can watch the root's parent.
    struct TempRoot {
        base: PathBuf,
        root: PathBuf,
    }

    impl TempRoot {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!("pk-storage-{}", unique()));
            fs::create_dir_all(base.join("root")).expect("temp root");
            let base = fs::canonicalize(base).expect("canonical");
            let root = base.join("root");
            Self { base, root }
        }

        fn store(&self, max: u64) -> LocalStore {
            LocalStore::new(&self.root, max).expect("store")
        }

        fn entries(&self) -> Vec<String> {
            entries(&self.root)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn entries(directory: &Path) -> Vec<String> {
        fs::read_dir(directory)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("utf8")
            })
            .collect()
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

    async fn user(pool: &PgPool) -> AuthenticatedUser {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO auth_users(email,password_hash) VALUES ($1,'test') RETURNING id",
        )
        .bind(format!("files-{}@example.invalid", unique()))
        .fetch_one(pool)
        .await
        .expect("user");
        let session = create_session(pool, id, 600).await.expect("session");
        authenticate_session(pool, &session)
            .await
            .expect("session lookup")
            .expect("actor")
    }

    async fn deactivate(pool: &PgPool, user: AuthenticatedUser) {
        sqlx::query("UPDATE auth_users SET is_active = FALSE WHERE id = $1")
            .bind(user.user_id())
            .execute(pool)
            .await
            .expect("deactivate");
    }

    fn png(length: usize) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.extend((0..length.saturating_sub(8)).map(|i| (i % 251) as u8));
        bytes
    }

    async fn start(
        pool: &PgPool,
        store: &LocalStore,
        tenant: &str,
        owner: AuthenticatedUser,
    ) -> Upload {
        let mut upload = begin_upload(pool, store, tenant, owner, "a.png")
            .await
            .expect("begin upload");
        upload.write(&png(40)).await.expect("write");
        upload
    }

    async fn commit_finish(pool: &PgPool, upload: Upload) -> Result<StoredFile, StorageError> {
        let mut tx = pool.begin().await.expect("begin");
        let result = upload.finish(&mut tx).await;
        match result {
            Ok(_) => tx.commit().await.expect("commit"),
            Err(_) => tx.rollback().await.expect("rollback"),
        }
        result
    }

    async fn stored(
        pool: &PgPool,
        store: &LocalStore,
        tenant: &str,
        owner: AuthenticatedUser,
    ) -> StoredFile {
        let upload = start(pool, store, tenant, owner).await;
        commit_finish(pool, upload).await.expect("finish")
    }

    async fn remove(
        pool: &PgPool,
        tenant: &str,
        owner: AuthenticatedUser,
        id: i64,
    ) -> Result<(), StorageError> {
        let mut tx = pool.begin().await.expect("begin");
        let result = delete(&mut tx, tenant, owner, id).await;
        match result {
            Ok(()) => tx.commit().await.expect("commit"),
            Err(_) => tx.rollback().await.expect("rollback"),
        }
        result
    }

    async fn status(pool: &PgPool, id: i64) -> Option<String> {
        sqlx::query_scalar("SELECT status FROM storage_files WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .expect("status")
    }

    async fn object_name(pool: &PgPool, id: i64) -> String {
        sqlx::query_scalar("SELECT object_name FROM storage_files WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("object name")
    }

    async fn path_of(pool: &PgPool, temp: &TempRoot, id: i64) -> PathBuf {
        temp.root.join(object_name(pool, id).await)
    }

    async fn rows_of(pool: &PgPool, owner: AuthenticatedUser) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM storage_files WHERE owner_user_id = $1")
            .bind(owner.user_id())
            .fetch_one(pool)
            .await
            .expect("count")
    }

    async fn backdate(pool: &PgPool, id: i64) {
        sqlx::query(
            "UPDATE storage_files SET created_at = clock_timestamp() - INTERVAL '2 hours' \
             WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("backdate");
    }

    async fn sweep(pool: &PgPool, store: &LocalStore, retention: i64, batch: i64) -> u64 {
        purge(pool, store, MIN_PENDING_GRACE_SECONDS, retention, batch)
            .await
            .expect("purge")
    }

    /// Removes leftovers of earlier tests so that counts are exact.
    async fn drain(pool: &PgPool, store: &LocalStore) {
        while sweep(pool, store, 0, 100).await > 0 {}
    }

    async fn download(mut download: Download) -> Vec<u8> {
        let mut bytes = Vec::new();
        while let Some(chunk) = download.read_chunk().await.expect("chunk") {
            assert!(!chunk.is_empty() && chunk.len() <= 64 * 1024);
            bytes.extend(chunk);
        }
        bytes
    }

    #[test]
    fn sniffing_accepts_only_allow_listed_headers() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n...."), Some(ContentType::Png));
        assert_eq!(sniff(b"\xff\xd8\xff\xe0"), Some(ContentType::Jpeg));
        assert_eq!(sniff(b"%PDF-1.7"), Some(ContentType::Pdf));
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 "), Some(ContentType::Webp));
        for bad in [
            &b""[..],
            b"RIFF\0\0\0\0WAVEfmt ",
            b"RIFF",
            b"<!DOCTYPE html>",
            b"MZ\x90\0\x03\0\0\0\x04\0\0\0",
            b"\x89P",
            b"\xff\xd8",
        ] {
            assert_eq!(sniff(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn names_lose_directories_and_need_an_allowed_extension() {
        let clean = |value: &str| clean_name(value).expect("name");
        assert_eq!(clean("../../etc/passwd.png").0, "passwd.png");
        assert_eq!(clean("C:\\x\\a.PDF"), ("a.PDF".into(), "pdf".into()));
        assert_eq!(clean(&format!("{}.png", "é".repeat(251))).1, "png");
        for bad in ["", "   ", "dir/", "a\0.png", "a\n b.png"] {
            assert!(
                matches!(clean_name(bad), Err(StorageError::InvalidInput)),
                "{bad:?}"
            );
        }
        assert!(matches!(
            clean_name(&format!("{}.png", "a".repeat(252))),
            Err(StorageError::InvalidInput)
        ));
        for bad in ["noextension", "x.html", "x.png.exe", "x."] {
            assert!(
                matches!(clean_name(bad), Err(StorageError::UnsupportedType)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn store_rejects_bad_roots_and_limits() {
        let temp = TempRoot::new();
        let file = temp.base.join("file");
        fs::write(&file, b"x").expect("file");
        for (root, max) in [
            (PathBuf::from("."), 1),
            (temp.base.join("missing"), 1),
            (file, 1),
            (temp.root.clone(), 0),
            (temp.root.clone(), HARD_MAX_FILE_BYTES + 1),
        ] {
            assert!(
                matches!(LocalStore::new(&root, max), Err(StorageError::InvalidInput)),
                "{root:?} {max}"
            );
        }
        assert!(LocalStore::new(&temp.root, HARD_MAX_FILE_BYTES).is_ok());
    }

    #[test]
    fn content_types_round_trip_exactly() {
        for kind in [
            ContentType::Png,
            ContentType::Jpeg,
            ContentType::Webp,
            ContentType::Pdf,
        ] {
            assert_eq!(ContentType::parse(kind.as_str()), Some(kind));
            assert_eq!(ContentType::parse(&kind.as_str().to_uppercase()), None);
        }
    }

    #[test]
    fn only_server_shaped_names_become_paths() {
        let root = Path::new("/srv/files");
        let good = "0a".repeat(32);
        assert_eq!(object_path(root, &good).expect("path"), root.join(&good));
        for bad in [
            "",
            "../etc/passwd",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &format!("../{}", "a".repeat(61)),
        ] {
            assert!(
                matches!(object_path(root, bad), Err(StorageError::Corrupt)),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn round_trip_stores_what_was_measured() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let bytes = png(200_000);
        let mut upload = begin_upload(&pool, &store, &tenant, owner, "holiday.png")
            .await
            .expect("begin");
        for chunk in bytes[..40].chunks(5) {
            upload.write(chunk).await.expect("small write");
        }
        upload.write(&[]).await.expect("empty write");
        upload.write(&bytes[40..]).await.expect("large write");
        let file = commit_finish(&pool, upload).await.expect("finish");

        let digest: String = sqlx::query_scalar("SELECT encode(sha256($1), 'hex')")
            .bind(&bytes)
            .fetch_one(&pool)
            .await
            .expect("digest");
        let row: (String, i64, String, String, String) = sqlx::query_as(
            "SELECT status, size_bytes, sha256, content_type, original_name \
             FROM storage_files WHERE id = $1",
        )
        .bind(file.id)
        .fetch_one(&pool)
        .await
        .expect("row");
        assert_eq!(
            row,
            (
                "ready".into(),
                200_000,
                digest.clone(),
                "image/png".into(),
                "holiday.png".into()
            )
        );
        assert_eq!(file.owner_user_id, owner.user_id());
        assert_eq!(file.size_bytes, 200_000);
        assert_eq!(file.sha256, digest);
        let name = object_name(&pool, file.id).await;
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!name.contains("holiday"));
        assert_eq!(temp.entries(), std::slice::from_ref(&name));
        assert_eq!(fs::read(temp.root.join(name)).expect("bytes"), bytes);
        assert_eq!(
            get(&pool, &tenant, owner, file.id).await.expect("get"),
            Some(file.clone())
        );
        let opened = open(&pool, &store, &tenant, owner, file.id)
            .await
            .expect("open")
            .expect("present");
        assert_eq!(opened.meta(), &file);
        assert_eq!(download(opened).await, bytes);
    }

    #[tokio::test]
    async fn size_limit_is_exact_and_failure_is_sticky() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(100);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let bytes = png(120);

        let mut exact = begin_upload(&pool, &store, &tenant, owner, "a.png")
            .await
            .expect("begin");
        exact.write(&bytes[..100]).await.expect("exactly max");
        let file = commit_finish(&pool, exact).await.expect("finish");
        let size: i64 = sqlx::query_scalar("SELECT size_bytes FROM storage_files WHERE id = $1")
            .bind(file.id)
            .fetch_one(&pool)
            .await
            .expect("size");
        assert_eq!(size, 100);
        let kept = object_name(&pool, file.id).await;

        for finish_instead in [false, true] {
            let mut over = begin_upload(&pool, &store, &tenant, owner, "b.png")
                .await
                .expect("begin");
            let id = over.file_id();
            let path = path_of(&pool, &temp, id).await;
            over.write(&bytes[..60]).await.expect("first");
            assert!(matches!(
                over.write(&bytes[60..]).await,
                Err(StorageError::TooLarge)
            ));
            assert_eq!(fs::metadata(&path).expect("partial").len(), 60);
            assert!(matches!(over.write(b"x").await, Err(StorageError::Aborted)));
            if finish_instead {
                assert!(matches!(
                    commit_finish(&pool, over).await,
                    Err(StorageError::Aborted)
                ));
                assert_eq!(status(&pool, id).await.as_deref(), Some("pending"));
            } else {
                over.abort(&pool).await.expect("abort");
                assert_eq!(status(&pool, id).await, None);
                assert_eq!(temp.entries(), std::slice::from_ref(&kept));
            }
        }
    }

    #[tokio::test]
    async fn types_must_be_allowed_and_agree_with_the_extension() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);

        assert!(matches!(
            begin_upload(&pool, &store, &tenant, owner, "x.html").await,
            Err(StorageError::UnsupportedType)
        ));
        for bad_tenant in ["", "-a", "A", "a_b"] {
            assert!(matches!(
                begin_upload(&pool, &store, bad_tenant, owner, "x.png").await,
                Err(StorageError::InvalidInput)
            ));
        }
        assert_eq!(rows_of(&pool, owner).await, 0);
        assert!(temp.entries().is_empty());

        let mut disguised = begin_upload(&pool, &store, &tenant, owner, "x.png")
            .await
            .expect("begin");
        assert!(matches!(
            disguised.write(b"%PDF-1.7 long enough").await,
            Err(StorageError::UnsupportedType)
        ));
        assert!(matches!(
            disguised.write(&png(20)).await,
            Err(StorageError::Aborted)
        ));
        disguised.abort(&pool).await.expect("abort");

        let empty = begin_upload(&pool, &store, &tenant, owner, "x.png")
            .await
            .expect("begin");
        assert!(matches!(
            commit_finish(&pool, empty).await,
            Err(StorageError::Empty)
        ));

        let mut short = begin_upload(&pool, &store, &tenant, owner, "x.jpg")
            .await
            .expect("begin");
        short.write(b"abc").await.expect("not yet sniffed");
        assert!(matches!(
            commit_finish(&pool, short).await,
            Err(StorageError::UnsupportedType)
        ));

        let mut tiny = begin_upload(&pool, &store, &tenant, owner, "x.JPEG")
            .await
            .expect("begin");
        tiny.write(b"\xff\xd8\xff").await.expect("write");
        let tiny = commit_finish(&pool, tiny).await.expect("short jpeg");
        assert_eq!(tiny.content_type, ContentType::Jpeg);
        let ready: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM storage_files WHERE owner_user_id = $1 AND status = 'ready'",
        )
        .bind(owner.user_id())
        .fetch_one(&pool)
        .await
        .expect("ready");
        assert_eq!(ready, 1);
    }

    #[tokio::test]
    async fn client_paths_never_leave_the_root() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let mut upload = begin_upload(&pool, &store, &tenant, owner, "../../evil.png")
            .await
            .expect("begin");
        upload.write(&png(20)).await.expect("write");
        let file = commit_finish(&pool, upload).await.expect("finish");
        assert_eq!(file.original_name, "evil.png");
        assert_eq!(entries(&temp.base), ["root"]);
        assert_eq!(temp.entries(), [object_name(&pool, file.id).await]);
    }

    #[tokio::test]
    async fn other_users_cannot_see_or_delete_a_file() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let tenant = tenant();
        let (owner, other) = (user(&pool).await, user(&pool).await);
        let file = stored(&pool, &store, &tenant, owner).await;

        assert_eq!(
            get(&pool, &tenant, other, file.id).await.expect("get"),
            None
        );
        assert!(open(&pool, &store, &tenant, other, file.id)
            .await
            .expect("open")
            .is_none());
        assert!(list(&pool, &tenant, other, 0, 100)
            .await
            .expect("list")
            .is_empty());
        assert!(matches!(
            remove(&pool, &tenant, other, file.id).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, file.id).await.as_deref(), Some("ready"));

        // finish is bound to the tenant and owner that began the upload.
        let mut stolen = start(&pool, &store, &tenant, owner).await;
        let id = stolen.file_id();
        stolen.owner_user_id = other.user_id();
        assert!(matches!(
            commit_finish(&pool, stolen).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, id).await.as_deref(), Some("pending"));
    }

    #[tokio::test]
    async fn one_user_in_two_tenants_stays_separated() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (first_tenant, second_tenant) = (tenant(), tenant());
        let owner = user(&pool).await;
        let first = stored(&pool, &store, &first_tenant, owner).await;
        let second = stored(&pool, &store, &second_tenant, owner).await;

        assert_eq!(
            get(&pool, &second_tenant, owner, first.id)
                .await
                .expect("get"),
            None
        );
        assert!(open(&pool, &store, &second_tenant, owner, first.id)
            .await
            .expect("open")
            .is_none());
        assert!(matches!(
            remove(&pool, &second_tenant, owner, first.id).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(
            list(&pool, &second_tenant, owner, 0, 100)
                .await
                .expect("list"),
            [second]
        );
        assert_eq!(status(&pool, first.id).await.as_deref(), Some("ready"));

        let mut moved = start(&pool, &store, &first_tenant, owner).await;
        let id = moved.file_id();
        moved.tenant_id = second_tenant;
        assert!(matches!(
            commit_finish(&pool, moved).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, id).await.as_deref(), Some("pending"));
    }

    #[tokio::test]
    async fn inactive_owner_loses_every_access() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let file = stored(&pool, &store, &tenant, owner).await;
        let in_flight = start(&pool, &store, &tenant, owner).await;
        let pending = in_flight.file_id();
        deactivate(&pool, owner).await;

        assert_eq!(
            get(&pool, &tenant, owner, file.id).await.expect("get"),
            None
        );
        assert!(open(&pool, &store, &tenant, owner, file.id)
            .await
            .expect("open")
            .is_none());
        assert!(list(&pool, &tenant, owner, 0, 100)
            .await
            .expect("list")
            .is_empty());
        assert!(matches!(
            remove(&pool, &tenant, owner, file.id).await,
            Err(StorageError::Forbidden)
        ));
        assert_eq!(status(&pool, file.id).await.as_deref(), Some("ready"));
        let files_before = temp.entries().len();
        assert!(matches!(
            begin_upload(&pool, &store, &tenant, owner, "a.png").await,
            Err(StorageError::Forbidden)
        ));
        assert_eq!(rows_of(&pool, owner).await, 2);
        assert_eq!(temp.entries().len(), files_before);
        assert!(matches!(
            commit_finish(&pool, in_flight).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, pending).await.as_deref(), Some("pending"));
    }

    #[tokio::test]
    async fn failed_creation_leaves_no_row() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(100);
        let (tenant, owner) = (tenant(), user(&pool).await);
        fs::remove_dir(&temp.root).expect("remove root");
        assert!(matches!(
            begin_upload(&pool, &store, &tenant, owner, "a.png").await,
            Err(StorageError::Io(_))
        ));
        assert_eq!(rows_of(&pool, owner).await, 0);
    }

    #[tokio::test]
    async fn rolled_back_finish_and_dropped_upload_are_purged_after_grace() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);

        let upload = start(&pool, &store, &tenant, owner).await;
        let rolled_back = upload.file_id();
        let mut tx = pool.begin().await.expect("begin");
        upload.finish(&mut tx).await.expect("finish");
        tx.rollback().await.expect("rollback");
        let dropped = start(&pool, &store, &tenant, owner).await.file_id();

        for id in [rolled_back, dropped] {
            assert_eq!(status(&pool, id).await.as_deref(), Some("pending"));
            assert_eq!(get(&pool, &tenant, owner, id).await.expect("get"), None);
            assert!(open(&pool, &store, &tenant, owner, id)
                .await
                .expect("open")
                .is_none());
        }
        assert!(list(&pool, &tenant, owner, 0, 100)
            .await
            .expect("list")
            .is_empty());

        assert_eq!(sweep(&pool, &store, 0, 100).await, 0, "fresh uploads");
        assert_eq!(temp.entries().len(), 2);
        backdate(&pool, rolled_back).await;
        backdate(&pool, dropped).await;
        assert_eq!(sweep(&pool, &store, 0, 100).await, 2);
        assert_eq!(status(&pool, rolled_back).await, None);
        assert_eq!(status(&pool, dropped).await, None);
        assert!(temp.entries().is_empty());
    }

    #[tokio::test]
    async fn delete_hides_at_once_and_purge_honours_retention() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let file = stored(&pool, &store, &tenant, owner).await;
        let path = path_of(&pool, &temp, file.id).await;

        let mut tx = pool.begin().await.expect("begin");
        delete(&mut tx, &tenant, owner, file.id)
            .await
            .expect("delete");
        tx.rollback().await.expect("rollback");
        let opened = open(&pool, &store, &tenant, owner, file.id)
            .await
            .expect("open")
            .expect("still ready");
        assert_eq!(download(opened).await, png(40));

        remove(&pool, &tenant, owner, file.id)
            .await
            .expect("delete");
        assert_eq!(
            get(&pool, &tenant, owner, file.id).await.expect("get"),
            None
        );
        assert!(open(&pool, &store, &tenant, owner, file.id)
            .await
            .expect("open")
            .is_none());
        assert!(list(&pool, &tenant, owner, 0, 100)
            .await
            .expect("list")
            .is_empty());
        assert!(path.is_file());
        assert_eq!(sweep(&pool, &store, 3600, 100).await, 0);
        assert!(path.is_file());
        assert_eq!(status(&pool, file.id).await.as_deref(), Some("deleted"));
        assert_eq!(sweep(&pool, &store, 0, 100).await, 1);
        assert!(!path.exists());
        assert_eq!(status(&pool, file.id).await, None);
    }

    #[tokio::test]
    async fn purge_tolerates_missing_files_and_never_touches_ready_rows() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let ready = stored(&pool, &store, &tenant, owner).await;
        backdate(&pool, ready.id).await;
        let gone = start(&pool, &store, &tenant, owner).await.file_id();
        backdate(&pool, gone).await;
        fs::remove_file(path_of(&pool, &temp, gone).await).expect("remove early");

        assert_eq!(sweep(&pool, &store, 0, 100).await, 1);
        assert_eq!(status(&pool, gone).await, None);
        assert_eq!(status(&pool, ready.id).await.as_deref(), Some("ready"));
        assert!(path_of(&pool, &temp, ready.id).await.is_file());
        assert_eq!(sweep(&pool, &store, 0, 100).await, 0);
    }

    #[tokio::test]
    async fn purge_keeps_the_row_when_the_file_cannot_be_removed() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let stuck = start(&pool, &store, &tenant, owner).await.file_id();
        backdate(&pool, stuck).await;
        let path = path_of(&pool, &temp, stuck).await;
        fs::remove_file(&path).expect("remove");
        fs::create_dir(&path).expect("directory in the way");

        assert_eq!(sweep(&pool, &store, 0, 100).await, 0);
        assert_eq!(status(&pool, stuck).await.as_deref(), Some("pending"));
        fs::remove_dir(&path).expect("unblock");
        assert_eq!(sweep(&pool, &store, 0, 100).await, 1);
    }

    #[tokio::test]
    async fn purge_is_bounded_and_validates_arguments() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        for _ in 0..3 {
            let id = start(&pool, &store, &tenant, owner).await.file_id();
            backdate(&pool, id).await;
        }
        for (grace, retention, batch) in [
            (3600, 0, 0),
            (3600, 0, 101),
            (3599, 0, 1),
            (MAX_RETENTION_SECONDS + 1, 0, 1),
            (3600, -1, 1),
            (3600, MAX_RETENTION_SECONDS + 1, 1),
        ] {
            assert!(
                matches!(
                    purge(&pool, &store, grace, retention, batch).await,
                    Err(StorageError::InvalidInput)
                ),
                "{grace} {retention} {batch}"
            );
        }
        assert_eq!(rows_of(&pool, owner).await, 3);
        assert_eq!(sweep(&pool, &store, 0, 2).await, 2);
        assert_eq!(rows_of(&pool, owner).await, 1);
        assert_eq!(temp.entries().len(), 1);
    }

    #[tokio::test]
    async fn purge_skips_locked_rows_without_blocking() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let id = start(&pool, &store, &tenant, owner).await.file_id();
        backdate(&pool, id).await;
        let mut lock = pool.begin().await.expect("begin");
        sqlx::query("SELECT id FROM storage_files WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *lock)
            .await
            .expect("lock");

        let removed = tokio::time::timeout(Duration::from_secs(5), sweep(&pool, &store, 0, 100))
            .await
            .expect("purge must not wait for a locked row");
        assert_eq!(removed, 0);
        assert!(path_of(&pool, &temp, id).await.is_file());
        lock.rollback().await.expect("rollback");
        assert_eq!(sweep(&pool, &store, 0, 100).await, 1);
    }

    #[tokio::test]
    async fn cancelling_the_caller_does_not_interrupt_a_purge() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let id = start(&pool, &store, &tenant, owner).await.file_id();
        backdate(&pool, id).await;
        let path = path_of(&pool, &temp, id).await;

        // SHARE lets purge lock and select its rows but holds back its DELETE,
        // so it cannot finish before the caller is cancelled.
        let mut blocker = pool.begin().await.expect("begin");
        sqlx::query("LOCK TABLE storage_files IN SHARE MODE")
            .execute(&mut *blocker)
            .await
            .expect("lock");
        let (task_pool, task_store) = (pool.clone(), store.clone());
        let caller =
            tokio::spawn(async move { purge(&task_pool, &task_store, 3600, 0, 100).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("purge removes the file");
        caller.abort();
        assert!(caller.await.expect_err("cancelled").is_cancelled());
        blocker.rollback().await.expect("rollback");

        tokio::time::timeout(Duration::from_secs(5), async {
            while status(&pool, id).await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("purge must still delete the row and commit");
    }

    /// A write-only root allows unlinking but cannot be opened for syncing.
    /// Returns early for privileged users, who ignore the permission bits.
    #[cfg(unix)]
    #[tokio::test]
    async fn rows_are_kept_when_the_root_cannot_be_synced() {
        use std::os::unix::fs::PermissionsExt;
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let aborted = start(&pool, &store, &tenant, owner).await;
        let aborted_id = aborted.file_id();
        let purged = start(&pool, &store, &tenant, owner).await.file_id();
        backdate(&pool, purged).await;
        let mode = |bits| fs::set_permissions(&temp.root, fs::Permissions::from_mode(bits));
        mode(0o300).expect("write-only root");
        if File::open(&temp.root).is_ok() {
            mode(0o700).expect("restore");
            aborted.abort(&pool).await.expect("abort");
            return;
        }

        let abort = aborted.abort(&pool).await;
        let sweep_result = purge(&pool, &store, 3600, 0, 100).await;
        mode(0o700).expect("restore");
        assert!(matches!(abort, Err(StorageError::Io(_))));
        assert!(matches!(sweep_result, Err(StorageError::Io(_))));
        assert_eq!(status(&pool, aborted_id).await.as_deref(), Some("pending"));
        assert_eq!(status(&pool, purged).await.as_deref(), Some("pending"));

        backdate(&pool, aborted_id).await;
        assert_eq!(sweep(&pool, &store, 0, 100).await, 2);
    }

    #[tokio::test]
    async fn finish_after_purge_is_not_found() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        drain(&pool, &store).await;
        let (tenant, owner) = (tenant(), user(&pool).await);
        let upload = start(&pool, &store, &tenant, owner).await;
        let id = upload.file_id();
        backdate(&pool, id).await;
        assert_eq!(sweep(&pool, &store, 0, 100).await, 1);
        assert!(matches!(
            commit_finish(&pool, upload).await,
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, id).await, None);
    }

    #[tokio::test]
    async fn finish_waits_for_the_row_lock_before_trusting_the_file() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let upload = start(&pool, &store, &tenant, owner).await;
        let id = upload.file_id();
        let path = path_of(&pool, &temp, id).await;

        // Stand in for a purge that holds the row and has removed the file but
        // not yet committed: finish must wait and then see the row gone.
        let mut purging = pool.begin().await.expect("begin");
        sqlx::query("SELECT id FROM storage_files WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *purging)
            .await
            .expect("lock");
        fs::remove_file(path).expect("remove");
        let task_pool = pool.clone();
        let mut finishing = tokio::spawn(async move { commit_finish(&task_pool, upload).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut finishing)
                .await
                .is_err()
        );
        sqlx::query("DELETE FROM storage_files WHERE id = $1")
            .bind(id)
            .execute(&mut *purging)
            .await
            .expect("delete row");
        purging.commit().await.expect("commit");
        assert!(matches!(
            finishing.await.expect("join"),
            Err(StorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn finish_refuses_a_pending_row_whose_bytes_are_gone() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        for truncate in [false, true] {
            let upload = start(&pool, &store, &tenant, owner).await;
            let id = upload.file_id();
            let path = path_of(&pool, &temp, id).await;
            if truncate {
                fs::write(path, b"short").expect("truncate");
            } else {
                fs::remove_file(path).expect("remove");
            }
            assert!(matches!(
                commit_finish(&pool, upload).await,
                Err(StorageError::Corrupt)
            ));
            assert_eq!(status(&pool, id).await.as_deref(), Some("pending"));
        }
    }

    #[tokio::test]
    async fn damaged_files_are_never_served() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let file = stored(&pool, &store, &tenant, owner).await;
        let path = path_of(&pool, &temp, file.id).await;
        let original = fs::read(&path).expect("read");
        let reopen = || open(&pool, &store, &tenant, owner, file.id);

        for damaged in [original[..39].to_vec(), png(41)] {
            fs::write(&path, damaged).expect("damage");
            assert!(matches!(reopen().await, Err(StorageError::Corrupt)));
        }
        fs::remove_file(&path).expect("remove");
        assert!(matches!(reopen().await, Err(StorageError::Corrupt)));
        #[cfg(unix)]
        {
            let elsewhere = temp.base.join("elsewhere");
            fs::write(&elsewhere, &original).expect("target");
            std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");
            assert!(matches!(reopen().await, Err(StorageError::Corrupt)));
            fs::remove_file(&path).expect("remove link");
        }

        fs::write(&path, &original).expect("restore");
        let grown = reopen().await.expect("open").expect("present");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("append")
            .write_all(b"appended after open")
            .expect("write");
        assert_eq!(download(grown).await, original);

        fs::write(&path, &original).expect("restore");
        let mut shrunk = reopen().await.expect("open").expect("present");
        fs::write(&path, b"").expect("shrink");
        assert!(matches!(
            shrunk.read_chunk().await,
            Err(StorageError::Corrupt)
        ));
        assert!(shrunk.read_chunk().await.is_err(), "no silent end of file");
    }

    #[tokio::test]
    async fn listing_is_bounded_and_keyset_paged() {
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(stored(&pool, &store, &tenant, owner).await.id);
        }
        for (after, limit) in [(0, 0), (0, 101), (-1, 1)] {
            assert!(matches!(
                list(&pool, &tenant, owner, after, limit).await,
                Err(StorageError::InvalidInput)
            ));
        }
        let mut after = 0;
        let mut pages = Vec::new();
        loop {
            let page: Vec<i64> = list(&pool, &tenant, owner, after, 2)
                .await
                .expect("page")
                .into_iter()
                .map(|file| file.id)
                .collect();
            let Some(last) = page.last() else {
                break;
            };
            after = *last;
            pages.push(page);
        }
        assert_eq!(pages, [&ids[0..2], &ids[2..4], &ids[4..5]]);
    }

    #[tokio::test]
    async fn concurrent_uploads_and_deletes_stay_consistent() {
        let Some(pool) = pool().await else {
            return;
        };
        let _guard = PURGE.lock().await;
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (pool, store, tenant) = (pool.clone(), store.clone(), tenant.clone());
                tokio::spawn(async move { stored(&pool, &store, &tenant, owner).await })
            })
            .collect();
        let mut files = Vec::new();
        for task in tasks {
            files.push(task.await.expect("join"));
        }
        let mut names = temp.entries();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 8);
        for file in &files {
            let opened = open(&pool, &store, &tenant, owner, file.id)
                .await
                .expect("open")
                .expect("present");
            assert_eq!(download(opened).await, png(40));
        }

        // Both transactions are open before either commits.
        let id = files[0].id;
        let mut first = pool.begin().await.expect("begin");
        delete(&mut first, &tenant, owner, id).await.expect("first");
        let (task_pool, task_tenant) = (pool.clone(), tenant.clone());
        let mut second =
            tokio::spawn(async move { remove(&task_pool, &task_tenant, owner, id).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err()
        );
        first.commit().await.expect("commit");
        assert!(matches!(
            second.await.expect("join"),
            Err(StorageError::NotFound)
        ));
        assert_eq!(status(&pool, id).await.as_deref(), Some("deleted"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn files_are_private_to_the_service_user() {
        use std::os::unix::fs::PermissionsExt;
        let Some(pool) = pool().await else {
            return;
        };
        let temp = TempRoot::new();
        let store = temp.store(1 << 20);
        let (tenant, owner) = (tenant(), user(&pool).await);
        let file = stored(&pool, &store, &tenant, owner).await;
        let mode = fs::metadata(path_of(&pool, &temp, file.id).await)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
