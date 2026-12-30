use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path};

const GENERATOR: &str = "primarykit-rust";
const MODULE_START: &str = "// primarykit:modules:start\n";
const MODULE_END: &str = "// primarykit:modules:end\n";
const DEPENDENCIES_START: &str = "# primarykit:dependencies:start\n";
const DEPENDENCIES_END: &str = "# primarykit:dependencies:end\n";
/// Unoptimized Argon2id takes seconds per hash in `cargo test` and local logins.
const HASHING_CRATES: &[&str] = &["argon2", "blake2"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectOrigin {
    pub generator: String,
    pub schema_version: u32,
    pub template: String,
    pub modules: Vec<String>,
}

impl ProjectOrigin {
    pub fn new(template: &str) -> Self {
        Self {
            generator: GENERATOR.to_owned(),
            schema_version: 1,
            template: template.to_owned(),
            modules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ModuleInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub dependencies: &'static [&'static str],
    pub requires_postgres: bool,
    cargo_dependencies: &'static [&'static str],
    files: &'static [ModuleFile],
}

#[derive(Debug, Clone, Copy)]
struct ModuleFile {
    path: &'static str,
    source: &'static str,
}

static API_ERRORS_FILES: &[ModuleFile] = &[ModuleFile {
    path: "src/modules/api_errors.rs",
    source: include_str!("../../../modules/api_errors/api_errors.rs"),
}];
static PAGINATION_FILES: &[ModuleFile] = &[ModuleFile {
    path: "src/modules/pagination.rs",
    source: include_str!("../../../modules/pagination/pagination.rs"),
}];
static FEATURE_FLAGS_FILES: &[ModuleFile] = &[ModuleFile {
    path: "src/modules/feature_flags.rs",
    source: include_str!("../../../modules/feature_flags/feature_flags.rs"),
}];
static AUDIT_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/audit.rs",
        source: include_str!("../../../modules/audit/audit.rs"),
    },
    ModuleFile {
        path: "src/modules/audit_outbox.rs",
        source: include_str!("../../../modules/audit/audit_outbox.rs"),
    },
    ModuleFile {
        path: "src/modules/audit_outbox_tests.rs",
        source: include_str!("../../../modules/audit/audit_outbox_tests.rs"),
    },
    ModuleFile {
        path: "migrations/20261103000001_create_audit_events.sql",
        source: include_str!("../../../modules/audit/20261103000001_create_audit_events.sql"),
    },
    ModuleFile {
        path: "migrations/20261104000010_audit_append_only.sql",
        source: include_str!("../../../modules/audit/20261104000010_audit_append_only.sql"),
    },
    ModuleFile {
        path: "migrations/20261104000011_audit_actor_context.sql",
        source: include_str!("../../../modules/audit/20261104000011_audit_actor_context.sql"),
    },
    ModuleFile {
        path: "migrations/20261105000001_audit_delivery_outbox.sql",
        source: include_str!("../../../modules/audit/20261105000001_audit_delivery_outbox.sql"),
    },
];

static AUTH_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/auth.rs",
        source: include_str!("../../../modules/auth/auth.rs"),
    },
    ModuleFile {
        path: "migrations/20261103000002_create_auth.sql",
        source: include_str!("../../../modules/auth/20261103000002_create_auth.sql"),
    },
];
static PERMISSIONS_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/permissions.rs",
        source: include_str!("../../../modules/permissions/permissions.rs"),
    },
    ModuleFile {
        path: "migrations/20261103000003_create_rbac.sql",
        source: include_str!("../../../modules/permissions/20261103000003_create_rbac.sql"),
    },
];

static API_KEYS_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/api_keys.rs",
        source: include_str!("../../../modules/api_keys/api_keys.rs"),
    },
    ModuleFile {
        path: "migrations/20261104000008_create_api_keys.sql",
        source: include_str!("../../../modules/api_keys/20261104000008_create_api_keys.sql"),
    },
];

static AUTH_HTTP_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/auth_http.rs",
        source: include_str!("../../../modules/auth_http/auth_http.rs"),
    },
    ModuleFile {
        path: "migrations/20261104000004_create_identity_http.sql",
        source: include_str!("../../../modules/auth_http/20261104000004_create_identity_http.sql"),
    },
    ModuleFile {
        path: "src/modules/identity_outbox.rs",
        source: include_str!("../../../modules/auth_http/identity_outbox.rs"),
    },
    ModuleFile {
        path: "migrations/20261104000006_create_identity_outbox.sql",
        source: include_str!(
            "../../../modules/auth_http/20261104000006_create_identity_outbox.sql"
        ),
    },
    ModuleFile {
        path: "migrations/20261104000007_outbox_key_version.sql",
        source: include_str!("../../../modules/auth_http/20261104000007_outbox_key_version.sql"),
    },
];

static OWNED_RECORDS_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/owned_records.rs",
        source: include_str!("../../../modules/owned_records/owned_records.rs"),
    },
    ModuleFile {
        path: "migrations/20261104000005_create_owned_records.sql",
        source: include_str!(
            "../../../modules/owned_records/20261104000005_create_owned_records.sql"
        ),
    },
];

static STORAGE_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/storage.rs",
        source: include_str!("../../../modules/storage/storage.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000004_create_storage_files.sql",
        source: include_str!("../../../modules/storage/20261230000004_create_storage_files.sql"),
    },
];

static ORGANIZATIONS_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/organizations.rs",
        source: include_str!("../../../modules/organizations/organizations.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000003_create_organizations.sql",
        source: include_str!(
            "../../../modules/organizations/20261230000003_create_organizations.sql"
        ),
    },
];

static CATALOG_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/catalog.rs",
        source: include_str!("../../../modules/catalog/catalog.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000005_create_catalog.sql",
        source: include_str!("../../../modules/catalog/20261230000005_create_catalog.sql"),
    },
];

static AUTH_SMTP_FILES: &[ModuleFile] = &[ModuleFile {
    path: "src/modules/auth_smtp.rs",
    source: include_str!("../../../modules/auth_smtp/auth_smtp.rs"),
}];

static RATE_LIMIT_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/rate_limit.rs",
        source: include_str!("../../../modules/rate_limit/rate_limit.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000002_create_rate_limit_buckets.sql",
        source: include_str!(
            "../../../modules/rate_limit/20261230000002_create_rate_limit_buckets.sql"
        ),
    },
];

static INVENTORY_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/inventory.rs",
        source: include_str!("../../../modules/inventory/inventory.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000006_create_inventory.sql",
        source: include_str!("../../../modules/inventory/20261230000006_create_inventory.sql"),
    },
];

static WEBHOOK_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/webhooks.rs",
        source: include_str!("../../../modules/webhooks/webhooks.rs"),
    },
    ModuleFile {
        path: "src/modules/webhook_outbox.rs",
        source: include_str!("../../../modules/webhooks/webhook_outbox.rs"),
    },
    ModuleFile {
        path: "src/modules/webhook_tests.rs",
        source: include_str!("../../../modules/webhooks/webhook_tests.rs"),
    },
    ModuleFile {
        path: "migrations/20261104000009_create_webhooks.sql",
        source: include_str!("../../../modules/webhooks/20261104000009_create_webhooks.sql"),
    },
];

static IDEMPOTENCY_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/idempotency.rs",
        source: include_str!("../../../modules/idempotency/idempotency.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000001_create_idempotency_receipts.sql",
        source: include_str!(
            "../../../modules/idempotency/20261230000001_create_idempotency_receipts.sql"
        ),
    },
];

static ORDERS_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/orders.rs",
        source: include_str!("../../../modules/orders/orders.rs"),
    },
    ModuleFile {
        path: "migrations/20261230000007_create_orders.sql",
        source: include_str!("../../../modules/orders/20261230000007_create_orders.sql"),
    },
];

static TASK_FILES: &[ModuleFile] = &[
    ModuleFile {
        path: "src/modules/tasks.rs",
        source: include_str!("../../../modules/tasks/tasks.rs"),
    },
    ModuleFile {
        path: "src/modules/tasks_tests.rs",
        source: include_str!("../../../modules/tasks/tasks_tests.rs"),
    },
];

pub static MODULES: &[ModuleInfo] = &[
    ModuleInfo {
        name: "api_errors",
        description: "Structured JSON API errors",
        dependencies: &[],
        requires_postgres: false,
        cargo_dependencies: &[],
        files: API_ERRORS_FILES,
    },
    ModuleInfo {
        name: "pagination",
        description: "Validated pagination parameters",
        dependencies: &["api_errors"],
        requires_postgres: false,
        cargo_dependencies: &[],
        files: PAGINATION_FILES,
    },
    ModuleInfo {
        name: "feature_flags",
        description: "Deployment-local typed feature flags, off by default",
        dependencies: &[],
        requires_postgres: false,
        cargo_dependencies: &["thiserror = \"2\""],
        files: FEATURE_FLAGS_FILES,
    },
    ModuleInfo {
        name: "audit",
        description: "Transactional PostgreSQL audit events and leased outbox",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &["thiserror = \"2\""],
        files: AUDIT_FILES,
    },
    ModuleInfo {
        name: "auth",
        description: "Argon2id password hashes and revocable opaque PostgreSQL sessions",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &[
            "argon2 = \"0.5\"",
            "hex = \"0.4\"",
            "rand = \"0.8\"",
            "sha2 = \"0.10\"",
            "thiserror = \"2\"",
        ],
        files: AUTH_FILES,
    },
    ModuleInfo {
        name: "permissions",
        description: "Fail-closed tenant-scoped role-based permissions",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &[],
        files: PERMISSIONS_FILES,
    },
    ModuleInfo {
        name: "api_keys",
        description: "Opaque tenant API keys with expiry, scopes and live RBAC",
        dependencies: &["permissions"],
        requires_postgres: true,
        cargo_dependencies: &[],
        files: API_KEYS_FILES,
    },
    ModuleInfo {
        name: "auth_http",
        description: "Identity API, encrypted transactional email outbox and rate limiting",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &["chacha20poly1305 = \"0.10\""],
        files: AUTH_HTTP_FILES,
    },
    ModuleInfo {
        name: "auth_smtp",
        description: "TLS-only SMTP adapter for the encrypted identity-email outbox",
        dependencies: &["auth_http"],
        requires_postgres: true,
        cargo_dependencies: &[
            "lettre = { version = \"0.11.23\", default-features = false, features = [\"builder\", \"smtp-transport\", \"tokio1-rustls\", \"ring\", \"webpki-roots\", \"pool\"] }",
            "url = \"2.5\"",
        ],
        files: AUTH_SMTP_FILES,
    },
    ModuleInfo {
        name: "rate_limit",
        description: "PostgreSQL fixed-window rate limiter shared by all instances",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &["sha2 = \"0.10\"", "thiserror = \"2\""],
        files: RATE_LIMIT_FILES,
    },
    ModuleInfo {
        name: "webhooks",
        description: "HMAC webhooks, transactional replay protection and durable signed delivery",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &[
            "hex = \"0.4\"",
            "hmac = \"0.12\"",
            "sha2 = \"0.10\"",
            "thiserror = \"2\"",
        ],
        files: WEBHOOK_FILES,
    },
    ModuleInfo {
        name: "idempotency",
        description: "Transactional PostgreSQL command replay receipts",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &["sha2 = \"0.10\"", "thiserror = \"2\""],
        files: IDEMPOTENCY_FILES,
    },
    ModuleInfo {
        name: "inventory",
        description: "Warehouses, append-only stock ledger, non-negative balances and reservations",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &["thiserror = \"2\""],
        files: INVENTORY_FILES,
    },
    ModuleInfo {
        name: "tasks",
        description: "Durable RabbitMQ tasks with ack, retries, dead-lettering and shutdown",
        dependencies: &[],
        requires_postgres: false,
        cargo_dependencies: &[
            "futures-lite = \"2\"",
            "lapin = { version = \"4.12\", default-features = false, features = [\"tokio\", \"rustls\", \"rustls--ring\", \"rustls-native-certs\"] }",
            "serde_json = \"1\"",
            "thiserror = \"2\"",
            "uuid = { version = \"1\", features = [\"v4\"] }",
        ],
        files: TASK_FILES,
    },
    ModuleInfo {
        name: "orders",
        description:
            "Owner-scoped order snapshots with server-computed totals and guarded status transitions",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &["thiserror = \"2\""],
        files: ORDERS_FILES,
    },
    ModuleInfo {
        name: "owned_records",
        description: "Sample atomic object-level authorization with tenant RBAC",
        dependencies: &["permissions"],
        requires_postgres: true,
        cargo_dependencies: &[],
        files: OWNED_RECORDS_FILES,
    },
    ModuleInfo {
        name: "storage",
        description: "Private local-disk files with PostgreSQL metadata, size and type limits",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &[
            "hex = \"0.4\"",
            "rand = \"0.8\"",
            "sha2 = \"0.10\"",
            "thiserror = \"2\"",
        ],
        files: STORAGE_FILES,
    },
    ModuleInfo {
        name: "organizations",
        description: "Tenant organizations, role memberships and last-owner protection",
        dependencies: &["auth"],
        requires_postgres: true,
        cargo_dependencies: &["thiserror = \"2\""],
        files: ORGANIZATIONS_FILES,
    },
    ModuleInfo {
        name: "catalog",
        description: "Tenant categories and SKU products with integer minor-unit prices",
        dependencies: &[],
        requires_postgres: true,
        cargo_dependencies: &["thiserror = \"2\""],
        files: CATALOG_FILES,
    },
];

pub fn available_modules() -> &'static [ModuleInfo] {
    MODULES
}

pub fn initial_modules_source() -> String {
    managed_block(&[])
}

fn managed_dependencies(modules: &[String]) -> String {
    let mut requirements = BTreeSet::new();
    for name in modules {
        if let Some(module) = find_module(name) {
            requirements.extend(module.cargo_dependencies.iter().copied());
        }
    }
    let mut source = DEPENDENCIES_START.to_owned();
    for requirement in requirements {
        source.push_str(requirement);
        source.push('\n');
    }
    source.push_str(DEPENDENCIES_END);
    source
}

/// Optimize only the password-hashing crates in development builds. Release
/// builds, hashing parameters and existing user-defined profiles are untouched.
fn with_hashing_profiles(mut manifest: String) -> String {
    for name in HASHING_CRATES {
        let header = format!("[profile.dev.package.{name}]");
        if !manifest.contains(&header) {
            if !manifest.ends_with('\n') {
                manifest.push('\n');
            }
            manifest.push_str(&format!("\n{header}\nopt-level = 3\n"));
        }
    }
    manifest
}

pub fn origin_json(template: &str) -> io::Result<String> {
    let origin = ProjectOrigin::new(template);
    encode_origin(&origin)
}

fn encode_origin(origin: &ProjectOrigin) -> io::Result<String> {
    let mut encoded = serde_json::to_string_pretty(origin).map_err(io::Error::other)?;
    encoded.push('\n');
    Ok(encoded)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn validate_origin(origin: &ProjectOrigin) -> io::Result<()> {
    if origin.generator != GENERATOR || origin.schema_version != 1 {
        return Err(invalid("unsupported project provenance"));
    }
    if origin.template != "basic" && origin.template != "postgres" {
        return Err(invalid("unrecognized project template"));
    }
    let mut seen = BTreeSet::new();
    for name in &origin.modules {
        if !seen.insert(name.as_str()) {
            return Err(invalid("duplicate installed module"));
        }
        let module = find_module(name).ok_or_else(|| invalid("unknown installed module"))?;
        if module.requires_postgres && origin.template != "postgres" {
            return Err(invalid("PostgreSQL module installed into basic template"));
        }
        if !module.dependencies.iter().all(|dependency| {
            origin
                .modules
                .iter()
                .any(|installed| installed == dependency)
        }) {
            return Err(invalid("installed module is missing a dependency"));
        }
    }
    Ok(())
}

fn find_module(name: &str) -> Option<&'static ModuleInfo> {
    MODULES.iter().find(|module| module.name == name)
}

fn collect_dependencies(
    name: &str,
    template: &str,
    visiting: &mut BTreeSet<&'static str>,
    visited: &mut BTreeSet<&'static str>,
    result: &mut Vec<&'static ModuleInfo>,
) -> io::Result<()> {
    let module = find_module(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown module: {name}"),
        )
    })?;
    if module.requires_postgres && template != "postgres" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("module {} requires the postgres template", module.name),
        ));
    }
    if visited.contains(module.name) {
        return Ok(());
    }
    if !visiting.insert(module.name) {
        return Err(invalid("module dependency cycle"));
    }
    for dependency in module.dependencies {
        collect_dependencies(dependency, template, visiting, visited, result)?;
    }
    visiting.remove(module.name);
    visited.insert(module.name);
    result.push(module);
    Ok(())
}

fn managed_block(modules: &[String]) -> String {
    let mut block = MODULE_START.to_owned();
    let mut names = modules.to_vec();
    names.sort();
    for module in &names {
        block.push_str(&format!("pub mod {module};\n"));
    }
    block.push_str(MODULE_END);
    block
}

fn assert_regular_file(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn assert_safe_parent(project: &Path, path: &Path) -> io::Result<()> {
    let relative = path
        .strip_prefix(project)
        .map_err(|_| invalid("destination outside project"))?;
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(invalid("unsafe module destination"));
        }
    }
    let mut current = project.to_path_buf();
    if let Some(parent) = relative.parent() {
        for part in parent.components() {
            current.push(part);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    return Err(invalid(format!("unsafe directory: {}", current.display())));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Install a module and its dependencies without overwriting application code.
/// The generator only updates the clearly marked module-registration block.
pub fn install_module(project: &Path, module_name: &str) -> io::Result<Vec<String>> {
    let project = project.canonicalize()?;
    let origin_path = project.join("primarykit-origin.json");
    let registration_path = project.join("src/modules/mod.rs");
    // Validate parent directories before reading or writing managed project files.
    // A symlinked src/modules directory could otherwise redirect writes
    // outside of the project even if mod.rs itself is a regular file.
    assert_safe_parent(&project, &registration_path)?;
    assert_safe_parent(&project, &project.join("src/lib.rs"))?;
    assert_regular_file(&origin_path)?;
    assert_regular_file(&registration_path)?;
    assert_regular_file(&project.join("Cargo.toml"))?;
    assert_regular_file(&project.join("src/lib.rs"))?;

    let manifest_path = project.join("Cargo.toml");
    let original_manifest = fs::read_to_string(&manifest_path)?;
    let original_origin = fs::read_to_string(&origin_path)?;
    let mut origin: ProjectOrigin =
        serde_json::from_str(&original_origin).map_err(|error| invalid(error.to_string()))?;
    validate_origin(&origin)?;
    let original_registration = fs::read_to_string(&registration_path)?;
    let old_block = managed_block(&origin.modules);
    if original_registration.matches(&old_block).count() != 1 {
        return Err(invalid(
            "module registration was edited; refusing to overwrite",
        ));
    }

    let mut resolved = Vec::new();
    collect_dependencies(
        module_name,
        &origin.template,
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut resolved,
    )?;

    if origin.modules.iter().any(|name| name == module_name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("module already installed: {module_name}"),
        ));
    }

    let pending: Vec<_> = resolved
        .into_iter()
        .filter(|module| !origin.modules.iter().any(|name| name == module.name))
        .collect();

    let mut files = Vec::new();
    for module in &pending {
        for file in module.files {
            let target = project.join(file.path);
            assert_safe_parent(&project, &target)?;
            if fs::symlink_metadata(&target).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to overwrite {}", target.display()),
                ));
            }
            files.push((target, file.source));
        }
    }

    let old_dependencies_block = managed_dependencies(&origin.modules);
    let installed: Vec<String> = pending
        .iter()
        .map(|module| module.name.to_owned())
        .collect();
    origin.modules.extend(installed.iter().cloned());
    origin.modules.sort();
    let new_dependencies_block = managed_dependencies(&origin.modules);
    let next_manifest = if old_dependencies_block == new_dependencies_block {
        None
    } else {
        if original_manifest.matches(&old_dependencies_block).count() != 1 {
            return Err(invalid(
                "missing or modified managed Cargo dependencies block; refusing to edit manifest",
            ));
        }
        let updated =
            original_manifest.replacen(&old_dependencies_block, &new_dependencies_block, 1);
        if installed.iter().any(|name| name == "auth") {
            Some(with_hashing_profiles(updated))
        } else {
            Some(updated)
        }
    };
    let new_registration =
        original_registration.replacen(&old_block, &managed_block(&origin.modules), 1);
    let new_origin = encode_origin(&origin)?;

    let mut created = Vec::new();
    let result = (|| -> io::Result<()> {
        for (path, source) in files {
            fs::create_dir_all(
                path.parent()
                    .ok_or_else(|| invalid("missing destination parent"))?,
            )?;
            let mut handle = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            created.push(path);
            handle.write_all(source.as_bytes())?;
        }
        fs::write(&registration_path, &new_registration)?;
        if let Some(manifest) = &next_manifest {
            fs::write(&manifest_path, manifest)?;
        }
        fs::write(&origin_path, &new_origin)?;
        Ok(())
    })();

    if let Err(error) = result {
        let _ = fs::write(&registration_path, original_registration);
        if next_manifest.is_some() {
            let _ = fs::write(&manifest_path, original_manifest);
        }
        let _ = fs::write(&origin_path, original_origin);
        for path in created.iter().rev() {
            let _ = fs::remove_file(path);
        }
        return Err(error);
    }

    Ok(installed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempProject(std::path::PathBuf);

    impl TempProject {
        fn new(template: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("primarykit-modules-{}-{nanos}", std::process::id()));
            fs::create_dir_all(path.join("src/modules")).expect("create test project");
            fs::write(
                path.join("Cargo.toml"),
                format!(
                    "[package]\nname=\"test\"\n[dependencies]\n{}",
                    managed_dependencies(&[])
                ),
            )
            .expect("manifest");
            fs::write(path.join("src/lib.rs"), "pub mod modules;\n").expect("library");
            fs::write(path.join("src/modules/mod.rs"), initial_modules_source())
                .expect("registration");
            fs::write(
                path.join("primarykit-origin.json"),
                origin_json(template).expect("provenance"),
            )
            .expect("provenance");
            Self(path)
        }
    }

    impl Drop for TempProject {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn installs_dependencies_in_order_and_registers_modules() {
        let project = TempProject::new("basic");
        let added = install_module(&project.0, "pagination").expect("install");
        assert_eq!(added, ["api_errors", "pagination"]);
        let registry = fs::read_to_string(project.0.join("src/modules/mod.rs")).expect("registry");
        assert!(registry.contains("pub mod api_errors;"));
        assert!(registry.contains("pub mod pagination;"));
        assert!(project.0.join("src/modules/api_errors.rs").is_file());
        assert!(project.0.join("src/modules/pagination.rs").is_file());
        let origin: ProjectOrigin = serde_json::from_str(
            &fs::read_to_string(project.0.join("primarykit-origin.json")).expect("origin"),
        )
        .expect("valid origin");
        assert_eq!(origin.modules, ["api_errors", "pagination"]);
    }

    #[test]
    fn refuses_existing_module_and_preserves_content() {
        let project = TempProject::new("basic");
        install_module(&project.0, "api_errors").expect("initial install");
        let file = project.0.join("src/modules/api_errors.rs");
        fs::write(&file, "custom changes").expect("edit");
        let failure = install_module(&project.0, "api_errors").expect_err("must reject");
        assert_eq!(failure.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(file).expect("read"), "custom changes");
    }

    #[test]
    fn refuses_conflicting_files_without_partial_install() {
        let project = TempProject::new("basic");
        fs::write(project.0.join("src/modules/pagination.rs"), "user code").expect("write");
        let error = install_module(&project.0, "pagination").expect_err("must reject");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(!project.0.join("src/modules/api_errors.rs").exists());
        assert_eq!(
            fs::read_to_string(project.0.join("src/modules/pagination.rs")).expect("read"),
            "user code"
        );
    }

    #[test]
    fn feature_flags_install_in_basic_template_without_database() {
        let project = TempProject::new("basic");
        assert_eq!(
            install_module(&project.0, "feature_flags").expect("install"),
            ["feature_flags"]
        );
        assert!(project.0.join("src/modules/feature_flags.rs").is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("thiserror = \"2\""));
        assert!(!project.0.join("migrations").exists());
    }

    #[test]
    fn feature_flags_install_in_postgres_template() {
        let project = TempProject::new("postgres");
        assert_eq!(
            install_module(&project.0, "feature_flags").expect("install"),
            ["feature_flags"]
        );
        assert!(project.0.join("src/modules/feature_flags.rs").is_file());
    }

    #[test]
    fn refuses_postgres_only_module_on_basic_template() {
        let project = TempProject::new("basic");
        let error = install_module(&project.0, "audit").expect_err("must reject");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn audit_installs_on_postgres_template() {
        let project = TempProject::new("postgres");
        assert_eq!(
            install_module(&project.0, "audit").expect("install"),
            ["audit"]
        );
        assert!(project.0.join("src/modules/audit.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261103000001_create_audit_events.sql")
            .is_file());
        assert!(project.0.join("src/modules/audit_outbox.rs").is_file());
        assert!(project
            .0
            .join("src/modules/audit_outbox_tests.rs")
            .is_file());
        assert!(project
            .0
            .join("migrations/20261105000001_audit_delivery_outbox.sql")
            .is_file());
        assert!(project
            .0
            .join("migrations/20261104000011_audit_actor_context.sql")
            .is_file());
    }

    #[test]
    fn installs_auth_and_permissions_with_only_needed_dependencies() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "permissions").expect("install permissions");
        assert_eq!(added, ["auth", "permissions"]);
        assert!(project.0.join("src/modules/auth.rs").is_file());
        assert!(project.0.join("src/modules/permissions.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261103000002_create_auth.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("argon2 = \"0.5\""));
        assert!(manifest.contains("thiserror = \"2\""));
        assert_eq!(manifest.matches("argon2 =").count(), 1);
    }

    #[test]
    fn auth_adds_hashing_profiles_once_and_other_modules_do_not() {
        let project = TempProject::new("postgres");
        let manifest = project.0.join("Cargo.toml");
        install_module(&project.0, "audit").expect("install audit");
        assert!(!fs::read_to_string(&manifest)
            .expect("manifest")
            .contains("[profile."));

        install_module(&project.0, "auth").expect("install auth");
        install_module(&project.0, "auth_http").expect("install auth_http");
        let updated = fs::read_to_string(&manifest).expect("manifest");
        for name in HASHING_CRATES {
            let header = format!("[profile.dev.package.{name}]\nopt-level = 3\n");
            assert_eq!(updated.matches(&header).count(), 1);
        }
    }

    #[test]
    fn auth_preserves_user_defined_hashing_profile() {
        let project = TempProject::new("postgres");
        let manifest = project.0.join("Cargo.toml");
        let custom = "\n[profile.dev.package.argon2]\nopt-level = 1\n";
        let original = fs::read_to_string(&manifest).expect("manifest");
        fs::write(&manifest, format!("{original}{custom}")).expect("custom profile");

        install_module(&project.0, "auth").expect("install auth");
        let updated = fs::read_to_string(&manifest).expect("manifest");
        assert!(updated.contains(custom));
        assert_eq!(updated.matches("[profile.dev.package.argon2]").count(), 1);
        assert_eq!(updated.matches("[profile.dev.package.blake2]").count(), 1);
    }

    #[test]
    fn rejects_auth_if_manifest_block_was_removed_without_partial_install() {
        let project = TempProject::new("postgres");
        let manifest = project.0.join("Cargo.toml");
        fs::write(&manifest, "[package]\nname=\"user_owned\"\n").expect("custom manifest");
        assert!(install_module(&project.0, "auth").is_err());
        assert_eq!(
            fs::read_to_string(manifest).expect("manifest"),
            "[package]\nname=\"user_owned\"\n"
        );
        assert!(!project.0.join("src/modules/auth.rs").exists());
    }

    #[test]
    fn rejects_auth_on_basic_template() {
        let project = TempProject::new("basic");
        let failure = install_module(&project.0, "auth").expect_err("postgres required");
        assert_eq!(failure.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn auth_http_installs_in_postgres_template_with_auth() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "auth_http").expect("install");
        assert_eq!(installed, ["auth", "auth_http"]);
        assert!(project.0.join("src/modules/auth_http.rs").is_file());
        assert!(project.0.join("src/modules/identity_outbox.rs").is_file());
        assert!(project.0.join("src/modules/auth.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261104000004_create_identity_http.sql")
            .is_file());
        assert!(project
            .0
            .join("migrations/20261104000006_create_identity_outbox.sql")
            .is_file());
        assert!(project
            .0
            .join("migrations/20261104000007_outbox_key_version.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("chacha20poly1305"));
    }

    #[test]
    fn installs_owned_records_with_required_rbac_and_auth() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "owned_records").expect("install");
        assert_eq!(installed, ["auth", "permissions", "owned_records"]);
        assert!(project.0.join("src/modules/owned_records.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261104000005_create_owned_records.sql")
            .is_file());
    }

    #[test]
    fn storage_installs_with_auth() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "storage").expect("install");
        assert_eq!(installed, ["auth", "storage"]);
        assert!(project.0.join("src/modules/storage.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000004_create_storage_files.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("hex = \"0.4\""));
        assert!(manifest.contains("rand = \"0.8\""));
    }

    #[test]
    fn storage_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "storage").is_err());
        assert!(!project.0.join("src/modules/storage.rs").exists());
    }

    #[test]
    fn auth_smtp_installs_safely_with_auth_http_dependencies() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "auth_smtp").expect("install smtp adapter");
        assert_eq!(installed, ["auth", "auth_http", "auth_smtp"]);
        assert!(project.0.join("src/modules/auth_smtp.rs").is_file());
        assert!(project.0.join("src/modules/identity_outbox.rs").is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("lettre ="));
        assert!(manifest.contains("url ="));
        assert!(manifest.contains("chacha20poly1305 ="));
    }

    #[test]
    fn auth_smtp_rejects_basic_projects_without_writing() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "auth_smtp").is_err());
        assert!(!project.0.join("src/modules/auth_smtp.rs").exists());
    }

    #[test]
    fn rate_limit_installs_on_postgres_with_migration() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "rate_limit").expect("install");
        assert_eq!(installed, ["rate_limit"]);
        assert!(project.0.join("src/modules/rate_limit.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000002_create_rate_limit_buckets.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("sha2 = \"0.10\""));
        assert!(manifest.contains("thiserror = \"2\""));
    }

    #[test]
    fn rate_limit_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "rate_limit").is_err());
        assert!(!project.0.join("src/modules/rate_limit.rs").exists());
    }

    #[test]
    fn inventory_installs_with_auth() {
        let project = TempProject::new("postgres");
        let installed = install_module(&project.0, "inventory").expect("install");
        assert_eq!(installed, ["auth", "inventory"]);
        assert!(project.0.join("src/modules/inventory.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000006_create_inventory.sql")
            .is_file());
    }

    #[test]
    fn inventory_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "inventory").is_err());
        assert!(!project.0.join("src/modules/inventory.rs").exists());
    }

    #[test]
    fn installs_broker_tasks_in_basic_service_without_database() {
        let project = TempProject::new("basic");
        let added = install_module(&project.0, "tasks").expect("install");
        assert_eq!(added, ["tasks"]);
        assert!(project.0.join("src/modules/tasks.rs").is_file());
        assert!(project.0.join("src/modules/tasks_tests.rs").is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("lapin ="));
        assert!(manifest.contains("futures-lite ="));
        assert!(manifest.contains("serde_json ="));
    }

    #[test]
    fn installs_portable_webhooks_with_postgres_migration() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "webhooks").expect("install");
        assert_eq!(added, ["webhooks"]);
        assert!(project.0.join("src/modules/webhooks.rs").is_file());
        assert!(project.0.join("src/modules/webhook_outbox.rs").is_file());
        assert!(project.0.join("src/modules/webhook_tests.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261104000009_create_webhooks.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("hmac = \"0.12\""));
        assert!(manifest.contains("thiserror = \"2\""));
    }

    #[test]
    fn webhooks_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "webhooks").is_err());
        assert!(!project.0.join("src/modules/webhooks.rs").exists());
    }

    #[test]
    fn idempotency_installs_on_postgres_with_migration() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "idempotency").expect("install");
        assert_eq!(added, ["idempotency"]);
        assert!(project.0.join("src/modules/idempotency.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000001_create_idempotency_receipts.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("sha2 = \"0.10\""));
        assert!(manifest.contains("thiserror = \"2\""));
    }

    #[test]
    fn idempotency_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "idempotency").is_err());
        assert!(!project.0.join("src/modules/idempotency.rs").exists());
    }

    #[test]
    fn orders_install_with_auth() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "orders").expect("install");
        assert_eq!(added, ["auth", "orders"]);
        assert!(project.0.join("src/modules/orders.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000007_create_orders.sql")
            .is_file());
    }

    #[test]
    fn orders_reject_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "orders").is_err());
        assert!(!project.0.join("src/modules/orders.rs").exists());
    }

    #[test]
    fn api_keys_install_auth_and_permissions() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "api_keys").expect("install");
        assert_eq!(added, ["auth", "permissions", "api_keys"]);
        assert!(project.0.join("src/modules/api_keys.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261104000008_create_api_keys.sql")
            .is_file());
    }

    #[test]
    fn organizations_install_with_auth() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "organizations").expect("install");
        assert_eq!(added, ["auth", "organizations"]);
        assert!(project.0.join("src/modules/organizations.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000003_create_organizations.sql")
            .is_file());
    }

    #[test]
    fn organizations_reject_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "organizations").is_err());
        assert!(!project.0.join("src/modules/organizations.rs").exists());
    }

    #[test]
    fn catalog_installs_on_postgres_with_migration() {
        let project = TempProject::new("postgres");
        let added = install_module(&project.0, "catalog").expect("install");
        assert_eq!(added, ["catalog"]);
        assert!(project.0.join("src/modules/catalog.rs").is_file());
        assert!(project
            .0
            .join("migrations/20261230000005_create_catalog.sql")
            .is_file());
        let manifest = fs::read_to_string(project.0.join("Cargo.toml")).expect("manifest");
        assert!(manifest.contains("thiserror = \"2\""));
    }

    #[test]
    fn catalog_rejects_basic_template() {
        let project = TempProject::new("basic");
        assert!(install_module(&project.0, "catalog").is_err());
        assert!(!project.0.join("src/modules/catalog.rs").exists());
    }

    #[test]
    fn refuses_tampered_managed_registry() {
        let project = TempProject::new("basic");
        fs::write(
            project.0.join("src/modules/mod.rs"),
            "// user deleted markers\n",
        )
        .expect("tamper");
        assert!(install_module(&project.0, "api_errors").is_err());
        assert!(!project.0.join("src/modules/api_errors.rs").exists());
    }

    #[test]
    fn preserves_user_code_outside_managed_block() {
        let project = TempProject::new("basic");
        let registry = project.0.join("src/modules/mod.rs");
        fs::write(
            &registry,
            format!("// custom header\n{}", initial_modules_source()),
        )
        .expect("write custom content");
        install_module(&project.0, "api_errors").expect("install");
        assert!(fs::read_to_string(registry)
            .expect("read")
            .starts_with("// custom header\n"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_module_directory_even_with_valid_external_registry() {
        use std::os::unix::fs::symlink;
        let project = TempProject::new("basic");
        let external = TempProject::new("basic");
        let external_registry = external.0.join("src/modules/mod.rs");
        let original = fs::read_to_string(&external_registry).expect("external registry");

        fs::remove_file(project.0.join("src/modules/mod.rs")).expect("remove registry");
        fs::remove_dir(project.0.join("src/modules")).expect("remove directory");
        symlink(
            external.0.join("src/modules"),
            project.0.join("src/modules"),
        )
        .expect("symlink");

        assert!(install_module(&project.0, "api_errors").is_err());
        assert!(!external.0.join("src/modules/api_errors.rs").exists());
        assert_eq!(
            fs::read_to_string(external_registry).expect("external registry"),
            original
        );
    }
}
