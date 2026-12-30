# PrimaryKit Rust

Copy-based generator of independent Rust/Axum HTTP services. The generated project
has no runtime dependency on the generator.

## Quick start

    cargo run -p primarykit -- new inventory_api
    cd inventory_api
    cargo run

For a PostgreSQL-enabled service instead:

    cargo run -p primarykit -- new inventory_api --template postgres
    cd inventory_api
    cp .env.example .env
    cargo generate-lockfile
    docker compose up --build

This starts PostgreSQL 17 and the API. The project also includes a standalone
compose.prod.yaml that requires explicit credentials.

The command creates inventory_api in the current directory. Use
--output <directory> to select a parent directory. Existing directories
are never overwritten.

Try GET /health/live or GET /health/ready on port 8000.

## Portable modules

PrimaryKit keeps the generated service independent from the generator.

    cargo run -p primarykit -- modules
    cargo run -p primarykit -- add pagination --project ./inventory_api
    cargo run -p primarykit -- add audit --project ./inventory_api
    cargo run -p primarykit -- add permissions --project ./inventory_api
    cargo run -p primarykit -- add auth_http --project ./inventory_api
    cargo run -p primarykit -- add tasks --project ./inventory_api
    cargo run -p primarykit -- add webhooks --project ./inventory_api
    cargo run -p primarykit -- add feature_flags --project ./inventory_api
    cargo run -p primarykit -- add idempotency --project ./inventory_api
    cargo run -p primarykit -- add rate_limit --project ./inventory_api
    cargo run -p primarykit -- add organizations --project ./inventory_api
    cargo run -p primarykit -- add storage --project ./inventory_api
    cargo run -p primarykit -- add catalog --project ./inventory_api
    cargo run -p primarykit -- add inventory --project ./inventory_api
    cargo run -p primarykit -- add orders --project ./inventory_api

The second command installs both pagination and its api_errors dependency.
The audit module requires a project created with --template postgres.
To run the PostgreSQL audit migration, execute the service's usual migration
workflow. Dependencies are resolved automatically, existing files are never
overwritten, and the generator tracks installed modules in primarykit-origin.json.

Modules are compiled as public library exports (src/modules). They are not
implicitly attached to HTTP routes: use the exports explicitly from your
business handlers. In particular, audit.record must be called using the
same SQLx transaction as the audited business operation. For details, see
[Module documentation](docs/modules.md).

## Development

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo test --workspace --all-features
    cargo build --workspace --release

GitHub Actions verifies the CLI and also generates, lints, tests and compiles
a fresh Axum project. A separate RustSec workflow audits the generator lockfile
and newly resolved basic/PostgreSQL project lockfiles on PRs and nightly. See
[dependency security](docs/dependency-security.md). Separate CI builds and scans
the generated basic and PostgreSQL **runtime Docker images**; see
[container security](docs/container-security.md). Both generated Dockerfiles
pin verified base image digests; CI archives CycloneDX SBOMs and local build
identity for each runtime image. The starter provides basic liveness, readiness,
tracing, graceful shutdown, and a non-root Docker runtime.

## Project status

Early bootstrap. The optional postgres template includes PostgreSQL, SQLx
migrations, and database readiness. The module catalog includes validation, pagination, audit, authentication
with optional HTTP flows, tenant RBAC, tenant API keys, SMTP integration, RabbitMQ tasks, a durable webhook
inbox/outbox, feature flags, idempotency receipts, rate limiting, organizations,
private file storage, catalog, inventory and orders. Components are opt-in and intended for independent Axum services.
Production security still requires deployment-specific network limits,
secret management, provider verification and operational review.

## Design principles

- Copy code into independent projects; avoid hidden runtime dependencies.
- Fail closed on invalid project names, and never overwrite a target project.
- Prefer small, independently tested modules over a custom framework.
- Use CI and integration tests before claiming production readiness.

## Contributing with AI agents

Coding agents must follow [AGENTS.md](AGENTS.md): SOLID, KISS, DRY and YAGNI
are practical guidelines, together with explicit Rust, security, PostgreSQL
and CI requirements. The same policy is linked from Claude and Copilot
instructions. Every change must pass tests on the generated project.

Opt-in `auth_http` provides registration, email verification, login,
revocation and password-reset HTTP routes. The application must supply a
reliable email delivery callback and add edge rate limiting; the generator
does not enable public identity endpoints automatically.

The optional `owned_records` module demonstrates authorization at the
object/query level, combining trusted tenant context, ownership and RBAC in
one PostgreSQL statement. Adapt the pattern to real domain tables.

The optional `webhooks` module signs and verifies raw payloads with HMAC,
records replay protection in PostgreSQL transactions and provides a leased
outbox worker with retries. It does not enable routes or arbitrary HTTP
callbacks automatically. See [module docs](docs/modules.md) for security
requirements and integration rules.

The optional `tasks` module connects to RabbitMQ as a separate supervised
worker with broker-confirmed durable messages, bounded retries and a dead-letter
queue. Production must provide an `amqps://` broker and idempotent handlers:
a task and a PostgreSQL transaction are not automatically atomic. See
[portable module operations](docs/modules.md).
