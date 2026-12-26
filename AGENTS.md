# Issuerd — Agent Guide

> This file contains project-specific context for AI coding agents. Read this first before modifying any code.
> All documentation, comments, and design artifacts in this project are written in **English**.

---

## Project Overview

**Issuerd** is a horizontally scalable, modular Identity and Access Management (IAM) server implementing OIDC/OAuth2 protocols. It is written in Rust and inspired by Keycloak, which is used as a baseline reference implementation throughout the codebase.

The project is organized as a Cargo workspace with 10 library crates plus 1 binary crate. Each crate compiles independently and there are **no circular dependencies**.

- **Repository**: https://github.com/issuerd/issuerd
- **License**: Apache-2.0
- **Minimum Rust Version**: 1.95
- **Build Toolchain**: 1.100.1 (`rust-toolchain.toml`)
- **Edition**: 2021

> **Backward Compatibility Policy:** Backward compatibility **is a hard requirement**. Keep it in mind for every change:
>
> - **Database schema:** existing migration files under `crates/issuerd-storage/migrations/` and `migrations-sqlite/` are **immutable** — never edit, rename, or reorder them. Schema and model changes ship as new, sequentially numbered migrations in both backend sequences that upgrade any prior schema in place. Prefer expand-and-contract (add new → migrate data → drop old in a later migration) for destructive changes, and keep `InMemoryStorage` / `JsonFileStorage` semantics in sync (JSON snapshots must keep loading across model changes).
> - **Public APIs:** the Admin REST API and the OIDC/OAuth2 protocol surface must stay backward compatible. Prefer additive changes (new optional fields, new endpoints, new enum values with tolerant parsing). Breaking changes require an explicit deprecation window, a documented migration path, and a `CHANGELOG.md` entry.
> - **Config & provisioning:** new config keys and provision YAML fields must be optional with sensible defaults so existing deployments keep booting unchanged.

---

## Workspace Structure

```
issuerd/
├── Cargo.toml               # Workspace root
├── context7.json            # Context7 documentation allowlist and agent guidance
├── server.json              # Official MCP Registry metadata for the disposable public demo
├── crates/
│   ├── issuerd-core/             # Shared types, traits, errors, ID types, models
│   ├── issuerd-protocol/         # OIDC/OAuth2 protocol parsing & validation (pure functions)
│   ├── issuerd-auth-flow/        # Authentication flow engine (pluggable authenticators)
│   ├── issuerd-token/            # JWT/JWS/JWK creation, signing, validation, introspection
│   ├── issuerd-storage/          # Storage trait + PostgreSQL/SQLite (sqlx) + InMemoryStorage + JsonFileStorage impl
│   ├── issuerd-federation/       # User federation SPI (LDAP, Kerberos, custom)
│   ├── issuerd-admin-api/        # REST Admin API (Axum + utoipa/OpenAPI)
│   ├── issuerd-cluster/          # Distributed cache (Redis) & node discovery
│   ├── issuerd-mcp/              # Curated MCP tools, policy, safe DTOs, stateless rmcp transport
│   └── issuerd-server/           # Axum HTTP server bootstrap, middleware, TLS, metrics
├── src/main.rs              # CLI binary (daemon + provision + openapi + example + healthcheck commands)
├── tests/integration.rs     # Workspace-level integration tests
├── scripts/
│   ├── setup.sh             # Dev environment setup
│   ├── test.sh              # Test runner wrapper
│   ├── bench.sh             # Benchmark runner
│   ├── federation-up.sh/.ps1 # Start the federation test stack helpers
│   ├── start-issuerd-dev.ps1 # Visible-console daemon start (Windows, see below)
│   ├── with-native-env.cmd  # Native openssl build env wrapper (Windows, see below)
│   ├── kani.sh / flux.sh / mirai.sh # Verification tool runners (Linux/WSL, see below)
│   ├── dylint.sh              # Log-hygiene dylint runner (see below)
│   ├── package-release.sh       # Release archive packaging (CI + local rehearsal, see below)
│   ├── cross-linux-arm64.sh     # Cross-compile linux/arm64 on x86_64 Ubuntu — local/rehearsal only; CI builds natively on ubuntu-22.04-arm
│   ├── publish.py               # crates.io workspace publish (staging + dry-run/real, see below)
│   └── aggregate_cov.py / show_uncovered.py # Coverage aggregation helpers
├── docker-compose.yml       # Local demo stack (pulls issuerd/issuerd:latest; console on :8080)
├── docker-compose.from-source.yml # Override to build the demo image from local sources
├── docker-compose.integration.yml # Integration test stack (Postgres, Redis, Bind9, Keycloak ref)
├── docker-compose.cluster.yml # Two-node cluster demo (nginx LB + Postgres + Redis)
├── cluster/                 # Cluster demo stack config (issuerd.toml, nginx.conf, provision.yaml)
├── dns/bind9/               # Bind9 zone config for the integration stack
├── examples/                # Example server/provision configs + local demo config (*.demo.*) + runnable examples (agentic-mcp/; mcp-admin/ — external TypeScript DPoP read/write/step-up acceptance clients and rigs)
├── docs/                    # Operations documentation set (index: docs/README.md) + CLUSTERING.md, PERFORMANCE.md, crate graph
├── skills/                  # Open Agent Skills with disposable acceptance fixtures
├── themes/                  # Login theme(s) served at /realms/{realm}/theme/{*path}
│                            # (the default `issuerd` login.css + favicon.svg/favicon-dark.svg
│                            #  are also compiled into the binary as the last-resort
│                            #  fallback — see issuerd-server build.rs)
├── lints/                   # Dylint lint libraries (detached workspaces, own pinned nightly toolchains)
├── fuzz/                    # cargo-fuzz libFuzzer targets for issuerd-protocol (detached workspace; `cargo +nightly fuzz run <target>`)
└── webclientsrc/            # Embedded React/Vite admin + account SPA (optional)
```

### Crate Dependency Rules

- The dependency graph must be a **DAG** — no mutual dependencies between any two crates.
- `issuerd-core` is the universal vocabulary crate (types + SPI traits) — every crate may depend on it.
- Beyond `issuerd-core`, the sanctioned non-core production edges (see the Mermaid graph in `ARCHITECTURE.md`):
  `issuerd-admin-api` → `issuerd-auth-flow`, `issuerd-federation`, `issuerd-token`, `issuerd-storage`, `issuerd-cluster`.
  `issuerd-auth-flow` uses `issuerd-cluster`, and `issuerd-federation` uses
  `issuerd-storage`, only as dev backends for their tests.
  `issuerd-mcp` has only `issuerd-core` as a production crate dependency;
  `issuerd-storage` and `issuerd-cluster` are dev-only backends for its tests.
  The production path is `issuerd-core <- issuerd-mcp <- issuerd-server`.
  New cross-crate edges must follow the same down-layer direction and never create a cycle.
- `issuerd-server` is the composition root — it depends on all other crates and wires them together.

---

## Technology Stack

| Layer | Crate / Library |
|-------|----------------|
| Async Runtime | `tokio` (rt-multi-thread) |
| HTTP Server | `axum` + `tower` + `tower-http` |
| Serialization | `serde` + `serde_json` + `serde-saphyr` (pure-Rust YAML) |
| Crypto | `ring` (Ed25519 keygen), `jsonwebtoken` (**aws_lc_rs backend** — FIPS-validated aws-lc for signing/verification; `aws-lc-rs/prebuilt-nasm` so Windows x86_64 needs no NASM; the cc-builder covers standard targets with just a C toolchain, cmake is an exotic-target fallback), OpenSSL (RSA keygen; vendored on Windows), `rustls` |
| Storage | `sqlx` (PostgreSQL + bundled SQLite, runtime queries) |
| Cache | `redis` (cluster-async, tokio-rustls) |
| Testing | `mockall`, `rstest`, `proptest`, `testcontainers`, `reqwest` |
| Observability | `tracing`, `tracing-subscriber`, `metrics`, `metrics-exporter-prometheus` |
| Config | `figment` (TOML/YAML/JSON + env) |
| OpenAPI | `utoipa` |
| Error Handling | `thiserror` (library errors), `anyhow` (application errors) |

---

## Build & Test Commands

### Essential Commands

```bash
# Build the entire workspace
cargo build --workspace

# Run unit tests only (fast, no I/O)
cargo test --workspace --lib

# Run all tests including integration tests
cargo test --workspace

# Run all tests including ignored benchmarks/spec stubs
cargo test --workspace -- --include-ignored

# Check formatting
cargo fmt -- --check

# Run clippy (treat warnings as errors — CI enforces this)
# --all-targets includes tests/benches so clippy warnings in test code are also caught.
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Build docs
cargo doc --workspace --no-deps

# Build the release binary
cargo build --bin issuerd --release

# Run the daemon (after building)
cargo run --bin issuerd -- daemon -c issuerd.toml

# Export the OpenAPI specification
cargo run --bin issuerd -- openapi -o openapi.json

# Run coverage report (requires cargo-tarpaulin)
cargo tarpaulin
```

### Helper Scripts

```bash
# Run tests with modes: unit | integration | ignored | all | fmt | clippy | doc | deny | audit | geiger
./scripts/test.sh [MODE]

# Setup dev environment (installs tools, builds, runs tests + clippy)
./scripts/setup.sh

# Run benchmarks
./scripts/bench.sh
```

### VS Code / rust-analyzer

`.vscode/` is gitignored, so this is a per-machine opt-in: to have rust-analyzer
run the same strict clippy on save that CI enforces, add a local
`.vscode/settings.json`:

```json
{
  "rust-analyzer.checkOnSave": {
    "command": "clippy",
    "extraArgs": ["--workspace", "--all-targets", "--all-features", "--", "-D", "warnings"]
  }
}
```

This makes the Problems tab match `cargo clippy --workspace --all-targets --all-features -- -D warnings`.

### Verification Tooling (static analysis & model checking)

Beyond fmt/clippy/test, the repo wires in four extra analysis tools, plus
in-repo fuzzing for the protocol parsers. The fuzz harness lives in `fuzz/` —
a detached cargo-fuzz workspace (own empty `[workspace]` table, like `lints/`,
so `cargo build --workspace` never builds it) with libFuzzer targets for the
pure `issuerd-protocol` parsing/validation functions and the core/token SPIFFE
parsers; run it with
`cargo +nightly fuzz run <target>` from `fuzz/` (needs
`cargo install cargo-fuzz` and a nightly toolchain; no CI job, run on demand).
The GitHub Actions layout:

- `.github/workflows/ci.yml` (push to `main` + PRs) — the per-commit gates:
  `cargo fmt --all -- --check`, `check --locked --all-targets --all-features`,
  `clippy --locked --all-targets --all-features -- -D warnings`,
  `doc --locked --workspace --no-deps`, `audit`,
  `deny check`, the web client (`npm ci` → `generate-api` → `npm run lint` →
  `npm run test` → `npm run build`), a `coverage` job (this IS the CI test run — there is no
  separate `cargo test` job: cargo-llvm-cov `--locked --workspace` runs the
  full unit + root integration suite instrumented, then
  `cargo test --doc` covers doctests, which llvm-cov cannot instrument on
  stable; Vitest `--coverage` for the web client; both reduced to shields.io
  endpoint-badge JSONs by `scripts/coverage_badges.py` and pushed to the
  `badges` branch on main — self-hosted badges, no external coverage service;
  Cobertura reports are uploaded to GitHub Code Quality for the native
  pull-request coverage rule; the lcov export and the web client's HTML report
  are uploaded as workflow artifacts), and an `openapi-sync` job that regenerates the spec and diffs
  it against the committed `webclientsrc/openapi.json`.
  Docker-dependent test suites skip gracefully here.
- `.github/workflows/changelog.yml` (PRs) — fails the PR unless it touches
  `CHANGELOG.md` or carries the `no-changelog` label (see "Picking Up Work").
- `.github/workflows/heavy.yml` (nightly at 03:17 UTC + push to `heavy/v0.5.0` for untagged release-gate rehearsal + manual
  `workflow_dispatch` + `workflow_call` from release.yml on `v*` tags) — the
  heavy Docker suites: federation vs Samba AD DC + OpenLDAP, the two-node
  cluster E2E, the Keycloak dual-target parity run
  (`ISSUERD_TEST_TARGET=both`), the real-Keycloak 26.7.1 migration/backend
  matrix (`tests/keycloak-migration/run.py`; all five target configurations,
  with per-backend sanitized evidence packed into one
  `keycloak-migration-evidence` artifact even on failure), the OIDF conformance
  suite (`tests/conformance/run.sh`; clones the pinned suite tag itself, packs
  `tests/conformance/results/` into one tarball and uploads it as the
  `conformance-evidence` artifact even on failure), and the release binary
  build (embeds the web client; release panics without `webclientsrc/dist`).
  Both evidence artifact types have a 30-day retention period.
- `.github/workflows/release.yml` (push of a `v*` tag) — the release pipeline:
  validates tag ↔ `[workspace.package] version` ↔ CHANGELOG section, then:
  Docker Hub gets per-arch images (`issuerd/issuerd:X.Y.Z-amd64` from the
  canonical Dockerfile; `:X.Y.Z-arm64` packed from the natively built
  linux-arm64 binary via `Dockerfile.prebuilt`) merged by the docker-manifest
  job into the
  multi-arch user tags (`:latest`, `:X.Y.Z`, `:X.Y`); Linux amd64 (extracted
  from the canonical Docker build; plus a best-effort glibc 2.28
  compatibility build via `Dockerfile.glibc228`), Linux arm64 (built natively on an
  `ubuntu-22.04-arm` runner — the unit suite runs there with cargo-llvm-cov
  coverage) and Windows binaries (amd64, plus arm64 built natively on a
  `windows-11-arm` runner) are packaged
  with SBOM + checksums via `scripts/package-release.sh`; a `macos-binary`
  job builds + runs the full workspace suite natively on a `macos-15` Apple
  Silicon runner and then packages the shipped macOS arm64 archive the same
  way, plus a macOS x86_64 (Intel) archive cross-compiled on the same runner
  and smoke- + unit-tested under Rosetta 2; the crates-io job
  runs `scripts/publish.py --real` for the whole workspace; the release job
  creates the GitHub Release (notes auto-extracted from CHANGELOG.md,
  build-provenance attestations). Publishing is the FINAL stage: the
  crates-io, docker, and docker-arm64 jobs ALL need the release job's gate
  (heavy suites + every platform build/test job), so a tag with failing
  tests never publishes crates or images; the publish jobs run side by
  side after the gate, and a late failure in any of them is recovered by
  a job-level re-run (crates.io uploads are resumable). docker-manifest
  and dockerhub-overview follow the per-arch pushes.
  Publish steps are gated on `env.ACT !=
  'true'` so the whole workflow can be rehearsed locally with nektos/act (see
  "Cutting a release" below).
- `.github/workflows/verification.yml` (push to `main` + PRs) — the extended
  tools below (flux is `continue-on-error` for now; the MIRAI job is disabled —
  hard-blocked upstream, see the tool notes; the dylint job is blocking).

| Tool | Purpose | Command | Notes |
|------|---------|---------|-------|
| cargo-audit | RUSTSEC advisory scan of Cargo.lock | `cargo audit` | justified ignores: `.cargo/audit.toml` |
| cargo-deny | advisories + licenses + bans + sources | `cargo deny check` | config: `deny.toml` |
| cargo-geiger | unsafe-code census | `cargo geiger --all-features` | informational report |
| cargo-fuzz | coverage-guided fuzzing (libFuzzer) of the `issuerd-protocol` and core/token SPIFFE parsers | `cargo +nightly fuzz run <target>` (from `fuzz/`) | detached workspace like `lints/` (never in the default build); targets: `fuzz/fuzz_targets/` (authorization/token request parsing, PKCE verify, SPIFFE ID, SPIFFE bundle, compact JWS, ID-JAG); no CI job — run on demand |
| dylint | log-hygiene policy lints (`lints/issuerd_log_hygiene`): 4 syntax-only + 2 type-aware (secret-typed values, unsanitized `username`) | `scripts/dylint.sh` (or `scripts/test.sh dylint`) | detached workspace + own pinned nightly (must predate rustc's `--env-set` removal — dylint#2078); discovered via `[workspace.metadata.dylint]`; deny-by-default lints; `dylint.toml` config knobs documented in the crate README |
| Kani | model checking of proof harnesses | `scripts/kani.sh` | harnesses: `#[cfg(kani)]` module in `issuerd-protocol/src/pkce.rs` — both green |
| Flux | refinement types | `scripts/flux.sh` | crates opt in via `[package.metadata.flux]`; annotations from the `flux-rs` git shim |
| MIRAI | abstract interpretation / panic lint | `scripts/mirai.sh` | annotations from `mirai-annotations` (no-op in normal builds) |

All workspace crates (and the root binary) declare `#![forbid(unsafe_code)]` —
zero `unsafe` by construction, so geiger shows the `:)` badge for every `issuerd-*`
crate; only third-party dependencies contain `unsafe`.

As-run status (Kani 0.68 / CBMC 6.11, cargo-flux c460561, WSL):

- **Kani: 2/2 harnesses verify green** under a 12 GiB memory limit (peak ~9.3
  GiB). `scripts/kani.sh` defaults `CARGO_PROFILE_DEV_OPT_LEVEL` to `3`; the
  unoptimized model needs ~21 GiB and exceeds the CI runner's budget. This does
  not change harness inputs, loop bounds, or enabled proof checks. CI pins Kani
  0.68.0, runs on both pull requests and pushes to `main`, and wraps the script
  in `/usr/bin/time -v` so hosted logs retain peak-memory and exit diagnostics.
  Hard-won harness
  rules, documented in `pkce.rs`: tiny fixed-array `&str` inputs only (never
  `String::from_utf8(Vec)` — symbolic lengths explode loop unwinding), explicit
  `#[kani::unwind]` on every harness (unbounded unwinding never terminates on
  `str::from_utf8`), no symbolic SHA-256, no `RandomState` HashMaps (symbolic
  SipHash keys). Kani also caught a real spec bug during bring-up: the
  plain-method property must include the RFC 7636 43–128 length guard.
- **Flux: green in CI in scoped mode.** The current driver still ICEs on
  ordinary iterator chains in full-crate runs (`flux-infer/src/projections.rs:382`
  on `issuerd-core::roles::expand_composites` — upstream
  [flux-rs/flux#1666](https://github.com/flux-rs/flux/issues/1666) — and
  `flux-infer/src/infer.rs:484` on `reconcile_group_memberships_indexed`; driver
  limitations, not code issues). The `verification.yml` job therefore checks
  only the annotated defs: `cargo flux check -p issuerd-core
  --only-check="def:models::SecondsNonZero"` (everything else is auto-trusted).
  The `SecondsNonZero` refinement annotations stay in place (inert under plain
  rustc); the job stays `continue-on-error` because flux installs from its
  `main` branch. The install step runs `scripts/flux-install.sh` — vendored
  from upstream `install.sh` @ 9fe62fab (SHA-256-pinned) with the anonymous
  `api.github.com/repos/Z3Prover/z3/releases/latest` resolution replaced by a
  pinned z3 release (`z3-5.3.3`) via direct release-asset URL: the API call
  intermittently returned 403 (rate limit) on shared runners, and
  `GITHUB_TOKEN` is scoped to this repository, so it cannot authenticate
  cross-repo API reads. After a flux bump that fixes #1666, widen back to bare
  `cargo flux` (full-crate) via `scripts/flux.sh`.
- **MIRAI: hard-blocked upstream, cannot run at all.** MIRAI pins
  `nightly-2025-01-10` (~rustc 1.86) and bakes it into the `cargo-mirai`
  binary, while this workspace requires rustc >= 1.95 — cargo refuses at
  resolve time (`rustc 1.86.0-nightly is not supported`). The CI job is
  therefore disabled in `verification.yml` (a comment block marks where it
  lived; the old definition is in git history). Re-add it once MIRAI bumps
  its pinned toolchain to >= 1.95.
- Kani/Flux/MIRAI are Linux/macOS-only; on Windows run them in WSL (needs
  `sudo apt-get install -y build-essential pkg-config libssl-dev libkrb5-dev`;
  MIRAI additionally needs `cmake clang`).
- The `kani`/`mirai` cfgs are declared via `[lints.rust] unexpected_cfgs` in the
  crate's `Cargo.toml` — keep the `check-cfg` list in sync when adding new
  cfg-gated verification modules.
- Flux/MIRAI/Kani config keys are build-time only and do not affect the daemon.

### Running the Daemon with a Visible Console Window (Windows)

When an agent starts the `issuerd` executable directly (e.g., `cargo run` or
`./target/debug/issuerd.exe`), the process inherits the agent's console. In
agent environments such as an AI CLI / VS Code extension host, that
console is hidden from the user, so the daemon runs without a visible window on
the desktop.

**Always start the development daemon through Windows Terminal (`wt.exe`)** so
that logs are visible in a real desktop window:

```powershell
# From the repository root, using the helper script
powershell -ExecutionPolicy Bypass -File scripts/start-issuerd-dev.ps1

# Release binary
powershell -ExecutionPolicy Bypass -File scripts/start-issuerd-dev.ps1 `
    -Binary target/release/issuerd.exe -Config issuerd.toml

# Equivalent one-liner (PowerShell)
Start-Process -FilePath "wt.exe" -ArgumentList "cmd", "/k", `
    "cd /d C:\dev\issuerd && target\debug\issuerd.exe daemon -c issuerd.toml"
```

`scripts/start-issuerd-dev.ps1`:
- Resolves the binary and config paths relative to the repository root.
- Locates `wt.exe` (app execution alias or packaged executable).
- Opens a Windows Terminal tab running `cmd /k` so the window stays open and
  errors remain visible.
- Falls back to `Start-Process cmd.exe -WindowStyle Normal` if `wt.exe` is
  missing, but that fallback may not produce a visible window on systems where
  Windows Terminal is not the default terminal.

**What does not work reliably from the agent context:**
- `cargo run --bin issuerd -- daemon -c issuerd.toml` — output is captured
  by the agent; no desktop window.
- `Start-Process -FilePath target/debug/issuerd.exe` — may attach to the
  hidden parent console and show no window.
- `cmd /c start ...` — hangs or fails to start the program when invoked from
  the non-interactive agent shell.

**Tested on:** Windows 11 Pro 25H2 with Windows Terminal 1.24. The visible
window can be verified programmatically by enumerating top-level windows owned
by `WindowsTerminal.exe`; the tab title contains the issuerd command line.

### Manual Local Testing on Windows (In-Memory Provider + TLS)

For manual browser-driven testing on Windows, run the daemon against the
`issuerd.test.internal` domain instead of bare `localhost`:

- `issuerd.test.internal` is aliased to `127.0.0.1` in this machine's hosts
  file (`C:\Windows\System32\drivers\etc\hosts`).
- TLS uses a local self-signed development certificate
  `certs/issuerd.test.internal.crt` / `certs/issuerd.test.internal.key`
  (SAN covers `issuerd.test.internal` and `*.issuerd.test.internal`;
  the `certs/` directory is gitignored — generate the certificate on each
  machine that needs it). These are the same paths used by
  `ServerConfig::generate_example()` and `examples/issuerd.example.toml`.
- The root `issuerd.toml` dev rig uses the in-memory provider (no
  `[storage]` section) and plain HTTP. To run manual tests over HTTPS, add the
  `[tls]` section and switch `issuer_url` to the domain:

  ```toml
  issuer_url = "https://issuerd.test.internal:8080"

  [tls]
  cert_path = "certs/issuerd.test.internal.crt"
  key_path = "certs/issuerd.test.internal.key"
  ```

  Then browse to `https://issuerd.test.internal:8080`. The certificate is
  self-signed, so either trust it in the OS/browser certificate store or
  accept the browser warning.

**Test apps on other domains:** `app1.issuerd.test.internal` and
`app2.issuerd.test.internal` are also hosts-aliased to `127.0.0.1`, and the
wildcard SAN covers them — serve a test SPA over HTTPS with the same cert
(e.g. `npx http-server -S -C certs/issuerd.test.internal.crt -K certs/issuerd.test.internal.key -p 3443`).
Serve over HTTPS, not plain HTTP: a non-`localhost` name over HTTP is not a
browser secure context, so `crypto.subtle` (PKCE S256) is unavailable. Cross-origin
apps also need their origin in `[cors] allowed_origins` and the client
`redirect_uris`/`web_origins`. Hosts substitution is sufficient for domain
separation — origins, cookies, CORS, redirect-URI matching and TLS SAN all key
off the hostname string. Note: hosts has no wildcards, and Docker containers
bypass it (use the compose stack's Bind9 there).

**Mailpit (dev SMTP sink):** `tools/mailpit.exe` (gitignored via `/tools/`).
Run it: SMTP on `127.0.0.1:1025` (no auth/TLS), web UI + REST API on
`http://127.0.0.1:8025` (`GET /api/v1/messages`). This is the manual-verify
target for the email feature (verification and reset-credentials mails).
Quick SMTP probe without any SDK:
`curl.exe --url smtp://127.0.0.1:1025 --mail-from a@b.c --mail-rcpt d@e.f -T msg.eml`.

**Python on this host:** Python 3.14 is installed and available as `python`
(and via the `py` launcher). The `python3` alias on PATH is still a
WindowsApps stub — do not rely on it. For scripting, `python`,
`curl.exe`, Node 24 (global `fetch`), and PowerShell are all available.

### Docker Compose Stacks

The repository ships five compose stacks:

- **`docker-compose.yml`** (root) — the **local demo stack**: `docker compose up` **pulls the published image** `issuerd/issuerd:latest` (no build tools needed — a fresh clone with only Docker installed just downloads it) and starts a single-node Issuerd (project `issuerd-demo`) with PostgreSQL + Redis, the embedded web consoles on `http://localhost:8080/admin/console` (admin/admin), and the demo realm `myrealm` (alice/changeme). Provisioning comes from `examples/provision.demo.yaml` (mounted as `/etc/issuerd/provision.yaml`; server config: `examples/issuerd.demo.toml`) — it must create the master realm explicitly, because the automatic master-realm bootstrap only runs for the in-memory/JSON/SQLite backends. This is the quickstart for people evaluating the project. Contributors build from local sources with the `docker-compose.from-source.yml` override: `docker compose -f docker-compose.yml -f docker-compose.from-source.yml up --build`.
- **`docker-compose.integration.yml`** — the **reference implementation test environment** (below).
- **`docker-compose.cluster.yml`** — the two-node cluster demo (see the next section).
- **`tests/conformance/docker-compose.yml`** — the **hermetic OIDC conformance environment** (below).
- **`tests/perf/docker-compose.perf.yml`** — the **isolated k6 performance benchmark stack** (below).

### Docker Compose for Integration Testing

`docker-compose.integration.yml` defines the **reference implementation test environment**.  
It includes a real Keycloak instance so that agents can compare protocol behavior, JSON shapes, and API responses against a proven baseline.

```bash
# Start the full integration test stack
docker compose -f docker-compose.integration.yml up -d

# Services:
#   - postgres:5432           (PostgreSQL 15)
#   - issuerd-postgres:5432 (Dedicated PostgreSQL for the Issuerd daemon, exposed on host 5433)
#   - redis:6379              (Redis 7)
#   - keycloak:8080           (Reference Keycloak 24.0, exposed on host 8081)
#   - bind9:53                (Local DNS on host 127.0.0.1:5533, static IP 172.30.0.2)
#   - samba-dc:389            (Samba AD DC — LDAP + Kerberos KDC)
#   - openldap:1389           (OpenLDAP generic schema)
```

**Agent notes**:
- Agents are allowed to run `docker` commands (e.g., `docker compose -f docker-compose.integration.yml up -d`, `docker exec`, `docker logs`) when needed for integration testing or reference validation.
- Always prefer **unit tests** that require no Docker. Use the compose stack only for integration tests or when explicitly validating against Keycloak behavior.
- When referencing Keycloak JSON, keep a small sample inline in the test file rather than depending on a running container for pure unit tests.
- The compose stack uses static IPs on the `test` network (`172.30.0.0/16`). `bind9` is pinned to `172.30.0.2` and copies the read-only Windows bind-mount config into `/var/cache/bind` at startup so the `bind` user can read it.
- `samba-dc` persists its generated `smb.conf` and `krb5.conf` in the `samba-data` volume and restores them on every start, so the container survives `docker compose down`/`up` cycles.
- The integration stack pins the explicit compose project name `issuerd` (decoupled from the checkout directory name; renaming from the old implicit project orphans the old volumes — recreate them with `docker compose -f docker-compose.integration.yml up -d` once); the root demo stack uses its own `issuerd-demo` project, so the two never collide.

### Cluster Stack (Multi-Node Demo)

`docker-compose.cluster.yml` (separate project `issuerd-cluster`) runs **two Issuerd nodes behind an nginx LB** sharing PostgreSQL + Redis — see `docs/CLUSTERING.md`.

```bash
# Build (root Dockerfile) and start: postgres + redis + issuerd-1/2 + lb
docker compose -f docker-compose.cluster.yml up -d --build

# LB endpoint: http://localhost:8088 (nodes also on loopback-only 18081/18082)
# Provisioned: realm demo (demo/demo123), master (admin/admin)

# Docker E2E suite against the running stack (skips unless the env var is set)
ISSUERD_CLUSTER_E2E=1 cargo test --test integration cluster_e2e

docker compose -f docker-compose.cluster.yml down -v
```

Multi-node contract: `cluster.enabled = true` requires PostgreSQL storage and Redis at boot. Signing keys live in the `signing_keys` table and are shared by all nodes (JWKS refresh via storage polling). `issuer_url` must be the LB URL, identical on every node.


### Conformance Stack (Hermetic OIDC Conformance Suite)

`tests/conformance/docker-compose.yml` (separate project `issuerd-conformance`) runs the OpenID Foundation Conformance Suite against Issuerd in a **fully isolated network** (`internal: true` — no internet at runtime), with bind9 as the only DNS (`conformance.test` zone, no forwarders) and TLS everywhere from a local root CA (`pki/gen-certs.sh`). The suite runs **pristine** (unpatched JAR built in-docker from the `conformance-suite/` clone, native Spring Boot HTTPS; the only deviation is the root CA in the JVM truststore at container start).

```bash
# One-time prerequisite: clone the suite (gitignored)
git clone https://gitlab.com/openid/conformance-suite.git tests/conformance/conformance-suite
cd tests/conformance/conformance-suite && git checkout release-v5.3.6

# Run everything (builds images, generates PKI, bootstraps, runs all plans, exports reports)
cd tests/conformance && docker compose up        # interactive
./run.sh                                         # CI: exit code + teardown; exports
                                                 # DOCKER_HOST_UID/GID=id -u/g on Linux
                                                 # (GH runner is 1001, not 1000) and
                                                 # dumps stack logs on failure
./run-focus.sh oidcc-refresh-token               # single Basic OP module
```

Results land in `tests/conformance/results/` (gitignored). Full guide: `tests/conformance/README.md`; per-module results: `tests/conformance/COVERAGE.md`. Static IPs on `172.31.0.0/16` — bind9 `.2`, pki-init `.3`, mongo `.10`, suite `.11`, op `.12`, conformance-run `.13`, test-runner `.14`, cdn-shim `.15` (every service is pinned: an exited one-shot releases its address and a dynamic allocation could otherwise squat on a reserved IP); Docker does not publish ports on `internal` networks, so all host interaction goes through `docker compose exec`. bind9 additionally answers the six CDN hostnames the suite web UI references, mapped to the `cdn-shim` nginx container serving the vendored mirror in `tests/conformance/cdn-shim/` (re-vendor with `cdn-shim/fetch.sh`) — all other external names stay REFUSED.

### MCP Conformance Rig (selected scenarios)

`tests/mcp-conformance/` runs the official `modelcontextprotocol/conformance` harness against the real daemon. `run.sh` builds the ignored upstream clone (pin `c37eec8`), provisions the realm, runs the selected scenarios, and tears down its daemon and auth proxy. The two-lane rig uses direct authorization/metadata/DPoP scenarios with browser login automation and a streaming Bearer-injection proxy for core MCP server scenarios. The proxy token is minted by a real authorization-code + PKCE flow for the exact canonical MCP resource; no admin-token shortcut or production security downgrade is used. The current allowlist is `server-initialize`, `tools-list`, `resources-list`, `completion-complete`, and `dns-rebinding-protection`, plus the full `authorization` trio. `server-stateless` and fixture-specific scenarios remain investigation items, not hidden expected failures. See `tests/mcp-conformance/README.md` for topology, evidence, and limitations; this is not an OIDF-MCP certification claim.

### Performance Benchmark Stack (k6 vs Keycloak)

`tests/perf/docker-compose.perf.yml` (separate project `issuerd-perf`) runs **k6 load scenarios against Issuerd and a reference Keycloak 26.7** under identical Docker CPU/memory limits, in a fully isolated network (`internal: true`, static IPs on `172.34.0.0/24`, no publishing anywhere — unlike `rig/`, which uses frpc). All images must be local before `up`; k6 scripts import only local files and disable usage reporting.

```bash
# One-time: build the benchmark image from HEAD, generate the KC realm import,
# and build the optimized production Keycloak image (kc.sh build → start --optimized)
docker build -t issuerd:perf -f Dockerfile .          # from the repo root
cd tests/perf && python scripts/gen_kc_realm.py
docker compose -f docker-compose.perf.yml build keycloak

./scripts/run.sh up-issuerd medium && ./scripts/run.sh up-kc medium
./scripts/run.sh smoke issuerd && ./scripts/run.sh smoke keycloak   # all PASS first
./scripts/run.sh seed-issuerd 1000 true                     # user0001..user1000 pool (KC gets it from the import)
export RUN_ID=$(date +%Y%m%d-%H%M%S)
./scripts/run.sh matrix issuerd medium && ./scripts/run.sh matrix keycloak medium
python scripts/charts.py results/                       # PNGs → docs/images/perf/, digest → results/digest.json
./scripts/run.sh wipe                                   # full reset (volumes deleted)
```

- Tiers (app-container limits via `ISSUERD_CPUS`/`ISSUERD_MEM`, `KC_CPUS`/`KC_MEM`): small 1 CPU/512 MiB, medium 2/1 GiB, large 4/2 GiB; PostgreSQL fixed at 2 CPU/2 GiB, k6 at 4/2 GiB.
- Scenarios (`tests/perf/k6/scenarios/`): discovery, client_credentials, password_grant (distinct-user pool), userinfo, introspect, auth_code_flow (PKCE), **dpop** (proofs minted in k6 via WebCrypto ES256 — jti single-use, ath on userinfo), **ciba** (bc-auth → approve → poll), admin_users (provisioning rate / seeding). All scenarios run against both targets — Keycloak 26.7 supports DPoP and CIBA by default. CIBA approval differs per server (it is out of spec): issuerd approves via its REST `ext/ciba/approve` with the user's SSO cookie; Keycloak has no such endpoint, so the `ad-simulator` container (`tests/perf/ad-simulator/`, python:3.12-alpine on 172.34.0.14) auto-approves through KC's `ciba-http-auth-channel` SPI + CIBA callback, and the KC poll is paced by a fixed, disclosed 200 ms modeled device-approval latency (the auth session only becomes visible to KC's callback once bc-auth commits — an instant first poll always loses that race and pays the 5 s slow_down interval).
- `run.sh scenario` wraps every run with `stats_sampler.sh` (docker stats → JSONL) and writes k6 summary JSON into `results/<RUN_ID>/`; `run.sh sizes <label>` snapshots DB/table sizes, row counts, log bytes, image sizes into `sizes.txt`.
- Published numbers live in `docs/PERFORMANCE.md` — regenerate them only from real runs of this stack; never hand-edit.
- `up-kc` applies `kcadm update realms/master -s sslRequired=NONE` after boot (the master realm otherwise rejects the admin-cli grant over internal HTTP); Keycloak runs the **optimized production build** + PostgreSQL — `tests/perf/keycloak/Dockerfile` bakes `db=postgres`/health/metrics via `kc.sh build` and the container runs `start --optimized --hostname=http://keycloak:8080` (hostname v2 full-URL form; a bare hostname would force https://…:8443 frontend URLs and break the plain-HTTP rig). Health/metrics are on the KC 25+ management port (:9000), admin bootstrap uses `KC_BOOTSTRAP_ADMIN_USERNAME/PASSWORD`, and `up-kc` also starts the CIBA `ad-simulator`.

### Federation Integration Tests (Samba DC + OpenLDAP)

Federation integration tests validate LDAP and Kerberos against real directories.

**Samba DC** (primary target) — `docker compose -f docker-compose.integration.yml up -d samba-dc`
- Provides LDAP on `localhost:389` and Kerberos KDC on `localhost:88`.
- Domain: `TEST.ISSUERD.LOCAL`
- Admin bind DN: `CN=Administrator,CN=Users,DC=test,DC=issuerd,DC=local`
- Admin password: `AdminPass123!`
- Test users: `testuser` / `Password123!`, `testuser2` / `Password123!`
- Test group: `developers` (with `testuser` as member)
- Tests live in `tests/integration/federation_samba.rs`.
- Tests skip gracefully at runtime if the container is not reachable.

**Windows Server Active Directory** (tertiary target) — your own AD DS lab
- Requires a reachable Windows Server with AD DS (LDAP on 389, LDAPS on 636 for password writes).
- No lab values are hardcoded: connection details come from the environment via `AdLab` (`tests/harness/mod.rs`):
  - Required: `ISSUERD_TEST_AD_HOST`, `ISSUERD_TEST_AD_BIND_CREDENTIAL`
  - Optional: `ISSUERD_TEST_AD_BASE_DN` / `_USERS_DN` / `_GROUPS_DN` / `_BIND_DN` / `_ADMIN_DN` (defaults mirror the `test.issuerd.local` layout), `ISSUERD_TEST_AD_ADMIN_PASSWORD`, `ISSUERD_TEST_AD_VM_NAME` / `_VM_SNAPSHOT` (Hyper-V reset, load test only)
- Expected fixture content: users `testuser` / `Password123!`, `testuser2` / `Password123!`; group `developers` (with `testuser` as member).
- Tests live in `tests/integration/federation_ad.rs`.
- Tests are marked `#[ignore]` by default and skip when the lab is unconfigured/unreachable; run with `cargo test --test integration federation_ad -- --ignored`.

**OpenLDAP** (secondary target) — `docker compose -f docker-compose.integration.yml up -d openldap`
- Provides LDAP on `localhost:1389`.
- Admin bind DN: `cn=admin,dc=test,dc=issuerd,dc=local`
- Admin password: `admin`
- Tests live in `tests/integration/federation_ldap.rs`.
- Tests are marked `#[ignore]` by default.
- The container starts with an **empty directory** (no seed users by default, memberof+refint overlays preloaded). Seed the test fixtures first: `./scripts/seed-openldap.sh` (idempotent; adds ou=users/ou=groups, testuser/testuser2 with `Password123!`, and the `developers` group with testuser as member).

```bash
# Primary federation tests (skip gracefully if Samba DC is down)
cargo test --test integration federation_samba

# Secondary federation tests (ignored by default)
cargo test --test integration federation_ldap -- --ignored
```

### Large-Scale Federation Load Tests

Load tests create large directory populations (Samba: **20,000 users**; OpenLDAP/AD: **100,000 users**; **1,000 groups** each), synchronize them into Issuerd backed by **PostgreSQL**, and validate login, group changes, user disable, and password changes.

These tests are gated by the `ISSUERD_FEDERATION_LOAD_TEST` environment variable and are **not** run by default.

| Env value | Test file | What it does |
|-----------|-----------|--------------|
| `samba` | `tests/integration/federation_load_samba.rs` | Reset Samba DC container, LDIF-import 20k users + 1k groups, sync, sample logins, group changes, disable, password change |
| `openldap` | `tests/integration/federation_load_openldap.rs` | Reset OpenLDAP container, LDIF-import 100k users + 1k groups, same validation (blocked — image unavailable) |
| `ad` | `tests/integration/federation_load_ad.rs` | Reset the AD lab Hyper-V VM (`ISSUERD_TEST_AD_VM_NAME` / `_VM_SNAPSHOT`), create 100k users + 1k groups via direct LDAP adds, same validation |
| `all` | All of the above | Run sequentially |

```bash
# Prerequisites
docker compose -f docker-compose.integration.yml up -d postgres

# Samba DC load test
set ISSUERD_FEDERATION_LOAD_TEST=samba
cargo test --test integration federation_load_samba

# OpenLDAP load test
set ISSUERD_FEDERATION_LOAD_TEST=openldap
cargo test --test integration federation_load_openldap

# AD load test (Windows + Hyper-V + ISSUERD_TEST_AD_* env vars required)
set ISSUERD_FEDERATION_LOAD_TEST=ad
cargo test --test integration federation_load_ad
```

**Important notes:**
- These tests reset their target environments (docker compose down -v / Hyper-V snapshot restore).
- Samba test: 20k users via chunked LDIF import, passwords for the first 200 users, 5 sample logins (LDAP binds against Samba are slow).
- AD test: 100k users via concurrent LDAP adds (5 tasks), passwords for 300 sample users over LDAPS, 100 sample logins, 50 password changes.
- PostgreSQL must be running and accessible at `postgres://issuerd:issuerd_secret@localhost:5432/issuerd`.
- For AD, LDAPS on the lab host (port 636) is required for password-related tests. If LDAPS is unavailable, password tests are skipped but sync and group tests still run.

**System dependency for Kerberos builds on Unix:**
- Debian/Ubuntu: `libkrb5-dev`
- RHEL/CentOS: `krb5-devel`
- Windows builds disable Kerberos via `cfg(unix)` gating; `KerberosFederationProvider` returns `NotSupported` on Windows.

**System dependency for WebAuthn (openssl) builds:**
`webauthn-rs` hard-depends on OpenSSL via `webauthn-rs-core` (no feature gate). On Unix it links the system OpenSSL as before. On Windows, `issuerd-auth-flow` references `openssl` with the `vendored` feature (target-gated), which builds OpenSSL from source and therefore requires:
- a **native Windows perl** (e.g. Strawberry Perl) on `PATH` — Git Bash's MSYS perl is rejected by OpenSSL's `Configure` ("doesn't produce Windows like paths"), and
- the **MSVC build tools** environment (`vcvars64.bat`, provides `cl`/`nmake`).

This dev host keeps a **portable Strawberry Perl** at `tools/strawberry-perl/` (gitignored via `/tools/`; fetch the `-portable.zip` from https://strawberryperl.com/releases.json and extract it there — no installer, no system changes). Any native perl on `PATH` works too.

Run cargo commands that (re)build `openssl-sys` through `scripts/with-native-env.cmd`, which puts `tools\strawberry-perl\perl\bin` on `PATH` and calls `vcvars64.bat` (override the VS path via the `VCVARS64` env var):

```bash
# From Git Bash — note the //c, MSYS converts a bare /c
cmd.exe //c scripts\with-native-env.cmd cargo test --workspace
```

Plain `cargo build/test` works in any shell too: the committed `.cargo/config.toml` pins `OPENSSL_SRC_PERL` to `tools/strawberry-perl/perl/bin/perl.exe` (a pre-existing env var takes precedence), and cc-rs/openssl-src locate the MSVC tools even without vcvars. Because the build fingerprint tracks the compiler environment, the first build in a different shell flavor (Git Bash vs Developer Prompt vs wrapper) triggers a one-time ~5-minute OpenSSL rebuild — it succeeds instead of failing. If `tools/strawberry-perl` is missing you get `Command 'perl' not found`; extract the portable zip there or use the wrapper. Unix CI/dev machines need none of this.

---

## Code Style Guidelines

### Formatting

Enforced by `rustfmt.toml`:
- `max_width = 100`
- `chain_width = 80`
- `fn_call_width = 80`
- `reorder_imports = true`
- `reorder_modules = true`

### Clippy

Enforced by `clippy.toml`:
- `cognitive-complexity-threshold = 25`
- `type-complexity-threshold = 300`
- `avoid-breaking-exported-api = false`

CI runs: `cargo clippy --locked --all-targets --all-features -- -D warnings`

### Naming & Module Conventions

- ID types are newtype wrappers: `RealmId(String)`, `UserId(String)`, etc.
- Error type is `IssuerdError` (defined in `issuerd-core`). All crates return `Result<T, IssuerdError>`.
- Traits are defined in `issuerd-core` and implemented downstream:
  - `Storage` → `issuerd-storage`
  - `CryptoProvider` → `issuerd-token`
  - `DistributedCache` → `issuerd-cluster`
  - `Authenticator`, `RequiredAction`, `IdentityProvider` → `issuerd-auth-flow` / `issuerd-federation`
- Module re-exports in `lib.rs` use `pub mod` for all public submodules.
- Use `///` for item documentation and `//!` for module-level documentation.

### Error Handling Patterns

- Library crates use `thiserror`:
  ```rust
  #[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
  pub enum IssuerdError {
      #[error("invalid request: {0}")]
      InvalidRequest(String),
      #[error("unauthorized client")]
      UnauthorizedClient,
      // ...
  }
  ```
- `IssuerdError` provides `oauth_error_code()`, `http_status()`, and `to_oauth2_error()` for protocol mapping.
- Application/bootstrap code may use `anyhow` for error propagation.

### Logging Conventions

All logging goes through `tracing` (dependencies' `log`-facade records are bridged in via `tracing-log` at startup).

**Levels**

| Level | Use for | Examples |
|-------|---------|----------|
| ERROR | Unexpected internal failures needing operator action | storage/crypto failure, token issuance failure, SMTP outage, 5xx responses, background-task crash |
| WARN | Handled but security-relevant or degraded | wrong password, invalid/expired token, client-auth failure, brute-force counter write failure, fail-open degradation, provider unreachable, malformed operator config |
| INFO | Lifecycle and significant business events only | startup/shutdown, listen addr, realm/user/client created, key rotated, sync completed (counts), login success |
| DEBUG | Per-request flow decisions, step transitions | mapper evaluation, flow branch choices, per-probe readiness |
| TRACE | Hot-path / per-record dumps | per-user sync rows, LDAP entry dumps |

**Structure** — dynamic values are structured fields (`field = %v`), never interpolated into the message; errors always as `error = %e` (preserve the anyhow/source chain); no `?struct` Debug dumps of maps/models that may contain secrets.

**Secrets — never logged at any level:** passwords, hashes, client secrets, TOTP secrets/codes, email one-time codes, action/reset tokens, access/refresh/ID tokens, authorization codes, DPoP proofs, client assertions, Kerberos/SPNEGO blobs, private keys, cookies/Authorization headers, connection URLs containing passwords. Request spans record only the URL **path** — never the query string, which carries credentials on GET flows.

**Identifiers & PII** — session IDs and credential IDs: DEBUG at most, never in span fields. Usernames: allowed in security WARN events, but must be sanitized with `issuerd_core::utils::sanitize_log_str` (strips control chars → no log-injection). Email addresses: allowed in deliberate mail-lifecycle logs/spans only. Client IPs: not in per-request span fields; allowed as an explicit field on security WARN events.

**Spans** — every `#[instrument]` skip list must cover: `state`, `headers`, `body`/`body_bytes`, `params`/`query`, `Path(...)` args carrying session/credential ids, and `ClientIp`/IP args. `fields(...)` may carry `realm`, `client_id`, `authenticator` — never secrets/PII beyond the policy above. No dead (never-recorded) fields.

---

## Testing Instructions

### Testability Rule (Strict)

> Every public function must be testable without network I/O or database.

Achieved by:
- All storage via `dyn Storage` trait → `InMemoryStorage` in tests
- All crypto via `dyn CryptoProvider` trait → mock implementations in tests
- All cache via `dyn DistributedCache` trait → `InMemoryCache` in tests
- Protocol parsing is pure functions (no traits needed)

### Testing Tools & Patterns

| Tool | Use Case |
|------|----------|
| `mockall` | Mock async traits (`Storage`, `CryptoProvider`, etc.) |
| `rstest` | Parameterized / table-driven tests |
| `proptest` | Property-based tests (serialization roundtrips, ID parsing) |
| `testcontainers` | PostgreSQL / Redis / LDAP integration tests |
| `InMemoryStorage` | HashMap-backed `Storage` for fast unit tests |
| `reqwest` | HTTP client for integration tests against running server |

### Test Organization

- Unit tests live in `#[cfg(test)]` modules at the bottom of the same source file.
- Integration tests live in `tests/integration/` at workspace root, declared via `tests/integration.rs`.
- Unit tests only: `cargo test --workspace --lib` (fast, no I/O).
- `cargo test --workspace` runs unit tests + root integration tests together.
- Run E2E tests only: `cargo test --test integration` (< 30 seconds, no Docker).
- Run ignored benchmarks/spec-conformance stubs: `cargo test --test integration -- --ignored`.

### Dual-Target Integration Tests (Keycloak Compatibility)

A subset of integration tests (`oidc_discovery`, `oauth2_grants`, `token_lifecycle`, `token_validation`) are parameterized to run against both Issuerd (in-process) and a real Keycloak 24.0 container.

| Environment variable | Behaviour |
|----------------------|-----------|
| `ISSUERD_TEST_TARGET=issuerd` (default) | Run only against in-process Issuerd |
| `ISSUERD_TEST_TARGET=keycloak` | Run only against Keycloak on `localhost:8081` |
| `ISSUERD_TEST_TARGET=both` | Run against both targets sequentially |

```bash
# Fast default — no Docker needed
cargo test --test integration

# Against Keycloak (requires `docker compose -f docker-compose.integration.yml up -d` first)
ISSUERD_TEST_TARGET=keycloak cargo test --test integration

# Full conformance — both targets
ISSUERD_TEST_TARGET=both cargo test --test integration
```

**Keycloak setup**:
```bash
docker compose -f docker-compose.integration.yml up -d keycloak
# Wait for http://localhost:8081/health/ready to return 200
```

Keycloak uses an embedded H2 database in dev mode, so no PostgreSQL init is required.

**Differences documented in**: `tests/KEYCLOAK_DIFFS.md`

### Real Keycloak migration acceptance

`tests/keycloak-migration/run.py` (Python stdlib) is the unattended mixed-credential
realm-migration gate. Its default lane provisions a real Keycloak 26.7.1 realm
through the Admin API (including `unmanagedAttributePolicy=ADMIN_EDIT` through
`/users/profile`), verifies source logins and claims, stops Keycloak, runs
`kc.sh export --users realm_file`, checks read-only PostgreSQL credential and
attribute oracles, then imports into a fresh Issuerd target through
`partialImport`. It never writes target rows directly.

```bash
python3 tests/keycloak-migration/run.py --backend in-memory
python3 tests/keycloak-migration/run.py --backend json-file
python3 tests/keycloak-migration/run.py --backend sqlite
python3 tests/keycloak-migration/run.py --backend postgres
python3 tests/keycloak-migration/run.py --backend postgres-redis
```

The matrix covers mixed Argon2id/PBKDF2 rows with per-user work parameters, all
nine supported mappers, default/optional scopes, confidential/public clients,
composite roles, group/non-member behavior, wrong/disabled/no-password/history
negative cases, PKCE and UserInfo. Durable targets restart and repeat logins; the
last mode repeats them on a second PostgreSQL+Redis node. Read-only oracles prove
that login and a single ordinary password change do not rewrite other imported
hashes. `--synthetic` is explicitly not Keycloak-produced evidence. `--fixture`
accepts an independently sanitized export with the documented manifest and
local-only `0600` secret input; never use production exports or secrets.

Raw exports, credentials, configs, database files and unredacted logs are removed.
Only sanitized JSON/JUnit and redacted logs under the gitignored
`tests/keycloak-migration/results/` remain. The heavy workflow runs this real
matrix nightly and for releases and publishes one 30-day
`keycloak-migration-evidence` artifact; see `tests/keycloak-migration/README.md`.

### Coverage

- **Preferred fast tool:** `cargo-llvm-cov`
  - Install: `cargo install cargo-llvm-cov`
  - Single-crate lib check: `cargo llvm-cov -p <crate> --lib --summary-only`
  - Instant re-report (no test re-run): `cargo llvm-cov report -p <crate> --summary-only`
  - HTML output: `cargo llvm-cov -p <crate> --lib --html`
  - Why it is faster: `-p <crate>` scopes compilation to one crate; `--lib` skips integration tests, binaries, and examples; LLVM instrumentation is faster than tarpaulin's ptrace/dyninst approach.
  - **Workspace per-crate summary:**
    ```bash
    # Run unit tests with instrumentation and show per-file summary
    cargo llvm-cov --workspace --lib --summary-only

    # Export JSON for custom per-crate aggregation
    cargo llvm-cov --workspace --lib --json --summary-only > cov.json

    # Aggregate per-crate numbers (requires Python)
    python scripts/aggregate_cov.py cov.json
    ```
    The JSON output contains per-file coverage data that can be aggregated by crate prefix (e.g. `crates/issuerd-core/src/...`). Note that `--lib` excludes Docker-dependent integration tests, so `postgres.rs`, `redis_cache.rs`, and similar I/O modules will report 0% in this view.
- **Legacy tool:** `cargo-tarpaulin` with LLVM engine.
  - Config: `tarpaulin.toml`
  - Outputs: HTML, XML (Cobertura), LCOV, stdout.
- Gate: the CI coverage job fails when the **workspace-wide** line coverage drops below **90%** (`cargo llvm-cov ... --fail-under-lines 90`; baseline ~95%, current number on the `badges` branch). Per-crate numbers vary — the Docker-backed crates (`issuerd-storage`, `issuerd-cluster`) and the root binary sit below 90% in CI because Docker-dependent suites skip there; keep the other crates at ≥90%.

---

## Crate-Specific Notes

### `issuerd-core` — Foundation

- Contains **only** data types, traits, errors, and utilities. **No I/O, no async runtime dependencies.**
- Key exports: `IssuerdError`, `OAuth2Error`, `RealmId`, `UserId`, `ClientId`, `SessionId`, `KeyId`, `Storage`, `CryptoProvider`, `DistributedCache`, `Authenticator`, `IdentityProvider`, `EventListener`, `TokenService`, `AuthContext`, `Challenge`, `AuthStepResult`, `RequiredAction`, `RequiredActionResult`, `Pagination`, `EventQuery`.
- Typestate exports (`issuerd_core::typestate`): `TypedAuthContext`, `TypedSession`, `TypedFlowResult`, `TypedChallenge`, `AuthState`, `SessionState`, `ChallengeKind`, `ActionState`, `PendingState`, `AuthRequestState`, plus marker types (`AnonymousState`, `AuthenticatedState`, `SessionAnonymous`→`SessionExpired`, `ActionsPending`/`ActionsCleared`, `LoginFormKind`/`OtpFormKind`/`WebAuthnKind`/`RedirectKind`/`CookieKind`). Realm-bound authentication helpers: `RealmBound<T>`, `AccountSessionGuard`, `SafeRedirectTarget`.
- Models: `Realm`, `User`, `Client`, `Role`, `Group`, `Credential`, `UserSession`, `Consent`, `IdentityProviderConfig`, `FlowConfig`, `Event`, `AdminEvent`, `JwkSet`, `Jwk`, `IntrospectionResponse`, `LogoutToken`, etc.
- **UTC timestamps:** public models use `Timestamp`, backed by `time::OffsetDateTime` and normalized to UTC. Its Serde and conversion methods preserve the legacy chrono RFC 3339 (0/3/6/9 fractional digits) and Unix seconds/milliseconds/microseconds contracts. SQL rows convert through `OffsetDateTime`; SQLite binds use the legacy `+00:00` text format so mixed old/new rows keep their ordering semantics.
- Client scopes: `client_scope.rs` (`ClientScope`, `ProtocolMapper`, `MapperType`, `ScopeMappings`, `ClaimTarget`, `mapper_config` keys, `builtin_client_scopes`, `DEFAULT_DEFAULT_SCOPES`/`DEFAULT_OPTIONAL_SCOPES`) and `roles.rs` (`expand_composites`, `effective_user_roles`, `effective_group_roles`) hold the mapper/role-resolution vocabulary shared by issuerd-server and issuerd-admin-api.
- Federated client foundations: `ClientAuthenticatorType::FederatedJwt` uses the `federated-jwt` wire spelling, `ClientIdentifier` accepts up to 2048 UTF-8 bytes, federated service-account usernames use the internal client UUID, and `Client::log_label` keeps direct SPIFFE IDs and all federated client identifiers out of routine logs. Existing clients retain their service-account username and log-label conventions. `spiffe.rs` also provides the shared pure client/provider binding check and storage-backed duplicate validation used by Admin, provisioning, and partial import; `Client::log_label_for` applies the same convention before a client is fully assembled.

### `issuerd-protocol` — Pure Functions

- Parse and validate OIDC/OAuth2 request parameters.
- **No async, no DB, no I/O.** Input `HashMap`/JSON, output `Result<T, IssuerdError>`.
- Modules: `authorization`, `token`, `discovery`, `introspection`, `pkce`, `ciba`, `device`, `error`, `utils`.

### `issuerd-auth-flow` — Flow Engine

- State machine of pluggable authentication steps.
- `FlowExecutor` takes a `PluginRegistry` and executes flows.
- `AuthContext` is a plain struct — construct any test scenario directly.
- `PluginRegistry` trait -- resolves authenticators and required actions at runtime.
- **Typestate shell:** `TypedFlowExecutor` wraps `FlowExecutor` and returns `FlowOutput` (typed `Success`/`Challenge`/`Failure`). All internal flow logic remains in Layer 1 (`FlowExecutor`); Layer 2 adds zero-cost compile-time proofs at the boundary.

### `issuerd-token` — JWT Engine

- `TokenManager<C: CryptoProvider>` is generic over crypto backend.
- Token **validation** is synchronous and stateless (cryptographic only).
- Token **issuance** requires `CryptoProvider` but no storage.

### `issuerd-storage` — Storage Adapters

- `PostgresStorage` uses `sqlx` with runtime queries (`query`/`query_as`, `$N` placeholders).
- `SqliteStorage` uses `sqlx` with runtime queries and numbered SQLite placeholders (`?N`). The numbers are significant: they preserve repeated parameters and the original bind order when `WHERE id = ?1` follows `SET ... = ?2`; never mechanically replace them with bare `?`. Dynamic batch reads use chunked `IN`, and bulk user inserts use chunked `VALUES` inside one immediate transaction. The pool has four connections, WAL, `synchronous=FULL`, foreign keys, and a five-second busy timeout; every write statement retries a bounded number of times before returning `TemporarilyUnavailable`, and multi-statement writes use `BEGIN IMMEDIATE`. Unix database, WAL, and SHM files are created and maintained with owner-only `0600` permissions; non-regular paths are rejected before any chmod. Schema migrations share the same bounded retry. Migration 019 stores Unicode-lowercased search columns so user search preserves cross-backend case-insensitive semantics without full-table scans. The backup runbook uses `umask 077` plus `chmod 0600` for `VACUUM INTO` destinations.
- `InMemoryStorage` uses `DashMap` for thread-safe concurrent access.
- `JsonFileStorage` wraps `InMemoryStorage` with full JSON snapshot persistence on every write; global mutex lock makes it slow and suitable for manual testing only.
- **Lifecycle:** `Storage::close` is a backward-compatible default no-op for external and non-SQL implementations. PostgreSQL and SQLite await actual pool closure; daemon and provision commands invoke it on completion, and SQLite restart tests close both instances before removing their directory (required on Windows, where an open database cannot be unlinked).
- Migrations are handled via `sqlx migrate` or embedded migrations. **Migrations are append-only** — existing files are immutable; ship schema changes as new numbered migrations (see the Backward Compatibility Policy at the top of this file). PostgreSQL uses `migrations/`; SQLite has an independent mirrored sequence in `migrations-sqlite/`.
- **Webhooks:** migration `019_webhooks.sql` (PostgreSQL) and `020_webhooks.sql` (SQLite) add realm subscriptions and persistent deliveries; JSON snapshots preserve them too, while in-memory is process-local. All backends implement subscription CRUD, idempotent `(subscription_id, event_id)` enqueue, due claim with expiring per-attempt lease tokens, fenced complete/fail, atomic replay that rejects active claims, and history with key-based delivery lookup. Realm deletion cascades subscriptions and deliveries in every backend. PostgreSQL claims use `FOR UPDATE SKIP LOCKED`; SQLite uses immediate transactions and bounded busy retries. `src/webhooks.rs` normalizes user/admin events and publishes only to enabled matching subscriptions when both realm and subscription representation policies permit the payload; one failed subscription does not stop the remaining fan-out.
- **Identifier typing:** domain ID newtypes deliberately allow strings for in-memory/JSON compatibility. Their constructors and deserializers canonicalize accepted UUID spellings to lowercase hyphenated form, keeping legacy non-UUID strings unchanged so map lookups match SQL UUID semantics. `KeyId` and `JwtId` remain case-preserving protocol values. SQL adapters validate UUID-backed IDs at the database boundary. PostgreSQL binds them as native UUID; SQLite binds them as `uuid::Uuid`, which sqlx encodes as 16-byte `BLOB` values (not TEXT). `Consent.client_id`, `UserSession.impersonator`, and MCP grant `subject_user_id` are UUID BLOBs in SQLite even though their legacy PostgreSQL columns are TEXT. Public OAuth client identifiers, signing `kid`, and token `jti` values stay TEXT; in particular `AdminEvent.auth_client_id` holds the public client identifier for ordinary clients (for example `admin-cli`) and the pseudonymous `Client::log_label` for federated or direct-SPIFFE-ID clients. SQLite-specific row mappings in `sqlite_types.rs` and `step_up_sqlite.rs` make these representation differences explicit. Tests cover BLOB `typeof`, length, round-trips, and invalid UUID rejection.
- **Batch inserts:** `Storage::bulk_create_users` (default loop impl, overridden in `PostgresStorage` with `INSERT ... SELECT * FROM UNNEST(...)` and in `SqliteStorage` with chunked multi-row `VALUES`) is used by `UserSynchronizer` to speed up large-scale federation syncs. **Batch reads:** `get_clients_batch`, `get_client_roles_by_names`, `get_client_scopes_by_names`, `get_client_scopes_by_ids`, `get_groups_batch` (default loop impls, PostgreSQL overrides with `= ANY($n)`, SQLite with chunked `IN`; both restore input order in Rust) back the claims-assembly fan-out in `issuerd-server/src/claims.rs`; contract: results in input order, unknown ids/names skipped.
- **Federated subject lookup:** `Storage::find_clients_by_federated_subject` defaults to `UnsupportedOperation` for external implementations and returns at most two exact, case-sensitive matches for ambiguity detection. All shipped backends implement it: in-memory/JSON filter `jwt.credential.sub`, PostgreSQL uses JSONB extraction, and SQLite uses a quoted JSON path for the dotted key. Append-only migrations `020_federated_subject_index.sql` (PostgreSQL) and `021_federated_subject_index.sql` (SQLite) add partial unique expression indexes after duplicate preflight; legacy duplicate rows require cleanup before migration, while runtime ambiguity checks remain mandatory for older data. The PostgreSQL migration runner explicitly acquires and releases its advisory lock on every outcome and closes its connection on drop, so failed or cancelled migrations cannot return a held lock to the pool and block cleanup or restart. The opt-in `cargo test --locked -p issuerd-storage sqlite_federated_subject_lookup_benchmark -- --ignored --nocapture` measures 30 real exact-subject and explicit-client storage reads at 1k/10k/100k isolated fixture rows, with predeclared reverse p95 budgets of 25/50/100 ms; it is not an HTTP benchmark or production SLO.
- **Atomic operations:** PostgreSQL and SQLite override provision claims with insert-if-absent semantics, and TOTP replay watermarks with a single conditional update (`jsonb_set` on PostgreSQL, `json_set` on SQLite). `step_up.rs` and `step_up_sqlite.rs` atomically consume operation-bound grants and commit their exact conditional mutation plus result; SQLite uses immediate transactions and bounded busy retries.
- **Realm-role pagination:** MCP `roles_list` reads `Storage::list_roles` in bounded 100-record batches only until it has enough realm roles for the caller's page (or exhausts the catalog). Empty pages perform no storage read. This preserves compatibility with the published `issuerd-core` API and external storage implementations.
- **Signing keys:** the `signing_keys` table (`005_signing_keys.sql`) persists the cluster-wide JWT signing keys (private DER + public JWK). All backends implement `list_signing_keys`/`create_signing_key`; `JsonFileStorage` includes them in its snapshot. **Envelope encryption at rest (opt-in, PostgreSQL only):** migration `017_signing_key_encryption.sql` adds `private_der_enc` + `kek_kid` and nullifies `private_der` (expand; the plaintext column drops in a later contract migration). `PostgresStorage` holds an optional `Arc<dyn KeyEncryptionKeyProvider>` (issuerd-core trait — the KMS/HSM SPI seam; local impl: `Aes256GcmKekProvider` in `src/key_encryption.rs`, AES-256-GCM via `ring`, blob = `0x01 || nonce(12) || ciphertext||tag`) via `connect_with_key_encryption`; reads decrypt transparently (ciphertext-only row + no/unknown KEK = hard error naming kid + kek_kid; both-columns row = ciphertext authoritative), writes encrypt (new keys and every `update_signing_key`), and `reencrypt_signing_keys_with_active_kek` is the boot sweep for legacy plaintext rows and KEK rotation. Decrypted material rides `zeroize::Zeroizing` into `StoredSigningKey` (zeroized on drop). InMemory/JSON/SQLite backends stay plaintext by design.
- **Client scopes:** migration `011_client_scopes.sql` adds the scope/assignment/role-mapping tables and relaxes role name uniqueness to per-(realm, client, name); `seed.rs` seeds the 11 built-in scopes per realm (including `mcp:step_up`) and default assignments per client (always including `roles`, never MCP scopes) — idempotent, hooked into `create_realm`/`create_client`, `run_migrations` (backfill), and JSON snapshot load.

### `issuerd-cluster` — Distributed Primitives

- `RedisCache` uses the `redis` crate with cluster-async support. It keeps a single connection and self-heals: an operation that fails with a connection-level error (server restart, TCP reset) re-establish the connection and retries the command once (`is_connection_dropped` / `is_unrecoverable_error` classification — server-side errors surface unchanged), and pub/sub subscriptions are re-established automatically after an interruption. Connections carry 5 s connection/response timeouts (both modes) so a black-holed address cannot stall `/ready` indefinitely; pub/sub resubscribe uses capped exponential backoff (250 ms → 5 s). Restart regression rigs pin a fixed host port (`with_mapped_port`) because testcontainers re-rolls ephemeral published ports across stop/start.
- `InMemoryCache` for dev/tests.
- Cache key schemas: `session:{realm}:{id}`, `realm:{id}`, `realm-by-name:{name}` (realm-name lookup cache), `sessv:{realm}:{user_id}` (per-user session-validity version counter), `client:{realm}:{client_id}`, `login-failure:{realm}:{username}:{ip}`, `dpop-nonce:{realm}:{nonce}` (opt-in single-use DPoP server nonces, `[dpop.nonce]`), plus the claims read-model keys: `user-claims:{realm}:{user_id}` (user row + groups + direct role-mapping ids), `realm-catalog:{realm}` (all role + client-scope definitions), `client-scopes:{realm}:{uuid}` (default scope assignments), `client-uuid:{realm}:{uuid}` (uuid→identifier reverse map), `claimsepoch:{realm}` (epoch counter tagging every claims entry), and the rendered-response cache keys: `usergen:{realm}:{user_id}` / `clientgen:{realm}:{client_id}` (per-user / per-client claims generation counters), `uinfo-resp:{realm}:{user_id}:{fp}` (rendered userinfo body, re-validated against epoch+usergen+clientgen on every read), `discovery-resp:{realm_name}` (pre-rendered discovery document, validated against a realm-content hash + the server-global keyset generation + a fingerprint of the node’s SPIFFE/mTLS capabilities), and `cluster:signing-key-bootstrap` (short-lived cluster first-boot initialization lock).
- `DistributedCache::increment` provides atomic counters (Redis `INCR` + conditional `PEXPIRE` Lua script; `DashMap::entry` in-memory) — used by login-failure tracking so brute-force counters aggregate correctly across nodes, and by the `usergen`/`clientgen` claims-generation counters. `compare_and_delete` provides atomic expected-value consumption in both backends (Redis Lua, DashMap entry), used for single-use email codes and stale-flow protection.
- `src/invalidate.rs` holds the best-effort invalidation primitives for the claims read model: `invalidate_user_claims` / `invalidate_client_claims` (bump the matching `usergen`/`clientgen` generation counter FIRST — that is what retires rendered userinfo response entries — then precise-delete the read-model keys) and `bump_claims_epoch` (realm-wide invalidation for definition changes). Writers call them right after the storage mutation commits; failures are logged and swallowed (the entry TTL is the fail-safe bound).

### `issuerd-admin-api` — Management API

- Axum handlers with `utoipa` attributes for OpenAPI generation.
- Admin endpoints require admin realm roles plus an Admin-API-enabled client: the built-in `admin-cli`, or a custom client with `admin_api_access = "true"` (settable only by `manage-realm`; stripped on open DCR). DPoP-bound-as-Bearer, revoked, and session-ended tokens are rejected.
- Admin tokens are bound to the path realm (Keycloak model): tokens issued by the `master` realm administer every realm; other tokens only the realm that issued them; realm creation/listing is master-only. Exceptions (server-global capability metadata with no realm-scoped data, readable by any admin token with `view-realm`/`manage-realm`, because every realm's console loads them — Keycloak console parity): `GET /admin/serverinfo` and the read-only `GET /admin/enums/*` listings.
- Client scopes & roles: client-scope CRUD + protocol-mapper sub-resources (client scopes AND clients), client-role CRUD, role-mappings for users/groups (`RoleRepresentation[]` payloads; `available`/`composite` sub-paths), client scope-mappings, scope assignment endpoints that sync the client's scope string lists, realm default scope tables, `service-account-user` (lazy provisioning through `issuerd_core::service_account`: deterministic client-UUID-bound user id plus a reserved back-link attribute, never username-only adoption; once the linked account exists, an unlinked legacy account occupying its conventional name is disabled without copying roles and cannot be re-enabled through the Admin API). `/admin/enums/mapper-types` + `serverinfo.mapper_types` feed the SPA dropdowns.
- Admin depth: editable flows/executions + per-execution authenticator config (`flows.rs`; built-in flows read-only, bound/sub-flow-referenced delete guards, whole-set validation-on-save via `issuerd_auth_flow::validation`), user credentials CRUD (`credentials.rs`; redacted, last-credential guard, `moveAfter` renumbers 1..n), execute-actions-email + impersonation (`user_actions.rs`), groups children/members/move + role-composite sub-resources (`groups.rs`, `composites.rs`), partial import/export + push-revocation stub (`import_export.rs`). `GET/PUT /realms/{realm}/events/config` + `DELETE .../events|admin-events` (a fresh admin event records each wipe) + `GET .../events/count` + `GET .../admin-events/count` (filtered totals back the SPA's server-side pagination); event queries clamp `date_from` to `now - events_expiration_secs` when set. Event representations resolve `user_id` → `username` at query time (fallback: the recorded `username` detail) and expose `session_id`; admin events resolve `auth_username` against `auth_realm_id` (master-realm admins). Admin-event writes are gated per realm in `audit.rs` (`emit_admin_event*`): skipped unless `admin_events_enabled`, representation stripped unless `include_representations` (Issuerd defaults: `events_enabled`/`admin_events_enabled` both ON — Keycloak parity break; `include_representations` OFF; when the realm row is missing or cannot be loaded the event is still recorded but the representation is stripped — fail-closed, a realm with unknown preferences has not opted into storing request bodies). `POST /keys/rotate` + `PUT /keys/{kid}/disable` manage the server-global `signing_keys` table (realm segment is namespace parity only) and invoke `AdminApiState.signing_key_reload` so this node's keystore + JWKS snapshot reload without waiting for the polling tick.
- **SPIFFE preview administration:** `AdminApiState` carries the node feature flag and assertion-lifetime cap, which gate the dynamic `spiffe` provider and `federated-jwt` authenticator enums. `spiffe.rs` shares strict provider/client validation with core, rejects public clients and duplicate subjects, protects referenced provider aliases with 409, validates real public bundles on test-connection without exposing their contents, and invalidates bundle/cooldown/subject entries after successful Admin or partial-import mutations. Partial import validates an effective in-memory view of existing plus imported rows before any write and accepts Keycloak's `providerId` spelling. Runtime ambiguity checks remain mandatory because administrative prechecks cannot prevent concurrent writes. The admin SPA uses dynamic provider/authenticator enums for SPIFFE provider and exact-subject fields, shows sanitized test-connection status, strips irrelevant JWKS/SPIFFE attributes, hides secret controls for `federated-jwt`, and excludes that method from the client wizard with guidance to use the full edit page.
- Webhook administration (`webhooks.rs`): realm subscription CRUD, HTTPS URL/filter validation, write-only secrets, delivery history without payloads, and replay restricted to the owning subscription and non-`in_progress` deliveries. Reads require `view-realm`/`manage-realm`; mutations require `manage-realm`. Subscription changes and replay emit admin events, while local audit toggles do not suppress enabled webhook subscriptions.
- Uses `AdminApiError` for consistent error responses.

### `issuerd-mcp` — MCP library

- `src/auth.rs` carries only request-local resolved principals and scope/realm-role helpers; `src/policy.rs` holds 71 static read/T1/T2/T3 policies shared by listing, preflight, and execution. `src/write_tools.rs` defines 22 reversible admin writes, `src/account_tools.rs` defines ten self-service tools, and `src/strict_tools.rs` defines 16 exact-operation tools with strict typed inputs and secret-free outputs. `src/resources.rs` exposes the three redacted read-only realm resources with the same scope/role/rate-limit policy; `src/server.rs` advertises no resource subscriptions or list-change notifications.
- `src/executor.rs`, `src/read_inventory.rs`, and `src/tools.rs` implement `realm_get`, `users_search`, `users_get`, `users_get_groups`, `users_get_role_mappings`, `users_get_sessions`, `users_get_credentials`, `attack_detection_status`, `clients_list`, `clients_get`, `groups_list`, `groups_get`, `groups_members`, `roles_list`, `roles_get`, `serverinfo_get`, `events_search`, `sessions_list`, `keys_list`, `client_scopes_list`, `idp_list`, `idp_get`, and `flows_list` with strict schemas and curated DTOs. Outputs omit raw models, arbitrary attributes/configuration, credentials and credential-data payloads, private keys, audit representations, and raw protocol-mapper configuration. Detail reads canonicalize UUID input and require existing users/clients/groups; user-directory reads use user roles, group/role/realm/event/flow/key reads use realm roles, and client/scope reads use client roles. Event search shares Admin retention clamps and filtered totals. `groups_list` retains storage name ordering, `roles_list` uses bounded on-demand batches, and role mappings distinguish direct, available, and effective assignments including group/composite inheritance.
- `src/services.rs` is the composition-root application-service boundary; `issuerd-server/src/mcp_service.rs` supplies the same dynamic server-info builder used by Admin, `issuerd-server/src/mcp_write.rs` invokes Admin application handlers for T2 mutations (including registered required-action validation, password-reset action email, lockout clearing, and credential labels), and `issuerd-server/src/mcp_account.rs` invokes guard-based Account application functions for self-service (email verification, session ownership/logout, consent and last-sign-in-method protection, and cache invalidation). No token is forwarded to either API. `src/rate_limit.rs` uses atomic distributed fixed-window counters per realm, authorizing client, and internal user; the executor also uses its shared cache for attack-detection reads. `src/json.rs` rejects duplicate keys recursively.
- `src/step_up.rs` canonicalizes exact typed operations and verifies durable grants. `issuerd-server/src/mcp_strict.rs` prepares conditional mutations, including administrative role mappings, admin-changing role composites, privileged group membership, and second-factor removal with full user/realm/credential-set preconditions and a surviving supported primary sign-in method (active password, configured LDAP/Kerberos federation, enabled broker link, or a bound email-code browser flow with an email address); password and passwordless deletion are excluded, existing non-UUID credential IDs are accepted where the backend permits them, and PostgreSQL locks the parent realm, user, credential, identity-provider, and flow rows. `impersonation` is part of the privileged role vocabulary. `ciba_step_up.rs` and `ciba_approval.rs` implement confidential operation-bound CIBA, independent approval IDs, fresh subject-first authentication, escaped arguments, CSRF-protected single decisions, serialized polling that preserves pacing history across approval, single-purpose DPoP tokens, and deterministic UUID session persistence. `issuerd-storage/src/step_up.rs` and `step_up_sqlite.rs`, with their respective `018_mcp_step_up_grants.sql` migrations, atomically commit grant state + conditional target mutation + redacted result on PostgreSQL/SQLite, with matching in-memory/JSON semantics. In-memory writes use a task-local exclusion guard; JSON executes and persists under that guard and restores the previous snapshot on persistence failure. Unknown outcomes never blindly re-execute; succeeded results reconcile exact retries. `[mcp.step_up].enabled=false` hides/rejects strict tools by default.
- `src/server.rs` and `src/transport.rs` provide the manual `rmcp` handler and stateless Streamable HTTP construction, including issuer-derived authority and shared outer Host/Origin validation. A canonicalizing Tower wrapper makes default-port Host and valid media-header forms consistent between the outer checks and `rmcp`; omitted non-default ports fail before authentication, and invalid Origin configuration errors are redacted. The production dependency is only `issuerd-core`; storage/cluster implementations are dev-only. The production endpoint is `src/routes/mcp.rs` in `issuerd-server`, mounted at `/realms/{realm}/mcp` only when `[mcp].enabled` (a disabled request is a uniform 404): one long-lived adapter wraps the canonicalizing service and shared executor, checks Host/Origin before a bounded 4 MiB body read, enforces dual-era structure before authentication, validates same-realm resource/audience plus DPoP, and injects only request-local auth/preflight permits. No-`id` tool calls are rejected before authentication/preflight. DPoP HTUs use RFC 3986 normalization while resource/audience comparisons stay exact; mandatory fresh-nonce issuance failure returns 503 before tool execution. GET/DELETE go directly to the SDK's 405 after outer checks; no MCP session IDs or cross-request initialized state are used.
- `examples/mcp-admin/` contains pinned official TypeScript SDK 2.4.0 public and confidential acceptance profiles. Run `npm ci && npm run build && npm run typecheck && npm test` in `examples/mcp-admin/client`, then `examples/mcp-admin/scripts/e2e-local.sh` from the repository root for public dual-era all-23-admin-read plus confidential resource/write/strict-CIBA acceptance. `e2e-compose.sh` repeats both profiles on PostgreSQL+Redis; `e2e-step-up-cluster.sh` proves fresh approval on node 2, polling on node 3, and final exact execution on node 1 with shared PostgreSQL/Redis and one canonical URL/DPoP key. See its README for interactive commands and evidence. `tests/integration/mcp.rs` additionally starts a Redis testcontainer for the two-node concurrent invocation-limit test (graceful skip without Docker), and `heavy.yml` runs all three rigs.

### `issuerd-server` — Bootstrap

- `ServerState` holds `Arc<dyn Storage>`, `Arc<dyn DistributedCache>`, `Arc<dyn CryptoProvider>`, `Arc<dyn TokenService>`, etc.
- Middleware stack (registration order): Trace → CORS → Compression → RequestId → RealmResolution → ProxyIp. Tower executes layers last-registered-first on the request path, so requests actually enter through ProxyIp → RealmResolution → RequestId → Compression → CORS → Trace, and responses unwind in reverse.
- CORS is locked down by default: no cross-origin browser requests are allowed unless origins are listed in `[cors] allowed_origins` (e.g. `["https://app.example.com"]`). The embedded SPA is same-origin and needs no CORS.
- Metrics served at `/metrics` via `metrics-exporter-prometheus`.
- Health endpoints: `/health` (liveness), `/ready` (readiness).
- TLS via `axum_server` with `tokio-rustls`; `[tls].mtls` optionally enables CA-verified client certificates in `optional` or `required` mode, with a separate self-signed transport parser whose identity must be pinned by the client-authentication layer. The optional `[tls.mtls_alias]` listener defaults to requiring a client certificate on a separate port; explicit `mode="optional"` permits anonymous TLS-version/cipher negotiation while OAuth client authentication and certificate-bound-token checks still require the matching certificate. It serves the same router and shares the main listener's graceful shutdown without changing the normal TLS policy. Self-signed mode sends no CA-only issuer hints, allowing the client to present its certificate before the exact registered `x5c`/JWK check. Each listener accepts only its configured trust model: PKI client authentication is rejected on a self-signed listener and vice versa. Certificate-authentication metadata is enforced at request time, including inconsistent shared-secret and public-client configurations. DPoP HTU validation uses the actual mTLS alias port for OIDC and MCP, with Host validation restricted to the configured authorities, and certificate-bound tokens preserve `cnf.x5t#S256` through token exchange, refresh, UserInfo, and MCP.
- Graceful shutdown on SIGINT/SIGTERM.
- **Realm resolution:** OIDC endpoints (`auth`, `token`, `login`) resolve the realm **by name** (`get_realm_by_name`) before using `realm.id` for storage lookups. Issuer URLs embed the realm **name** (`{issuer_url}/realms/{name}`, Keycloak parity — never the UUID id); `iss` consumers resolve the segment back to the realm via the shared `extract_realm_name_from_issuer` helper and `ServerState::resolve_issuer_realm` (name-only — pre-switch id-spelled tokens are rejected; canonical percent-encoded and legacy raw special-realm spellings are decoded exactly once). Realm ids stay UUIDs internally (sessions, events, action tokens, cache keys). `RealmName` validation guarantees a valid name is always a safe single URL path segment (no whitespace, no `/ \ ? # % + & =`). The by-name resolution is cache-aside (`realm-by-name:{name}`, TTL `[cache] read_cache_ttl_secs` — the unified read-cache knob; `0` disables it along with every other read-model cache for pure-DB behavior, JSON-serialized `Realm`; `ServerState::realm_by_name_cached` behind both `resolve_issuer_realm` and `resolve_realm`): admin realm mutations (`update_realm`/`delete_realm`/`update_events_config`) delete the key synchronously, realm deletion/creation bumps the claims epoch so recreated identifiers cannot revive stale claims, and client creation invalidates any previous entry for the same public identifier. Negative results are never cached, cache errors degrade to storage with a WARN, and writes bypassing the admin API (direct DB edits, boot seeding) are bounded by the TTL. Tests that mutate a realm directly in storage after a resolution must delete the key themselves.
- **SPIFFE preview foundations:** `[spiffe] enabled` defaults to false with a 600-second lifetime cap and Keycloak subject lookup enabled. `spiffe_client.rs` resolves explicit client IDs, direct SPIFFE IDs, and Keycloak reverse-subject matches, binds the exact client/provider/subject before fetching keys, and fails closed on duplicates or unsupported reverse lookup. The 10-second negative cache covers only true misses and has an explicit invalidation helper. Bundle refresh combines process-wide per-provider single-flight shared by all request-local refreshers with distributed unknown-key and 60-second failed-miss cooldowns; raw bundle JSON rejects duplicate top-level and per-JWK members before trust parsing. Admin and provisioning invalidation clear bundle, unknown-key, and failed-refresh state, while DCR update/delete clears old/new negative-subject entries. Disabled SPIFFE performs no reverse lookup or outbound fetch. Token, PAR, CIBA, device, revocation, and introspection use the shared resolver with raw-form duplicate checks, no duplicate verification, and pseudonymous client log labels; ordinary client authentication behavior is preserved. Provisioning accepts optional `client_authenticator_type` (default `client-secret`), does not generate a secret for `federated-jwt`, and validates submitted SPIFFE providers/clients after providers are applied through `apply_once_with_capabilities`, including configured lifetime limits and post-validation cache cleanup. Open and token-gated DCR reject both RFC `spiffe_jwt` and Keycloak `federated-jwt`, and strip `jwt.credential.*` on create/update; Admin/provisioning is the only trusted onboarding path. Partial import validates only the effective overlay, so `SKIP` does not validate or apply skipped SPIFFE representations. Provider alias/delete guards apply only to transitions involving SPIFFE providers, preserving unrelated legacy IdP behavior. Discovery adds `spiffe_jwt` to token, revocation, and introspection auth-method lists only when enabled; the shared rendered-document cache also validates the SPIFFE capability bit, so mixed-flag nodes cannot serve each other’s metadata. `spiffe_metrics.rs` exposes authentication, bundle-refresh, forced-`kid`-refresh, and replay-rejection counters with fixed outcome/reason labels only. Unique-`jti` replay-marker TTL is `exp - now + skew`, bounded by `max_assertion_lifetime + 2 * skew`, so it cannot expire during the accepted leeway. Equal-sequence bundle comparison ignores JWK array order but rejects actual content conflicts. SPIFFE accepts RS256/384/512 and ES256/384 only, while the signing-algorithm metadata remains a union across all advertised methods and never implies EdDSA for SPIFFE. The client-credentials synthetic user is constructed only when no service account exists, so a full 2048-byte direct SPIFFE ID issues against a persisted UUID-named service account without hitting the username cap. `maximum_direct_spiffe_id_issues_with_uuid_service_account` proves that end-to-end path, and the detached fuzz harness includes SPIFFE ID, bundle, and compact-JWS targets. Admin audit representations redact direct SPIFFE IDs, `jwt.credential.sub`, provider trust domains, and bundle endpoints; the denied Admin-client log path uses the same pseudonymous labels.
- **ID-JAG receiver preview:** `routes/jwt_bearer.rs` implements MCP Enterprise-Managed Authorization `2026-07-28` over `draft-ietf-oauth-identity-assertion-authz-grant-04`. Confidential clients opt in through `oauth2.jwt.authorization.grant.enabled` and exactly one `oauth2.jwt.authorization.grant.idp`; enabled generic/Keycloak OIDC providers additionally require `jwtAuthorizationGrantEnabled`, no assertion reuse, an exact HTTPS issuer, and discovery or explicit JWKS. `issuerd-token/src/id_jag.rs` validates bounded compact JWS, asymmetric signatures, strict claims/time/DPoP continuity, and the generic no-resource or exact canonical-MCP lane. Receiver orchestration resolves only prelinked local subjects, narrows optional-only scopes, consumes atomic replay state before side effects, persists a transient session, caps expiry by assertion and realm TTL, cleans up after signing failure, and emits safe TokenExchange audit events without external-subject/assertion/`jti` material. Ordinary discovery advertises the profile with a versioned cache fingerprint; FAPI excludes it. Admin/provisioning/partial import manage trust and token-free links. Run `cargo test -p issuerd-token id_jag`, `cargo test -p issuerd-server id_jag`, and `cargo test --test integration jwt_bearer`. Real SDK and two-node rigs are `examples/mcp-admin/scripts/e2e-id-jag-local.sh` and `e2e-id-jag-compose.sh`; pinned Keycloak interoperability is `python tests/id-jag-interop/run.py`. Configuration and limits are in `examples/mcp-admin/ID_JAG.md`.
- **Webhooks:** user/admin event publication goes through the outbox without network I/O in request paths. Local audit and legacy-listener toggles are preserved, while enabled subscriptions remain independent. Publication follows the existing non-fatal audit behavior and is not atomic with the business mutation; at-least-once applies after an outbox entry is committed. PostgreSQL, SQLite, and JSON snapshots persist the outbox; in-memory is process-local. `src/webhooks.rs` runs the lifecycle-managed worker with HMAC-SHA256, stable idempotency keys, SSRF/DNS-pinned HTTPS, bounded response bodies, concurrent batch delivery, exponential backoff with jitter, per-attempt lease fencing, dead-letter handling, and shutdown that cancels in-flight batches.
- **Session-validity cache:** `src/session_cache.rs` keeps the per-request "does this user session still exist" check off the database for userinfo/introspect and the account API (all three share `routes::oidc::enforce_token_validity`, which also covers RFC 7009 revocation and realm `not_before`; the account API additionally rejects DPoP-bound tokens presented as plain Bearer and accepts only interactive `account-console`/`admin-cli` tokens with a live stored session). `session_snapshot(state, realm_id, sid)` answers from `session:{realm}:{sid}` entries — positive `{"u":user_id,"v":version,"g":optional_tombstone}` with TTL `[cache] read_cache_ttl_secs` (the unified read-cache TTL, default 60 s; `0` disables every read-model cache for pure-DB behavior) or a 5 s negative marker `{"x":1}` absorbing replay floods of deleted-session tokens. Single-session deletes (logout, admin revoke, SSO-idle cleanup) call `invalidate_session` synchronously; it writes a unique per-session tombstone (`session-tombstone:{realm}:{sid}`, bounded 24 h TTL) before deleting the snapshot, and positive hits must match it so a delayed cache write cannot resurrect a deleted session. User delete DB-cascades sessions, so `delete_user` bumps the `sessv:{realm}:{user_id}` counter (`bump_user_session_version`) and stale-versioned snapshots miss. All cache errors fall back to storage (fail-closed semantics unchanged).
- **Authorization-code storage:** codes are keyed by `auth_code:{realm}:{code}` and carry their issuing realm and client; redemption enforces both bindings and atomically consumes the code. Optional RFC 9449 `dpop_jkt` authorization-code binding is preserved through pending browser flows and requires a matching verified proof at redemption. PAR verifies any supplied proof, compares its key with an explicit pushed binding, and stores the proof thumbprint as the effective binding when no explicit value is present; repeated binding parameters are rejected. Pre-binding legacy codes are rejected during their short TTL rather than risking cross-realm redemption.
- **Remember-me revocation:** SPA and RP-initiated logout validate presented remember-me tokens and store their signed token ids under `remember-revoked:{realm}:{jti}` for the remaining expiry window (including the 60-second verification leeway). Silent remembered authentication rejects revoked tokens and revocation-store read failures; logout returns a retryable error when revocation cannot be persisted. The signed realm claim, not the cookie-name suffix, determines the revocation namespace. As with other cache-backed revocation state, entries do not survive a Redis wipe or an in-memory-cache restart; durable Redis persistence is required when revocation must survive those events.
- **Federated login completion:** SPNEGO and identity-broker logins share `required_actions::evaluate_federated_required_actions` (explicit assignments honored, operational failures fatal, no implicit password requirement for externally authenticated users). SPNEGO completes through `login_api::complete_login_with_method`, so required actions and consent precede session/code issuance and `prompt=none` returns protocol errors. `PendingActionsData` retains the original `auth_method`/`method_label` (optional for backward-compatible cache loading; legacy entries default to password) so broker and SPNEGO continuations do not degrade session/audit provenance to `password`.
- **Axum 0.8 note:** Route parameters use `{param}` syntax (e.g., `/realms/{realm}/users/{id}`). Catch-all routes use `/{*path}`. Sub-routers with different state types must be mounted with `.nest_service(path, router)` after the sub-router's state is erased via `.with_state(state)`.
- **Typestate boundaries:** OIDC auth and login handlers use `TypedAuthContext`, `TypedFlowExecutor`, and `FlowOutput` to enforce compile-time proof of authentication state. `PendingAuthData` carries a `_typestate_tag` field for cache serialization.
- **Clustering:** signing keys are loaded from (and generated into) shared storage at boot (`bootstrap_crypto_provider`; a fresh empty `signing_keys` table is seeded with the active EdDSA + RS256 initial pair — EdDSA is the signing default, RS256 is the OIDC Core §15.1 mandatory-to-implement key discovery must advertise). Cluster-enabled boots serialize the load/generate sequence through the short-lived `cluster:signing-key-bootstrap` Redis lock, so concurrent first boots cannot initialize different local key sets; all nodes sign with the same active key and validate peer tokens; with PostgreSQL storage a background task polls the key set every `cluster.jwks_refresh_interval_secs` and reloads the keystore + JWKS snapshot on change. Admin-triggered rotation/disable additionally fires `ServerState::signing_key_reload` (built in `from_components` while the concrete `RingCryptoProvider` is still in reach; spawns the same list→`reload_keys`→`refresh_jwks` sequence) for immediate same-node reload. `ServerState::from_components(config, storage, cache)` builds state from injected shared components (used by multi-node tests). `[cluster] enabled = true` fails boot without PostgreSQL + Redis. `/ready` probes both storage and cache. Both reload paths also bump `ServerState.keyset_generation` (in-memory `AtomicU64`), which validates the pre-rendered discovery cache (`src/discovery_cache.rs`): `discovery-resp:{realm_name}` entries carry a 24-byte header (realm-content hash + keyset generation + node-capability fingerprint) prepended to the serialized document, so realm edits and key rotations take effect on the next request.
- **Claims assembly:** token/userinfo claim content is decided in `src/claims.rs` — `build_claims_overlay` resolves granted scope names to client scopes (plus default-assigned scopes for access tokens) and evaluates their protocol mappers; `issuerd-token` only signs what it is given. Token-endpoint ID tokens get NO mapper overlay (OIDC Core §5.4); userinfo and pure-implicit ID tokens do (pure implicit gets the IdToken ∪ UserInfo union via `build_claims_overlay_for_targets` — no access token is minted there, so userinfo is unreachable). Independently of the mapper overlay, the `claims` request parameter's sections are evaluated presence-based into their targets (`apply_requested_userinfo_claims` / `apply_requested_id_token_claims` — mapper output wins, unknown/unresolvable entries omitted): the userinfo section at the userinfo endpoint and as a pure-implicit ID-token rider, the id_token section at authorization-endpoint (implicit + hybrid) and code-grant ID-token issuance (the parameter rides `AuthCodeData::claims`; the refresh/password/device/CIBA grants carry no `claims` context and skip the evaluation). All gathering goes through the **claims read-model cache** (`src/claims_cache.rs`, `ClaimsReader`): a warm-cache userinfo costs zero storage queries. Five epoch-tagged key shapes hold the read model — `user-claims:{realm}:{user_id}` (user row, group rows, direct realm/client role-mapping ids), `realm-catalog:{realm}` (every role + client scope; name→object resolution happens in Rust), `client:{realm}:{client_id}`, `client-scopes:{realm}:{uuid}` (default scope assignments), `client-uuid:{realm}:{uuid}` (role-owner display ids). Every entry stores the realm's `claimsepoch` it was written at; a mismatch is a miss (refetch, rewrite). Single-entity mutations delete their keys precisely (`issuerd_cluster::invalidate::invalidate_user_claims`: user update/delete, per-user role mappings, group membership — wired in issuerd-admin-api `users.rs` and issuerd-server `account.rs`/`broker.rs`/`required_actions.rs`/`reset_credentials.rs`; `invalidate_client_claims`: client update/delete/secret-rotation, client-local mapper CRUD, scope assignments, scope-mappings — wired in issuerd-admin-api `clients.rs`/`client_scopes.rs`/`scope_mappings.rs` and issuerd-server `client_registration.rs`, rename-safe via the OLD identifier). Definition changes that fan out to many entries bump the epoch (`bump_claims_epoch`): role/client-role CRUD, composites, group CRUD + group role mappings, client-scope CRUD + scope-mapper CRUD, partial import, federation sync runs. Realm default scope tables are deliberately NOT wired (they only seed new clients). Partially-degraded loads (a failed sub-read) are served but never cached; cache errors fall back to storage with a WARN; negative results are never cached; writes that miss both invalidation paths are bounded by the TTL. Tests that mutate users/clients/roles/scopes/groups directly in storage after a cached read must call the matching `issuerd_cluster::invalidate::*` helper themselves. Above the read model, `src/userinfo_cache.rs` caches the fully rendered userinfo body (`uinfo-resp:{realm}:{user_id}:{fp}`; `fp` = client id + sorted scopes + hashes of the token's `claims`/`authorization_details`; the client id is passed alongside, never parsed out of `fp`, because client identifiers may contain `|`) with a 24-byte `epoch|usergen|clientgen` header re-validated against the live counters on every read — a hit skips the read model, mapper evaluation, and rendering entirely. All token-validity gates (signature, expiry, revocation, realm `not_before`, user-session existence) run per request BEFORE this cache is consulted, so logout/revocation stay immediate; the `invalidate_*` generation bumps retire its entries.
- **OpenAPI assembly (`src/openapi.rs`):** `full_openapi()` merges the admin document with the issuerd-server-owned endpoints — the account-console API (`routes/account.rs`, utoipa-annotated), the public protocol helpers (`login/context`, the token endpoint), and the internal SPA auth API (`/api/v1/auth/logout`) — so the CLI export and Swagger UI serve one complete spec.
- **Signing-key encryption wiring:** `from_config` builds the optional KEK provider from `[crypto.key_encryption]` (`CryptoSettings::build_kek_provider` in `src/config.rs` — invalid section = boot abort) and passes it to `PostgresStorage::connect_with_key_encryption`, then runs the `reencrypt_signing_keys_with_active_kek` sweep between migrations and the keystore load (wrong KEK = boot failure). Without the section, PostgreSQL deployments get a startup WARN that signing keys are stored in plaintext; with a non-PostgreSQL backend the section is ignored (WARN — PostgreSQL-only feature).
- **MCP groundwork (`[mcp]` config, default `enabled = false`):** gates RFC 9728 metadata and RFC 8707 resource indicators. Bare `/.well-known/oauth-protected-resource` is an explicit master-realm `resource_metadata` alias, not origin metadata; the canonical route is `/.well-known/oauth-protected-resource/{issuer-path}/realms/{realm}/mcp` (handler `src/routes/protected_resource.rs`, including issuer path prefixes and rejecting UUID aliases). The `resource` parser rejects malformed values and repeated parameters before query/form collapse; the single allowlisted value is the canonical realm-name `{issuer_url}/realms/{realm}/mcp`, checked by `validate_resource_param` at authorize/PAR/SPNEGO/token gates. Every effective MCP resource grant — including SPNEGO and token-only resource introduction — requires code + PKCE S256 for public and confidential clients, with exact/native-loopback redirect matching revalidated on the stored code redirect at redemption. Ordinary resource issuance accepts only `authorization_code` and `refresh_token`; other ordinary grants reject it when MCP is enabled, while disabled token exchange preserves its legacy ignore behavior. Operation-bound CIBA accepts the same exact resource only with a valid pending operation behind the independent `[mcp.step_up]` gate. Access-token `aud` is `[client_id, resource]` via `bind_resource_aud_overlay`, and `Audience` preserves every entry through validation/introspection; refresh tokens carry `resource`, so MCP stays disabled until all cluster nodes are resource-aware. When MCP is enabled, built-in `mcp:read`/`mcp:write`/`mcp:step_up` scopes require explicit optional administrator assignment: anonymous DCR rejects them, Admin/provisioning/realm defaults reject default assignment, and authorization/token/device/CIBA/SPNEGO/token-exchange enforce optional-only even for legacy data; disabled legacy scopes keep the default∪optional behavior. `mcp:step_up` is issued only by exact-operation CIBA and is rejected by UserInfo, Account, Admin, and unrelated MCP calls. `issuerd_storage::seed::validate_mcp_scope_policy` runs after bootstrap/provisioning only when MCP is enabled and rejects unsafe legacy custom scopes/default assignments/open-DCR clients; disabled legacy deployments boot unchanged. Built-in seed creation tolerates concurrent duplicate conflicts. The DPoP alg set is the shared `Algorithm::DPOP_SIGNING_ALG_VALUES_SUPPORTED` constant, also used by private-key client assertions.

---

## Security Considerations

1. **Constant-time comparison** for secrets and tokens — use the `subtle` crate where applicable.
2. **Password hashing** — Argon2id via `argon2` crate; PBKDF2 for imported hashes.
3. **Token validation is stateless** — access tokens are self-contained JWTs. No DB lookup required for validation.
4. **Rate limiting** — per-IP and per-user login failure tracking via `issuerd-cluster`.
5. **Input validation** — strict parsing in `issuerd-protocol`; reject unknown parameters where required by spec.
6. **Audit logging** — all admin mutations and authentication events are logged immutably via `Event` / `AdminEvent`.
7. **Key rotation** — coordinated via storage polling or Raft consensus; JWKS cached in-memory per node.
8. **Signing keys at rest** — optional envelope encryption (`[crypto.key_encryption]`, AES-256-GCM, KEK from config/env, never the DB; see the issuerd-storage notes). Decrypted key material and retired keys are zeroized on drop (`zeroize` crate: `StoredSigningKey`, keystore `SigningKey`, transient decrypt buffers); residual copies inside `ring`/`jsonwebtoken` per sign call are documented in `key_encryption.rs`.
9. **Code scanning** — GitHub CodeQL **advanced setup** (`.github/workflows/codeql.yml`; triggers: push to `main`, `pull_request`, weekly schedule; languages: actions, JS/TS, Python, Rust — all buildless, `build-mode: none`) referencing `.github/codeql/codeql-config.yml` via `config-file`. Advanced setup replaced the default setup on 2026-10-10: default-setup runs were never created for approval-gated fork PRs, while the `main` ruleset's `code_scanning`/`code_quality` rules require CodeQL results at merge, so every external PR ended up blocked (PR #11 was admin-merged as a one-off). The org-level `github-codeql-config-file` repository property is now dormant. The config excludes the test trees (`tests/**`, `webclientsrc/src/test/**`, `*.test.ts(x)`): they are full of intentional fixture credentials that otherwise drown the alert queue in `hard-coded-cryptographic-value` false positives. Alerts from inline `#[cfg(test)]` modules (cannot be path-excluded) are dismissed as *used in tests*; anything in production paths (`crates/`, `src/`, `webclientsrc/src`, `webclientsrc/public`) must be treated as real until proven otherwise.

---

## Development Workflow

### Picking Up Work

1. Review the conventions in this file (build commands, crate rules, implemented features below).
2. Create a feature branch: `git checkout -b feat/<feature-name>`.
3. Implement with tests first (TDD is encouraged).
4. Ensure `cargo test --workspace` and `cargo clippy --workspace --all-features -- -D warnings` pass, and — when you touched logging/`#[instrument]` call sites — `scripts/dylint.sh --workspace` (the log-hygiene lints are deny-by-default and gate PRs via the `dylint` job in `verification.yml`).
5. Add a `CHANGELOG.md` entry under `## [Unreleased]` (Keep a Changelog format — see the header of that file). The `changelog.yml` PR gate fails otherwise; label the PR `no-changelog` for changes with no user-visible impact (CI, docs, pure refactorings).

### Publishing to crates.io

All 11 crates share the workspace version and are published in dependency order. The release workflow's `crates-io` job does this automatically on every `v*` tag (real publish; dry-run under act rehearsal); locally:

```bash
python scripts/publish.py                    # dry-run rehearsal (default, no upload)
python scripts/publish.py --real --skip-root # real publish of the 10 library crates
python scripts/publish.py --real             # real publish incl. the root binary
```

`--skip-root` omits the root `issuerd` binary crate; `--from CRATE` resumes at a given library crate; crates already live on crates.io are skipped on retry. (CARGO_REGISTRY_TOKEN/CRATES_TOKEN or cargo login required for `--real`.)

The script stages a copy of the workspace for two reasons. First, `issuerd-core` carries a **git dependency** on the `flux-rs` shim (crates.io rejects git deps): the staged copy strips that dep and the `#[flux_rs::...]` attribute lines — the compiled code is identical (the shim expands to nothing under plain rustc). Second, staging copies out-of-crate assets into `crates/issuerd-server/` (gitignored packaging artifacts): the built web client (`webclientsrc/dist` → `webclient-dist/`) and the default login theme (`themes/issuerd` → `builtin-theme/issuerd`). `issuerd-server`'s `build.rs` resolves each from its crate-local directory first and falls back to `../../webclientsrc/dist` / `../../themes` in the dev workspace, so a crates.io build of the packaged crate embeds the SPA and the fallback `login.css` — `cargo install issuerd` (release profile) hits neither the `DIST_MISSING` nor the `THEME_MISSING` panic. Staging fails early if `webclientsrc/dist` is missing or empty — run `npm run build` in `webclientsrc/` first.

Dry-run fully rehearses every crate whose `issuerd-*` deps are already live on crates.io (packaged + verify-built); ahead of the first publish only `issuerd-core` can be rehearsed, because `cargo package`/`publish` strips path deps and re-resolves them against the registry — so `--real` publishes in order and, after each upload, polls the sparse index until the new version is actually visible (`--index-timeout`, default 600 s; the index lags the upload by a minute or more and the next crate's resolution 404s without it — a fixed sleep raced this and failed the v0.1.3 run), plus a fixed `--pause` (default 30 s) as new-crate rate-limit grace.

### Cutting a Release (GitHub + Docker Hub + crates.io)

`.github/workflows/release.yml` runs on every pushed `v*` tag:

1. **validate** — the tag (`v0.1.2`) must equal `[workspace.package] version` (`0.1.2`) and CHANGELOG.md must have a dated `## [0.1.2] - …` section; release notes are extracted from that section plus a hardcoded footer composed here (Archives list naming all seven platform archives + the evidence bundle, Docker pull lines, crates.io line — keep it in sync when platforms change).
2. **heavy** — calls `heavy.yml` as a reusable workflow (`workflow_call`): the full heavy suites (federation, cluster E2E, Keycloak parity, OIDF conformance) run inside the release run against the exact tagged commit. The GitHub Release job waits for it; every publish job (crates.io, Docker Hub) waits for it transitively via the release job's gate.
3. **docker** (linux/amd64) — builds the canonical root Dockerfile and pushes the same per-arch image to Docker Hub (`issuerd/issuerd:X.Y.Z-amd64`) and GHCR (`ghcr.io/issuerd/issuerd:X.Y.Z-amd64`). Needs repo secrets `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN`; GHCR uses the job's `packages: write` scoped `GITHUB_TOKEN`. FINAL stage: runs side by side with the crates-io publish, only after the heavy suites, every platform build/test job, and the GitHub Release have all succeeded — a broken tag never publishes images.
4. **linux-binary** (amd64) — builds the same Dockerfile and extracts `/usr/local/bin/issuerd`, so the archive ships the exact binary the amd64 image ships. Runtime deps (documented in the release notes): glibc ≥ 2.35, OpenSSL 3, `libgssapi-krb5-2`.
5. **linux-glibc228-binary** (amd64, best-effort) — builds `Dockerfile.glibc228` (Debian buster toolchain, glibc 2.28; source-built statically linked OpenSSL 3.5 because webauthn-rs rejects buster's 1.1.1 at build time), smoke-runs the binary on a clean glibc 2.28 userland, runs the release-profile unit suite inside the builder image (per-variant coverage for the divergent crypto stack, same philosophy as the windows-arm64 unit run), and packages `linux-glibc228-dist`. Runtime deps: glibc ≥ 2.28 + `libgssapi-krb5-2` (OpenSSL is statically linked). The variant may be dropped from future releases without notice once its upstream build inputs (Rust toolchain glibc baseline, Node.js, OpenSSL, webauthn-rs) no longer build on a glibc 2.28 toolchain.
6. **linux-arm64** — built **natively** on an `ubuntu-22.04-arm` runner (same glibc 2.35 / OpenSSL 3.0 baseline as amd64, so the release-notes requirements hold): the unit suite runs instrumented under cargo-llvm-cov (`--lib`, lcov kept as the `linux-arm64-coverage` artifact), the release binary is smoke-run natively (no QEMU), the Kerberos runtime libs are staged for `Dockerfile.prebuilt`, and the tarball is packaged. (`scripts/cross-linux-arm64.sh` remains for local x86_64 builds/rehearsals.)
7. **docker-arm64** — packs the exact linux-arm64 binary (plus the arm64 Kerberos libs staged by the linux-arm64 job) into the distroless runtime via `Dockerfile.prebuilt` — a COPY-only build, so no arm64 code executes anywhere — and pushes the per-arch image to both Docker Hub and GHCR.
8. **docker-manifest** — merges the two per-arch images into user-facing multi-arch manifest lists (`docker buildx imagetools create`) on Docker Hub and GHCR: `:latest` / `:X.Y.Z` / `:X.Y`, serving both architectures (`docker pull` resolves the host arch). Per-arch tags keep no embedded SBOM/provenance attestations — attested pushes turn a tag into an OCI index, and indexes cannot be nested into the manifest list. Both Docker Hub and GHCR manifest digests are signed and verified with keyless cosign (`id-token: write` on this job). The first GHCR publication creates a private package; after that first push, an organization owner must set `ghcr.io/issuerd/issuerd` to public once in Package settings (GitHub has no package-visibility API), after which it stays public.
9. **crates-io** — FINAL stage, side by side with the Docker Hub jobs (needs the release job's gate): builds the web client (publish staging embeds it), installs `libkrb5-dev` (the staged `issuerd-federation` verify-build compiles `libgssapi-sys`, whose build script needs the MIT Kerberos dev package), and runs `scripts/publish.py --real` (needs the `CARGO_REGISTRY_TOKEN` repo secret; resumable via `--from`).
10. **windows-binary** — `windows-latest` runner (Strawberry Perl for the vendored openssl build, web client first), self-contained zip.
11. **windows-arm64-binary** — built **natively** on a `windows-11-arm` runner (same native-build philosophy as linux-arm64; free for public repos): a clone of the windows-binary job (a checksum-verified portable Strawberry Perl under x64 emulation + the ARM64 MSVC toolchain from the runner image build the vendored WebAuthn openssl; Kerberos stays cfg(unix)-gated off on Windows) plus a native release-profile unit suite (`cargo test --locked --release --workspace --lib`) so the crypto paths get real ARM64 coverage per release. Packaged as `issuerd_X.Y.Z_windows_arm64.zip` via `package-release.sh windows-arm64`.
12. **macos-binary** — `macos-15` Apple Silicon runner (web client first, Homebrew `openssl@3`, `MACOSX_DEPLOYMENT_TARGET=11.0`): native `cargo auditable` release build + `--version` smoke + full `cargo test --locked --workspace`, then packages the shipped macOS arm64 archive via `scripts/package-release.sh macos` (syft pinned like the Windows job) and uploads `macos-dist`. The x86_64 (Intel) archive is cross-compiled on the same runner (`--target x86_64-apple-darwin`; openssl builds vendored for this target — Homebrew's openssl@3 is arm64-only — with `OPENSSL_SRC_PERL=/usr/bin/perl` overriding the Windows Strawberry Perl path from `.cargo/config.toml`), smoke-run and unit-tested under Rosetta 2, packaged as `macos-amd64-dist`. Skipped under act (`vars.ACT`, no macOS runners there), tolerated by the release gate.
13. **release** — needs the packaging jobs AND `heavy` green (`heavy` and `macos-binary` are skipped under act; skips are tolerated, failures are not); checks out before downloading artifacts, then downloads only the `*-dist` + `release-notes` + `conformance-evidence` + `keycloak-migration-evidence` artifacts (never "all": docker/build-push-action auto-uploads `*.dockerbuild` build-record artifacts that download-artifact cannot fetch — suppressed at the source via `DOCKER_BUILD_RECORD_UPLOAD: false` on both docker jobs), renames the evidence tarballs to `issuerd_X.Y.Z_conformance-evidence.tar.gz` and `issuerd_X.Y.Z_keycloak-migration-evidence.tar.gz`, writes `SHA256SUMS.txt` (covers both evidence bundles too), adds build-provenance attestations and cosign keyless `.sig`/`.crt` signatures for every release asset (pinned cosign v3.0.6 in detached-file compatibility mode), then creates the GitHub Release (`make_latest` via `scripts/upload-release-assets.sh` — creates or updates the release and uploads only missing assets, verifies all 51 before publishing, and never deletes or rewrites existing assets on retries).
14. **dockerhub-overview** — runs after `docker-manifest` and PATCHes the Docker Hub repository overview from `.github/dockerhub-overview.md` via the Hub API (`POST /v2/auth/token` with identifier/secret → Bearer token → `PATCH /v2/repositories/issuerd/issuerd/`; the legacy `/v2/users/token` endpoint is dead — 405), reusing the `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets — pushed images don't auto-sync a README, so without this the Hub page stays empty. The PAT needs the **Read, Write, Delete** permission: metadata edits require the `repo:admin` scope, plain Read & Write (`repo:write`) gets a 403 "insufficient scope". Isolated: nothing needs it, so a Hub API hiccup never blocks the GitHub Release; prints a notice under act like the other publish steps.

Each archive (`issuerd_0.1.2_linux_amd64.tar.gz`, `issuerd_0.1.2_linux_amd64_glibc228.tar.gz`, `issuerd_0.1.2_linux_arm64.tar.gz`, `issuerd_0.1.2_windows_amd64.zip`, `issuerd_0.1.2_windows_arm64.zip`, `issuerd_0.1.2_macos_arm64.tar.gz`, `issuerd_0.1.2_macos_amd64.tar.gz`) contains the binary, LICENSE + NOTICE, README + CHANGELOG, `examples/` starter configs, and a CycloneDX SBOM (also attached standalone) — assembled by `scripts/package-release.sh`, which is the single source of truth for packaging (CI and local rehearsal both call it). The conformance and Keycloak-migration evidence bundles are NOT part of any archive: like the standalone SBOMs, they are attached to the GitHub Release as separate assets (`issuerd_X.Y.Z_conformance-evidence.tar.gz` and `issuerd_X.Y.Z_keycloak-migration-evidence.tar.gz`).

**Release procedure:** bump `[workspace.package] version` (and the `issuerd-*` dependency pins in the same file) → rename `## [Unreleased]` to `## [X.Y.Z] - <date>` in CHANGELOG.md (fresh empty `Unreleased` above) → regenerate the OpenAPI spec (`cargo run --bin issuerd -- openapi -o webclientsrc/openapi.json` — `info.version` embeds the package version, so the committed spec goes stale on every bump and the `openapi-sync` CI job fails otherwise) → sync `Cargo.lock` (`cargo metadata --format-version 1 --quiet > /dev/null`) → commit → `git tag vX.Y.Z && git push origin vX.Y.Z`. The tag push publishes everything: GitHub Release, the multi-arch Docker image, and the crates.io workspace. It also runs the full heavy suites (`heavy.yml` via `workflow_call`); the GitHub Release waits for them and attaches both packed evidence bundles, while the Docker/crates.io publishes proceed in parallel without waiting. The conformance suite is NOT the slow part: a full local `run.sh` (image build + PKI + bootstrap + all plans + report export) measured ~7 min wall-clock on a warm dev machine (2026-10-11).

**Local rehearsal** (nothing is published; publish steps auto-skip under act via `env.ACT != 'true'`, the `heavy` reusable-workflow call is skipped via `vars.ACT` — job-level `if` has no `env` context on GitHub, so `.act/run-release.sh` passes `--var ACT=true` — and the `windows-binary` job, with no Windows containers under act, is rehearsed natively on a Windows host):

```bash
../.act/run-release.sh                 # act run: validate, docker amd64 build, linux amd64 + arm64
                                       # cross/packaging, arm64 image build, crates.io dry-run
../.act/rehearse-arm64.sh              # standalone arm64 path on x86_64: cross-compile in an
                                       # ubuntu:22.04 container via scripts/cross-linux-arm64.sh
                                       # (the local stand-in — CI itself builds natively on
                                       # ubuntu-22.04-arm) + tarball + arm64 image
../.act/rehearse-manifest.sh           # multi-arch manifest merge against a throwaway local
                                       # registry (the exact imagetools command CI runs)
# Windows packaging rehearsal (host): build the web client + release binary, then
bash scripts/package-release.sh windows 0.1.2 target/release/issuerd.exe /tmp/dist
```

### Key Files for Agents

| File | Purpose |
|------|---------|
| `Cargo.toml` | Workspace members and shared dependencies |
| `rust-toolchain.toml` | Pinned Rust 1.100.1 development and CI toolchain |
| `ARCHITECTURE.md` | High-level design + module contracts + crate dependency graph (Mermaid) |
| `docs/README.md` | Operations documentation index (installation → troubleshooting) |
| `docs/CLUSTERING.md` | Multi-node deployment guide |
| `rig/research/specs-summary.md` | OIDC/OAuth2 spec clause mappings (local lab rig) |
| `docker-compose.yml` | Local demo stack (Issuerd + PostgreSQL + Redis, web consoles on :8080) |
| `docker-compose.integration.yml` | Integration test infrastructure |

---

### Web Client — Dynamic Enum Rule

The Issuerd admin SPA (`webclientsrc/`) **must be fully dynamic**: every dropdown, select box, and enum-driven label in the UI bootstraps its values from the backend at runtime.

**Principles:**
1. **Never hardcode enum values** in frontend source code (e.g., no `['openid-connect', 'saml']` arrays in components).
2. Use the **`useServerInfo()`** hook (`GET /admin/serverinfo`) to populate dropdown options. This returns all enum lists in one call.
3. Form **default values** (e.g., `ssl_required: 'external'`) are acceptable as JavaScript string literals, but the `<select>` options must still come from `serverInfo.ssl_required`.
4. If a dropdown value does not exist in `ServerInfoRepresentation`, the enum endpoint does not exist yet. **Add it to the backend first** (`issuerd-admin-api/src/enums.rs` → `dto.rs` → `routes.rs`), regenerate `webclientsrc/openapi.json`, regenerate the SDK, then wire it in the UI.
5. The canonical source for enum lists is the backend (`issuerd-admin-api/src/enums.rs` → `dto.rs` → `routes.rs`), exposed via `GET /admin/enums/*` and `GET /admin/serverinfo`.

**Description visibility rule:** `EnumValueRepresentation` returned by the backend includes a `description` field for every enum value. This **must be surfaced in the UI** — do not drop it. Suitable placements:
- **FormSelect dropdown items**: render `description` as a subtitle line under the primary label.
- **Native `<select>` `<option>` elements**: use the `title` attribute so the browser shows the description as a native tooltip on hover.
- **Badge / label tooltips**: when rendering enum values as read-only badges or table cells, use the description map to provide `title` tooltips or adjacent info icons.

**Why this matters:** The backend evolves rapidly (new federation providers, new algorithms, new event types). Hardcoding values in the frontend creates drift and forces coordinated deployments. Dynamic bootstrapping lets the backend add new values without touching the SPA. Descriptions are part of the API contract — they explain what each value means to the admin user and must not be silently discarded.

---

### Implemented Features

One-line as-built summaries of the major feature areas. Behavior divergences from Keycloak are documented in `tests/KEYCLOAK_DIFFS.md`; conformance evidence lives in `tests/conformance/README.md` + `tests/conformance/COVERAGE.md` (the full OIDF OP certification matrix — Config, Basic, Implicit, Hybrid, Form Post (basic/implicit/hybrid), Dynamic (×6 response types), 3rd-Party-Init (×6), and all four logout profiles RP-Initiated/Session/Front-Channel/Back-Channel (×6 each) — all plans OK with 0 unexpected failures and 0 unexpected warnings across all 43 plan invocations, suite release-v5.3.6, hermetic pristine harness; raw run logs land in the gitignored `tests/conformance/results/`).

- **Core platform** — `issuerd-core` types/errors/models/traits; pure OIDC/OAuth2 parsing in `issuerd-protocol`; JWT issuance/validation, key rotation, introspection in `issuerd-token`; flow engine with pluggable authenticators and required actions in `issuerd-auth-flow`.
- **Storage** — `PostgresStorage` and embedded single-node `SqliteStorage` (sqlx), `InMemoryStorage`, `JsonFileStorage`; schema migrations under `crates/issuerd-storage/migrations/` and `migrations-sqlite/`.
- **Admin API** — reference-compatible REST API with OpenAPI generation, admin realm-role authorization plus Admin-API-enabled clients (`admin-cli` or explicit `admin_api_access` opt-in).
- **Distributed primitives** — `DistributedCache` (Redis + InMemory), CAS, atomic compare-and-delete, pub/sub, node discovery, cache key schemas (`issuerd-cluster/src/keys.rs`); shipped Redis stacks use `noeviction` and security-critical cache reads/writes fail closed.
- **Server & binary** — CLI (`daemon`/`provision`/`openapi`/`example`/`healthcheck`), figment config, middleware stack, OIDC endpoints, embedded same-origin SPA, TLS, graceful shutdown.
- **Integration testing** — `TestHarness` (`tests/harness/`), E2E suites under `tests/integration/`, dual-target runs vs Keycloak.
- **MCP server (Phases 1–4 complete)** — realm-scoped `POST /realms/{realm}/mcp` behind `[mcp].enabled`, dual-era stateless Streamable HTTP via `rmcp`, 71 curated read, reversible-admin, self-service, and strict tools plus three redacted resources, scope/realm-role/self filtering and repeated policy, exact same-realm resource provenance, DPoP by default with explicit Bearer compatibility, distributed invocation limits, operation-bound CIBA with fresh approval and durable atomic grants, and real `rmcp`/pinned TypeScript DPoP/multi-node acceptance rigs (`examples/mcp-admin`, also run by `heavy.yml`).
- **User federation** — LDAP/Kerberos providers, user sync, SPNEGO endpoint; Samba/OpenLDAP/MS-AD/LLDAP test rigs. **LDAP group sync** (Keycloak group-ldap-mapper style): when the IdP config carries `groupsDn` (plus optional `groupNameLdapAttribute`/`memberOfLdapAttribute`/`groupsInclude` allowlist), the `GroupMapper` extracts group CNs from user `memberOf` DNs under that subtree (RFC 4514 escape-aware) into `FederatedUser.groups: Option<Vec<String>>` — `None` means "provider does not report groups" and leaves memberships untouched, `Some` is authoritative. `UserSynchronizer` and first-login import reconcile via `issuerd_core::roles::reconcile_group_memberships_indexed` (case-insensitive `GroupIndex` shared per sync run; groups found/created with the `ldap_sync` marker attribute, pre-existing groups adopted, only marker-carrying memberships ever removed, find-or-create races fall back to the existing row, group role mappings never touched). **Configurable mapper chain** (`issuerd_federation::mapper::mappers_from_config`): the IdP `mappers` config key — a JSON array of `{name, mapper_type, config}` entries, the same shape the Admin API mapper sub-resource and provision YAML's `mappers:` list write — wires `user-attribute-ldap-mapper` (attribute → email/firstName/lastName/custom), `full-name-ldap-mapper`, `group-ldap-mapper` (Keycloak dotted keys; replaces the `groupsDn` shorthand when present), and `msad-user-account-control-mapper` (uac → enabled, pwdLastSet 0 → UPDATE_PASSWORD attribute); malformed JSON is warn-and-skip, broker mapper types are ignored. `role-ldap-mapper` is deliberately not offered (role-name output has no sync consumer). Provision YAML groups accept `realm_roles`/`client_roles` (groups are applied after clients so client-role mappings resolve). **Password write-through**: with `editMode: WRITABLE`/`UNSYNCED` every password-set path (account change-password with directory-verified current password, `UPDATE_PASSWORD` required action, reset-credentials email flow, admin reset-password) writes the new password to the directory via `write_through_federated_password` (`issuerd-auth-flow/src/built_in.rs`) instead of a local credential and deletes stale local password credentials; `READONLY` fails with a 400-level error. ROPC (`grant_type=password`) and device verification (`auth/device-verify`) share the same account-authentication helpers (`verify_user_password` + `enforce_oob_second_factor` in `issuerd-server/src/routes/oidc.rs`): federated users are validated against the directory with browser-flow parity (rejection is final; provider error/dead link falls back to local), OTP-enrolled users must present a valid `totp` code (Keycloak direct-grant parity, replay watermark persisted), WebAuthn-only accounts are rejected (the ceremony cannot run out-of-band), and pending required actions reject both grants. `noTlsVerify: "true"` (insecure, lab only) skips TLS cert verification on `ldaps://`/StartTLS; AD `unicodePwd` writes still require LDAPS/StartTLS. Note Samba AD DC accepts the previous password for a grace period after a change.
- **Typestate auth boundaries** — `TypedAuthContext`, `TypedSession`, `TypedFlowResult`, realm-bound guards.
- **Opt-in FAPI 2.0 foundations** — realm attribute `fapi_profile=security-profile|message-signing` (default `disabled`) gates confidential private-key/certificate clients, restricted grants, PAR, code-only PKCE S256 browser flows, a 60-second authorization-code cap, sender-constrained tokens, exact issuer-string assertion audiences, and ES256/EdDSA JWT policy. Message Signing adds JAR/JARM requirements, exact request-object issuer audiences, required `nbf` and `exp` with a 60-minute request-object lifetime bound, and strict outer-parameter handling. FAPI refresh tokens retain their sender-constrained validity rather than rotating routinely (Security Profile Final §5.3.2.1-9), while confidential clients can rotate DPoP proof keys and receive access tokens bound to the current proof; non-FAPI rotation and replay-triggered family revocation remain unchanged. PAR references remain usable while browser authentication is pending and are consumed when the authorization code is stored, preserving preloads without permitting post-completion replay. Admin, provisioning, partial import, and trusted DCR validate PKI subject/SAN or inline self-signed `x5c` metadata; the SPA consumes `serverinfo.token_endpoint_auth_methods` for certificate identity, token binding, and alias controls without secret fallback, and anonymous DCR rejects self-signed identities. The optional direct-TLS mTLS listener and truthful discovery are implemented; the generic six-plan self-hosted FAPI matrix passes on suite `release-v5.3.6`, without an OIDF certification claim.
- **Truthful discovery & hardening** — exact capability advertisement, locked-down CORS, authorization-endpoint redirect safety; SSRF-guarded outbound fetches (https-only, publicly routable IPs, no redirects, capped body) with an opt-in `[outbound_http] extra_ca_bundle` for corporate/private CAs; OIDC conformance suite green.
- **Multi-node clustering** — storage-backed shared signing keys, JWKS polling, atomic counters, `docker-compose.cluster.yml`, `docs/CLUSTERING.md`.
- **Email & account security** — `EmailSender`/SMTP with per-realm overrides, Outlook-compatible mail templates, required-action enforcement, password policy + history, per-realm brute force, attack-detection endpoints.
- **User self-service** — registration, reset-credentials action tokens, remember-me, SSO idle enforcement, account console mutations (profile, password, consents).
- **MFA** — TOTP end-to-end (RFC 6238, `issuerd-auth-flow/src/totp.rs`), conditional OTP in the browser flow, CONFIGURE_TOTP enrollment with QR; WebAuthn/passkey second factor (`issuerd-auth-flow/src/webauthn.rs`).
- **Passwordless email-code login** — `auth-email-code` browser authenticator (`issuerd-auth-flow/src/email_code.rs`) enabled per realm via the `email_code_login` attribute: the login page switches to email + "Send code", mails a 6-digit single-use code (localized template `email/login-code.*`), and the SPA hides the password field based on the login-context `email_code_login` flag. Attempt and send limits use atomic counters per issued code, user, and source IP; code burns never reset the fixed send window, compare-and-delete enforces single use, and stale flows cannot burn reissued codes. In these realms the "no password credential ⇒ UPDATE_PASSWORD" auto-rule stays silent (explicit assignment still wins), and `UPDATE_PROFILE` keeps `email_verified` when the address is resubmitted unchanged.
- **Identity brokering** — `/broker/{alias}/login|endpoint`, external OIDC + social IdP presets, first-broker-login pages, account linking via action tokens, IdP mappers, `kc_idp_hint`.
- **Client scopes & protocol mappers** — scope model + 11 built-ins (including single-purpose `mcp:step_up`), 9 mapper types, claims assembly (`issuerd-server/src/claims.rs`), client roles in tokens, composite roles, admin + SPA surfaces.
- **Keycloak realm migration** — shared fail-closed Argon2id/PBKDF2-HMAC-SHA256/PBKDF2-HMAC-SHA512 verification for direct PHC and Keycloak credential pairs, preserving per-row work parameters without a reset or first-login rehash. Full-export `partialImport` prevalidates credentials, canonical password-credential UUID shape, credential-ID uniqueness and target-type compatibility across all realms, client representations and references before writes, including client/realm-default MCP scope policy; restores client scopes/mappers, default/optional assignments, role/scope mappings, top-level groups and composite roles; resolves relative client URIs against the target issuer and expands `webOrigins: ["+"]` into their deduplicated origins; and rejects plaintext migration passwords, nested groups, unsupported mappers and ambiguous references. The real-Keycloak backend/two-node acceptance harness is documented above and in `tests/keycloak-migration/README.md`; it is not an external certification or production-cutover claim.
- **Consent, logout channels, theming, i18n** — the login form's Cancel action consumes the pending flow and returns `access_denied` through the validated authorization response without creating an SSO session, including after a previous consent grant; consent screen with stored-grant coverage, back/front-channel logout (back-channel callbacks require HTTPS and public addresses through the SSRF-guarded, DNS-pinned transport; private HTTPS callbacks require `[outbound_http] allow_private_addresses = true`, with private CAs configured through `extra_ca_bundle`; per-client `post_logout_redirect_uris` logout-redirect allowlist with `redirect_uris` fallback; `frontchannel_logout_session_required`/`backchannel_logout_session_required` client attributes control whether `iss`/`sid` ride the iframe URL / the `sid` claim rides the logout token, default `true`), session management (OIDC Session Management 1.0: `session_state` on every authorization response + the JS-readable `issuerd_session_state_{realm}` companion cookie + the `check_session_iframe` OP page answering `changed`/`unchanged`/`error` via postMessage), real `id_token_hint` validation, client branding on the login page (the `logo_uri`/`policy_uri`/`tos_uri` client attributes surface via `GET /realms/{realm}/login/context` as `client_logo_uri`/`client_policy_uri`/`client_tos_uri` + `client_name` when an `execution_id` pins the flow's client; the static `login.html` renders the logo above the form and policy/terms footer links, absolute http(s) URLs only), `[themes] dir` + login CSS contract, realm i18n: every server-rendered login-flow page and all outbound email (incl. execute-actions) render from layered message bundles (compiled-in en/de/fr/pt-BR/zh + `{themes.dir}/{theme}/messages_{locale}.json` overrides — a full-tag regional bundle like `messages_de-AT.json` layers per key over the primary-subtag bundle, Keycloak's fallback order — with per-key English fallback; unset `login_theme`/`email_theme` reads the default `issuerd` theme); locales are discovered at boot from theme bundle files (regional file names surface under their full tag) into `GET /admin/enums/locales`/serverinfo, provision YAML takes `internationalization_enabled`/`supported_locales`/`default_locale`.
Login-theme tab branding (issue #235): the login page title and the tab icons of the login page and all server-rendered login-flow pages follow the realm/theme — title = realm `display_name` + localized `login.title`, overridable per theme via the `login.pageTitle` bundle key (`{0}` = display name); icons come from `favicon.svg`/`favicon-dark.svg` on the theme route (default theme ships the issuerd icons, compiled into the binary like `login.css`).
- **Admin API depth** — editable flows/executions, credentials CRUD, execute-actions-email, impersonation, groups children/members/move, role composites, events config, key rotation/disable, partial import/export, `not_before`, client adapter-config download (`clients/{id}/installation/providers/{provider_id}`: `keycloak-oidc-keycloak-json` + `generic-oidc-json` (both JSON) + `dotenv` (server-rendered `text/plain` .env body), providers listed in serverinfo `client_installations`; SPA "Download Config" dialog on the client edit page).
- **ID-JAG receiver preview** — typed MCP Enterprise-Managed Authorization receiver with trusted-provider/prelinked-subject policy, exact canonical resource and generic lanes, single-use replay, bounded transient sessions, DPoP/mTLS confirmation, revocation-aware real MCP calls, official SDK Bearer/DPoP acceptance, and two-node PostgreSQL/Redis evidence. Target is draft `-04`; no issuer-side ID-JAG, generic Cross-App Access, production-readiness, or certification claim.
- **Advanced OAuth** — PAR (RFC 9126); JWT client auth (`private_key_jwt`/`client_secret_jwt`); token exchange + impersonation (RFC 8693; the requesting client must always appear in the subject token's `aud` — Keycloak semantics, unconditional since the security-review remediation); offline tokens; implicit + hybrid authorization response types (`id_token token`, `code token`, `code id_token token` accepted alongside `code`/`id_token`/`code id_token`; bare `token` stays rejected): the authorization endpoint mints the access-token leg itself (no refresh token), authorization-endpoint ID tokens carry `at_hash`/`c_hash`, the fragment is the default mode for every token-bearing type, and `nonce` is REQUIRED for every ID-token-bearing type (realm escape hatch `compat.nonceless_hybrid=true`); per-realm signing algorithms (ES512 via `p521`; server default EdDSA for new deployments — a fresh boot persists an active EdDSA + RS256 key pair so discovery advertises the OIDC Core §15.1 mandatory RS256 — with RS256 remaining an explicit per-realm compatibility choice); DPoP (RFC 9449; mTLS client authentication and certificate-bound tokens are implemented; the generic six-plan self-hosted FAPI matrix passes on suite `release-v5.3.6`, without an OIDF certification claim; optional server-provided single-use nonces via `[dpop.nonce] mode = "supported" | "required"` with `DPoP-Nonce` headers + `use_dpop_nonce` challenges, default `disabled`); JAR + JARM + form_post (JAR-by-reference included: `request_uri` resolves only against the client-registered `request_uris` attribute — DCR `request_uris`/`request_object_signing_alg` accepted, https-only, open-registration strips them — fetched SSRF-guarded via `BrokerClient::get_text_ssrf_guarded` and validated like an inline object (the guard's public-IP check lifts only under the test-rig escape hatch `[outbound_http] allow_private_addresses`); a non-PAR `request_uri` passes through PAR resolution, rejected only under a realm require-PAR policy); per-client response signing: `id_token_signed_response_alg` pins the ID-token algorithm (strict — no live key for it fails issuance loudly) and `userinfo_signed_response_alg` switches userinfo to a signed JWT (`Content-Type: application/jwt`, envelope `iss`/`aud`/`iat` server-set), with discovery advertising `userinfo_signing_alg_values_supported` and both `id_token token` spellings in `response_types_supported`; RAR (RFC 9396); resource indicators (RFC 8707 — exact per-realm allowlist gated by `[mcp] enabled`, granted resource becomes the access-token `aud` and rides the refresh token); dynamic client registration (RFC 7591/7592 — RFC request metadata spellings accepted and validated alongside the Keycloak shape and folded into client attributes (`crates/issuerd-server/src/client_metadata.rs`); RFC 7591 §3.2.1 / RFC 7592 response fields `registration_access_token` + `registration_client_uri` + `client_id_issued_at` + `client_secret_expires_at` + full metadata echo on create/read/update, with the Keycloak `registrationAccessToken` spelling kept); CIBA (poll mode, `ext/ciba/auth` + legacy `ext/ciba/approve`, plus strict `ext/ciba/approval` for exact MCP operations with single-purpose DPoP-bound tokens and durable grants, with optional registered-URI `return_to` redirects and origin-scoped CSP `form-action` after approval or denial); pairwise subjects (OIDC Core §8). Agent-facing guides with recorded demos: `docs/agentic-iam-mcp.md`, `docs/ciba-step-up.md`.

*Features are documented here as implemented capabilities, not phases. Keep this file in sync with any changes to build commands, crate structure, testing strategy, frontend conventions, or development workflow.*
