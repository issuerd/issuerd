<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/white-logo.svg">
    <img src=".github/assets/logo.svg" alt="Issuerd" width="300">
  </picture>
</p>

<p align="center">
  <strong>Fast, Keycloak-compatible IAM with DPoP and CIBA — OpenID Certified OIDC/OAuth2 in Rust, shipped as a single binary, horizontally scalable.</strong>
</p>

<p align="center">
  <a href="https://github.com/issuerd/issuerd/actions/workflows/ci.yml"><img src="https://github.com/issuerd/issuerd/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/MSRV-1.95-orange.svg" alt="MSRV: 1.95"></a>
  <a href="https://openid.net/certification/certified-openid-connect-implementations/?cache=2026-10-23"><img src="https://img.shields.io/badge/OpenID%20Certified-11%20OP%20profiles-brightgreen" alt="OpenID Certified: 11 OP profiles across v0.1.17 and v0.1.19"></a>
  <a href="https://github.com/rust-secure-code/safety-dance"><img src="https://img.shields.io/badge/unsafe-forbidden-success.svg" alt="unsafe forbidden"></a>
  <a href="https://github.com/issuerd/issuerd/tree/badges"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fissuerd%2Fissuerd%2Fbadges%2Frust.json" alt="Coverage: Rust"></a>
  <a href="https://github.com/issuerd/issuerd/tree/badges"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fissuerd%2Fissuerd%2Fbadges%2Fwebclient.json" alt="Coverage: web client"></a>
  <a href="https://issuerd.org"><img src="https://img.shields.io/badge/docs-issuerd.org-blue.svg" alt="docs: issuerd.org"></a>
  <a href="https://crates.io/crates/issuerd"><img src="https://img.shields.io/crates/v/issuerd" alt="crates.io"></a>
  <a href="https://hub.docker.com/r/issuerd/issuerd"><img src="https://img.shields.io/docker/pulls/issuerd/issuerd" alt="Docker pulls"></a>
</p>

> **Proof, not promises:** OpenID Certified across 11 OP profiles (10 on v0.1.17 + RP-Initiated Logout on v0.1.19) · 31,000+ self-hosted conformance conditions with zero unexpected failures or warnings · 71 curated MCP tools · 3,460+ automated tests.

Issuerd is a modular Identity and Access Management server implementing OpenID Connect and OAuth 2.x. It combines the realm model and Admin API shape familiar from Keycloak with a Rust runtime, embedded admin and account consoles, and deployment as one self-contained binary.

**[Live demo](https://demo.issuerd.org)** · **[Quickstart](#quickstart)** · **[Documentation](docs/README.md)** · **[Performance](docs/PERFORMANCE.md)**

<p align="center"><img src=".github/assets/demo.gif" alt="Issuerd demo" width="100%"></p>

## Why Issuerd?

- **OpenID Certified, not merely spec-inspired.** The official registries list 10 OP profiles on v0.1.17 and RP-Initiated Logout OP on v0.1.19. These entries are version-specific and do not certify v0.2.x. Every release separately ships fresh self-hosted conformance evidence.
- **Keycloak-compatible where it counts.** Realms, clients, roles, scopes, protocol mappers, authentication flows, and the Admin REST API follow the Keycloak model. A dual-target suite runs the same assertions against Issuerd and a live Keycloak 24.0; every deliberate difference is [documented](tests/KEYCLOAK_DIFFS.md).
- **Built for agent authorization.** DPoP sender-constraining, RFC 8693 per-call audience/scope attenuation, and CIBA human approval are implemented and exercised in live demos, not just listed on a roadmap.
- **Workload identity preview.** SPIFFE JWT-SVID client authentication supports explicit, reverse-subject, and direct-SPIFFE-ID mappings with CA-verified trust bundles and per-provider replay controls. The preview is opt-in and does not imply X509/WIT support or GA readiness; see the [SPIFFE operations guide](docs/spiffe-jwt-client-auth.md).
- **One Rust binary, several storage modes.** Use PostgreSQL for shared production state and clusters, embedded SQLite for durable single-node deployments without an external database, or in-memory/JSON backends for development and test rigs. No JVM is required.
- **Full IAM operations.** SSO, MFA and passkeys, LDAP/Kerberos federation, identity brokering, self-service account management, declarative provisioning, OpenAPI export, audit events, metrics, and health probes are included under Apache-2.0.
- **Measured and reproducible.** Benchmarks cover throughput, latency, memory, storage, and agentic workloads against Keycloak 26.7. The [methodology and current results](docs/PERFORMANCE.md) are public, including limitations and scenarios where behavior differs.

## Agent-first authorization

Bearer tokens and broad admin credentials are a poor fit for agents that read untrusted input and call many tools. Issuerd enforces the boundary on the server:

- **DPoP (RFC 9449):** access tokens can be bound to the holder's key, with method/URL-bound, short-lived proofs and distributed replay protection.
- **Token exchange (RFC 8693):** each downstream call can receive a fresh audience-narrowed, scope-attenuated token. Scope can only shrink, and DPoP binding survives the exchange.
- **CIBA step-up:** a strict action requires a fresh human decision for an exact operation, followed by a short-lived, single-purpose token. No standing high-privilege agent credential is needed.
- **ID-JAG receiver preview:** trusted enterprise assertions resolve prelinked users and exact MCP resources with single-use replay, bounded transient sessions, and DPoP/mTLS sender constraining through the official TypeScript SDK.

| MCP scenario: attenuated, sender-constrained tool calls | CIBA scenario: human step-up approval |
|---|---|
| <img src=".github/assets/demo-mcp.gif" alt="MCP demo: DPoP-bound token exchange, RLS holds against injection, stolen-token replay rejected" width="100%"> | <img src=".github/assets/demo-ciba.gif" alt="CIBA demo: in-app approval card, DPoP-bound step-up token, 403 without it" width="100%"> |
| Login → narrowed token → orders listed → injection changes nothing → replay rejected with **401** | Refund requested → exact approval → short-lived grant → refund applied → same call without it: **403** |

### Built-in MCP administration

Issuerd also exposes a realm-scoped MCP server with **71 curated administration and self-service tools plus three redacted resources**. Reads and reversible writes stay within explicit scopes and roles. Strict operations bind fresh approval to canonical `tool + arguments` and expected state; changed arguments fail, and exact retries reconcile the recorded result without a second mutation.

Guides: [MCP server](docs/mcp-server.md) · [Exact-operation approval](docs/mcp-exact-operation-approval.md) · [Official-SDK acceptance example](examples/mcp-admin/) · [External DPoP/token-exchange demo](docs/agentic-iam-mcp.md)

### ID-JAG receiver preview

The opt-in receiver for MCP Enterprise-Managed Authorization `2026-07-28` accepts typed `draft-ietf-oauth-identity-assertion-authz-grant-04` assertions from explicitly configured OIDC providers. Confidential-client policy, prelinked subjects, single-use replay, exact canonical resource, generic no-resource and canonical-MCP lanes, bounded transient sessions, DPoP/mTLS confirmation, and two-node PostgreSQL/Redis evidence are included. This is a receiver preview, with no ID-JAG issuer, generic Cross-App Access, production-readiness, or certification claim. See [configuration and acceptance](examples/mcp-admin/ID_JAG.md).

## SPIFFE workload identity (preview)

Issuerd can authenticate confidential OAuth clients with externally issued SPIFFE JWT-SVIDs. The preview implements `draft-ietf-oauth-spiffe-client-auth-02` behavior plus Keycloak 26.8.x provider/client compatibility. It is disabled by default: existing clients retain their current authentication behavior, and disabled nodes do not advertise `spiffe_jwt`, perform reverse-subject lookups, or fetch SPIFFE bundles.

### Enable and authenticate

Enable the same configuration on every node:

```toml
[spiffe]
enabled = true
max_assertion_lifetime_secs = 600
allow_keycloak_subject_lookup = true
```

Create a `spiffe` identity provider with `manage-realm`, setting its exact `trustDomain` and an HTTPS `https_web` `bundleEndpoint`. Bundle retrieval always requires CA verification and rejects redirects. Private endpoints and private CA roots use the existing outbound HTTP controls without relaxing HTTPS or certificate checks.

Register a confidential client with an exact provider/subject mapping:

```json
{
  "client_id": "payments-api",
  "public_client": false,
  "service_accounts_enabled": true,
  "client_authenticator_type": "federated-jwt",
  "attributes": {
    "jwt.credential.issuer": "spire-prod",
    "jwt.credential.sub": "spiffe://prod.example.org/ns/payments/sa/api"
  }
}
```

The workload then presents its JWT-SVID as the client assertion:

```bash
curl --fail-with-body \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "client_id=payments-api" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe" \
  --data-urlencode "client_assertion=${JWT_SVID}" \
  "https://auth.example.com/realms/myrealm/protocol/openid-connect/token"
```

Three identification forms are supported: an explicit local `client_id`, Keycloak-compatible reverse-subject lookup without `client_id`, and direct association where the registered `client_id` is the full SPIFFE ID. Duplicate or ambiguous mappings fail closed. The assertion's sole audience must be the canonical realm issuer.

The shared authenticator covers client credentials, authorization-code and refresh grants, password grant, token exchange, PAR, CIBA initiation and polling, device initiation and polling, revocation, and introspection. Existing grant, PKCE, approval, token, and service-account policies remain unchanged.

### Boundaries and rollback

- Supported JWT-SVID algorithms are **RS256, RS384, RS512, ES256, and ES384**. Other algorithms are rejected for SPIFFE even if another authentication method supports them.
- X509-SVID, WIT-SVID, mTLS, the Workload API, SVID issuance, attestation, and SPIRE replacement are outside this preview.
- Dynamic client registration rejects SPIFFE authentication metadata. Configure trust through Admin REST, declarative provisioning, or validated Keycloak partial import.
- A JWT-SVID is a bearer assertion. Short lifetimes, TLS, exact audience, and optional per-provider unique `jti` provide replay controls; DPoP protects the resulting access token but does not make the SVID single-use.
- Expired bundles and refresh failures fail closed; there is no stale-grace acceptance. Before rollout, read the rollback consequences for refresh/device/CIBA flows and older binaries that do not understand `federated-jwt`.

The [SPIFFE operations guide](docs/spiffe-jwt-client-auth.md) provides provider JSON, CA and private-endpoint configuration, Keycloak key compatibility, bundle rotation, replay/cache policy, metrics, cluster operation, rollback, and verification boundaries. Its real-SPIRE two-node evidence is engineering compatibility evidence, not certification, production adoption, or a GA claim.

## OIDC conformance

The accepted OIDF-hosted submissions used the OpenID Foundation Conformance Suite release v5.3.3:

| Certified version | Certified OP profiles |
|---|---|
| **v0.1.17** | Config, Basic, Implicit, Hybrid, Dynamic, 3rd Party-Init, Form Post, Session Management, Front-Channel Logout, Back-Channel Logout |
| **v0.1.19** | RP-Initiated Logout |

Across those submissions, **524 modules finished: 393 PASSED, 41 declared SKIPPED, and 90 REVIEW with screenshots, with no FAILED or INTERRUPTED results**. The broader self-hosted matrix covers **43 plan invocations, 612 modules, and 31,000+ conditions**, with zero unexpected failures and zero unexpected warnings in the recorded run.

Every [GitHub Release](https://github.com/issuerd/issuerd/releases) re-runs that matrix against the tagged commit and attaches HTML reports, JSON exports, and runner logs as `issuerd_<version>_conformance-evidence.tar.gz`, covered by checksums, signatures, and a build-provenance attestation. This is continuous engineering evidence, not a new certification for each release.

Details and reproduction: [conformance and certification guide](docs/openid-conformance.md) · [hermetic harness](tests/conformance/README.md) · [per-module coverage](tests/conformance/COVERAGE.md)

## Quickstart

### Coding agents

Install the open Agent Skill for a guided, verified Issuerd OIDC integration:

```bash
npx skills add issuerd/issuerd --skill add-issuerd-oidc
```

The skill includes a disposable Docker smoke test that checks readiness, OIDC discovery, token issuance, and UserInfo without printing token material. See [`skills/add-issuerd-oidc/`](skills/add-issuerd-oidc/) for the workflow and safety boundaries.

### Try the hosted demo

Explore [demo.issuerd.org](https://demo.issuerd.org) for the consoles, OIDC/OAuth2 flows, federation, DPoP, CIBA, and MCP administration. The playground uses synthetic data only, is best-effort, and may be reset; do not enter real passwords or sensitive data. App 11 provides a read-only observer and an operator with exact-operation approval.

### Docker demo stack

From a repository checkout:

```bash
docker compose up
```

This starts Issuerd, PostgreSQL, and Redis on `http://localhost:8080`, with the `master` realm (admin `admin` / `admin`) and demo realm `myrealm` (user `alice` / `changeme`). No build tools are required.

- **Admin console:** <http://localhost:8080/admin/console>
- **Account console:** <http://localhost:8080/realms/myrealm/account>
- **Discovery:** <http://localhost:8080/realms/myrealm/.well-known/openid-configuration>

Stop with `docker compose down`; wipe the local demo data with `docker compose down -v`.

### Build from source

Prerequisites: Rust 1.95+ (MSRV; 1.100.1 is pinned in `rust-toolchain.toml`) and Node.js 20+ for the embedded browser consoles.

```bash
cd webclientsrc && npm ci && npm run generate-api && npm run build && cd ..
cargo run --bin issuerd -- daemon
```

The checked-in development rig listens on `http://localhost:8080` and uses in-memory storage. For durable single-node storage without PostgreSQL, configure `[storage.sqlite]` as described in [Configuration](docs/configuration.md#storage).

Prebuilt archives for **Linux, Windows, and macOS**, SBOMs, checksums, signatures, and conformance evidence are attached to every [GitHub Release](https://github.com/issuerd/issuerd/releases). See [Getting started](docs/getting-started.md) for a verified first token and [Deployment](docs/deployment.md) for production topologies.

## Architecture and quality

The workspace contains **10 library crates plus the `issuerd` binary**, with a strictly acyclic dependency graph and `issuerd-server` as the composition root. See [ARCHITECTURE.md](ARCHITECTURE.md) and [AGENTS.md](AGENTS.md) for module contracts.

- **3,460+ automated tests**, including protocol, storage, federation, cluster, and MCP acceptance coverage.
- **Dual-target Keycloak oracle** for behavior and JSON/API compatibility.
- **Real-service test rigs** for Samba AD, OpenLDAP, PostgreSQL, Redis, and multi-node operation.
- **Strict CI gates:** formatting, clippy with warnings denied, docs, audits, web-client tests, coverage, and heavy Docker suites.
- **Backward compatibility:** append-only migrations, additive APIs, and optional configuration fields with safe defaults. Existing deployments must keep booting unchanged.

## Documentation

| Document | Purpose |
|---|---|
| [Operations documentation](docs/README.md) | Installation, configuration, provisioning, deployment, administration, federation, security, backup, and troubleshooting |
| [Getting started](docs/getting-started.md) | Local installation, first login, and a verified first token |
| [Configuration](docs/configuration.md) | Server, storage, TLS, cache, cluster, SMTP, and environment settings |
| [SPIFFE JWT-SVID client authentication](docs/spiffe-jwt-client-auth.md) | Preview workload identity, bundle trust, replay/cache policy, and rollback |
| [MCP server](docs/mcp-server.md) | The 71-tool surface, resources, scopes, roles, and client operation |
| [Exact-operation approval](docs/mcp-exact-operation-approval.md) | Canonical approval, atomic execution, and replay reconciliation |
| [OpenID conformance](docs/openid-conformance.md) | Certification boundaries, hosted submissions, and self-hosted evidence |
| [Performance](docs/PERFORMANCE.md) | Benchmark methodology and measured results against Keycloak 26.7 |
| [Clustering](docs/CLUSTERING.md) | Shared state and multi-node deployment |
| [Architecture](ARCHITECTURE.md) | Crate graph and module contracts |
| [Keycloak differences](tests/KEYCLOAK_DIFFS.md) | Deliberate compatibility exceptions |
| [Changelog](CHANGELOG.md) | Release history and migration notes |

The same operational guides are published at **[issuerd.org](https://issuerd.org)**.

## Project scope

Deliberately not implemented for now: SAML 2.0, UMA/Authorization Services, FGAP, Organizations, and CIBA ping/push modes. Opt-in FAPI 2.0 Security Profile and Message Signing behavior is implemented; the generic six-plan self-hosted conformance matrix passes with zero unexpected failures or warnings on suite `release-v5.3.4`. This is engineering evidence, not OIDF FAPI certification. Do not infer support from a generic OIDC/OAuth2 label; the discovery document and documentation describe the actual surface.

## Contributing, security, and license

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).
- Security reports: follow [SECURITY.md](SECURITY.md) for private reporting and supported versions.
- License: Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
- Trademark: the Issuerd name and logo are unregistered trademarks; see [TRADEMARK.md](TRADEMARK.md).

Copyright 2026 Dmitry Andreev <da@issuerd.org> and contributors.
