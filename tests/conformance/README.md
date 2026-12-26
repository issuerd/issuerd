# Issuerd OIDC Conformance Test Suite

Automated runs of the [OpenID Foundation Conformance Suite](https://gitlab.com/openid/conformance-suite) against Issuerd in a **hermetic environment**: an isolated docker network with no internet access, bind9 as the only DNS, and TLS everywhere from a local root CA. The conformance suite runs **pristine** — unpatched JAR built from the untouched upstream sources, no intercepting proxies, upstream runner scripts byte-for-byte. The only deviation from a stock deployment is the local root CA imported into the suite's JVM truststore at container start.

## How to run

```bash
# 1. Clone the conformance suite source (once; gitignored):
git clone https://gitlab.com/openid/conformance-suite.git tests/conformance/conformance-suite
cd tests/conformance/conformance-suite && git checkout release-v5.3.6 && cd -

# 2. Run everything:
cd tests/conformance
docker compose up
```

or `./run.sh` from anywhere — same thing, but it also tears the stack down
at the end and exits non-zero on unexpected failures (CI-friendly). On Linux
it exports `DOCKER_HOST_UID`/`DOCKER_HOST_GID` from `id -u`/`id -g` so the
runner containers can write into the bind-mounted `./pki` and `./results`
(the compose default 1000 only matches the first local user; the GitHub
Actions runner is 1001); on failure it dumps the stack logs before teardown.

`docker compose up` builds missing images on first run (the suite JAR is
built in-docker from `conformance-suite/` — maven downloads are cached
between builds; the OP image builds the full Issuerd release binary),
generates the local PKI, bootstraps the realm, runs the full OP certification matrix (Config, Basic, Implicit, Hybrid, Form Post basic/implicit/hybrid, the Dynamic and 3rd-Party-Init plans once per response type, and the four logout profiles likewise — 43 invocations)
and exports the reports. Watch for `Conformance test run complete: all
plans OK` in the log, then Ctrl+C (or `docker compose down --volumes` from
another shell). Subsequent runs reuse the build cache: a full warm `run.sh`
(build + PKI + bootstrap + all plans + report export) measured ~7 min
wall-clock (2026-10-11).

Results land in `tests/conformance/results/`:

- `html-reports-<timestamp>/index.html` — human-readable reports per plan
- `export-json/` — machine-readable JSON exports (upstream `--export-dir`)
- `exports/` — raw exporthtml zips
- `oidcc-*-output.log` — full runner logs

Useful variations:

```bash
docker compose up --build            # force image rebuilds (e.g. after Issuerd changes)
docker compose down --volumes        # tear down and reset all state
./run-focus.sh oidcc-refresh-token   # run a single module of the Basic OP plan
```

Internet access is needed only at build time (base images, maven/npm/cargo
downloads). The test environment itself never touches the internet —
`run-conformance.sh` verifies this on every run.

## How it works

```
┌──────────────────────────────────────────────────────────────────────┐
│  conformance-net (docker bridge, internal: true — no internet)       │
│  Every container resolves via bind9 (172.31.0.2) only; bind9 is      │
│  authoritative for conformance.test + the shimmed CDN hostnames and  │
│  refuses everything else.                                            │
│                                                                      │
│  bind9             172.31.0.2   DNS: conformance.test + CDN shim zones│
│  mongodb           172.31.0.10  mongo.conformance.test:27017         │
│  conformance-server 172.31.0.11 suite.conformance.test:8443 (HTTPS)  │
│  issuerd-op      172.31.0.12  op.conformance.test:8443 (HTTPS)     │
│  cdn-shim          172.31.0.15  nginx: vendored CDN assets (HTTPS)   │
│  pki-init          172.31.0.3   one-shot: ./pki via gen-certs.sh     │
│  conformance-run   172.31.0.13  one-shot: bootstrap + plans + reports│
│  test-runner       172.31.0.14  idle debug shell (run-focus.sh)      │
└──────────────────────────────────────────────────────────────────────┘
```

- **TLS / trust**: `pki/gen-certs.sh` creates a local root CA and issues certs for `op.conformance.test` (Issuerd, native rustls TLS) and `suite.conformance.test` (suite, native Spring Boot HTTPS via `server.ssl.*` JVM flags). At container start `scripts/suite-entrypoint.sh` imports the root CA into the JVM cacerts — so the suite's HtmlUnit browser trusts both endpoints. The suite's own outbound HTTP client is trust-all by design; the runner skips verification in dev mode (upstream behavior).
- **Pristine suite**: the JAR is built by `Dockerfile.suite` straight from `conformance-suite/` and never patched. Browser automation works without hacks because (a) upstream's `implicitCallback.html` self-heals via its issue-#766 `assumeComplete()` fallback, and (b) screenshot placeholders are filled by the suite's own `update-image-placeholder(-optional)` browser-task commands — including per-module `override` sections in `configs/issuerd-basic-op.json`, the same pattern upstream's CI uses.
- **Isolation**: `internal: true` blocks routing in both directions (Docker does not publish ports on such networks — all host interaction goes through `docker compose exec`). bind9 has no forwarders and no recursion, so external names are REFUSED instantly — with six deliberate exceptions, the CDN hostnames the pristine suite web UI references (`cdn.jsdelivr.net`, `cdnjs.cloudflare.com`, `cdn.datatables.net`, `fonts.googleapis.com`, `fonts.gstatic.com`, `oss.maxcdn.com`): those resolve to the `cdn-shim` container, which serves the vendored mirror under `cdn-shim/<host>/<path>` over CA-trusted TLS, so HtmlUnit gets 200s instead of logging `UnknownHostException` stacks. `run-conformance.sh` still asserts on every run that a real external name is refused. Re-vendor with `cdn-shim/fetch.sh` (needs internet). Docker's embedded DNS chains unknown names to bind9, so container names keep working.
- **Quiet mongo**: the `mongodb` service runs `mongod --quiet`, suppressing per-connection NETWORK INFO lines (the 5s healthcheck would otherwise be the loudest container in the stack).
- **Realm bootstrap**: `bootstrap-issuerd.sh` creates the `conformance` realm, two confidential clients, and a fully attributed user over the Admin API (inside the network, CA-verified TLS). Issuerd runs on in-memory storage — every `docker compose up` starts from a clean slate.

## Test plans

| Plan | Config | Description |
|------|--------|-------------|
| `oidcc-config-certification-test-plan` | `configs/issuerd-config-op.json` | Discovery metadata & JWKS — **PASSED** |
| `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]` | `configs/issuerd-basic-op.json` | Authorization code flow — **PASSED** |
| `oidcc-implicit-certification-test-plan[…static_client]` | `configs/issuerd-implicit-op.json` | Implicit flow (id_token, id_token token) — **PASSED** |
| `oidcc-hybrid-certification-test-plan[…static_client]` | `configs/issuerd-hybrid-op.json` | All three hybrid types — **PASSED** |
| `oidcc-formpost-{basic,implicit,hybrid}-certification-test-plan[…static_client]` | `configs/issuerd-formpost{-implicit,-hybrid}-op.json` | form_post variants — **PASSED** |
| `oidcc-dynamic-certification-test-plan[response_type=…]` ×6 | `configs/issuerd-dynamic-op.json` (+ initial-access token) | DCR (RFC 7591/7592), per-client algs, signed userinfo, JAR-by-reference — **PASSED** (`oidcc-server-rotate-keys` is the expected in-plan failure; real evidence via `run-rotation-check.sh`. The three `oidcc-registration-{logo,policy,tos}-uri` branding modules are also expected failures on suites 5.3.4–5.3.6: its placeholder wake-up finishes them mid-flow and the late inbound request crashes on `runInBackground after runFinalisationTaskInBackground()` — deterministic instance of the long-known upstream race [openid/conformance-suite#854](https://gitlab.com/openid/conformance-suite/-/issues/854); their real conditions, including the screenshot REVIEW entries, still run; `run-conformance.sh` sets `CONFORMANCE_MAX_CONSECUTIVE_FAILURES=4` (pristine runner knob) so the adjacent INTERRUPTED triple cannot trip the runner's server-health circuit breaker before the expected-failure analysis) |
| `oidcc-3rdparty-init-login-certification-test-plan[response_type=…]` ×6 | `configs/issuerd-3rdparty-init-op.json` (rendered) | `initiate_login_uri` DCR handling — **PASSED** |
| `oidcc-rp-initiated-logout-certification-test-plan[…static_client][response_type=…]` ×6 | `configs/issuerd-rpinitiated-logout-op.json` | RP-initiated logout — **PASSED** |
| `oidcc-session-management-certification-test-plan[…][response_type=…]` ×6 | `configs/issuerd-session-op.json` | `session_state` + `check_session_iframe` — **PASSED** |
| `oidcc-frontchannel-rp-initiated-logout-certification-test-plan[…][response_type=…]` ×6 | `configs/issuerd-frontchannel-logout-op.json` | front-channel iframes with iss+sid — **PASSED** |
| `oidcc-backchannel-rp-initiated-logout-certification-test-plan[…][response_type=…]` ×6 | `configs/issuerd-backchannel-logout-op.json` | signed logout tokens — **PASSED** (2 expected TLS-header warnings per run — the suite's nginx-proxy header cannot exist in the proxy-less stack) |

Latest full self-hosted run on **2026-12-26** against Issuerd `06a3ffb74c7158b014d860dd73d5e22377507bd5` used suite `release-v5.3.6` at upstream commit `20a8e959e9502c3a48a04c895b06f17afcf9c02e`: **all plans OK, 0 unexpected failures and 0 unexpected warnings** across all 43 invocations and 612 modules, with 31,968 successful conditions. The 24 failures and 12 warnings are the declared expected sets described above; standalone key rotation passed as module `RqNP5UxTToVcPkm`. Current evidence is at `results/html-reports-20261226-031905/index.html`; the evidence bundle is `results/heavy-conformance-evidence.tar.gz` with SHA-256 `2fddb1c9e461045a4d825a5ed88811acf64649556b72f6e4a0ca9ba08da2e47f`. Per-module analysis is in `COVERAGE.md`. The two request-object modules are expected skips (a signed-only OP must not advertise `none` in `request_object_signing_alg_values_supported`).

Discovery configs allow only `authorization_grant_profiles_supported` as extension metadata for the ID-JAG receiver preview, using the suite's explicit `server.allow_unexpected_metadata_fields` mechanism. Every other unexpected metadata field remains an unexpected warning.

## FAPI 2.0

The generic FAPI 2.0 Security Profile, Message Signing, mTLS, and DPoP harness is in [FAPI20.md](FAPI20.md). It uses the same pristine suite and disposable client keys. Its generic six-plan self-hosted matrix passes on `release-v5.3.6` with zero unexpected failures or warnings; this is engineering evidence, not OIDF certification. The existing OIDC `run.sh` does not silently include these plans.

## Files

```
tests/conformance/
├── README.md                  # this file
├── COVERAGE.md                # per-module results, known gaps
├── docker-compose.yml         # the whole environment (see "How it works")
├── run.sh                     # one-command wrapper: compose up with exit-code propagation
├── run-focus.sh               # run a single Basic OP module against the stack
├── run-rotation-check.sh      # standalone evidence for oidcc-server-rotate-keys (real admin-API key rotation between configure and start)
├── Dockerfile.suite           # pristine suite image (maven JAR build + temurin JRE)
├── Dockerfile.runner          # runner image (python + deps baked in, no runtime internet)
├── issuerd.toml             # OP config: port 8443, native TLS, issuer op.conformance.test
├── bootstrap-issuerd.sh     # realm/client/user seeding (runs inside the network)
├── pki/gen-certs.sh           # local root CA + server certs + PKCS12 keystore (artifacts gitignored)
├── dns/                       # bind9 config: conformance.test zone, no recursion/forwarders
├── configs/                   # test plan configs + expected skips/failures
├── conformance-suite/         # pristine upstream suite clone (gitignored; you create this)
├── scripts/
│   ├── run-conformance.sh     # the one-shot run: checks, bootstrap, all plans, reports
│   ├── suite-entrypoint.sh    # suite container entrypoint: root CA -> JVM cacerts, native HTTPS
│   └── export-html.py         # HTML report export/extraction (public suite API only)
└── results/                   # test output (gitignored)
```

## CI integration

```bash
conformance)
  git clone --depth 1 --branch release-v5.3.6 https://gitlab.com/openid/conformance-suite.git
  tests/conformance/run.sh   # exits non-zero on unexpected failures
  ;;
```
