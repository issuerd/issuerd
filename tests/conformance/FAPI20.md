# FAPI 2.0 Conformance Harness

Status: the generic six-plan self-hosted matrix passes on suite `release-v5.3.4`. The main OIDC `run.sh` does not run FAPI plans. This is engineering evidence, not an OIDF certification claim.

## Run a targeted variant

From `tests/conformance/`:

```bash
docker compose up -d --wait --build bind9 mongodb pki-init conformance-server issuerd-op cdn-shim test-runner
MSYS_NO_PATHCONV=1 docker compose exec -e FAPI20_VARIANT=SP-DPOP test-runner bash /harness-scripts/run-fapi20.sh
docker compose down --volumes
```

The default runs only `fapi2-security-profile-final-happy-flow`. Select another module with `FAPI20_MODULE`, or the complete selected plan with `FAPI20_FULL=1`. Variants are `SP-DPOP`, `SP-MTLS`, `MS-DPOP`, `MS-MTLS`, `CCG-DPOP`, and `CCG-MTLS`. Message Signing uses the same happy-flow module name in the pristine suite. Client-credentials variants use `openid=plain_oauth` and `profile email` scope because this OAuth grant has no browser user authentication or ID token; they do not request `openid` or `offline_access`. `FAPI20_MATRIX=1 FAPI20_FULL=1` runs all six generic plans sequentially; only a clean, fully reviewed result of that command is a matrix pass.

Example targeted mTLS run:

```bash
MSYS_NO_PATHCONV=1 docker compose exec -e FAPI20_VARIANT=SP-MTLS -e FAPI20_MODULE=fapi2-security-profile-final-happy-flow test-runner bash /harness-scripts/run-fapi20.sh
```

## Disposable credentials and topology

The generator creates two EC private keys and self-signed client certificates with `clientAuth`. Each public JWKS contains the matching `x5c` certificate and public key fields, never the private scalar. Suite `mtls`/`mtls2` configuration carries the disposable PEM client certificate/key; upstream logs can expose those private keys, so they are not committed evidence.

Private material is confined to gitignored `results/fapi20-pki/` by default (override with `FAPI20_PKI_DIR`). The suite config in `results/` is secret-bearing and gitignored too. The shared local CA remains in `pki/`.

The OP serves ordinary TLS on `8443` with optional self-signed client certificates and an alias on `8444`. The harness selects `tls.mtls_alias.mode="optional"` so the pristine suite's anonymous TLS-version/cipher probes can negotiate; OAuth client authentication and certificate-bound-token enforcement still reject a missing or mismatched certificate. The default alias mode remains `required`. Discovery advertises aliases for token, PAR, UserInfo, revocation, and introspection, not browser authorization/login. Client authentication uses exact `x5c`/JWK matching; no CA-only hint restricts a self-signed client from presenting its certificate. Registered mTLS clients also enable certificate-bound tokens and alias use.

Provisioning recreates realm `fapi20` and two static clients with consent enabled. `FAPI20_PROFILE` selects `security-profile` or `message-signing`; `FAPI20_CLIENT_AUTH` selects `private_key_jwt` or `mtls`. Bootstrap verifies the actual discovery issuer, PAR requirement, and mTLS aliases before invoking a plan. Browser overrides cancel the protected login form (with consent denial as a fallback) in the user-rejection module and use upstream `match-limit` to observe the initial PAR preload without logging in before the second visit. Expected failures remain empty. One scoped expected warning records the optional OIDC logout-session `sid` claim reported by the claims module's core-profile name list; CCG runs use no warning exceptions because they have no ID-token claims module. Expected skips are restricted to the suite-permitted RS256 client-assertion and Request Object negative cases for an ES256 client when PS256 is unsupported. The runner selects only applicable entries per variant: SP-DPoP uses the client-assertion entry, MS-DPoP both entries, MS-MTLS only the Request Object entry, and SP-MTLS none. Every other failure, warning, or skip must be analyzed and recorded rather than hidden.

## Results

Latest unified run on 2026-12-06 used runtime source `a9a3603` and harness `131775d` (the subsequent `208917e` changes one integration-test expectation only). All six plans completed with **zero failures and zero unexpected warnings or skips**:

| Variant | Modules | Successful conditions | Plan ID |
|---|---:|---:|---|
| SP-DPoP | 52 | 4204 | `dRShcTbmQhKLX` |
| SP-MTLS | 37 | 2494 | `j2EDm6Zlr4SZW` |
| MS-DPoP | 66 | 5618 | `clfrXSMRHl7Bg` |
| MS-MTLS | 51 | 3705 | `Wyp0gIlhO15WY` |
| CCG-DPoP | 15 | 1118 | `mnO0UPRcLhdtp` |
| CCG-MTLS | 5 | 205 | `Gj0F02OL8KAiq` |

The total is **226 modules and 17,344 successful conditions**. Four claims modules recorded the declared `sid` warning. Five RS256 negative cases were skipped under the suite's explicit ES256-client exception and matched the variant-specific expected-skip files; no other skips were accepted.

Each variant writes `/results/fapi20-<lowercase-variant>-output.log`, a secret-bearing suite configuration, and an exported zip under `/results/export-json/<lowercase-variant>/`. These paths map to gitignored `tests/conformance/results/` on the host. Keep raw exports out of git: they can contain disposable private keys and tokens. Record plan/module IDs, condition counts, warnings, and failures in the journal instead.

The upstream suite checkout stays pristine. The runner adds only external configuration, credentials, provisioning, and result analysis.
