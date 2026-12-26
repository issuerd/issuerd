# FAPI 2.0 Conformance Harness

Status: the generic six-plan self-hosted matrix and the mixed mTLS-authentication + DPoP-token plan pass on suite `release-v5.3.6`. The main OIDC `run.sh` does not run FAPI plans. This is engineering evidence, not an OIDF certification claim.

## Run a targeted variant

From `tests/conformance/`:

```bash
docker compose up -d --wait --build bind9 mongodb pki-init conformance-server issuerd-op cdn-shim test-runner
FAPI20_VARIANT=SP-DPOP ./run-fapi20.sh
docker compose down --volumes
```

The default runs only `fapi2-security-profile-final-happy-flow`. Select another module with `FAPI20_MODULE`, or the complete selected plan with `FAPI20_FULL=1`. Variants are `SP-DPOP`, `SP-MTLS`, `MS-DPOP`, `MS-MTLS`, `CCG-DPOP`, and `CCG-MTLS`; `MIXED-MTLS-DPOP` additionally exercises mTLS client authentication with DPoP sender-constrained tokens through the alias; certificate-bound tokens are disabled there to match the suite's DPoP-only resource requests. Message Signing uses the same happy-flow module name in the pristine suite. Client-credentials variants use `openid=plain_oauth` and `profile email` scope because this OAuth grant has no browser user authentication or ID token; they do not request `openid` or `offline_access`. `FAPI20_MATRIX=1 FAPI20_FULL=1` runs all six generic plans sequentially; only a clean, fully reviewed result of that command is a matrix pass. Add `FAPI20_MIXED=1` to run the mixed hardening variant afterward. The host-side wrapper requires the exact pristine `release-v5.3.6` checkout before invoking the container runner.

Example targeted mTLS run:

```bash
FAPI20_VARIANT=SP-MTLS FAPI20_MODULE=fapi2-security-profile-final-happy-flow ./run-fapi20.sh
```

## Disposable credentials and topology

The generator creates two EC private keys and self-signed client certificates with `clientAuth`. Each public JWKS contains the matching `x5c` certificate and public key fields, never the private scalar. Suite `mtls`/`mtls2` configuration carries the disposable PEM client certificate/key; upstream logs can expose those private keys, so they are not committed evidence.

Private material is confined to gitignored `results/fapi20-pki/` by default (override with `FAPI20_PKI_DIR`). The suite config in `results/` is secret-bearing and gitignored too. The shared local CA remains in `pki/`.

The OP serves ordinary TLS on `8443` with optional self-signed client certificates and an alias on `8444`. The harness selects `tls.mtls_alias.mode="optional"` so the pristine suite's anonymous TLS-version/cipher probes can negotiate; OAuth client authentication and certificate-bound-token enforcement still reject a missing or mismatched certificate. The default alias mode remains `required`. Discovery advertises aliases for token, PAR, UserInfo, revocation, and introspection, not browser authorization/login. Client authentication uses exact `x5c`/JWK matching; no CA-only hint restricts a self-signed client from presenting its certificate. Registered mTLS clients also enable certificate-bound tokens and alias use.

Provisioning recreates realm `fapi20` and two static clients with consent enabled. `FAPI20_PROFILE` selects `security-profile` or `message-signing`; `FAPI20_CLIENT_AUTH` selects `private_key_jwt` or `mtls`. Bootstrap verifies the actual discovery issuer, PAR requirement, and mTLS aliases before invoking a plan. Browser overrides cancel the protected login form (with consent denial as a fallback) in the user-rejection module and use upstream `match-limit` to observe the initial PAR preload without logging in before the second visit. Expected failures remain empty. One scoped expected warning records the optional OIDC logout-session `sid` claim reported by the claims module's core-profile name list; CCG runs use no warning exceptions because they have no ID-token claims module. Expected skips are restricted to the suite-permitted RS256 client-assertion and Request Object negative cases for an ES256 client when PS256 is unsupported, plus the suite-5.3.6 non-alias certificate module when DPoP sender constraining and non-mTLS client authentication mean no certificate is presented. The runner selects only applicable entries per variant: SP-DPoP uses the client-assertion and non-alias entries, MS-DPoP uses those plus the Request Object entry, CCG-DPoP uses the client-assertion and non-alias entries, and MS-MTLS uses only the Request Object entry. Every mTLS variant, including mixed mTLS authentication with DPoP tokens, must execute the non-alias module. Every other failure, warning, or skip must be analyzed and recorded rather than hidden.

## Results

The latest unified post-review run on 2026-12-26 used Issuerd `1fc21bafb6bf61b8badccf23355273f4dcb0806b` and pristine suite `release-v5.3.6` at `20a8e959e9502c3a48a04c895b06f17afcf9c02e`. All six generic plans and the additional mixed hardening plan completed with **zero failures and zero unexpected warnings or skips**:

| Variant | Modules | Successful conditions | Plan ID |
|---|---:|---:|---|
| SP-DPoP | 53 | 4225 | `vpgYHMmTGb9sq` |
| SP-MTLS | 38 | 2559 | `xfVzBI5iiFFlN` |
| MS-DPoP | 67 | 5639 | `YI9wcpVQkMcZ3` |
| MS-MTLS | 52 | 3786 | `6my2gttY1HnDo` |
| CCG-DPoP | 16 | 1129 | `PLI16DpggUpu5` |
| CCG-MTLS | 6 | 233 | `RxQhSvA9RjpGT` |
| MIXED-MTLS-DPOP | 47 | 3902 | `c08x6uF9sV35q` |

The generic matrix contains **232 modules and 17,571 successful conditions**; the mixed variant adds 47 modules and 3,902 conditions. Five claims modules recorded the declared `sid` warning, including the mixed run. Eight negative cases were skipped under explicit suite exceptions and matched the variant-specific expected-skip files: five RS256 cases plus three non-alias certificate modules in the private_key_jwt DPoP variants. No other skips were accepted. The mixed variant has no RSA or non-alias skip: it executes the non-alias module with mTLS client authentication, and disables certificate-bound tokens because the suite sends DPoP-only resource requests in this mode.

Each variant writes `/results/fapi20-<lowercase-variant>-output.log`, a secret-bearing suite configuration, and an exported zip under `/results/export-json/<lowercase-variant>/`. These paths map to gitignored `tests/conformance/results/` on the host. Keep raw exports out of git: they can contain disposable private keys and tokens. Record plan/module IDs, condition counts, warnings, and failures in the journal instead.

The upstream suite checkout stays pristine. The runner adds only external configuration, credentials, provisioning, and result analysis.
