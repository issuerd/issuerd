# FAPI 2.0 Conformance Harness

Status: initial baseline runner. The main OIDC `run.sh` does not run FAPI plans yet.

## Security Profile DPoP baseline

From `tests/conformance/`:

```bash
docker compose up -d --wait --build bind9 mongodb pki-init conformance-server issuerd-op cdn-shim test-runner
MSYS_NO_PATHCONV=1 docker compose exec test-runner bash /harness-scripts/run-fapi20.sh
docker compose down --volumes
```

The runner generates two disposable EC client key pairs and registers their public keys with Issuerd. Private keys are confined to gitignored `results/fapi20-pki/` by default (override with `FAPI20_PKI_DIR`); the shared local CA remains in `pki/`. It provisions realm `fapi20`, two `client-jwt` clients, and `conformance-user`, then invokes the pristine `fapi2-security-profile-final-test-plan` with `private_key_jwt`, DPoP, unsigned PAR, plain response, OpenID Connect, and Grant Management disabled.

Results are written to `results/fapi20-sp-dpop-output.log` and `results/export-json/`. By default only `fapi2-security-profile-final-happy-flow` runs; set `FAPI20_MODULE` to select another module or `FAPI20_FULL=1` to run the complete plan. The expected-failure and expected-skip lists are empty; every failure or skip must be analyzed and recorded in `FAPI20/JOURNAL.md` before expanding the matrix.
