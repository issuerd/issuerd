# ID-JAG dual-receiver interoperability

`run.py` provisions the current Issuerd and the pinned Keycloak receiver through their real Admin APIs, then compares one canonical synthetic ID-JAG vector transformed independently for each receiver. It uses only the Python standard library and OpenSSL.

The Keycloak input is exactly `keycloak/keycloak:26.8.3-0` at digest `sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222`, started in development mode with `--features=identity-assertion-jwt`. The 2026-12-25 preflight confirmed runtime `26.8.3` and `identity-assertion-jwt:v1`.

```bash
python tests/id-jag-interop/run.py
```

Builds `issuerd:id-jag-interop` from the checked-out source. After a successful build, an unchanged rerun can use `--skip-build`.

The harness starts an HTTPS synthetic IdP on an ephemeral host port. Containers reach it as `host.docker.internal` with the host-gateway mapping. Its per-run certificate is trusted explicitly through `KC_TRUSTSTORE_PATHS` and Issuerd's `extra_ca_bundle`; endpoint TLS verification remains enabled. Receiver token endpoints and signed `aud` share the same explicit IPv4 issuer on Windows and Linux.

The valid vector is mandatory on both receivers. Wrong signature/audience/client, expiry, unlinked subject, and replay must be rejected. The response comparison covers local subject resolution, token type, actual claim lifetime, scope, and boolean refresh/ID-token presence flags rather than byte-identical JWTs. Issuerd must omit both; Keycloak's session-token behavior is recorded as an exact-version difference. Signed `cnf.jkt` without a proof is measured separately and recorded as an exact-version difference when applicable.

Outputs are limited to `.runtime/evidence.json` with statuses, redacted error codes, claim-lifetime metadata, source commit, Keycloak digest/flags/runtime, and IdP request counts. The harness does not print assertions, access/refresh tokens, private keys, cookies, client secrets, or upstream bodies. It removes the IdP private key/certificate, rendered config, and both containers in cleanup. `.runtime/` is ignored by git.

A successful preflight or configuration check alone is not interoperability evidence. A dated `evidence.json` with `"ok": true` is the acceptance signal for this exact pair of receiver builds.

## Measured result on 2026-12-25

Source `ddd54c23040c9f2b8653c6337fe9d0acf3df69f7` completed with `"ok": true` at `2026-12-25T16:13:38.737919+00:00`. Both receivers returned `200` for the valid generic vector and rejected wrong signature/audience/client, expiry, unlinked subject, and replay with `400 invalid_grant`.

Issuerd returned a 120-second Bearer token and no refresh/ID token. Keycloak returned a 300-second Bearer token with an ID token and no refresh token. Keycloak accepted signed `cnf.jkt` without a DPoP proof with HTTP 200 in this exact build; Issuerd returned `400 invalid_grant`. This is a version-exact measured difference, not a broader Keycloak compatibility claim.
