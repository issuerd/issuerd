# ID-JAG receiver preview for MCP Enterprise-Managed Authorization

Issuerd implements the **Resource Authorization Server receiver** for the MCP Enterprise-Managed Authorization revision `2026-07-28`, pinned at upstream commit `f58587c41323f4cb06e3016c10c1e86f613196a1`, using `draft-ietf-oauth-identity-assertion-authz-grant-04`.

This is an opt-in receiver preview. It does not implement ID-JAG issuance, generic JWT grants, generic Cross-App Access, `act` delegation, RAR, multi-resource issuance, multi-tenant subject mapping, production-readiness approval, or certification. FAPI realms retain their existing restricted grant set.

## Receiver sequence

1. The MCP client discovers the exact canonical MCP resource and realm authorization-server metadata. Ordinary metadata advertises `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and `authorization_grant_profiles_supported=["urn:ietf:params:oauth:grant-profile:id-jag"]`.
2. An enterprise IdP issues a compact JWS with `typ=oauth-id-jag+jwt`. The acceptance fixture creates synthetic assertions; it is not product issuer-side support.
3. A confidential, enabled, explicitly authorized client presents the assertion at the realm token endpoint. Client authentication still uses the ordinary supported method, such as `client_secret_basic`.
4. Issuerd resolves only the provider configured for that client, fetches discovery/JWKS through the existing guarded outbound transport, verifies the signature and all claims, and resolves a prelinked local user. Email matching and just-in-time account creation are never used.
5. Issuerd applies local scope/resource policy, consumes the assertion's `jti` once, creates a transient local session, and issues an access token bounded by both the realm TTL and assertion `exp`.
6. The client calls the real built-in MCP endpoint. Existing checks revalidate the local session, user, client, realm `not_before`, revocation, resource, audience, scope, roles, DPoP or certificate binding, and invocation limits.

No browser SSO cookie, refresh token, ID token, offline session, or assertion-derived local `sub` is created. Public-subject clients use the linked local user id; pairwise clients use their normal sector-scoped pseudonym.

## Required trust configuration

Use trusted Admin REST, provisioning, or partial import. Anonymous, initial-access-token, and registration-access-token DCR cannot enable or rebind this grant.

The receiving client must be confidential and have exactly these attributes:

```json
{
  "oauth2.jwt.authorization.grant.enabled": "true",
  "oauth2.jwt.authorization.grant.idp": "enterprise"
}
```

The selected provider must be an enabled generic OIDC or Keycloak OIDC provider with:

```json
{
  "issuer": "https://idp.example",
  "useDiscovery": "true",
  "jwtAuthorizationGrantEnabled": "true",
  "jwtAuthorizationGrantAssertionReuseAllowed": "false",
  "jwtAuthorizationGrantMaxAllowedAssertionExpiration": "300"
}
```

`issuer` is mandatory and compared exactly with signed `iss`. Discovery needs only `jwks_uri`; browser `authorization_endpoint` and `token_endpoint` are not required for this receiver. Alternatively set `useDiscovery=false` and an explicit HTTPS `jwksUrl`. A usable JWKS source is required when the grant is enabled. The maximum assertion lifetime is a decimal integer from 1 through 300 seconds and defaults to 300. Assertion reuse cannot be enabled.

Changing provider/client trust requires the existing `manage-realm` boundary. Provider and link administration retain their existing `manage-realm`/`manage-users` boundaries. Provider rename/delete is guarded while referenced by an ID-JAG client. Provider updates invalidate old and new discovery/JWKS cache aliases.

Private test or enterprise IdPs use normal explicit transport configuration: `allow_private_identity_providers=true` only where required and `extra_ca_bundle` for the test/private CA. This does not disable endpoint TLS verification globally.

## Prelinked subjects

List links without any stored token:

```http
GET /admin/realms/demo/users/{local-user-uuid}/federated-identity
```

Create one link:

```http
POST /admin/realms/demo/users/{local-user-uuid}/federated-identity/enterprise
Content-Type: application/json

{
  "identityProvider": "enterprise",
  "userId": "external-subject-from-the-idp",
  "userName": "alice"
}
```

The path and body provider must agree, and both uniqueness constraints are enforced. Delete the same item path to unlink. Responses never include `stored_refresh_token` or another stored token.

Provisioning accepts additive user entries after users and providers exist:

```yaml
users:
  - realm: demo
    username: alice
    enabled: true
    realm_roles: [view-realm]
    federated_identities:
      - provider: enterprise
        external_subject: external-subject-from-the-idp
        external_username: alice
```

Trusted partial import accepts Keycloak-shaped `federatedIdentities` with `identityProvider`, `userId`, and optional `userName`. Import/export never includes stored external refresh tokens.

## Assertion and scope policy

Required claims are `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, and `iat`. `aud` must be exactly the receiving realm issuer as a string or one-element array. Signed `client_id` must equal the authenticated receiving client's public identifier, not its internal UUID. `exp` must be later than `iat` and within the configured 300-second maximum remaining lifetime. Signed `nbf` is optional.

Accepted algorithms are RS256/384/512, ES256/384, and EdDSA with a configured trusted JWK. Ordinary ID tokens, access tokens, client assertions, unsigned JWTs, HMAC tokens, embedded JOSE trust (`jwk`, `jku`, `x5c`, `x5u`), `crit`, and `b64=false` are rejected. Duplicate JSON members are rejected recursively. A present unknown `kid` permits one forced JWKS refresh per provider per 60 seconds; a bad signature, missing `kid`, or invalid claims do not trigger that refresh.

Signed and outer scopes narrow in two stages:

- the outer scope must be a subset of the signed scope, or of client defaults when signed scope is absent;
- issued scopes must be assigned to the receiving client, with MCP scopes optional-only;
- explicit unsupported/widening requests return `invalid_scope` rather than being silently reinterpreted;
- `mcp:step_up` and `offline_access` are rejected.

When signed scope is absent, optional MCP scopes are not acquired implicitly. Protocol mappers run only for actually issued scopes.

For the canonical MCP lane, signed `resource` is one string equal to the exact `{issuer}/realms/{realm}/mcp`. Outer `resource` is optional but, when supplied, must restate the signed value. The access token has `aud=[client_id, resource]` and a `resource` provenance claim, and the response includes `resource`. A generic typed no-resource lane instead has `aud=client_id` and omits response/token resource provenance.

`act`, `authorization_details`, `tenant`, `aud_tenant`, `aud_sub`, `sub_id`, resource arrays, and unsupported `cnf` shapes are rejected.

## Replay, DPoP, and mTLS

Replay state is scoped by realm, provider alias, receiving client UUID, and a SHA-256 digest of the length-prefixed trusted issuer plus `jti`. The atomic distributed counter must return `1`; any other result is replay. Its TTL covers `exp + 60-second skew`. Cache failure returns `503 temporarily_unavailable` before session/token side effects. The cache key and raw `jti` are not logged.

Signed `cnf.jkt` follows the four-way matrix: a signed thumbprint requires a matching DPoP proof; a missing proof or wrong key cannot downgrade to Bearer. Without signed `cnf`, a presented valid proof still binds the issued token. Canonical MCP with `require_dpop=true` requires a proof at redemption and every resource request. The isolated Bearer compatibility profile uses `require_dpop=false`.

Existing mTLS client authentication and `tls_client_certificate_bound_access_tokens=true` are preserved. Certificate-bound ID-JAG access tokens carry `cnf.x5t#S256` and MCP requires the matching connection certificate. DPoP and certificate confirmation can coexist without overwriting one another.

Replay state in in-memory/JSON-file caches is process-local. Shared Redis with `noeviction` is required for production-style cross-node evidence; a cache wipe is not claimed to preserve replay or revocation state. Use durable Redis for revocation persistence as well.

## Official SDK acceptance

The rig uses exactly `@modelcontextprotocol/client` `2.4.0`:

- stock `CrossAppAccessProvider` performs the Bearer token request and real SDK MCP authorization;
- a test-only subclass inherits `prepareTokenRequest` and adds `dpop(): Promise<DpopSession>` with one ES256 key and signed `cnf.jkt` continuity;
- the HTTPS synthetic IdP is only a per-run test fixture with generated keys, unique `jti`, discovery/JWKS, and request counters;
- outputs contain redacted statuses and counters, never assertions, tokens, proofs, secrets, private keys, cookies, Authorization headers, or replay keys.

From the repository root:

```bash
cd examples/mcp-admin/client
npm ci && npm run build && npm run typecheck && npm test
cd ../../..
./examples/mcp-admin/scripts/e2e-id-jag-local.sh
./examples/mcp-admin/scripts/e2e-id-jag-compose.sh
```

`require_dpop` is server-wide, so local Bearer and strict DPoP profiles run on separate loopback daemon profiles. The Compose rig starts two Issuerd nodes sharing PostgreSQL and Redis `noeviction`, sends first redemption to node 1, concurrent replay to both nodes, and the MCP read to node 2. Bearer evidence also covers wrong audience/resource/scope, expiry, unlinked subject, missing required DPoP, session revocation, disabled user/client, and explicit token revocation.

## Draft `-04` versus `-06`

The implementation target is deliberately `-04`, matching the pinned MCP profile. It is not silently mixed with newer draft behavior.

The `-06` changelog records `-05` additions for resource governance and `invalid_target`, mTLS sender constraining, key/subject-resolution rules, `id_jag_signing_alg_values_supported` IdP metadata, and reuse/error-profile clarification. `-06` additionally changes the IdP's invalid subject-token outcome to `invalid_request` and clarifies `access_denied` authorization failures. Those changes do not create ID-JAG issuance or `-06` interoperability in this preview. Any `-06` or Keycloak 27 claim requires a separate implementation and live verification track.

## Keycloak interoperability

The pinned preflight image is `keycloak/keycloak:26.8.3-0` at digest `sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222`, started with `start-dev --features=identity-assertion-jwt`. Runtime preflight on 2026-12-25 confirmed Keycloak `26.8.3` and experimental `identity-assertion-jwt:v1` in development mode. The dual-receiver matrix in `tests/id-jag-interop/run.py` compares outcomes rather than token bytes; its dated evidence is written to ignored `tests/id-jag-interop/.runtime/evidence.json`.

The completed 2026-12-25 run passed on both receivers for a valid generic vector and the required negative cases. Issuerd returned a 120-second Bearer token without refresh/ID tokens; Keycloak returned a 300-second Bearer token with an ID token and no refresh token. Keycloak accepted signed `cnf.jkt` without a DPoP proof with HTTP 200 in this exact build, while Issuerd returned `400 invalid_grant`. That measured difference does not imply support in other versions or drafts.
