# Issuerd integration reference

Use the versioned product documentation as the source of truth. Do not rely on remembered configuration keys or endpoint shapes.

## Canonical documentation

- Getting started and first token: https://github.com/issuerd/issuerd/blob/main/docs/getting-started.md
- Client integration and authorization-code + PKCE examples: https://github.com/issuerd/issuerd/blob/main/docs/client-integration.md
- Configuration reference: https://github.com/issuerd/issuerd/blob/main/docs/configuration.md
- Declarative provisioning: https://github.com/issuerd/issuerd/blob/main/docs/provisioning.md
- Deployment and production checklist: https://github.com/issuerd/issuerd/blob/main/docs/deployment.md
- Security hardening: https://github.com/issuerd/issuerd/blob/main/docs/security.md
- Backup and upgrade: https://github.com/issuerd/issuerd/blob/main/docs/backup-and-upgrade.md

When working from a tagged release or an older installed server, replace `main` in those URLs with the exact tag and check for differences.

## Client selection

| Application | Client type | Required integration |
|---|---|---|
| SPA or native application | Public | Authorization code + PKCE S256, exact redirect URI, no secret |
| Server-rendered web application | Confidential | Authorization code + PKCE where supported, server-held generated secret |
| API accepting Bearer tokens | Resource server | Validate signature, issuer, audience, expiry, scopes, and token type/binding required by the API |
| Machine job without a user | Confidential service account | Client credentials only with explicitly required roles and no unrelated user login |

Do not put a confidential client secret into JavaScript, a mobile application, a public container build arg, or a repository.

## Endpoint checklist

For realm `{realm}` and external base `{base}`:

```text
Issuer:       {base}/realms/{realm}
Discovery:    {issuer}/.well-known/openid-configuration
Token:        {issuer}/protocol/openid-connect/token
Authorization:{issuer}/protocol/openid-connect/auth
UserInfo:     {issuer}/protocol/openid-connect/userinfo
JWKS:         {issuer}/protocol/openid-connect/certs
```

Use the discovery document returned by the actual deployment instead of constructing endpoints manually in production code.

## Minimum acceptance evidence

Record only non-secret evidence:

- discovery issuer matches the configured external issuer;
- authorization request uses code + PKCE S256 and state/nonce;
- callback state and issuer match;
- code exchange succeeds once and replay is rejected;
- token validation succeeds for the intended client and fails for a different audience;
- UserInfo status and expected subject identifier match without printing the token;
- logout and post-logout redirect behavior match the client registration;
- the application test suite covers an unauthenticated denial and an authenticated success.

## Production blockers

Stop before rollout if any of these remain:

- `admin`/`admin`, `alice`/`changeme`, `my-app-secret`, or another published fixture is still active;
- `issuer_url` is loopback while users reach the server through another name;
- HTTP is used beyond a local disposable test;
- a redirect URI contains a wildcard added just to silence a mismatch;
- CORS allows every origin without a concrete need;
- in-memory storage is expected to survive restarts or share state between nodes;
- tokens, secrets, raw password hashes, production exports, or session cookies appear in logs or artifacts.
