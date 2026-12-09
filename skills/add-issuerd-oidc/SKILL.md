---
name: add-issuerd-oidc
description: Add OpenID Connect authentication to an application with Issuerd. Use when asked to run Issuerd locally, provision a realm/client/user, integrate authorization-code flow with PKCE, verify discovery/token/UserInfo calls, or harden an Issuerd deployment.
license: Apache-2.0
compatibility: Requires Docker with Compose v2 and Python 3.10+ for the included smoke test.
metadata:
  author: issuerd
  version: "1.0"
---

# Add Issuerd OIDC authentication

Build the smallest working integration, verify it with real HTTP calls, and only then widen the configuration. Do not treat the included demo configuration as a production deployment.

## Safety boundaries

- Use authorization code flow with PKCE S256 for browser applications. Use the password grant only for the disposable smoke test, never as the recommended application integration.
- Use a public client for browser/native applications and a confidential client only when the secret remains on a trusted server.
- Match the issuer and every redirect URI exactly. Never disable TLS verification, certificate validation, redirect validation, or token validation to make a failing integration pass.
- Never print or commit access tokens, ID tokens, refresh tokens, client secrets, cookies, private keys, or authorization codes.
- The included `admin`/`admin` and `alice`/`changeme` values are disposable local fixtures. Remove them and use generated secrets before any non-loopback deployment.
- Do not copy claims about certification, adoption, performance, or protocol support into application documentation without checking the versioned Issuerd sources.

## 1. Verify the disposable server

From this skill directory, run:

```bash
python scripts/smoke.py
```

Use `python3` if that is how Python is exposed on the host. Set `ISSUERD_SKILL_VERSION` to pin a released Docker image instead of the default `latest`.

The script creates a unique Compose project, waits for readiness, checks OIDC discovery, obtains a token from the real token endpoint, calls UserInfo, and removes its containers, network, volumes, and generated files. It prints only sanitized check results. For debugging, `ISSUERD_SKILL_KEEP=1` retains the disposable project and runtime directory.

Do not run the smoke test against an existing application stack. It always uses a new project and a free loopback port.

## 2. Map the application integration

Read [references/integration.md](references/integration.md) and identify:

- application type: public browser/native, confidential server-side, or API resource server;
- canonical external issuer URL;
- exact login, callback, and logout URLs;
- realm, client, test user, scopes, and token-validation requirements;
- existing framework OIDC support; prefer it over hand-written protocol logic.

Do not invent config keys. The canonical references are linked from the reference file.

## 3. Provision the smallest realm and client

For repeatable environments, use declarative provisioning. Otherwise use the Admin REST API or admin console. Create only the required realm, client, roles, and synthetic test users.

For a public browser client:

- `public_client: true`;
- authorization code flow with PKCE S256;
- default scopes `openid` and, only when needed, `profile`;
- exact callback and web-origin entries;
- no client secret.

For a confidential server-side client:

- `public_client: false`;
- a generated secret stored only in the server-side secret manager;
- exact callback entries;
- service-account roles only when a separate machine-to-machine grant is actually required.

## 4. Integrate and verify

Configure the framework's OIDC client, then verify all of the following with real calls:

1. `GET {issuer}/.well-known/openid-configuration` returns the expected issuer and endpoints.
2. The browser login starts with `response_type=code`, `scope=openid`, `state`, `nonce`, and PKCE S256.
3. The callback accepts the same state and exact redirect URI, then exchanges the code once.
4. The application validates issuer, audience, signature, expiry, and nonce according to its framework contract.
5. UserInfo works with the access token when the requested scopes allow it.
6. Logout clears the application session and, where implemented, follows the registered post-logout redirect policy.

Keep tokens out of logs, browser storage designed without a threat model, screenshots, test reports, and CI output. Use redacted evidence such as status codes, issuer, client ID, and assertion names.

## 5. Before exposing the deployment

- Replace all demo users and secrets.
- Set `issuer_url` to the external HTTPS URL before clients integrate.
- Enable TLS directly or through a correctly configured reverse proxy.
- Use durable storage appropriate to the topology; in-memory storage is disposable and cannot cluster.
- Keep CORS origins restricted to actual application origins.
- Configure backup, upgrade, monitoring, and incident procedures from the canonical deployment guides.
