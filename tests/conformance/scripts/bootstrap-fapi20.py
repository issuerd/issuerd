#!/usr/bin/env python3
"""Provision a generic FAPI 2.0 realm and static private-key clients."""

import json
import os
import ssl
import urllib.error
import urllib.request
from pathlib import Path

BASE_URL = os.environ.get("ISSUERD_URL", "https://op.conformance.test:8443")
CACERT = os.environ.get("ISSUERD_CACERT", "/pki/ca.crt")
PKI = Path(os.environ.get("FAPI20_PKI_DIR", "/pki"))
CONTEXT = ssl.create_default_context(cafile=CACERT)


def request(method: str, path: str, payload=None, token: str | None = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=CONTEXT, timeout=30) as response:
        body = response.read()
        return json.loads(body) if body else {}


def main() -> None:
    admin = request(
        "POST",
        "/api/v1/auth/admin-token",
        {"realm": "master", "username": "admin", "password": "admin"},
    )["access_token"]
    try:
        request("DELETE", "/admin/realms/fapi20", token=admin)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise

    request(
        "POST",
        "/admin/realms",
        {
            "id": "fapi20",
            "realm": "fapi20",
            "enabled": True,
            "displayName": "Generic FAPI 2.0 Test Realm",
            "attributes": {
                "dynamic_client_registration_enabled": "true",
                "fapi_profile": os.environ.get("FAPI20_PROFILE", "security-profile"),
                "require_pushed_authorization_requests": "true",
                "auth_code_ttl_secs": "60",
            },
        },
        admin,
    )

    client_auth = os.environ.get("FAPI20_CLIENT_AUTH", "private_key_jwt")
    if client_auth not in ("private_key_jwt", "mtls"):
        raise RuntimeError("FAPI20_CLIENT_AUTH must be private_key_jwt or mtls")
    for index in (1, 2):
        client_id = f"fapi-client-{index}"
        public_jwks = (PKI / f"{client_id}-public.jwk").read_text(encoding="utf-8")
        mtls_attributes = {
            "token_endpoint_auth_method": "self_signed_tls_client_auth",
            "tls_client_certificate_bound_access_tokens": os.environ.get(
                "FAPI20_CERTIFICATE_BOUND", "true"
            ),
            "use_mtls_endpoint_aliases": "true",
        }
        request(
            "POST",
            "/admin/realms/fapi20/clients",
            {
                "client_id": client_id,
                "name": client_id,
                "enabled": True,
                "protocol": "openid-connect",
                "public_client": False,
                "client_authenticator_type": (
                    "client-x509" if client_auth == "mtls" else "client-jwt"
                ),
                "redirect_uris": [
                    "https://suite.conformance.test:8443/test/a/issuerd/callback",
                    "https://suite.conformance.test:8443/test/a/issuerd/callback?dummy1=lorem&dummy2=ipsum",
                ],
                "default_scopes": os.environ.get(
                    "FAPI20_SCOPE", "openid offline_access profile email"
                ).split(),
                "optional_scopes": [],
                "standard_flow_enabled": True,
                "consent_required": True,
                "implicit_flow_enabled": False,
                "direct_access_grants_enabled": False,
                "service_accounts_enabled": True,
                "attributes": {
                    "use.jwks.string": "true",
                    "jwks.string": public_jwks,
                    "require.pushed.authorization.requests": "true",
                    "request_object_signing_alg": "ES256",
                    **(mtls_attributes if client_auth == "mtls" else {}),
                },
            },
            admin,
        )

    request(
        "POST",
        "/admin/realms/fapi20/users",
        {
            "username": "conformance-user",
            "enabled": True,
            "email": "conformance@example.com",
            "email_verified": True,
            "first_name": "Conformance",
            "last_name": "Test",
        },
        admin,
    )
    users = request("GET", "/admin/realms/fapi20/users?username=conformance-user", token=admin)
    user_id = users[0]["id"]
    request(
        "PUT",
        f"/admin/realms/fapi20/users/{user_id}/reset-password",
        {"type": "password", "value": "conformance-password", "temporary": False},
        admin,
    )
    discovery = request("GET", "/realms/fapi20/.well-known/openid-configuration")
    expected_issuer = f"{BASE_URL}/realms/fapi20"
    if discovery.get("issuer") != expected_issuer:
        raise RuntimeError("FAPI realm discovery returned an unexpected issuer")
    if not discovery.get("require_pushed_authorization_requests"):
        raise RuntimeError("FAPI realm discovery does not require PAR")
    if client_auth == "mtls":
        if not discovery.get("tls_client_certificate_bound_access_tokens"):
            raise RuntimeError("FAPI mTLS discovery does not enable certificate-bound tokens")
        aliases = discovery.get("mtls_endpoint_aliases", {})
        for endpoint in (
            "token_endpoint", "userinfo_endpoint", "pushed_authorization_request_endpoint",
            "revocation_endpoint", "introspection_endpoint",
        ):
            if not aliases.get(endpoint, "").startswith("https://op.conformance.test:8444/"):
                raise RuntimeError(f"FAPI mTLS alias is missing or incorrect: {endpoint}")
    print("Provisioned realm fapi20, clients fapi-client-1/2, and conformance-user; discovery verified")


if __name__ == "__main__":
    main()
