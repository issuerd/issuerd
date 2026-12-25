#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

import argparse
import base64
import datetime
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(__file__).resolve().parent / ".runtime"
KEYCLOAK_DIGEST = "sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222"
KEYCLOAK_IMAGE = f"keycloak/keycloak@{KEYCLOAK_DIGEST}"
ISSUERD_IMAGE = "issuerd:id-jag-interop"
REALM = "id-jag"
CLIENT_ID = "backend-client"
CLIENT_SECRET = "backend-client-secret"
EXTERNAL_SUBJECT = "synthetic-enterprise-subject"
USERNAME = "id-jag-user"
IDP_ALIAS = "enterprise"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def execute(args: list[str], *, capture: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    json_body: dict | list | None = None,
    form: dict[str, str] | None = None,
    cafile: Path | None = None,
) -> tuple[int, dict | list]:
    data = None
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    context = ssl.create_default_context(cafile=str(cafile)) if cafile else None
    try:
        with urllib.request.urlopen(req, timeout=20, context=context) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {}
        return error.code, body


def expect_status(result: tuple[int, dict | list], expected: int | tuple[int, ...], label: str) -> dict | list:
    status, body = result
    allowed = (expected,) if isinstance(expected, int) else expected
    if status not in allowed:
        raise RuntimeError(f"{label} returned HTTP {status}")
    return body


class SyntheticIdp:
    def __init__(self) -> None:
        RUNTIME.mkdir(parents=True, exist_ok=True)
        self.key_path = RUNTIME / "idp-key.pem"
        self.cert_path = RUNTIME / "idp-cert.pem"
        self.kid = "id-jag-interop-key"
        execute([
            "openssl", "genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048",
            "-pkeyopt", "rsa_keygen_pubexp:65537",
            "-out", str(self.key_path),
        ])
        execute([
            "openssl", "req", "-x509", "-new", "-key", str(self.key_path),
            "-sha256", "-days", "1", "-subj", "/CN=host.docker.internal",
            "-addext", "subjectAltName=DNS:host.docker.internal",
            "-out", str(self.cert_path),
        ])
        self.key_path.chmod(0o600)
        modulus = execute(["openssl", "rsa", "-in", str(self.key_path), "-noout", "-modulus"]).stdout
        modulus = modulus.strip().split("=", 1)[1]
        self.jwks = {
            "keys": [{
                "kty": "RSA",
                "n": b64url(bytes.fromhex(modulus)),
                "e": "AQAB",
                "kid": self.kid,
                "use": "sig",
                "alg": "RS256",
                "key_ops": ["verify"],
            }]
        }
        self.requests = {"discovery": 0, "jwks": 0, "rejected": 0}
        self.server = ThreadingHTTPServer(("0.0.0.0", 0), self.handler())
        self.port = self.server.server_address[1]
        self.issuer = f"https://host.docker.internal:{self.port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert_path), str(self.key_path))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def handler(self) -> type[BaseHTTPRequestHandler]:
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.well-known/openid-configuration":
                    fixture.requests["discovery"] += 1
                    document = {
                        "issuer": fixture.issuer,
                        "jwks_uri": f"{fixture.issuer}/jwks",
                        "authorization_endpoint": f"{fixture.issuer}/auth",
                        "token_endpoint": f"{fixture.issuer}/token",
                    }
                elif self.path == "/jwks":
                    fixture.requests["jwks"] += 1
                    document = fixture.jwks
                else:
                    fixture.requests["rejected"] += 1
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(document).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                return

        return Handler

    def assertion(self, audience: str, **overrides: object) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": EXTERNAL_SUBJECT,
            "aud": audience,
            "client_id": CLIENT_ID,
            "jti": str(uuid.uuid4()),
            "iat": now - 10,
            "exp": now + 120,
            "scope": "openid profile",
            **overrides,
        }
        header = {"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": self.kid}
        encoded_header = b64url(json.dumps(header, separators=(",", ":")).encode())
        encoded_claims = b64url(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = f"{encoded_header}.{encoded_claims}".encode()
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.key_path)],
            input=signing_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout
        return f"{encoded_header}.{encoded_claims}.{b64url(signature)}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)
        self.key_path.unlink(missing_ok=True)
        self.cert_path.unlink(missing_ok=True)


class Receiver:
    def __init__(self, kind: str, port: int, idp: SyntheticIdp) -> None:
        self.kind = kind
        self.port = port
        self.idp = idp
        self.name = f"issuerd-id-jag-{kind}"
        self.base_url = f"http://127.0.0.1:{port}"
        self.issuer = f"{self.base_url}/realms/{REALM}"
        self.container_id = ""
        self.user_id = ""

    def start(self) -> None:
        volumes = [
            "--add-host", "host.docker.internal:host-gateway",
            "-v", f"{self.idp.cert_path}:/fixtures/idp-cert.pem:ro",
        ]
        if self.kind == "keycloak":
            args = [
                "docker", "run", "-d", "--name", self.name,
                "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
                "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
                "-e", "KC_TRUSTSTORE_PATHS=/fixtures/idp-cert.pem",
                "-p", f"127.0.0.1:{self.port}:8080",
                *volumes,
                KEYCLOAK_IMAGE,
                "start-dev", "--features=identity-assertion-jwt",
            ]
            health_url = f"{self.base_url}/realms/master/.well-known/openid-configuration"
        else:
            config = RUNTIME / "issuerd.toml"
            config.write_text(
                f'bind = "0.0.0.0"\nport = 8080\nissuer_url = "{self.base_url}"\n'
                'bootstrap_admin_password = "admin"\n\n[web_ui]\nenabled = false\n\n'
                '[outbound_http]\nallow_private_identity_providers = true\n'
                'extra_ca_bundle = "/fixtures/idp-cert.pem"\n'
            )
            args = [
                "docker", "run", "-d", "--name", self.name,
                "-p", f"127.0.0.1:{self.port}:8080",
                *volumes,
                "-v", f"{config}:/etc/issuerd/issuerd.toml:ro",
                ISSUERD_IMAGE,
                "daemon", "-c", "/etc/issuerd/issuerd.toml",
            ]
            health_url = f"{self.base_url}/ready"
        self.container_id = execute(args).stdout.strip()
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                status, _ = request("GET", health_url)
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(2)
        else:
            raise RuntimeError(f"{self.kind} did not become ready")

    def admin_token(self) -> str:
        if self.kind == "keycloak":
            execute([
                "docker", "exec", self.name,
                "/opt/keycloak/bin/kcadm.sh", "config", "credentials",
                "--server", "http://localhost:8080", "--realm", "master",
                "--user", "admin", "--password", "admin",
            ])
            execute([
                "docker", "exec", self.name,
                "/opt/keycloak/bin/kcadm.sh", "update", "realms/master",
                "-s", "sslRequired=NONE",
            ])
        body = expect_status(request(
            "POST", f"{self.base_url}/realms/master/protocol/openid-connect/token",
            form={
                "grant_type": "password", "client_id": "admin-cli",
                "username": "admin", "password": "admin",
            },
        ), 200, f"{self.kind} admin token")
        return body["access_token"]

    def provision(self) -> None:
        token = self.admin_token()
        base = f"{self.base_url}/admin/realms"
        expect_status(request("POST", base, token=token, json_body={
            "realm": REALM, "enabled": True, "sslRequired": "NONE",
        }), 201, f"{self.kind} realm")
        provider_config = {
            "issuer": self.idp.issuer,
            "useDiscovery": "false",
            "useJwksUrl": "true",
            "jwksUrl": f"{self.idp.issuer}/jwks",
            "authorizationUrl": f"{self.idp.issuer}/auth",
            "tokenUrl": f"{self.idp.issuer}/token",
            "clientId": CLIENT_ID,
            "clientSecret": "issuer-side-secret",
            "jwtAuthorizationGrantEnabled": "true",
            "jwtAuthorizationGrantAssertionReuseAllowed": "false",
            "jwtAuthorizationGrantMaxAllowedAssertionExpiration": "300",
        }
        expect_status(request("POST", f"{base}/{REALM}/identity-provider/instances", token=token, json_body={
            "alias": IDP_ALIAS,
            "providerId" if self.kind == "keycloak" else "provider_id": "keycloak-oidc" if self.kind == "keycloak" else "oidc",
            "enabled": True,
            "config": provider_config,
        }), 201, f"{self.kind} identity provider")
        if self.kind == "keycloak":
            client = {
                "clientId": CLIENT_ID,
                "enabled": True,
                "serviceAccountsEnabled": True,
                "publicClient": False,
                "secret": CLIENT_SECRET,
                "consentRequired": False,
                "defaultClientScopes": ["openid", "profile"],
                "optionalClientScopes": [],
                "attributes": {
                    "oauth2.jwt.authorization.grant.enabled": "true",
                    "oauth2.jwt.authorization.grant.idp": IDP_ALIAS,
                },
            }
        else:
            client = {
                "client_id": CLIENT_ID,
                "enabled": True,
                "protocol": "openid-connect",
                "public_client": False,
                "bearer_only": False,
                "client_authenticator_type": "client-secret",
                "secret": CLIENT_SECRET,
                "redirect_uris": [],
                "web_origins": [],
                "default_scopes": ["openid", "profile"],
                "optional_scopes": [],
                "consent_required": False,
                "full_scope_allowed": True,
                "attributes": {
                    "token_endpoint_auth_method": "client_secret_basic",
                    "oauth2.jwt.authorization.grant.enabled": "true",
                    "oauth2.jwt.authorization.grant.idp": IDP_ALIAS,
                },
            }
        expect_status(request("POST", f"{base}/{REALM}/clients", token=token, json_body=client),
                      201, f"{self.kind} client")
        expect_status(request("POST", f"{base}/{REALM}/users", token=token, json_body={
            "username": USERNAME, "enabled": True,
        }), 201, f"{self.kind} user")
        users = expect_status(request("GET", f"{base}/{REALM}/users?username={USERNAME}", token=token),
                              200, f"{self.kind} user query")
        self.user_id = users[0]["id"]
        link = {"userId": EXTERNAL_SUBJECT, "userName": USERNAME}
        if self.kind != "keycloak":
            link["identityProvider"] = IDP_ALIAS
        expect_status(request(
            "POST", f"{base}/{REALM}/users/{self.user_id}/federated-identity/{IDP_ALIAS}",
            token=token, json_body=link,
        ), (200, 201, 204), f"{self.kind} identity link")

    def redeem(self, assertion: str) -> tuple[int, dict]:
        status, body = request("POST", f"{self.issuer}/protocol/openid-connect/token", form={
            "grant_type": GRANT,
            "assertion": assertion,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "scope": "openid profile",
        })
        return status, body if isinstance(body, dict) else {}

    def stop(self) -> None:
        if self.container_id:
            subprocess.run(["docker", "rm", "-f", self.name], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def failure(status: int, body: dict) -> dict:
    return {
        "status": status,
        "error": body.get("error", body.get("errorMessage")),
    }


def success(status: int, body: dict, local_user: str, allow_session_tokens: bool = False) -> dict:
    if status != 200 or not isinstance(body.get("access_token"), str):
        raise RuntimeError(f"valid receiver vector returned HTTP {status}: {failure(status, body)}")
    parts = body["access_token"].split(".")
    if len(parts) != 3:
        raise RuntimeError("valid receiver response had no compact access token")
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    if claims.get("sub") != local_user:
        raise RuntimeError("receiver did not map the prelinked local subject")
    if not allow_session_tokens and ("refresh_token" in body or "id_token" in body):
        raise RuntimeError("receiver issued a refresh or ID token")
    expires = int(claims["exp"]) - int(claims["iat"])
    if expires <= 0 or expires > 300:
        raise RuntimeError("receiver access-token lifetime is not positive and bounded")
    return {
        "status": status,
        "tokenType": body.get("token_type"),
        "expiresIn": body.get("expires_in"),
        "claimLifetime": expires,
        "scope": body.get("scope"),
        "localSubject": True,
        "noRefreshOrIdToken": "refresh_token" not in body and "id_token" not in body,
        "hasRefreshToken": "refresh_token" in body,
        "hasIdToken": "id_token" in body,
    }


def run_matrix(receiver: Receiver) -> dict:
    valid = receiver.idp.assertion(receiver.issuer)
    outcomes = {
        "valid": success(
            *receiver.redeem(valid), receiver.user_id, receiver.kind == "keycloak"
        )
    }
    now = int(time.time())
    cases = {
        "wrong-signature": receiver.idp.assertion(receiver.issuer),
        "wrong-audience": receiver.idp.assertion(f"{receiver.base_url}/realms/other"),
        "wrong-client": receiver.idp.assertion(receiver.issuer, client_id="other-client"),
        "expired": receiver.idp.assertion(receiver.issuer, iat=now - 20, exp=now - 1),
        "unlinked": receiver.idp.assertion(receiver.issuer, sub="unlinked-synthetic-subject"),
    }
    tampered = cases["wrong-signature"].split(".")
    tampered[2] = ("A" if tampered[2][0] != "A" else "B") + tampered[2][1:]
    cases["wrong-signature"] = ".".join(tampered)
    for name, assertion in cases.items():
        status, body = receiver.redeem(assertion)
        if 200 <= status < 300:
            raise RuntimeError(f"{name} was accepted by {receiver.kind}")
        outcomes[name] = failure(status, body)
    replay = receiver.idp.assertion(receiver.issuer)
    first = success(*receiver.redeem(replay), receiver.user_id, receiver.kind == "keycloak")
    second_status, second_body = receiver.redeem(replay)
    if 200 <= second_status < 300:
        raise RuntimeError(f"assertion replay was accepted by {receiver.kind}")
    outcomes["replay"] = {"first": first, "replayed": failure(second_status, second_body)}
    cnf_status, cnf_body = receiver.redeem(receiver.idp.assertion(
        receiver.issuer, cnf={"jkt": "unsupported-without-proof"},
    ))
    outcomes["signed-cnf-without-proof"] = failure(cnf_status, cnf_body)
    return outcomes


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare live ID-JAG receivers without logging credentials")
    parser.add_argument("--skip-build", action="store_true", help="reuse the local Issuerd interop image")
    args = parser.parse_args()
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    source = execute(["git", "rev-parse", "HEAD"]).stdout.strip()
    if not args.skip_build:
        execute(["docker", "build", "-q", "-t", ISSUERD_IMAGE, "."], capture=False)
    idp = SyntheticIdp()
    receivers = [Receiver("issuerd", 18094, idp), Receiver("keycloak", 18095, idp)]
    report = {
        "ok": False,
        "started": started,
        "source": source,
        "draft": "draft-ietf-oauth-identity-assertion-authz-grant-04",
        "keycloak": {"image": KEYCLOAK_IMAGE, "flags": ["start-dev", "--features=identity-assertion-jwt"]},
        "receivers": {},
        "idpRequests": idp.requests,
    }
    try:
        for receiver in receivers:
            receiver.start()
            receiver.provision()
            report["receivers"][receiver.kind] = run_matrix(receiver)
        logs = execute(["docker", "logs", receivers[1].name]).stdout
        match = re.search(r"Keycloak ([0-9.]+) on JVM", logs)
        report["keycloak"]["runtimeVersion"] = match.group(1) if match else "unknown"
        report["keycloak"]["mode"] = "dev"
        report["ok"] = True
    finally:
        for receiver in receivers:
            receiver.stop()
        idp.close()
        report["finished"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        report["idpRequests"] = idp.requests
        RUNTIME.mkdir(parents=True, exist_ok=True)
        (RUNTIME / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
        (RUNTIME / "issuerd.toml").unlink(missing_ok=True)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
