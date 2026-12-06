#!/usr/bin/env python3
"""Generate disposable EC client keys and a secret-bearing FAPI 2.0 suite config.

Private material is written only to gitignored pki/ and results/ paths.
"""

import base64
import copy
import json
import os
import re
import subprocess
from pathlib import Path

PKI = Path(os.environ.get("FAPI20_PKI_DIR", "/pki"))
RESULTS = Path(os.environ.get("RESULTS_DIR", "/results"))
CONFIGS = Path(os.environ.get("FAPI20_CONFIG_DIR", "/conformance-suite-configs"))


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def byte_block(text: str, label: str) -> bytes:
    section = text.split(label, 1)[1]
    if label == "priv:":
        section = section.split("pub:", 1)[0]
    return bytes.fromhex("".join(re.findall(r"\b[0-9a-f]{2}\b", section)))


def main() -> None:
    PKI.mkdir(parents=True, exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    private_jwks = {}
    public_jwks = {}
    for index in (1, 2):
        name = f"fapi-client-{index}"
        key_path = PKI / f"{name}.key"
        pub_path = PKI / f"{name}.pub"
        if not key_path.exists():
            run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path))
        if not pub_path.exists():
            run("openssl", "ec", "-in", str(key_path), "-pubout", "-out", str(pub_path))
        cert_path = PKI / f"{name}.crt"
        if not cert_path.exists():
            run(
                "openssl", "req", "-new", "-x509", "-key", str(key_path),
                "-out", str(cert_path), "-days", "1", "-subj", f"/CN={name}",
                "-addext", "extendedKeyUsage=clientAuth",
                "-addext", f"subjectAltName=DNS:{name}.conformance.test",
            )
        cert_text = cert_path.read_text(encoding="utf-8")
        cert_der = base64.b64decode(
            "".join(line for line in cert_text.splitlines() if not line.startswith("-----"))
        )
        text = run("openssl", "ec", "-in", str(key_path), "-text", "-noout")
        private = byte_block(text, "priv:")
        public = byte_block(text, "pub:")
        if len(private) != 32 or len(public) != 65 or public[0] != 4:
            raise RuntimeError(f"unexpected EC key encoding for {name}")
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(public[1:33]),
            "y": b64url(public[33:65]),
            "d": b64url(private),
            "use": "sig",
            "kid": name,
            "alg": "ES256",
        }
        private_jwks[name] = jwk
        public_jwks[name] = {k: v for k, v in jwk.items() if k != "d"}
        public_jwks[name]["x5c"] = [base64.b64encode(cert_der).decode("ascii")]
        os.chmod(key_path, 0o600)

    for name, jwk in private_jwks.items():
        private_path = PKI / f"{name}-private.jwk"
        public_path = PKI / f"{name}-public.jwk"
        private_path.write_text(json.dumps(jwk, indent=2) + "\n", encoding="utf-8")
        public_path.write_text(json.dumps({"keys": [public_jwks[name]]}, indent=2) + "\n", encoding="utf-8")
        os.chmod(private_path, 0o600)
        os.chmod(public_path, 0o644)

    config = json.loads((CONFIGS / "issuerd-basic-op.json").read_text(encoding="utf-8"))
    config["server"]["discoveryUrl"] = (
        "https://op.conformance.test:8443/realms/fapi20/.well-known/openid-configuration"
    )
    config["client"] = {
        "client_id": "fapi-client-1",
        "scope": "openid offline_access profile email",
        "dpop_signing_alg": "ES256",
        "jwks": {"keys": [private_jwks["fapi-client-1"]]},
    }
    config["client2"] = {
        "client_id": "fapi-client-2",
        "scope": "openid offline_access profile email",
        "dpop_signing_alg": "ES256",
        "jwks": {"keys": [private_jwks["fapi-client-2"]]},
    }
    for client_key, mtls_key, index in (("client", "mtls", 1), ("client2", "mtls2", 2)):
        name = f"fapi-client-{index}"
        config[client_key].update({
            "token_endpoint_auth_method": "self_signed_tls_client_auth",
            "tls_client_certificate_bound_access_tokens": True,
            "use_mtls_endpoint_aliases": True,
        })
        config[mtls_key] = {
            "cert": (PKI / f"{name}.crt").read_text(encoding="utf-8"),
            "key": (PKI / f"{name}.key").read_text(encoding="utf-8"),
        }
    deny_browser = [
        {
            "match": "https://op.conformance.test:8443/*",
            "tasks": [
                {
                    "task": "Login",
                    "optional": True,
                    "match": "https://op.conformance.test:8443/*execution_id*",
                    "commands": [
                        ["text", "id", "username", "conformance-user"],
                        ["text", "id", "password", "conformance-password"],
                        ["click", "css", "button[type=submit]"],
                    ],
                },
                {
                    "task": "Consent",
                    "optional": True,
                    "match": "https://op.conformance.test:8443/realms/*/login/consent/*",
                    "commands": [["click", "css", "button[value=deny]"]],
                },
                {
                    "task": "Verify Complete",
                    "optional": True,
                    "match": "https://suite.conformance.test:8443/test/*/callback*",
                    "commands": [["wait", "id", "submission_complete", 10]],
                },
                {"task": "Terminal Page Reached", "match": "*"},
            ],
        }
    ]
    initial_browser = copy.deepcopy(config["browser"][0])
    initial_browser["match-limit"] = 1
    initial_browser["tasks"] = [
        {
            "task": "Initial login page observation",
            "match": "https://op.conformance.test:8443/*execution_id*",
            "commands": [["wait", "xpath", "//body", 10, "Sign In"]],
        },
        {"task": "Terminal Page Reached", "match": "*"},
    ]
    config["override"] = {
        "fapi2-security-profile-final-user-rejects-authentication": {"browser": deny_browser},
        "fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds": {
            "browser": [initial_browser, config["browser"][0]],
        },
    }
    config["resource"] = {
        "resourceUrl": "https://op.conformance.test:8443/realms/fapi20/protocol/openid-connect/userinfo",
    }
    config.pop("client_secret_post", None)
    out = RESULTS / os.environ.get("FAPI20_CONFIG_NAME", "fapi20-sp-dpop.json")
    out.unlink(missing_ok=True)
    out.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.chmod(out, 0o600)
    print(f"Generated FAPI client keys in {PKI} and suite config {out}")


if __name__ == "__main__":
    main()
