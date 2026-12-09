#!/usr/bin/env python3
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
import uuid

SKILL_ROOT = Path(__file__).resolve().parent.parent
ASSETS = SKILL_ROOT / "assets"


def request_json(url, *, data=None, headers=None, timeout=5):
    body = urlencode(data).encode() if data is not None else None
    request = Request(url, data=body, headers=headers or {})
    with urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"Unexpected HTTP status {response.status} for {url}")
        return json.load(response)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def compose(project, compose_file, environment, *args):
    return subprocess.run(
        ["docker", "compose", "--project-name", project, "--file", str(compose_file), *args],
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


def main():
    if shutil.which("docker") is None:
        raise RuntimeError("Docker with Compose v2 is required")
    port = free_port()
    app_port = free_port()
    project = f"issuerd-skill-{uuid.uuid4().hex[:12]}"
    runtime = Path(tempfile.mkdtemp(prefix=f".{project}-", dir=Path.cwd()))
    environment = os.environ.copy()
    environment.update(
        {
            "ISSUERD_SKILL_PORT": str(port),
            "ISSUERD_SKILL_RUNTIME": runtime.as_posix(),
            "ISSUERD_SKILL_VERSION": environment.get("ISSUERD_SKILL_VERSION", "latest"),
            "MSYS_NO_PATHCONV": "1",
        }
    )
    for name in ("issuerd.toml", "provision.yaml"):
        content = (ASSETS / name).read_text(encoding="utf-8")
        content = content.replace("__PORT__", str(port)).replace("__APP_PORT__", str(app_port))
        (runtime / name).write_text(content, encoding="utf-8")
    compose_file = ASSETS / "compose.yaml"
    keep = environment.get("ISSUERD_SKILL_KEEP") == "1"
    base = f"http://127.0.0.1:{port}"
    issuer = f"{base}/realms/master"
    started = False
    stage = "docker-start"
    try:
        result = compose(project, compose_file, environment, "up", "--detach")
        if result.returncode != 0:
            raise RuntimeError(f"Docker Compose failed to start: {result.stdout[-2000:]}")
        started = True
        stage = "readiness"
        deadline = time.monotonic() + 90
        while True:
            try:
                request_json(f"{base}/ready", timeout=2)
                break
            except (
                HTTPError,
                URLError,
                TimeoutError,
                RuntimeError,
                http.client.HTTPException,
                json.JSONDecodeError,
                OSError,
            ):
                if time.monotonic() >= deadline:
                    raise RuntimeError("Issuerd did not become ready within 90 seconds")
                time.sleep(1)
        stage = "discovery"
        discovery = request_json(f"{issuer}/.well-known/openid-configuration")
        if discovery.get("issuer") != issuer:
            raise RuntimeError("OIDC discovery issuer mismatch")
        stage = "token"
        token = request_json(
            f"{issuer}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": "admin",
                "scope": "openid",
            },
        )
        if not token.get("access_token") or not token.get("id_token"):
            raise RuntimeError("Token response is missing required token members")
        stage = "userinfo"
        userinfo = request_json(
            f"{issuer}/protocol/openid-connect/userinfo",
            headers={"Authorization": f"Bearer {token['access_token']}"},
        )
        if not userinfo.get("sub"):
            raise RuntimeError("UserInfo response is missing subject")
        print(
            json.dumps(
                {
                    "ok": True,
                    "checks": ["ready", "discovery", "token", "userinfo"],
                    "issuer": issuer,
                    "compose_project": project,
                    "token_material_printed": False,
                },
                indent=2,
            )
        )
    except Exception as error:
        print(f"Smoke test failed during {stage}: {error}", file=sys.stderr)
        if keep:
            print(f"Disposable project retained for inspection: {project}", file=sys.stderr)
            print(f"Runtime directory: {runtime}", file=sys.stderr)
        return 1
    finally:
        if started and not keep:
            compose(project, compose_file, environment, "down", "--volumes", "--remove-orphans")
        if not keep:
            shutil.rmtree(runtime, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
