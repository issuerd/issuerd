#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
EXAMPLE_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
RUNTIME="$EXAMPLE_DIR/.runtime"
COMPOSE=(docker compose -f "$EXAMPLE_DIR/docker-compose.id-jag.yml")

cleanup() {
  status=$?
  trap - EXIT INT TERM
  if [[ "$status" != "0" ]]; then
    "${COMPOSE[@]}" logs --tail=120 issuerd-1 issuerd-2 gateway synthetic-idp >&2 || true
  fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$RUNTIME"
SUBJECT="/CN=synthetic-idp"
case "$(uname -s)" in MINGW*|MSYS*) SUBJECT="//CN=synthetic-idp" ;; esac
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -subj "$SUBJECT" \
  -addext "subjectAltName=DNS:synthetic-idp,DNS:localhost" \
  -keyout "$RUNTIME/id-jag-idp-key.pem" \
  -out "$RUNTIME/id-jag-idp-cert.pem" >/dev/null 2>&1
chmod 600 "$RUNTIME/id-jag-idp-key.pem"

run_lane() {
  local profile=$1
  local require_dpop=$2
  local negative=$3
  export ID_JAG_PROFILE="$profile"
  export ID_JAG_REQUIRE_DPOP="$require_dpop"
  export ID_JAG_NEGATIVE="$negative"
  "${COMPOSE[@]}" up --build -d postgres redis issuerd-1 issuerd-2 gateway synthetic-idp
  timeout 240 "${COMPOSE[@]}" run --rm --no-deps client | tee "$RUNTIME/id-jag-compose-$profile.json"
  node -e '
  const fs = require("node:fs");
  const report = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const negativeExpected = process.argv[3] === "1";
  if (!report.ok || report.profile !== process.argv[2]) process.exit(1);
  if (report.tokenNode !== "1" || report.readNode !== "2") process.exit(1);
  if (negativeExpected && report.negative?.passed !== 11) process.exit(1);
  if (report.idpRequests?.discovery < 1 || report.idpRequests?.jwks < 1) process.exit(1);
  console.log(JSON.stringify({ok: true, profile: report.profile, tokenNode: report.tokenNode, readNode: report.readNode, replay: report.negative?.outcomes?.find(entry => entry.case === "concurrent-replay")}));
  ' "$RUNTIME/id-jag-compose-$profile.json" "$profile" "$negative"
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
}

run_lane bearer false 1
run_lane dpop true 0
