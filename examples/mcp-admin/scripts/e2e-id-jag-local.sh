#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
EXAMPLE_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
ROOT=$(cd -- "$EXAMPLE_DIR/../.." && pwd)
CLIENT="$EXAMPLE_DIR/client"
RUNTIME="$EXAMPLE_DIR/.runtime"
BINARY="$ROOT/target/debug/issuerd"
if [[ -x "$BINARY.exe" ]]; then BINARY="$BINARY.exe"; fi
DAEMON_PID=""

stop_daemon() {
  if [[ -n "$DAEMON_PID" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  DAEMON_PID=""
}

cleanup() {
  status=$?
  trap - EXIT INT TERM
  stop_daemon
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$RUNTIME"
SUBJECT="/CN=localhost"
case "$(uname -s)" in MINGW*|MSYS*) SUBJECT="//CN=localhost" ;; esac
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -subj "$SUBJECT" \
  -addext "subjectAltName=DNS:localhost" \
  -keyout "$RUNTIME/id-jag-idp-key.pem" \
  -out "$RUNTIME/id-jag-idp-cert.pem" >/dev/null 2>&1
chmod 600 "$RUNTIME/id-jag-idp-key.pem"
cargo build --bin issuerd --manifest-path "$ROOT/Cargo.toml"
npm ci --prefix "$CLIENT"
npm run build --prefix "$CLIENT"

run_lane() {
  local profile=$1
  local port=$2
  local require_dpop=$3
  local base_url="http://127.0.0.1:$port"
  export ISSUERD_PORT="$port"
  export ISSUERD_ISSUER_URL="$base_url"
  export ISSUERD_MCP__REQUIRE_DPOP="$require_dpop"
  export ISSUERD_OUTBOUND_HTTP__EXTRA_CA_BUNDLE="$RUNTIME/id-jag-idp-cert.pem"
  export ISSUERD_BASE_URL="$base_url"
  export ID_JAG_PROFILE="$profile"
  if [[ "$profile" == "bearer" ]]; then export ID_JAG_NEGATIVE=1; else export ID_JAG_NEGATIVE=0; fi
  export ID_JAG_REALM="id-jag-$profile"
  export ID_JAG_CLIENT_ID="id-jag-$profile-client"
  export ID_JAG_IDP_CERT="$RUNTIME/id-jag-idp-cert.pem"
  export ID_JAG_IDP_KEY="$RUNTIME/id-jag-idp-key.pem"
  export NODE_EXTRA_CA_CERTS="$RUNTIME/id-jag-idp-cert.pem"

  "$BINARY" daemon -c "$EXAMPLE_DIR/issuerd.id-jag.toml" \
    >"$RUNTIME/id-jag-$profile-daemon.log" 2>&1 &
  DAEMON_PID=$!
  local ready=0
  for _ in {1..120}; do
    if node -e 'fetch(process.argv[1]).then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))' \
      "$base_url/ready" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
      echo "Issuerd exited before $profile readiness; see $RUNTIME/id-jag-$profile-daemon.log" >&2
      exit 1
    fi
    sleep 1
  done
  if [[ "$ready" != 1 ]]; then
    echo "Issuerd did not become ready for $profile within 120 seconds" >&2
    exit 1
  fi
  node "$CLIENT/dist/src/id-jag-acceptance.js" | tee "$RUNTIME/id-jag-$profile.json"
  node -e '
  const fs = require("node:fs");
  const report = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (!report.ok || report.profile !== process.argv[2] || report.authorizedRead !== "realm_get") process.exit(1);
  if (report.tokenType.toLowerCase() !== process.argv[2]) process.exit(1);
  ' "$RUNTIME/id-jag-$profile.json" "$profile"
  stop_daemon
}

run_lane bearer 18120 false
run_lane dpop 18121 true
