#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$SCRIPT_DIR/scripts/check-suite-version.sh" "$SCRIPT_DIR/conformance-suite"

cd "$SCRIPT_DIR"
export MSYS_NO_PATHCONV=1
compose_env=()
for name in FAPI20_VARIANT FAPI20_MODULE FAPI20_MATRIX FAPI20_FULL FAPI20_MIXED FAPI20_PKI_DIR; do
    if [[ -n "${!name+x}" ]]; then
        compose_env+=(-e "$name=${!name}")
    fi
done

docker compose exec "${compose_env[@]}" test-runner bash /harness-scripts/run-fapi20.sh
