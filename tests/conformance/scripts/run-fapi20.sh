#!/usr/bin/env bash
# Run generic FAPI 2.0 authorization-server plans against disposable clients.
set -euo pipefail

CACERT=/pki/ca.crt
export ISSUERD_URL="${ISSUERD_URL:-https://op.conformance.test:8443}"
export ISSUERD_CACERT="$CACERT"
export CONFORMANCE_MAX_CONSECUTIVE_FAILURES=4
export FAPI20_PKI_DIR="${FAPI20_PKI_DIR:-/results/fapi20-pki}"

run_variant() {
    local variant="$1"
    local plan
    local profile=security-profile
    local scope='openid offline_access profile email'
    export FAPI20_CERTIFICATE_BOUND=true
    case "$variant" in
        SP-DPOP)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=plain_fapi][client_auth_type=private_key_jwt][sender_constrain=dpop][openid=openid_connect][grant_management=disabled]'
            ;;
        SP-MTLS)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=plain_fapi][client_auth_type=mtls][sender_constrain=mtls][openid=openid_connect][grant_management=disabled]'
            ;;
        MS-DPOP)
            plan='fapi2-message-signing-final-test-plan[fapi_profile=plain_fapi][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm][openid=openid_connect][grant_management=disabled]'
            profile=message-signing
            ;;
        MS-MTLS)
            plan='fapi2-message-signing-final-test-plan[fapi_profile=plain_fapi][client_auth_type=mtls][sender_constrain=mtls][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm][openid=openid_connect][grant_management=disabled]'
            profile=message-signing
            ;;
        CCG-DPOP)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=fapi_client_credentials_grant][client_auth_type=private_key_jwt][sender_constrain=dpop][openid=plain_oauth][grant_management=disabled]'
            scope='profile email'
            ;;
        CCG-MTLS)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=fapi_client_credentials_grant][client_auth_type=mtls][sender_constrain=mtls][openid=plain_oauth][grant_management=disabled]'
            scope='profile email'
            ;;
        MIXED-MTLS-DPOP)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=plain_fapi][client_auth_type=mtls][sender_constrain=dpop][openid=openid_connect][grant_management=disabled]'
            export FAPI20_CERTIFICATE_BOUND=false
            ;;
        *)
            printf 'Unknown FAPI20_VARIANT: %s\n' "$variant" >&2
            return 2
            ;;
    esac
    local name="${variant,,}"
    export FAPI20_CONFIG_NAME="fapi20-${name}.json"
    export FAPI20_PROFILE="$profile"
    export FAPI20_SCOPE="$scope"
    if [[ "$variant" == *MTLS* ]]; then
        export FAPI20_CLIENT_AUTH=mtls
    else
        export FAPI20_CLIENT_AUTH=private_key_jwt
    fi
    python3 /harness-scripts/fapi20_keys.py
    python3 /harness-scripts/bootstrap-fapi20.py

    local target="$plan"
    local expected_failures=/conformance-suite-configs/fapi20-expected-failures.json
    if [[ "$name" == ccg-* ]]; then
        printf '[]\n' > /results/fapi20-empty-expected-failures.json
        expected_failures=/results/fapi20-empty-expected-failures.json
    fi
    local expected_skips=/results/fapi20-variant-expected-skips.json
    python3 - "$profile" "$FAPI20_CLIENT_AUTH" <<'PY'
import json
import sys
from pathlib import Path

profile, client_auth = sys.argv[1:]
client_assertion = "fapi2-security-profile-final-ensure-signed-client-assertion-with-RS256-fails"
request_object = "fapi2-security-profile-final-ensure-signed-request-object-with-RS256-fails"
non_alias_certificate = "fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint"
allowed = {
    ("security-profile", "private_key_jwt"): {client_assertion, non_alias_certificate},
    ("security-profile", "mtls"): set(),
    ("message-signing", "private_key_jwt"): {client_assertion, request_object, non_alias_certificate},
    ("message-signing", "mtls"): {request_object},
}[(profile, client_auth)]
source = Path("/conformance-suite-configs/fapi20-expected-skips.json")
entries = json.loads(source.read_text(encoding="utf-8"))
selected = [entry for entry in entries if entry.get("test-name") in allowed]
Path("/results/fapi20-variant-expected-skips.json").write_text(
    json.dumps(selected, indent=2) + "\n", encoding="utf-8"
)
PY
    if [[ "${FAPI20_FULL:-0}" != "1" ]]; then
        local module="${FAPI20_MODULE:-fapi2-security-profile-final-happy-flow}"
        target="$plan:$module"
        python3 - "$module" <<'PY'
import json
import sys
from pathlib import Path

module = sys.argv[1]
for kind in ("failures", "skips"):
    source = Path(f"/conformance-suite-configs/fapi20-expected-{kind}.json")
    entries = json.loads(source.read_text(encoding="utf-8"))
    selected = [entry for entry in entries if entry.get("test-name") == module]
    Path(f"/results/fapi20-focused-expected-{kind}.json").write_text(
        json.dumps(selected, indent=2) + "\n", encoding="utf-8"
    )
PY
        expected_failures=/results/fapi20-focused-expected-failures.json
        expected_skips=/results/fapi20-focused-expected-skips.json
    fi
    printf 'Running FAPI variant %s\n' "$variant"
    mkdir -p "/results/export-json/$name"
    python3 /upstream-scripts/run-test-plan.py \
        --expected-failures-file "$expected_failures" \
        --expected-skips-file "$expected_skips" \
        --export-dir "/results/export-json/$name" \
        "$target" \
        "/results/$FAPI20_CONFIG_NAME" \
        2>&1 | tee "/results/fapi20-${name}-output.log"
}

if [[ "${FAPI20_MATRIX:-0}" == "1" ]]; then
    for variant in SP-DPOP SP-MTLS MS-DPOP MS-MTLS CCG-DPOP CCG-MTLS; do
        run_variant "$variant"
    done
    if [[ "${FAPI20_MIXED:-0}" == "1" ]]; then
        run_variant MIXED-MTLS-DPOP
    fi
else
    run_variant "${FAPI20_VARIANT:-SP-DPOP}"
fi
