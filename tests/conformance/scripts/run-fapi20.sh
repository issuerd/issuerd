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
            plan='fapi2-security-profile-final-test-plan[fapi_profile=fapi_client_credentials_grant][client_auth_type=private_key_jwt][sender_constrain=dpop][openid=openid_connect][grant_management=disabled]'
            ;;
        CCG-MTLS)
            plan='fapi2-security-profile-final-test-plan[fapi_profile=fapi_client_credentials_grant][client_auth_type=mtls][sender_constrain=mtls][openid=openid_connect][grant_management=disabled]'
            ;;
        *)
            printf 'Unknown FAPI20_VARIANT: %s\n' "$variant" >&2
            return 2
            ;;
    esac
    local name="${variant,,}"
    export FAPI20_CONFIG_NAME="fapi20-${name}.json"
    export FAPI20_PROFILE="$profile"
    if [[ "$variant" == *MTLS ]]; then
        export FAPI20_CLIENT_AUTH=mtls
    else
        export FAPI20_CLIENT_AUTH=private_key_jwt
    fi
    python3 /harness-scripts/fapi20_keys.py
    python3 /harness-scripts/bootstrap-fapi20.py

    local target="$plan"
    if [[ "${FAPI20_FULL:-0}" != "1" ]]; then
        target="$plan:${FAPI20_MODULE:-fapi2-security-profile-final-happy-flow}"
    fi
    printf 'Running FAPI variant %s\n' "$variant"
    mkdir -p "/results/export-json/$name"
    python3 /upstream-scripts/run-test-plan.py \
        --expected-failures-file /conformance-suite-configs/fapi20-expected-failures.json \
        --expected-skips-file /conformance-suite-configs/fapi20-expected-skips.json \
        --export-dir "/results/export-json/$name" \
        "$target" \
        "/results/$FAPI20_CONFIG_NAME" \
        2>&1 | tee "/results/fapi20-${name}-output.log"
}

if [[ "${FAPI20_MATRIX:-0}" == "1" ]]; then
    for variant in SP-DPOP SP-MTLS MS-DPOP MS-MTLS CCG-DPOP CCG-MTLS; do
        run_variant "$variant"
    done
else
    run_variant "${FAPI20_VARIANT:-SP-DPOP}"
fi
