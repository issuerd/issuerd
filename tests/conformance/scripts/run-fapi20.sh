#!/usr/bin/env bash
# Run the initial generic FAPI 2.0 Security Profile DPoP plan.
set -uo pipefail

CACERT=/pki/ca.crt
export ISSUERD_URL="${ISSUERD_URL:-https://op.conformance.test:8443}"
export ISSUERD_CACERT="$CACERT"
export CONFORMANCE_MAX_CONSECUTIVE_FAILURES=4

python3 /harness-scripts/fapi20_keys.py
python3 /harness-scripts/bootstrap-fapi20.py

PLAN='fapi2-security-profile-final-test-plan[fapi_profile=plain_fapi][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_request_method=unsigned][fapi_response_mode=plain_response][openid=openid_connect][grant_management=disabled]'
LOG=/results/fapi20-sp-dpop-output.log
TARGET="$PLAN"
if [[ "${FAPI20_FULL:-0}" != "1" ]]; then
    TARGET="$PLAN:${FAPI20_MODULE:-fapi2-security-profile-final-happy-flow}"
fi

python3 /upstream-scripts/run-test-plan.py \
    --expected-failures-file /conformance-suite-configs/fapi20-expected-failures.json \
    --expected-skips-file /conformance-suite-configs/fapi20-expected-skips.json \
    --export-dir /results/export-json \
    "$TARGET" \
    /results/fapi20-sp-dpop.json \
    2>&1 | tee "$LOG"
