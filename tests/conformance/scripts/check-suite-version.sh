#!/usr/bin/env bash
set -euo pipefail

EXPECTED_TAG=release-v5.3.4
SUITE_DIR="${1:?usage: check-suite-version.sh <conformance-suite-directory>}"
if command -v cygpath >/dev/null 2>&1; then
    # Git for Windows needs a native path when the caller disables MSYS conversion.
    SUITE_DIR="$(cygpath -m "$SUITE_DIR")"
fi

if ! ACTUAL_TAG=$(git -C "$SUITE_DIR" describe --tags --exact-match HEAD 2>/dev/null); then
    echo "ERROR: unable to determine the conformance-suite tag in $SUITE_DIR" >&2
    echo "Expected pristine $EXPECTED_TAG." >&2
    exit 1
fi
if [[ "$ACTUAL_TAG" != "$EXPECTED_TAG" ]]; then
    echo "ERROR: conformance-suite is $ACTUAL_TAG, expected $EXPECTED_TAG" >&2
    echo "Run: git -C \"$SUITE_DIR\" checkout $EXPECTED_TAG" >&2
    exit 1
fi
if [[ -n "$(git -C "$SUITE_DIR" status --porcelain)" ]]; then
    echo "ERROR: conformance-suite checkout is not pristine: $SUITE_DIR" >&2
    git -C "$SUITE_DIR" status --short >&2
    exit 1
fi
