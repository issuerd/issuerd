// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Low-cardinality SPIFFE authentication and trust-refresh metrics.

use issuerd_core::IssuerdError;

pub fn failure_reason(error: &IssuerdError) -> &'static str {
    if matches!(error, IssuerdError::TemporarilyUnavailable) {
        "temporarily_unavailable"
    } else {
        "invalid_client"
    }
}

pub fn authentication<T>(result: &Result<T, IssuerdError>) {
    let outcome = match result {
        Ok(_) => "success",
        Err(error) => failure_reason(error),
    };
    metrics::counter!("issuerd_spiffe_client_authentication_total", "outcome" => outcome)
        .increment(1);
}

pub fn bundle_refresh<T>(result: &Result<T, IssuerdError>) {
    let outcome = if result.is_ok() { "success" } else { "failure" };
    metrics::counter!("issuerd_spiffe_bundle_refresh_total", "outcome" => outcome).increment(1);
}

pub fn forced_kid_refresh() {
    metrics::counter!("issuerd_spiffe_forced_kid_refresh_total").increment(1);
}

pub fn replay_rejected(reason: &'static str) {
    metrics::counter!("issuerd_spiffe_replay_rejection_total", "reason" => reason).increment(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_reasons_are_fixed_and_sanitized() {
        assert_eq!(
            failure_reason(&IssuerdError::TemporarilyUnavailable),
            "temporarily_unavailable"
        );
        assert_eq!(failure_reason(&IssuerdError::UnauthorizedClient), "invalid_client");
        assert_eq!(
            failure_reason(&IssuerdError::InvalidRequest("sensitive".into())),
            "invalid_client"
        );
    }
}
