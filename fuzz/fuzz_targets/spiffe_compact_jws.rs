// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

#![no_main]
#![forbid(unsafe_code)]

use issuerd_core::spiffe::{SpiffeId, TrustDomain};
use issuerd_token::spiffe::{
    bundle_covers_assertion_with_policy, extract_unverified_subject, parse_spiffe_bundle,
    validate_jwt_svid, SpiffeValidationRequirements, MAX_ASSERTION_LEN,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let assertion = String::from_utf8_lossy(data);
    let subject = extract_unverified_subject(&assertion);
    if assertion.len() > MAX_ASSERTION_LEN {
        assert!(subject.is_err());
        return;
    }
    if let Ok(subject) = subject {
        assert!(subject.as_str().len() <= SpiffeId::MAX_LEN);
        SpiffeId::new(subject.as_str()).unwrap();
    }

    let Ok(document) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(bundle) = parse_spiffe_bundle(&document) else {
        return;
    };
    let _ = bundle_covers_assertion_with_policy(&bundle, &assertion, false);
    let _ = bundle_covers_assertion_with_policy(&bundle, &assertion, true);
    let expected_subject = SpiffeId::new("spiffe://example.org/workload").unwrap();
    let expected_trust_domain = TrustDomain::new("example.org").unwrap();
    let requirements = SpiffeValidationRequirements {
        expected_subject: &expected_subject,
        expected_trust_domain: &expected_trust_domain,
        expected_issuer: "https://issuer.example.org/realms/demo",
        leeway_secs: 0,
        max_lifetime_secs: 600,
        keycloak_key_compatibility: false,
        now_unix: 0,
    };
    let _ = validate_jwt_svid(&assertion, &bundle, &requirements);
});
