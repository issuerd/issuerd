// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

#![no_main]
#![forbid(unsafe_code)]

use issuerd_token::id_jag::{provider_hint, validate_id_jag, IdJagRequirements};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let assertion = String::from_utf8_lossy(data);
    if assertion.len() > 64 * 1024 {
        assert!(provider_hint(&assertion).is_err());
        return;
    }
    let _ = provider_hint(&assertion);
    let Ok(jwks) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let requirements = IdJagRequirements {
        expected_issuer: "https://idp.example",
        expected_audience: "https://issuer.example/realms/demo",
        expected_client_id: "mcp-client",
        expected_resource: Some("https://issuer.example/realms/demo/mcp"),
        now_unix: 1_800_000_000,
        leeway_secs: 60,
        max_lifetime_secs: 300,
    };
    let _ = validate_id_jag(&assertion, &jwks, &requirements);
});
