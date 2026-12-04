// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

#![no_main]
#![forbid(unsafe_code)]

use issuerd_token::spiffe::{parse_spiffe_bundle, parse_spiffe_bundle_json};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = parse_spiffe_bundle_json(data);
    let Ok(document) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(bundle) = parse_spiffe_bundle(&document) else {
        return;
    };
    assert_eq!(bundle.raw(), &document);
    let _ = bundle.has_usable_keys(false);
    let _ = bundle.has_usable_keys(true);
});
