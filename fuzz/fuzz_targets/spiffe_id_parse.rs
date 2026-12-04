// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

#![no_main]
#![forbid(unsafe_code)]

use issuerd_core::spiffe::SpiffeId;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let input: &str = input.as_ref();
    let parsed = SpiffeId::new(input);
    if input.len() > SpiffeId::MAX_LEN {
        assert!(parsed.is_err());
    }
    if let Ok(id) = parsed {
        assert!(id.as_str().len() <= SpiffeId::MAX_LEN);
        assert_eq!(id.as_str(), input);
        assert_eq!(SpiffeId::new(id.as_str()).unwrap(), id);
    }
});
