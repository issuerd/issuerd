// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Administrative SPIFFE validation and cache lifecycle helpers.

use issuerd_core::spiffe::{
    spiffe_bundle_cache_key, spiffe_bundle_kid_miss_cache_key, SpiffeProviderConfig,
    CLIENT_PROVIDER_ALIAS_ATTRIBUTE, SPIFFE_PROVIDER_ID,
};
use issuerd_core::{IdentityProviderConfig, Pagination, RealmId};

use crate::{error::AdminApiError, state::AdminApiState};

pub(crate) fn validate_provider(
    state: &AdminApiState,
    provider: &IdentityProviderConfig,
) -> Result<Option<SpiffeProviderConfig>, AdminApiError> {
    if provider.provider_id.as_str() != SPIFFE_PROVIDER_ID {
        return Ok(None);
    }
    SpiffeProviderConfig::parse(&provider.config, state.spiffe_max_assertion_lifetime_secs)
        .map(Some)
        .map_err(|error| AdminApiError::BadRequest(error.to_string()))
}

pub(crate) async fn has_client_provider_reference(
    state: &AdminApiState,
    realm: &RealmId,
    alias: &str,
) -> Result<bool, AdminApiError> {
    const PAGE_SIZE: i32 = 100;
    let mut first = 0;
    loop {
        let clients = state.storage.list_clients(realm, &Pagination::new(first, PAGE_SIZE)).await?;
        if clients.iter().any(|client| {
            client.attributes.get(CLIENT_PROVIDER_ALIAS_ATTRIBUTE).map(String::as_str)
                == Some(alias)
        }) {
            return Ok(true);
        }
        let count = i32::try_from(clients.len())
            .map_err(|_| AdminApiError::Internal(anyhow::anyhow!("client page is too large")))?;
        if count < PAGE_SIZE {
            return Ok(false);
        }
        first = first.checked_add(count).ok_or_else(|| {
            AdminApiError::Internal(anyhow::anyhow!("client pagination overflow"))
        })?;
    }
}

pub(crate) async fn invalidate_provider(
    state: &AdminApiState,
    realm: &RealmId,
    provider: &IdentityProviderConfig,
) -> Result<(), AdminApiError> {
    if provider.provider_id.as_str() != SPIFFE_PROVIDER_ID {
        return Ok(());
    }
    state.cache.delete(&spiffe_bundle_cache_key(realm, provider)).await?;
    state.cache.delete(&spiffe_bundle_kid_miss_cache_key(realm, provider)).await?;
    Ok(())
}
