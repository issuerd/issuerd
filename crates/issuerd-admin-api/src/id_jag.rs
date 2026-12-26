// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Shared ID-JAG administration and cache lifecycle helpers.

use issuerd_core::{Client, IdentityProviderConfig, Pagination, RealmId};
use std::sync::Arc;

use crate::{error::AdminApiError, state::AdminApiState};

pub(crate) async fn validate_client(
    state: &Arc<AdminApiState>,
    realm: &RealmId,
    client: &Client,
) -> Result<(), AdminApiError> {
    let Some(alias) = issuerd_core::id_jag::client_provider_alias(client)? else {
        return Ok(());
    };
    let provider = state
        .storage
        .get_identity_provider_by_alias(realm, alias.as_str())
        .await?
        .ok_or_else(|| {
            AdminApiError::BadRequest(format!("ID-JAG provider alias '{alias}' does not exist"))
        })?;
    if !provider.enabled {
        return Err(AdminApiError::BadRequest("ID-JAG provider is disabled".into()));
    }
    issuerd_core::id_jag::provider_policy(&provider)?;
    Ok(())
}

pub(crate) fn validate_provider(idp: &IdentityProviderConfig) -> Result<(), AdminApiError> {
    issuerd_core::id_jag::provider_policy(idp)?;
    Ok(())
}

pub(crate) async fn has_client_provider_reference(
    state: &Arc<AdminApiState>,
    realm: &RealmId,
    alias: &str,
) -> Result<bool, AdminApiError> {
    const PAGE_SIZE: i32 = 100;
    let mut first = 0;
    loop {
        let clients = state.storage.list_clients(realm, &Pagination::new(first, PAGE_SIZE)).await?;
        if clients.iter().any(|client| {
            client
                .attributes
                .get(issuerd_core::id_jag::CLIENT_GRANT_IDP_ATTRIBUTE)
                .map(String::as_str)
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

pub(crate) async fn invalidate_broker_cache(
    state: &Arc<AdminApiState>,
    realm: &RealmId,
    alias: &str,
) -> Result<(), AdminApiError> {
    for key in [
        format!("broker_meta:{realm}:{alias}"),
        format!("broker_jwks:{realm}:{alias}"),
        format!("id-jag:jwks-refresh:{realm}:{alias}"),
    ] {
        state.cache.delete(&key).await?;
    }
    Ok(())
}
