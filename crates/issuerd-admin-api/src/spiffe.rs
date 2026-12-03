// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Administrative SPIFFE validation and cache lifecycle helpers.

use issuerd_core::spiffe::{
    spiffe_bundle_cache_key, spiffe_bundle_kid_miss_cache_key,
    spiffe_subject_client_miss_cache_key, SpiffeClientConfig, SpiffeProviderConfig,
    CLIENT_PROVIDER_ALIAS_ATTRIBUTE, CLIENT_SUBJECT_ATTRIBUTE, SPIFFE_PROVIDER_ID,
};
use issuerd_core::{
    Client, ClientAuthenticatorType, ClientId, IdentityProviderConfig, IssuerdError, Pagination,
    RealmId,
};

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

pub(crate) async fn validate_client(
    state: &AdminApiState,
    realm: &RealmId,
    client: &Client,
    own_id: Option<&ClientId>,
) -> Result<(), AdminApiError> {
    if client.client_authenticator_type != ClientAuthenticatorType::FederatedJwt {
        return Ok(());
    }
    if client.public_client {
        return Err(AdminApiError::BadRequest(
            "SPIFFE federated-jwt requires a confidential client".to_string(),
        ));
    }
    let mapping = SpiffeClientConfig::parse(&client.attributes)
        .map_err(|error| AdminApiError::BadRequest(error.to_string()))?;
    let provider = state
        .storage
        .get_identity_provider_by_alias(realm, mapping.provider_alias.as_str())
        .await?
        .filter(|provider| provider.enabled && provider.provider_id.as_str() == SPIFFE_PROVIDER_ID)
        .ok_or_else(|| {
            AdminApiError::BadRequest(
                "SPIFFE client must reference an enabled SPIFFE provider".to_string(),
            )
        })?;
    let provider_config = validate_provider(state, &provider)?.ok_or_else(|| {
        AdminApiError::BadRequest("SPIFFE client provider has the wrong type".to_string())
    })?;
    mapping
        .validate_for_provider(&provider_config)
        .map_err(|error| AdminApiError::BadRequest(error.to_string()))?;

    match state
        .storage
        .find_clients_by_federated_subject(realm, mapping.subject.as_str())
        .await
    {
        Ok(clients) => {
            if clients.iter().any(|other| {
                own_id != Some(&other.id)
                    && other.enabled
                    && other.client_authenticator_type == ClientAuthenticatorType::FederatedJwt
            }) {
                return Err(AdminApiError::Conflict);
            }
        }
        // External stores without reverse lookup retain the runtime ambiguity check.
        Err(IssuerdError::UnsupportedOperation) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) async fn invalidate_subject(
    state: &AdminApiState,
    realm: &RealmId,
    client: &Client,
) -> Result<(), AdminApiError> {
    if let Some(subject) = client.attributes.get(CLIENT_SUBJECT_ATTRIBUTE) {
        state
            .cache
            .delete(&spiffe_subject_client_miss_cache_key(realm, subject))
            .await?;
    }
    Ok(())
}
