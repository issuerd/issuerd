// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Administrative SPIFFE validation and cache lifecycle helpers.

use issuerd_core::spiffe::{
    spiffe_bundle_cache_key, spiffe_bundle_fetch_failure_cache_key,
    spiffe_bundle_kid_miss_cache_key, spiffe_subject_client_miss_cache_key, SpiffeClientConfig,
    SpiffeProviderConfig, CLIENT_PROVIDER_ALIAS_ATTRIBUTE, CLIENT_SUBJECT_ATTRIBUTE,
    SPIFFE_PROVIDER_ID,
};
use issuerd_core::{
    Client, ClientAuthenticatorType, ClientId, IdentityProviderConfig, Pagination, RealmId,
};

use crate::{
    dto::{IfResourceExists, PartialImportRepresentation},
    error::AdminApiError,
    state::AdminApiState,
};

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
    state
        .cache
        .delete(&spiffe_bundle_fetch_failure_cache_key(realm, provider))
        .await?;
    Ok(())
}

pub(crate) async fn validate_client(
    state: &AdminApiState,
    realm: &RealmId,
    client: &Client,
    own_id: Option<&ClientId>,
) -> Result<(), AdminApiError> {
    issuerd_core::spiffe::validate_spiffe_client(
        state.storage.as_ref(),
        realm,
        client,
        own_id,
        state.spiffe_max_assertion_lifetime_secs,
    )
    .await?;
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

async fn list_all_clients(
    state: &AdminApiState,
    realm: &RealmId,
) -> Result<Vec<Client>, AdminApiError> {
    const PAGE_SIZE: i32 = 100;
    let mut first = 0;
    let mut result = Vec::new();
    loop {
        let clients = state.storage.list_clients(realm, &Pagination::new(first, PAGE_SIZE)).await?;
        let count = i32::try_from(clients.len())
            .map_err(|_| AdminApiError::Internal(anyhow::anyhow!("client page is too large")))?;
        result.extend(clients);
        if count < PAGE_SIZE {
            return Ok(result);
        }
        first = first.checked_add(count).ok_or_else(|| {
            AdminApiError::Internal(anyhow::anyhow!("client pagination overflow"))
        })?;
    }
}

fn validate_import_client(
    clients: &[Client],
    providers: &[IdentityProviderConfig],
    candidate: &Client,
    max_assertion_lifetime_secs: u64,
) -> Result<(), AdminApiError> {
    let mapping = SpiffeClientConfig::parse(&candidate.attributes)
        .map_err(|error| AdminApiError::BadRequest(error.to_string()))?;
    let provider = providers
        .iter()
        .find(|provider| provider.alias == mapping.provider_alias)
        .ok_or_else(|| {
            AdminApiError::BadRequest("SPIFFE client provider does not exist".to_string())
        })?;
    issuerd_core::spiffe::validate_spiffe_client_binding(
        candidate,
        provider,
        max_assertion_lifetime_secs,
    )?;
    if clients.iter().any(|other| {
        (other.id != candidate.id || other.client_id != candidate.client_id)
            && other.enabled
            && other.client_authenticator_type == ClientAuthenticatorType::FederatedJwt
            && other.attributes.get(CLIENT_SUBJECT_ATTRIBUTE)
                == candidate.attributes.get(CLIENT_SUBJECT_ATTRIBUTE)
    }) {
        return Err(AdminApiError::Conflict);
    }
    Ok(())
}

pub(crate) async fn prevalidate_import(
    state: &AdminApiState,
    realm: &RealmId,
    body: &PartialImportRepresentation,
    strategy: IfResourceExists,
) -> Result<(), AdminApiError> {
    let imported_providers = body.identity_providers.as_deref().unwrap_or_default();
    let imported_clients = body.clients.as_deref().unwrap_or_default();
    if imported_providers.is_empty()
        && !imported_clients.iter().any(|client| {
            client.client_authenticator_type == Some(ClientAuthenticatorType::FederatedJwt)
        })
    {
        return Ok(());
    }

    let existing_providers = state.storage.list_identity_providers(realm).await?;
    let touches_spiffe = imported_clients.iter().any(|client| {
        client.client_authenticator_type == Some(ClientAuthenticatorType::FederatedJwt)
    }) || imported_providers.iter().any(|rep| {
        rep.provider_id.as_str() == SPIFFE_PROVIDER_ID
            || existing_providers.iter().any(|existing| {
                existing.alias == rep.alias && existing.provider_id.as_str() == SPIFFE_PROVIDER_ID
            })
    });
    if !touches_spiffe {
        return Ok(());
    }

    let mut providers = existing_providers;
    let mut revalidate_aliases = Vec::new();
    for rep in imported_providers {
        let mut provider: IdentityProviderConfig = rep.clone().try_into()?;
        let existing = providers.iter().position(|existing| existing.alias == provider.alias);
        match existing {
            Some(index) if strategy == IfResourceExists::Overwrite => {
                validate_provider(state, &provider)?;
                provider.id = providers[index].id.clone();
                let affects_spiffe = provider.provider_id.as_str() == SPIFFE_PROVIDER_ID
                    || providers[index].provider_id.as_str() == SPIFFE_PROVIDER_ID;
                if affects_spiffe && !revalidate_aliases.contains(&provider.alias) {
                    revalidate_aliases.push(provider.alias.clone());
                }
                providers[index] = provider;
            }
            Some(_) => {}
            None => {
                validate_provider(state, &provider)?;
                if provider.provider_id.as_str() == SPIFFE_PROVIDER_ID
                    && !revalidate_aliases.contains(&provider.alias)
                {
                    revalidate_aliases.push(provider.alias.clone());
                }
                providers.push(provider);
            }
        }
    }

    let mut clients = list_all_clients(state, realm).await?;
    let mut candidates = Vec::new();
    for rep in imported_clients {
        let mut client: Client = rep.clone().try_into()?;
        client.realm_id = realm.clone();
        let existing = clients.iter().position(|existing| existing.client_id == client.client_id);
        if let Some(index) = existing {
            client.id = clients[index].id.clone();
        }
        let effective_index = match existing {
            Some(index) if strategy == IfResourceExists::Overwrite => {
                clients[index] = client;
                Some(index)
            }
            Some(_) => None,
            None => {
                clients.push(client);
                Some(clients.len() - 1)
            }
        };
        if let Some(index) = effective_index {
            let client = &clients[index];
            if client.client_authenticator_type == ClientAuthenticatorType::FederatedJwt {
                candidates.push(client.clone());
            }
        }
    }
    for client in clients.iter().filter(|client| {
        client.client_authenticator_type == ClientAuthenticatorType::FederatedJwt
            && client.attributes.get(CLIENT_PROVIDER_ALIAS_ATTRIBUTE).is_some_and(|alias| {
                revalidate_aliases.iter().any(|affected| affected.as_str() == alias.as_str())
            })
    }) {
        if !candidates
            .iter()
            .any(|candidate| candidate.id == client.id && candidate.client_id == client.client_id)
        {
            candidates.push(client.clone());
        }
    }
    for candidate in &candidates {
        validate_import_client(
            &clients,
            &providers,
            candidate,
            state.spiffe_max_assertion_lifetime_secs,
        )?;
    }
    Ok(())
}
