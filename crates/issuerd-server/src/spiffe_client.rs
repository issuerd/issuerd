// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Stateful SPIFFE client resolution and JWT-SVID authentication.

use std::collections::HashMap;

use issuerd_core::spiffe::{SpiffeClientConfig, SpiffeProviderConfig, SPIFFE_PROVIDER_ID};
use issuerd_core::{
    Client, ClientAuthenticatorType, ClientIdentifier, IssuerdError, Realm, RealmId,
};
use issuerd_token::spiffe::{
    extract_unverified_subject, validate_jwt_svid, SpiffeValidationRequirements,
};
use sha2::{Digest, Sha256};

use crate::spiffe::SpiffeBundleRefresher;
use crate::spiffe_replay::SpiffeReplayGuard;
use crate::state::ServerState;

const SUBJECT_MISS_TTL_SECS: u64 = 10;

pub use issuerd_core::spiffe::spiffe_subject_client_miss_cache_key;

/// Invalidate a reverse-subject miss after client creation, update, or deletion.
pub async fn invalidate_federated_subject(
    state: &ServerState,
    realm: &RealmId,
    subject: &str,
) -> Result<(), IssuerdError> {
    state
        .cache
        .delete(&spiffe_subject_client_miss_cache_key(realm, subject))
        .await
        .map_err(|_| IssuerdError::TemporarilyUnavailable)
}

/// Whether the request selected SPIFFE JWT-SVID client authentication.
pub fn is_spiffe_request(params: &HashMap<String, String>) -> bool {
    params.get("client_assertion_type").map(String::as_str)
        == Some(issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE)
}

/// Validate raw form pairs before `HashMap` collapse can hide duplicate
/// SPIFFE parameters or a simultaneous secret/assertion authentication method.
pub fn validate_spiffe_form_pairs(pairs: &[(String, String)]) -> Result<(), IssuerdError> {
    let is_spiffe = pairs.iter().any(|(name, value)| {
        name == "client_assertion_type"
            && value == issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE
    });
    if !is_spiffe {
        return Ok(());
    }
    for field in ["client_id", "client_assertion_type", "client_assertion"] {
        if pairs.iter().filter(|(name, _)| name == field).count() > 1 {
            return Err(IssuerdError::UnauthorizedClient);
        }
    }
    let has_secret = pairs.iter().any(|(name, value)| name == "client_secret" && !value.is_empty());
    let has_assertion = pairs
        .iter()
        .any(|(name, value)| name == "client_assertion" && !value.is_empty());
    if has_secret && has_assertion {
        return Err(IssuerdError::UnauthorizedClient);
    }
    Ok(())
}

/// Return a stable pseudonym for direct SPIFFE IDs while preserving ordinary
/// client identifiers verbatim.
pub fn pseudonymous_client_id(value: impl AsRef<str>) -> String {
    let value = value.as_ref();
    if !value.starts_with("spiffe://") {
        return value.to_string();
    }
    let digest = Sha256::digest(
        [
            b"issuerd:spiffe:client-log-label:v1\0".as_slice(),
            value.as_bytes(),
        ]
        .concat(),
    );
    let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("spiffe-{}", &digest[..16])
}

/// Resolve and authenticate a SPIFFE client without changing the ordinary
/// client-secret or RFC 7523 authentication paths.
pub async fn authenticate_spiffe_client(
    state: &ServerState,
    realm: &Realm,
    params: &HashMap<String, String>,
) -> Result<Client, IssuerdError> {
    let result = authenticate_spiffe_client_inner(state, realm, params).await;
    if let Err(error) = &result {
        tracing::warn!(
            realm = %realm.id,
            reason = crate::spiffe_metrics::failure_reason(error),
            "SPIFFE client authentication failed"
        );
    }
    crate::spiffe_metrics::authentication(&result);
    result
}

async fn authenticate_spiffe_client_inner(
    state: &ServerState,
    realm: &Realm,
    params: &HashMap<String, String>,
) -> Result<Client, IssuerdError> {
    if !state.config.spiffe.enabled {
        return Err(IssuerdError::UnauthorizedClient);
    }
    if params.get("client_assertion_type").map(String::as_str)
        != Some(issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE)
    {
        return Err(IssuerdError::UnauthorizedClient);
    }
    if params.get("client_secret").is_some_and(|secret| !secret.is_empty())
        && params.get("client_assertion").is_some_and(|assertion| !assertion.is_empty())
    {
        return Err(IssuerdError::UnauthorizedClient);
    }
    let assertion = params
        .get("client_assertion")
        .filter(|assertion| !assertion.is_empty())
        .ok_or(IssuerdError::UnauthorizedClient)?;
    let subject =
        extract_unverified_subject(assertion).map_err(|_| IssuerdError::UnauthorizedClient)?;
    let client = match params.get("client_id").filter(|id| !id.is_empty()) {
        Some(client_id) => {
            let identifier =
                ClientIdentifier::new(client_id).map_err(|_| IssuerdError::UnauthorizedClient)?;
            state
                .storage
                .get_client_by_client_id(&realm.id, &identifier)
                .await
                .map_err(|_| IssuerdError::TemporarilyUnavailable)?
                .filter(eligible_client)
                .ok_or(IssuerdError::UnauthorizedClient)?
        }
        None => resolve_without_client_id(state, realm, &subject).await?,
    };
    let mapping = SpiffeClientConfig::parse(&client.attributes)
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    if mapping.subject != subject || client.public_client {
        return Err(IssuerdError::UnauthorizedClient);
    }
    let provider = state
        .storage
        .get_identity_provider_by_alias(&realm.id, mapping.provider_alias.as_str())
        .await
        .map_err(|_| IssuerdError::TemporarilyUnavailable)?
        .filter(|provider| provider.enabled && provider.provider_id.as_str() == SPIFFE_PROVIDER_ID)
        .ok_or(IssuerdError::UnauthorizedClient)?;
    let provider_config = SpiffeProviderConfig::parse(
        &provider.config,
        state.config.spiffe.max_assertion_lifetime_secs,
    )
    .map_err(|_| IssuerdError::UnauthorizedClient)?;
    mapping
        .validate_for_provider(&provider_config)
        .map_err(|_| IssuerdError::UnauthorizedClient)?;

    let now = issuerd_core::Timestamp::now().timestamp();
    let bundle = SpiffeBundleRefresher::new(state.cache.clone(), state.broker_client.clone())
        .load_for_assertion(&realm.id, &provider, &provider_config, assertion, now)
        .await?;
    let issuer =
        issuerd_core::urls::RealmUrlBuilder::new(&state.config.issuer_url, realm.name.as_str())
            .map_err(|_| IssuerdError::UnauthorizedClient)?
            .issuer()
            .to_string();
    let requirements = SpiffeValidationRequirements {
        expected_subject: &mapping.subject,
        expected_trust_domain: &provider_config.trust_domain,
        expected_issuer: &issuer,
        leeway_secs: provider_config.allowed_clock_skew_secs,
        max_lifetime_secs: provider_config.max_assertion_lifetime_secs,
        keycloak_key_compatibility: provider_config.keycloak_key_compatibility,
        now_unix: now,
    };
    let claims = validate_jwt_svid(assertion, &bundle.bundle, &requirements)
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    SpiffeReplayGuard::new(state.cache.clone())
        .consume(&realm.id, &client.id, &provider_config, &claims, now)
        .await?;
    Ok(client)
}

fn eligible_client(client: &Client) -> bool {
    client.enabled && client.client_authenticator_type == ClientAuthenticatorType::FederatedJwt
}

async fn resolve_without_client_id(
    state: &ServerState,
    realm: &Realm,
    subject: &issuerd_core::spiffe::SpiffeId,
) -> Result<Client, IssuerdError> {
    let allow_reverse = state.config.spiffe.allow_keycloak_subject_lookup;
    let miss_key = spiffe_subject_client_miss_cache_key(&realm.id, subject.as_str());
    let mut candidates = HashMap::new();
    let mut cacheable_miss = allow_reverse;
    let mut negative_hit = false;
    let mut reverse_unsupported = false;

    if allow_reverse {
        match state
            .cache
            .get(&miss_key)
            .await
            .map_err(|_| IssuerdError::TemporarilyUnavailable)?
        {
            Some(_) => negative_hit = true,
            None => {
                match state
                    .storage
                    .find_clients_by_federated_subject(&realm.id, subject.as_str())
                    .await
                {
                    Ok(clients) => {
                        for client in clients {
                            if eligible_client(&client) {
                                candidates.insert(client.id.clone(), client);
                            } else {
                                cacheable_miss = false;
                            }
                        }
                    }
                    Err(IssuerdError::UnsupportedOperation) => {
                        reverse_unsupported = true;
                        cacheable_miss = false;
                    }
                    Err(_) => return Err(IssuerdError::TemporarilyUnavailable),
                }
            }
        }
    }

    let identifier = ClientIdentifier::new(subject.as_str())?;
    if let Some(client) = state
        .storage
        .get_client_by_client_id(&realm.id, &identifier)
        .await
        .map_err(|_| IssuerdError::TemporarilyUnavailable)?
    {
        if eligible_client(&client) {
            candidates.insert(client.id.clone(), client);
        } else {
            cacheable_miss = false;
        }
    }

    if candidates.len() > 1 {
        return Err(IssuerdError::UnauthorizedClient);
    }
    if let Some(client) = candidates.into_values().next() {
        return Ok(client);
    }
    if cacheable_miss && !negative_hit && !reverse_unsupported {
        state
            .cache
            .set(&miss_key, vec![1], Some(std::time::Duration::from_secs(SUBJECT_MISS_TTL_SECS)))
            .await
            .map_err(|_| IssuerdError::TemporarilyUnavailable)?;
    }
    Err(IssuerdError::UnauthorizedClient)
}

#[cfg(test)]
mod tests {
    use issuerd_cluster::InMemoryCache;
    use issuerd_core::spiffe::{
        SpiffeId, CONFIG_ALLOWED_CLOCK_SKEW, CONFIG_BUNDLE_ENDPOINT, CONFIG_REQUIRE_UNIQUE_JTI,
        CONFIG_TRUST_DOMAIN,
    };
    use issuerd_core::{
        ClientId, ClientProtocol, DistributedCache, IdentityProviderConfig, IdentityProviderId,
        ProviderId, Scope, Storage,
    };
    use issuerd_storage::InMemoryStorage;
    use issuerd_token::crypto_provider::{KeyStore, SigningKey};

    use super::*;

    const SUBJECT: &str = "spiffe://prod.example.org/ns/payments/sa/api";
    const ALIAS: &str = "spire";

    struct JwtFixture {
        key: SigningKey,
    }

    impl JwtFixture {
        fn new() -> Self {
            Self {
                key: KeyStore::generate_key(issuerd_core::Algorithm::Rs256, 2048).unwrap(),
            }
        }

        fn bundle(&self) -> serde_json::Value {
            let mut jwk = serde_json::to_value(&self.key.public_jwk).unwrap();
            jwk["use"] = serde_json::json!("jwt-svid");
            serde_json::json!({
                "keys": [jwk],
                "spiffe_sequence": 1,
                "spiffe_refresh_hint": 300
            })
        }

        fn sign(&self, mut claims: serde_json::Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some(self.key.kid.to_string());
            header.typ = Some("JWT".into());
            if claims.get("aud").is_none() {
                claims["aud"] = serde_json::json!("http://localhost:8080/realms/master");
            }
            if claims.get("exp").is_none() {
                let now = issuerd_core::Timestamp::now().timestamp();
                claims["exp"] = serde_json::json!(now + 300);
                claims["iat"] = serde_json::json!(now);
            }
            jsonwebtoken::encode(
                &header,
                &claims,
                &jsonwebtoken::EncodingKey::from_rsa_der(&self.key.private_der),
            )
            .unwrap()
        }

        fn assertion(&self) -> String {
            self.sign(serde_json::json!({
                "sub": SUBJECT,
                "aud": "http://localhost:8080/realms/master",
                "exp": issuerd_core::Timestamp::now().timestamp() + 300,
                "iat": issuerd_core::Timestamp::now().timestamp(),
                "jti": "jti-1"
            }))
        }
    }

    fn provider() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderId::new("provider-1").unwrap(),
            alias: issuerd_core::Alias::new(ALIAS).unwrap(),
            provider_id: ProviderId::new("spiffe"),
            enabled: true,
            config: HashMap::from([
                (CONFIG_TRUST_DOMAIN.into(), "spiffe://prod.example.org".into()),
                (
                    CONFIG_BUNDLE_ENDPOINT.into(),
                    "https://spire-bundle.example.org/bundle.json".into(),
                ),
                (CONFIG_ALLOWED_CLOCK_SKEW.into(), "30".into()),
            ]),
        }
    }

    fn client(public_id: &str, subject: &str) -> Client {
        Client {
            id: ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
            realm_id: RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new(public_id).unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::FederatedJwt,
            secret: None,
            redirect_uris: vec![
                issuerd_core::RedirectUri::new("https://app.example.com/callback").unwrap(),
            ],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::parse("openid"),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: true,
            protocol_mappers: vec![],
            scope_mappings: Default::default(),
            attributes: HashMap::from([
                ("jwt.credential.issuer".into(), ALIAS.into()),
                ("jwt.credential.sub".into(), subject.into()),
            ]),
        }
    }

    fn enabled_config() -> crate::config::ServerConfig {
        let mut config = crate::config::ServerConfig::default();
        config.spiffe.enabled = true;
        config
    }

    async fn state_with_broker(
        config: crate::config::ServerConfig,
        storage: std::sync::Arc<InMemoryStorage>,
        cache: std::sync::Arc<InMemoryCache>,
        broker: std::sync::Arc<issuerd_core::MockBrokerClient>,
    ) -> std::sync::Arc<ServerState> {
        let mut state = ServerState::from_components(&config, storage, cache).await.unwrap();
        state.broker_client = broker;
        std::sync::Arc::new(state)
    }

    fn broker_with_bundle(bundle: serde_json::Value) -> issuerd_core::MockBrokerClient {
        let mut broker = issuerd_core::MockBrokerClient::new();
        broker.expect_get_spiffe_bundle().once().returning(move |_| Ok(bundle.clone()));
        broker
    }

    fn params(assertion: &str, client_id: Option<&str>) -> HashMap<String, String> {
        let mut params = HashMap::from([
            (
                "client_assertion_type".into(),
                issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE.into(),
            ),
            ("client_assertion".into(), assertion.into()),
        ]);
        if let Some(client_id) = client_id {
            params.insert("client_id".into(), client_id.into());
        }
        params
    }

    async fn realm(state: &ServerState) -> Realm {
        state.storage.get_realm_by_name("master").await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn explicit_client_id_authenticates_real_jwt_svid() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();

        let client = authenticate_spiffe_client(
            &state,
            &realm,
            &params(&fixture.assertion(), Some("payments-api")),
        )
        .await
        .unwrap();
        assert_eq!(client.client_id.as_str(), "payments-api");
    }

    #[tokio::test]
    async fn keycloak_reverse_lookup_authenticates_without_client_id() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();

        let client =
            authenticate_spiffe_client(&state, &realm, &params(&fixture.assertion(), None))
                .await
                .unwrap();
        assert_eq!(client.client_id.as_str(), "payments-api");
    }

    #[tokio::test]
    async fn direct_spiffe_id_works_without_keycloak_reverse_lookup() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let mut config = enabled_config();
        config.spiffe.allow_keycloak_subject_lookup = false;
        let state = state_with_broker(
            config,
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state.storage.create_client(&realm.id, &client(SUBJECT, SUBJECT)).await.unwrap();

        let client =
            authenticate_spiffe_client(&state, &realm, &params(&fixture.assertion(), None))
                .await
                .unwrap();
        assert_eq!(client.client_id.as_str(), SUBJECT);
    }

    #[tokio::test]
    async fn direct_and_reverse_matches_are_deduplicated() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state.storage.create_client(&realm.id, &client(SUBJECT, SUBJECT)).await.unwrap();

        let client =
            authenticate_spiffe_client(&state, &realm, &params(&fixture.assertion(), None))
                .await
                .unwrap();
        assert_eq!(client.client_id.as_str(), SUBJECT);
    }

    #[tokio::test]
    async fn duplicate_subjects_fail_closed_without_bundle_fetch() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("client-1", SUBJECT))
            .await
            .unwrap();
        state
            .storage
            .create_client(&realm.id, &client("client-2", SUBJECT))
            .await
            .unwrap();

        assert!(matches!(
            authenticate_spiffe_client(&state, &realm, &params(&fixture.assertion(), None)).await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    #[tokio::test]
    async fn mixed_secret_and_assertion_is_rejected_without_fetch() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let mut params = params(&fixture.assertion(), Some("payments-api"));
        params.insert("client_secret".into(), "retained-secret".into());
        assert!(matches!(
            authenticate_spiffe_client(&state, &realm, &params).await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    #[test]
    fn pseudonymous_client_id_preserves_only_ordinary_ids() {
        assert_eq!(pseudonymous_client_id("ordinary-client"), "ordinary-client");
        let direct = pseudonymous_client_id(SUBJECT);
        assert!(direct.starts_with("spiffe-"));
        assert!(!direct.contains(SUBJECT));
    }

    #[tokio::test]
    async fn wrong_explicit_client_and_disabled_feature_fail_without_fetch() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        assert!(authenticate_spiffe_client(
            &state,
            &realm,
            &params(&fixture.assertion(), Some("other-client")),
        )
        .await
        .is_err());

        let mut disabled = state.as_ref().clone();
        disabled.config.spiffe.enabled = false;
        assert!(matches!(
            authenticate_spiffe_client(
                &disabled,
                &realm,
                &params(&fixture.assertion(), Some("payments-api")),
            )
            .await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    #[tokio::test]
    async fn unknown_subject_caches_only_miss_and_invalidation_removes_it() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let cache = std::sync::Arc::new(InMemoryCache::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            cache.clone(),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();

        for _ in 0..2 {
            assert!(authenticate_spiffe_client(
                &state,
                &realm,
                &params(&fixture.assertion(), None)
            )
            .await
            .is_err());
        }
        let key = spiffe_subject_client_miss_cache_key(&realm.id, SUBJECT);
        assert_eq!(cache.get(&key).await.unwrap(), Some(vec![1]));
        invalidate_federated_subject(&state, &realm.id, SUBJECT).await.unwrap();
        assert_eq!(cache.get(&key).await.unwrap(), None);
    }

    #[tokio::test]
    async fn unique_jti_is_consumed_and_replay_fails_without_refetch() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        let mut provider = provider();
        provider.config.insert(CONFIG_REQUIRE_UNIQUE_JTI.into(), "true".into());
        state.storage.create_identity_provider(&realm.id, &provider).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let params = params(&fixture.assertion(), Some("payments-api"));

        authenticate_spiffe_client(&state, &realm, &params).await.unwrap();
        assert!(matches!(
            authenticate_spiffe_client(&state, &realm, &params).await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    #[tokio::test]
    async fn default_mode_accepts_repeated_svid_without_jti() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let params = params(&fixture.assertion(), Some("payments-api"));

        authenticate_spiffe_client(&state, &realm, &params).await.unwrap();
        authenticate_spiffe_client(&state, &realm, &params).await.unwrap();
    }

    #[tokio::test]
    async fn trust_domain_mismatch_fails_before_bundle_fetch() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        let mut provider = provider();
        provider
            .config
            .insert(CONFIG_TRUST_DOMAIN.into(), "spiffe://other.example".into());
        state.storage.create_identity_provider(&realm.id, &provider).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();

        assert!(matches!(
            authenticate_spiffe_client(
                &state,
                &realm,
                &params(&fixture.assertion(), Some("payments-api")),
            )
            .await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    fn form_body(assertion: &str, client_id: Option<&str>) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer
            .append_pair("grant_type", "client_credentials")
            .append_pair(
                "client_assertion_type",
                issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE,
            )
            .append_pair("client_assertion", assertion);
        if let Some(client_id) = client_id {
            serializer.append_pair("client_id", client_id);
        }
        serializer.finish()
    }

    async fn token_call(
        state: std::sync::Arc<ServerState>,
        body: String,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let response = crate::routes::oidc::token_handler(
            axum::extract::State(state),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn token_endpoint_supports_explicit_and_reverse_spiffe_auth() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let assertion = fixture.assertion();

        for client_id in [Some("payments-api"), None] {
            let (status, body) = token_call(state.clone(), form_body(&assertion, client_id)).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{body}");
            assert!(body["access_token"].as_str().is_some_and(|token| !token.is_empty()));
        }
    }

    #[tokio::test]
    async fn token_endpoint_supports_direct_spiffe_id() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let mut config = enabled_config();
        config.spiffe.allow_keycloak_subject_lookup = false;
        let state = state_with_broker(
            config,
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state.storage.create_client(&realm.id, &client(SUBJECT, SUBJECT)).await.unwrap();

        let (status, body) = token_call(state, form_body(&fixture.assertion(), None)).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body["access_token"].as_str().is_some_and(|token| !token.is_empty()));
    }

    #[tokio::test]
    async fn maximum_direct_spiffe_id_issues_with_uuid_service_account() {
        let direct_id =
            format!("spiffe://example.org/{}", "a".repeat(2048 - "spiffe://example.org/".len()));
        assert_eq!(direct_id.len(), 2048);
        SpiffeId::new(&direct_id).unwrap();
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let mut config = enabled_config();
        config.spiffe.allow_keycloak_subject_lookup = false;
        let state = state_with_broker(
            config,
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        let mut provider = provider();
        provider
            .config
            .insert(CONFIG_TRUST_DOMAIN.into(), "spiffe://example.org".into());
        state.storage.create_identity_provider(&realm.id, &provider).await.unwrap();
        let direct_client = client(&direct_id, &direct_id);
        state.storage.create_client(&realm.id, &direct_client).await.unwrap();
        let now = issuerd_core::Timestamp::now().timestamp();
        let assertion = fixture.sign(serde_json::json!({
            "sub": direct_id,
            "aud": "http://localhost:8080/realms/master",
            "exp": now + 300,
            "iat": now,
            "jti": "maximum-direct-id"
        }));

        let (status, body) = token_call(state, form_body(&assertion, None)).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body["access_token"].as_str().is_some_and(|token| !token.is_empty()));
        let expected_username = direct_client.service_account_username();
        assert_eq!(expected_username, format!("service-account-{}", direct_client.id));
        let user = storage
            .get_user_by_username(&realm.id, &expected_username)
            .await
            .unwrap()
            .expect("UUID-based service account was not persisted");
        assert_eq!(user.id, direct_client.service_account_user_id());
        assert!(!user.username.as_str().contains("spiffe://"));
        assert!(!direct_client.log_label().contains(&direct_id));
    }

    #[tokio::test]
    async fn token_endpoint_rejects_duplicate_spiffe_parameters() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = issuerd_core::MockBrokerClient::new();
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let body = format!(
            "{}&client_assertion={}",
            form_body(&fixture.assertion(), Some("payments-api")),
            fixture.assertion()
        );
        let (status, body) = token_call(state, body).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_client");
        assert!(body.get("access_token").is_none());
    }

    #[tokio::test]
    async fn token_endpoint_consumes_unique_jti_once() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        let mut provider = provider();
        provider.config.insert(CONFIG_REQUIRE_UNIQUE_JTI.into(), "true".into());
        state.storage.create_identity_provider(&realm.id, &provider).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let body = form_body(&fixture.assertion(), Some("payments-api"));

        let (first, first_body) = token_call(state.clone(), body.clone()).await;
        assert_eq!(first, axum::http::StatusCode::OK, "{first_body}");
        let (second, second_body) = token_call(state, body).await;
        assert_eq!(second, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(second_body["error"], "invalid_client");
        assert!(second_body.get("access_token").is_none());
    }

    fn spiffe_form_with(
        assertion: &str,
        client_id: Option<&str>,
        extra: &[(&str, &str)],
    ) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer
            .append_pair(
                "client_assertion_type",
                issuerd_protocol::token::CLIENT_ASSERTION_TYPE_JWT_SPIFFE,
            )
            .append_pair("client_assertion", assertion);
        if let Some(client_id) = client_id {
            serializer.append_pair("client_id", client_id);
        }
        for (name, value) in extra {
            serializer.append_pair(name, value);
        }
        serializer.finish()
    }

    async fn decode_response(
        response: axum::response::Response,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, body)
    }

    #[tokio::test]
    async fn ciba_initiation_accepts_spiffe() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let body = spiffe_form_with(
            &fixture.assertion(),
            Some("payments-api"),
            &[("login_hint", "admin"), ("scope", "openid")],
        );
        let response = crate::routes::oidc::ciba_auth_handler(
            axum::extract::State(state),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            body,
        )
        .await;
        let (status, body) = decode_response(response).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body["auth_req_id"].as_str().is_some_and(|id| !id.is_empty()));
    }

    #[tokio::test]
    async fn device_initiation_accepts_spiffe() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let body =
            spiffe_form_with(&fixture.assertion(), Some("payments-api"), &[("scope", "openid")]);
        let response = crate::routes::oidc::device_auth_handler(
            axum::extract::State(state),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            body,
        )
        .await;
        let (status, body) = decode_response(response).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert!(body["device_code"].as_str().is_some_and(|code| !code.is_empty()));
        assert!(body["user_code"].as_str().is_some_and(|code| !code.is_empty()));
    }

    #[tokio::test]
    async fn par_accepts_spiffe() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let challenge = "a".repeat(43);
        let body = spiffe_form_with(
            &fixture.assertion(),
            Some("payments-api"),
            &[
                ("redirect_uri", "https://app.example.com/callback"),
                ("response_type", "code"),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        );
        let response = crate::routes::par::par_handler(
            axum::extract::State(state),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        let (status, body) = decode_response(response).await;
        assert_eq!(status, axum::http::StatusCode::CREATED, "{body}");
        assert!(body["request_uri"].as_str().is_some_and(|uri| !uri.is_empty()));
    }

    #[tokio::test]
    async fn revocation_and_introspection_accept_spiffe() {
        let fixture = JwtFixture::new();
        let storage = std::sync::Arc::new(InMemoryStorage::new());
        let broker = broker_with_bundle(fixture.bundle());
        let state = state_with_broker(
            enabled_config(),
            storage.clone(),
            std::sync::Arc::new(InMemoryCache::new()),
            std::sync::Arc::new(broker),
        )
        .await;
        let realm = realm(&state).await;
        state.storage.create_identity_provider(&realm.id, &provider()).await.unwrap();
        state
            .storage
            .create_client(&realm.id, &client("payments-api", SUBJECT))
            .await
            .unwrap();
        let assertion = fixture.assertion();
        let (_, token_body) =
            token_call(state.clone(), form_body(&assertion, Some("payments-api"))).await;
        let access_token = token_body["access_token"].as_str().unwrap().to_string();
        let body = spiffe_form_with(&assertion, Some("payments-api"), &[("token", &access_token)]);

        let response = crate::routes::oidc::revoke_handler(
            axum::extract::State(state.clone()),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            body.clone(),
        )
        .await;
        let (revoke_status, revoke_body) = decode_response(response).await;
        assert_eq!(revoke_status, axum::http::StatusCode::OK, "{revoke_body}");

        let response = crate::routes::oidc::introspect_handler(
            axum::extract::State(state),
            axum::extract::Extension(crate::middleware::realm::ResolvedRealm(Some(
                "master".to_string(),
            ))),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        let (introspect_status, introspect_body) = decode_response(response).await;
        assert_eq!(introspect_status, axum::http::StatusCode::OK, "{introspect_body}");
        assert_eq!(introspect_body["active"], false);
    }

    #[test]
    fn spiffe_id_fixture_is_within_client_identifier_limit() {
        let subject = SpiffeId::new(SUBJECT).unwrap();
        assert!(ClientIdentifier::new(subject.as_str()).is_ok());
    }
}
