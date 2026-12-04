// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Provider-scoped SPIFFE bundle caching with freshness and sequence protection.

use std::collections::HashMap as StdHashMap;
use std::sync::{Arc, Weak};

use issuerd_core::spiffe::{SpiffeProviderConfig, SPIFFE_PROVIDER_ID};
use issuerd_core::{BrokerClient, DistributedCache, IdentityProviderConfig, IssuerdError, RealmId};
use issuerd_token::spiffe::{
    bundle_covers_assertion_with_policy, extract_unverified_subject, parse_spiffe_bundle,
    SpiffeBundle,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const DEFAULT_REFRESH_TTL_SECS: u64 = 300;
pub const MIN_REFRESH_TTL_SECS: u64 = 30;
pub const MAX_REFRESH_TTL_SECS: u64 = 3600;
const CACHE_SCHEMA_VERSION: u8 = 1;
const MAX_CACHE_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CAS_RETRIES: usize = 16;

fn invalid(reason: &'static str) -> IssuerdError {
    IssuerdError::InvalidRequest(format!("invalid SPIFFE bundle cache input: {reason}"))
}

fn unavailable() -> IssuerdError {
    IssuerdError::TemporarilyUnavailable
}

/// A bundle whose freshness and provider configuration have been validated.
#[derive(Debug, Clone)]
pub struct CachedSpiffeBundle {
    pub bundle: SpiffeBundle,
    pub fetched_at_unix: i64,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BundleCacheEntry {
    schema_version: u8,
    provider_id: String,
    provider_config_hash: String,
    document: Value,
    fetched_at_unix: i64,
    expires_at_unix: i64,
}

impl BundleCacheEntry {
    fn new(
        provider: &IdentityProviderConfig,
        provider_config_hash: String,
        document: Value,
        now_unix: i64,
    ) -> Result<Self, IssuerdError> {
        if now_unix < 0 {
            return Err(invalid("negative fetch timestamp"));
        }
        let bundle = parse_spiffe_bundle(&document).map_err(|_| unavailable())?;
        let ttl = i64::try_from(spiffe_refresh_ttl(&bundle))
            .map_err(|_| invalid("refresh TTL overflow"))?;
        let expires_at_unix =
            now_unix.checked_add(ttl).ok_or_else(|| invalid("fetch timestamp overflow"))?;
        Ok(Self {
            schema_version: CACHE_SCHEMA_VERSION,
            provider_id: provider.id.to_string(),
            provider_config_hash,
            document,
            fetched_at_unix: now_unix,
            expires_at_unix,
        })
    }

    fn with_freshness(mut self, now_unix: i64) -> Result<Self, IssuerdError> {
        let bundle = parse_spiffe_bundle(&self.document).map_err(|_| unavailable())?;
        let ttl = i64::try_from(spiffe_refresh_ttl(&bundle)).map_err(|_| unavailable())?;
        self.fetched_at_unix = now_unix;
        self.expires_at_unix = now_unix.checked_add(ttl).ok_or_else(unavailable)?;
        Ok(self)
    }

    fn validate_namespace(&self, provider: &IdentityProviderConfig) -> Result<(), IssuerdError> {
        if self.schema_version != CACHE_SCHEMA_VERSION
            || self.provider_id != provider.id.to_string()
        {
            return Err(unavailable());
        }
        if self.fetched_at_unix < 0 || self.expires_at_unix <= self.fetched_at_unix {
            return Err(unavailable());
        }
        Ok(())
    }
}

/// The sequence decision for a fetched candidate bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleUpdateDecision {
    Replace,
    RefreshTimestamps,
    Reject,
}

fn canonical_bundle_content(bundle: &SpiffeBundle) -> Value {
    let mut document = bundle.raw().clone();
    if let Some(keys) = document.get_mut("keys").and_then(Value::as_array_mut) {
        keys.sort_by(|left, right| {
            left.get("kid")
                .and_then(Value::as_str)
                .cmp(&right.get("kid").and_then(Value::as_str))
                .then_with(|| {
                    left.get("use")
                        .and_then(Value::as_str)
                        .cmp(&right.get("use").and_then(Value::as_str))
                })
        });
    }
    document
}

/// Apply SPIFFE sequence monotonicity without allowing equal-sequence or
/// sequence-less downgrade ambiguity. JWK array order is not a content change.
pub fn bundle_update_decision(
    current: &SpiffeBundle,
    candidate: &SpiffeBundle,
) -> BundleUpdateDecision {
    match (current.sequence, candidate.sequence) {
        (Some(current_sequence), Some(candidate_sequence)) => {
            if candidate_sequence < current_sequence {
                BundleUpdateDecision::Reject
            } else if candidate_sequence > current_sequence {
                BundleUpdateDecision::Replace
            } else if canonical_bundle_content(current) == canonical_bundle_content(candidate) {
                BundleUpdateDecision::RefreshTimestamps
            } else {
                BundleUpdateDecision::Reject
            }
        }
        (Some(_), None) => BundleUpdateDecision::Reject,
        (None, Some(_)) | (None, None) => BundleUpdateDecision::Replace,
    }
}

/// Return the refresh interval, clamped to the V1 operational bounds.
pub fn spiffe_refresh_ttl(bundle: &SpiffeBundle) -> u64 {
    bundle
        .refresh_hint_secs
        .unwrap_or(DEFAULT_REFRESH_TTL_SECS)
        .clamp(MIN_REFRESH_TTL_SECS, MAX_REFRESH_TTL_SECS)
}

/// Hash every security-relevant provider setting without retaining the trust
/// domain or bundle URL in the cache entry metadata.
pub fn spiffe_provider_config_hash(config: &SpiffeProviderConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"issuerd:spiffe:provider-config:v1\0");
    hash_field(&mut hasher, config.trust_domain.as_str().as_bytes());
    hash_field(&mut hasher, config.bundle_endpoint.as_str().as_bytes());
    hash_field(&mut hasher, &[u8::from(config.keycloak_key_compatibility)]);
    hash_field(&mut hasher, &config.allowed_clock_skew_secs.to_be_bytes());
    hash_field(&mut hasher, &config.max_assertion_lifetime_secs.to_be_bytes());
    hash_field(&mut hasher, &[u8::from(config.require_unique_jti)]);
    hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

pub use issuerd_core::spiffe::{
    spiffe_bundle_cache_key, spiffe_bundle_fetch_failure_cache_key,
    spiffe_bundle_kid_miss_cache_key,
};

#[derive(Clone)]
pub struct SpiffeBundleCache {
    cache: Arc<dyn DistributedCache>,
}

impl SpiffeBundleCache {
    pub fn new(cache: Arc<dyn DistributedCache>) -> Self {
        Self { cache }
    }

    /// Remove trust and forced-refresh state after an administrative provider
    /// update, disable, or deletion. Disabled providers may be invalidated.
    pub async fn invalidate(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
    ) -> Result<(), IssuerdError> {
        if provider.provider_id.as_str() != SPIFFE_PROVIDER_ID {
            return Err(invalid("provider is not SPIFFE"));
        }
        let bundle_key = spiffe_bundle_cache_key(realm, provider);
        let cooldown_key = spiffe_bundle_kid_miss_cache_key(realm, provider);
        let failure_key = spiffe_bundle_fetch_failure_cache_key(realm, provider);
        let bundle = self.cache.delete(&bundle_key);
        let cooldown = self.cache.delete(&cooldown_key);
        let failure = self.cache.delete(&failure_key);
        tokio::try_join!(bundle, cooldown, failure).map_err(|_| unavailable())?;
        Ok(())
    }

    /// Load only a fresh entry bound to the exact provider and configuration.
    /// Missing, expired, or configuration-mismatched entries return `None`;
    /// corrupt cache data and disabled providers fail closed.
    pub async fn get_fresh(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
        config: &SpiffeProviderConfig,
        now_unix: i64,
    ) -> Result<Option<CachedSpiffeBundle>, IssuerdError> {
        validate_provider(provider)?;
        if now_unix < 0 {
            return Err(invalid("negative cache timestamp"));
        }
        let config_hash = spiffe_provider_config_hash(config);
        let key = spiffe_bundle_cache_key(realm, provider);
        let Some(raw) = self.cache.get(&key).await.map_err(|_| unavailable())? else {
            return Ok(None);
        };
        let entry = decode_entry(&raw)?;
        entry.validate_namespace(provider)?;
        if entry.provider_config_hash != config_hash || now_unix >= entry.expires_at_unix {
            return Ok(None);
        }
        let bundle = parse_spiffe_bundle(&entry.document).map_err(|_| unavailable())?;
        if !bundle.has_usable_keys(config.keycloak_key_compatibility) {
            return Err(unavailable());
        }
        Ok(Some(CachedSpiffeBundle {
            bundle,
            fetched_at_unix: entry.fetched_at_unix,
            expires_at_unix: entry.expires_at_unix,
        }))
    }

    /// Store a fetched bundle using CAS retries so an older response cannot
    /// replace a newer sequence on this or another node.
    pub async fn store(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
        config: &SpiffeProviderConfig,
        document: Value,
        now_unix: i64,
    ) -> Result<CachedSpiffeBundle, IssuerdError> {
        validate_provider(provider)?;
        if now_unix < 0 {
            return Err(invalid("negative fetch timestamp"));
        }
        let candidate = parse_spiffe_bundle(&document).map_err(|_| unavailable())?;
        if !candidate.has_usable_keys(config.keycloak_key_compatibility) {
            return Err(unavailable());
        }
        let config_hash = spiffe_provider_config_hash(config);
        let key = spiffe_bundle_cache_key(realm, provider);

        for _ in 0..MAX_CAS_RETRIES {
            let raw = self.cache.get(&key).await.map_err(|_| unavailable())?;
            let current = match raw.as_deref() {
                Some(bytes) => {
                    let entry = decode_entry(bytes)?;
                    entry.validate_namespace(provider)?;
                    (entry.provider_config_hash == config_hash).then_some(entry)
                }
                None => None,
            };
            let current_bundle = current
                .as_ref()
                .map(|entry| parse_spiffe_bundle(&entry.document).map_err(|_| unavailable()))
                .transpose()?;
            let decision = match current_bundle.as_ref() {
                Some(current) => bundle_update_decision(current, &candidate),
                None => BundleUpdateDecision::Replace,
            };
            if decision == BundleUpdateDecision::Reject {
                return Err(unavailable());
            }

            let entry = match decision {
                BundleUpdateDecision::Replace => BundleCacheEntry::new(
                    provider,
                    config_hash.clone(),
                    document.clone(),
                    now_unix,
                )?,
                BundleUpdateDecision::RefreshTimestamps => {
                    current.ok_or_else(unavailable)?.with_freshness(now_unix)?
                }
                BundleUpdateDecision::Reject => return Err(unavailable()),
            };
            let stored = CachedSpiffeBundle {
                bundle: parse_spiffe_bundle(&entry.document).map_err(|_| unavailable())?,
                fetched_at_unix: entry.fetched_at_unix,
                expires_at_unix: entry.expires_at_unix,
            };
            let bytes = serde_json::to_vec(&entry).map_err(|_| unavailable())?;
            if self.cache.compare_and_swap(&key, raw, bytes).await.map_err(|_| unavailable())? {
                return Ok(stored);
            }
        }
        Err(unavailable())
    }
}

pub const KID_MISS_REFRESH_COOLDOWN_SECS: u64 = 60;
type ProviderLocks = StdHashMap<String, Weak<tokio::sync::Mutex<()>>>;
static PROVIDER_LOCKS: std::sync::OnceLock<Arc<tokio::sync::Mutex<ProviderLocks>>> =
    std::sync::OnceLock::new();

/// Fetch orchestration with per-provider single-flight and distributed
/// unknown-key refresh cooldown.
#[derive(Clone)]
pub struct SpiffeBundleRefresher {
    cache: SpiffeBundleCache,
    broker: Arc<dyn BrokerClient>,
    locks: Arc<tokio::sync::Mutex<ProviderLocks>>,
}

impl SpiffeBundleRefresher {
    pub fn new(cache: Arc<dyn DistributedCache>, broker: Arc<dyn BrokerClient>) -> Self {
        Self {
            cache: SpiffeBundleCache::new(cache),
            broker,
            locks: PROVIDER_LOCKS
                .get_or_init(|| Arc::new(tokio::sync::Mutex::new(StdHashMap::new())))
                .clone(),
        }
    }

    /// Return a fresh bundle covering the assertion, refreshing on expiry or a
    /// bounded unknown-`kid` miss. Unknown clients must be rejected by the
    /// resolver before calling this method.
    pub async fn load_for_assertion(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
        config: &SpiffeProviderConfig,
        assertion: &str,
        now_unix: i64,
    ) -> Result<CachedSpiffeBundle, IssuerdError> {
        extract_unverified_subject(assertion)?;
        let key = spiffe_bundle_cache_key(realm, provider);
        let cached = self.cache.get_fresh(realm, provider, config, now_unix).await?;
        if let Some(cached) = cached {
            if covers(&cached, assertion, config) {
                return Ok(cached);
            }
        }

        let lock = self.provider_lock(&key).await;
        let _guard = lock.lock().await;
        let cached = self.cache.get_fresh(realm, provider, config, now_unix).await?;
        let has_fresh_bundle = cached.is_some();
        if let Some(cached) = cached {
            if covers(&cached, assertion, config) {
                return Ok(cached);
            }
            let cooldown_key = spiffe_bundle_kid_miss_cache_key(realm, provider);
            let uses = self
                .cache
                .cache
                .increment(
                    &cooldown_key,
                    Some(std::time::Duration::from_secs(KID_MISS_REFRESH_COOLDOWN_SECS)),
                )
                .await
                .map_err(|_| unavailable())?;
            if uses != 1 {
                return Err(IssuerdError::UnauthorizedClient);
            }
            crate::spiffe_metrics::forced_kid_refresh();
        }

        let stored = if has_fresh_bundle {
            self.fetch_and_store(realm, provider, config, now_unix).await?
        } else {
            self.fetch_after_miss(realm, provider, config, now_unix).await?
        };
        if !covers(&stored, assertion, config) {
            return Err(IssuerdError::UnauthorizedClient);
        }
        Ok(stored)
    }

    async fn provider_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }

    async fn fetch_and_store(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
        config: &SpiffeProviderConfig,
        now_unix: i64,
    ) -> Result<CachedSpiffeBundle, IssuerdError> {
        let result = async {
            let document = self
                .broker
                .get_spiffe_bundle(config.bundle_endpoint.as_str())
                .await
                .map_err(|_| unavailable())?;
            self.cache.store(realm, provider, config, document, now_unix).await
        }
        .await;
        crate::spiffe_metrics::bundle_refresh(&result);
        result
    }

    async fn fetch_after_miss(
        &self,
        realm: &RealmId,
        provider: &IdentityProviderConfig,
        config: &SpiffeProviderConfig,
        now_unix: i64,
    ) -> Result<CachedSpiffeBundle, IssuerdError> {
        let failure_key = spiffe_bundle_fetch_failure_cache_key(realm, provider);
        if self.cache.cache.get(&failure_key).await.map_err(|_| unavailable())?.is_some() {
            return Err(unavailable());
        }
        match self.fetch_and_store(realm, provider, config, now_unix).await {
            Ok(stored) => {
                self.cache.cache.delete(&failure_key).await.map_err(|_| unavailable())?;
                Ok(stored)
            }
            Err(error) => {
                if self.cache.get_fresh(realm, provider, config, now_unix).await?.is_none() {
                    self.cache
                        .cache
                        .set(
                            &failure_key,
                            vec![1],
                            Some(std::time::Duration::from_secs(KID_MISS_REFRESH_COOLDOWN_SECS)),
                        )
                        .await
                        .map_err(|_| unavailable())?;
                }
                Err(error)
            }
        }
    }
}

fn covers(cached: &CachedSpiffeBundle, assertion: &str, config: &SpiffeProviderConfig) -> bool {
    bundle_covers_assertion_with_policy(
        &cached.bundle,
        assertion,
        config.keycloak_key_compatibility,
    )
}

fn validate_provider(provider: &IdentityProviderConfig) -> Result<(), IssuerdError> {
    if !provider.enabled || provider.provider_id.as_str() != SPIFFE_PROVIDER_ID {
        return Err(invalid("provider is disabled or not SPIFFE"));
    }
    Ok(())
}

fn decode_entry(raw: &[u8]) -> Result<BundleCacheEntry, IssuerdError> {
    if raw.len() > MAX_CACHE_ENTRY_BYTES {
        return Err(unavailable());
    }
    serde_json::from_slice(raw).map_err(|_| unavailable())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    use issuerd_cluster::InMemoryCache;
    use issuerd_core::spiffe::{CONFIG_BUNDLE_ENDPOINT, CONFIG_TRUST_DOMAIN};
    use issuerd_core::{Alias, IdentityProviderId, ProviderId};

    use super::*;

    #[derive(Clone)]
    struct TestContext {
        realm: RealmId,
        provider: IdentityProviderConfig,
        config: SpiffeProviderConfig,
    }

    fn context() -> TestContext {
        let values = HashMap::from([
            (CONFIG_TRUST_DOMAIN.into(), "spiffe://prod.example.org".into()),
            (
                CONFIG_BUNDLE_ENDPOINT.into(),
                "https://spire-bundle.example.org/bundle.json".into(),
            ),
        ]);
        TestContext {
            realm: RealmId::new("realm-1").unwrap(),
            provider: IdentityProviderConfig {
                id: IdentityProviderId::new("provider-1").unwrap(),
                alias: Alias::new("spire").unwrap(),
                provider_id: ProviderId::new("spiffe"),
                enabled: true,
                config: values.clone(),
            },
            config: SpiffeProviderConfig::parse(&values, 600).unwrap(),
        }
    }

    fn document(sequence: Option<u64>, marker: &str) -> Value {
        static BASE: OnceLock<Value> = OnceLock::new();
        let mut document = BASE
            .get_or_init(|| {
                let key = issuerd_token::crypto_provider::KeyStore::generate_key(
                    issuerd_core::Algorithm::Rs256,
                    2048,
                )
                .unwrap();
                let mut jwk = serde_json::to_value(&key.public_jwk).unwrap();
                jwk["use"] = Value::String("jwt-svid".into());
                serde_json::json!({
                    "keys": [jwk],
                    "spiffe_refresh_hint": 30
                })
            })
            .clone();
        match sequence {
            Some(sequence) => document["spiffe_sequence"] = Value::from(sequence),
            None => {
                document.as_object_mut().unwrap().remove("spiffe_sequence");
            }
        }
        if !marker.is_empty() {
            document["pad"] = Value::String(marker.into());
        }
        document
    }

    #[test]
    fn refresh_hint_is_clamped_to_operational_bounds() {
        for (hint, expected) in [
            (None, 300),
            (Some(0), 30),
            (Some(1), 30),
            (Some(29), 30),
            (Some(30), 30),
            (Some(300), 300),
            (Some(3600), 3600),
            (Some(3601), 3600),
            (Some(u64::MAX), 3600),
        ] {
            let mut value = document(Some(1), "");
            match hint {
                Some(hint) => value["spiffe_refresh_hint"] = Value::from(hint),
                None => {
                    value.as_object_mut().unwrap().remove("spiffe_refresh_hint");
                }
            }
            let bundle = parse_spiffe_bundle(&value).unwrap();
            assert_eq!(spiffe_refresh_ttl(&bundle), expected);
        }
    }

    #[test]
    fn sequence_transition_matrix_is_fail_closed() {
        let current = parse_spiffe_bundle(&document(Some(2), "current")).unwrap();
        let identical = parse_spiffe_bundle(&document(Some(2), "current")).unwrap();
        assert_eq!(
            bundle_update_decision(&current, &identical),
            BundleUpdateDecision::RefreshTimestamps
        );
        for candidate in [
            document(Some(1), "older"),
            document(Some(2), "conflict"),
            document(None, "downgrade"),
        ] {
            let candidate = parse_spiffe_bundle(&candidate).unwrap();
            assert_eq!(bundle_update_decision(&current, &candidate), BundleUpdateDecision::Reject);
        }
        let newer = parse_spiffe_bundle(&document(Some(3), "newer")).unwrap();
        assert_eq!(bundle_update_decision(&current, &newer), BundleUpdateDecision::Replace);

        let unsequenced = parse_spiffe_bundle(&document(None, "one")).unwrap();
        let next_unsequenced = parse_spiffe_bundle(&document(None, "two")).unwrap();
        assert_eq!(
            bundle_update_decision(&unsequenced, &next_unsequenced),
            BundleUpdateDecision::Replace
        );
        assert_eq!(bundle_update_decision(&unsequenced, &newer), BundleUpdateDecision::Replace);
    }

    #[test]
    fn equal_sequence_key_reordering_is_not_a_content_conflict() {
        let mut current = document(Some(2), "same");
        let mut second = current["keys"][0].clone();
        second["kid"] = Value::String("second-key".into());
        second["use"] = Value::String("x509-svid".into());
        current["keys"].as_array_mut().unwrap().push(second);
        let mut reordered = current.clone();
        reordered["keys"].as_array_mut().unwrap().reverse();
        let current = parse_spiffe_bundle(&current).unwrap();
        let reordered = parse_spiffe_bundle(&reordered).unwrap();
        assert_eq!(
            bundle_update_decision(&current, &reordered),
            BundleUpdateDecision::RefreshTimestamps
        );

        let mut conflict = document(Some(2), "conflict");
        conflict["keys"].as_array_mut().unwrap().reverse();
        let conflict = parse_spiffe_bundle(&conflict).unwrap();
        assert_eq!(bundle_update_decision(&current, &conflict), BundleUpdateDecision::Reject);
    }

    #[test]
    fn provider_config_hash_covers_every_security_setting() {
        let context = context();
        let base = spiffe_provider_config_hash(&context.config);
        let variants = [
            SpiffeProviderConfig {
                trust_domain: issuerd_core::spiffe::TrustDomain::new("other.example").unwrap(),
                ..context.config.clone()
            },
            SpiffeProviderConfig {
                bundle_endpoint: url::Url::parse("https://other.example/bundle.json").unwrap(),
                ..context.config.clone()
            },
            SpiffeProviderConfig {
                keycloak_key_compatibility: true,
                ..context.config.clone()
            },
            SpiffeProviderConfig {
                allowed_clock_skew_secs: 1,
                ..context.config.clone()
            },
            SpiffeProviderConfig {
                max_assertion_lifetime_secs: 599,
                ..context.config.clone()
            },
            SpiffeProviderConfig {
                require_unique_jti: true,
                ..context.config.clone()
            },
        ];
        for variant in variants {
            assert_ne!(spiffe_provider_config_hash(&variant), base);
        }
    }

    #[tokio::test]
    async fn store_and_get_enforce_freshness_and_hint_ttl() {
        let context = context();
        let cache = SpiffeBundleCache::new(Arc::new(InMemoryCache::new()));
        let stored = cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();
        assert_eq!(stored.fetched_at_unix, 1_000);
        assert_eq!(stored.expires_at_unix, 1_030);

        let fresh = cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_029)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.bundle.sequence, Some(1));
        assert!(cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_030)
            .await
            .unwrap()
            .is_none());
        assert!(cache
            .get_fresh(&context.realm, &context.provider, &context.config, -1)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn provider_and_configuration_namespaces_cannot_reuse_trust() {
        let context = context();
        let cache = SpiffeBundleCache::new(Arc::new(InMemoryCache::new()));
        cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();

        let other_realm = RealmId::new("realm-2").unwrap();
        assert!(cache
            .get_fresh(&other_realm, &context.provider, &context.config, 1_001)
            .await
            .unwrap()
            .is_none());

        let mut other_config = context.config.clone();
        other_config.bundle_endpoint =
            url::Url::parse("https://other.example/bundle.json").unwrap();
        assert!(cache
            .get_fresh(&context.realm, &context.provider, &other_config, 1_001)
            .await
            .unwrap()
            .is_none());

        let mut disabled = context.provider.clone();
        disabled.enabled = false;
        assert!(cache
            .get_fresh(&context.realm, &disabled, &context.config, 1_001)
            .await
            .is_err());
        let mut wrong_type = context.provider.clone();
        wrong_type.provider_id = ProviderId::new("oidc");
        assert!(cache
            .get_fresh(&context.realm, &wrong_type, &context.config, 1_001)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn stale_conflicting_and_sequence_less_candidates_do_not_replace_trust() {
        let context = context();
        let cache = SpiffeBundleCache::new(Arc::new(InMemoryCache::new()));
        cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(2), "current"),
                1_000,
            )
            .await
            .unwrap();
        for candidate in [
            document(Some(1), "older"),
            document(Some(2), "conflict"),
            document(None, "downgrade"),
        ] {
            assert!(cache
                .store(&context.realm, &context.provider, &context.config, candidate, 1_010,)
                .await
                .is_err());
        }
        let current = cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_020)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.bundle.sequence, Some(2));
        assert_eq!(current.bundle.raw()["pad"], "current");

        let refreshed = cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(2), "current"),
                1_020,
            )
            .await
            .unwrap();
        assert_eq!(refreshed.fetched_at_unix, 1_020);
        assert_eq!(refreshed.expires_at_unix, 1_050);
    }

    #[tokio::test]
    async fn unsequenced_bundles_use_most_recent_fetch() {
        let context = context();
        let cache = SpiffeBundleCache::new(Arc::new(InMemoryCache::new()));
        cache
            .store(&context.realm, &context.provider, &context.config, document(None, "one"), 1_000)
            .await
            .unwrap();
        cache
            .store(&context.realm, &context.provider, &context.config, document(None, "two"), 1_010)
            .await
            .unwrap();
        let current = cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_020)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.bundle.raw()["pad"], "two");
    }

    #[tokio::test]
    async fn concurrent_refreshes_cannot_roll_back_the_highest_sequence() {
        let context = context();
        let cache = Arc::new(SpiffeBundleCache::new(Arc::new(InMemoryCache::new())));
        let mut tasks = Vec::new();
        for sequence in 1..=8 {
            let cache = Arc::clone(&cache);
            let context = context.clone();
            tasks.push(tokio::spawn(async move {
                cache
                    .store(
                        &context.realm,
                        &context.provider,
                        &context.config,
                        document(Some(sequence), "current"),
                        1_000,
                    )
                    .await
            }));
        }
        for task in tasks {
            let _ = task.await.unwrap();
        }
        let current = cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_020)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.bundle.sequence, Some(8));
    }

    #[tokio::test]
    async fn invalid_documents_are_rejected_before_cache_writes() {
        let context = context();
        let backing = Arc::new(InMemoryCache::new());
        let cache = SpiffeBundleCache::new(backing.clone());
        let error = cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                serde_json::json!({"keys": []}),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, IssuerdError::TemporarilyUnavailable));
        assert!(backing
            .get(&spiffe_bundle_cache_key(&context.realm, &context.provider))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn corrupt_cache_entries_fail_closed() {
        let context = context();
        let backing = Arc::new(InMemoryCache::new());
        backing
            .set(
                &spiffe_bundle_cache_key(&context.realm, &context.provider),
                b"not-json".to_vec(),
                None,
            )
            .await
            .unwrap();
        let cache = SpiffeBundleCache::new(backing);
        assert!(matches!(
            cache.get_fresh(&context.realm, &context.provider, &context.config, 1_000).await,
            Err(IssuerdError::TemporarilyUnavailable)
        ));
    }

    #[tokio::test]
    async fn invalidate_removes_bundle_and_cooldown_even_when_disabled() {
        let context = context();
        let backing = Arc::new(InMemoryCache::new());
        let cache = SpiffeBundleCache::new(backing.clone());
        cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();
        for key in [
            spiffe_bundle_kid_miss_cache_key(&context.realm, &context.provider),
            spiffe_bundle_fetch_failure_cache_key(&context.realm, &context.provider),
        ] {
            backing.set(&key, b"1".to_vec(), None).await.unwrap();
        }
        let mut disabled = context.provider.clone();
        disabled.enabled = false;
        cache.invalidate(&context.realm, &disabled).await.unwrap();
        for key in [
            spiffe_bundle_cache_key(&context.realm, &context.provider),
            spiffe_bundle_kid_miss_cache_key(&context.realm, &context.provider),
            spiffe_bundle_fetch_failure_cache_key(&context.realm, &context.provider),
        ] {
            assert!(backing.get(&key).await.unwrap().is_none());
        }
    }

    struct BlockingCasCache {
        inner: InMemoryCache,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        armed: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl DistributedCache for BlockingCasCache {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            self.inner.get(key).await
        }

        async fn set(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl: Option<std::time::Duration>,
        ) -> Result<(), IssuerdError> {
            self.inner.set(key, value, ttl).await
        }

        async fn delete(&self, key: &str) -> Result<(), IssuerdError> {
            self.inner.delete(key).await
        }

        async fn compare_and_swap(
            &self,
            key: &str,
            expected: Option<Vec<u8>>,
            new: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
            const SEQUENCE_ONE: &[u8] = br#""spiffe_sequence":1"#;
            let is_sequence_one =
                new.windows(SEQUENCE_ONE.len()).any(|window| window == SEQUENCE_ONE);
            if is_sequence_one && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.started.notify_one();
                self.release.notified().await;
            }
            self.inner.compare_and_swap(key, expected, new).await
        }

        async fn publish(&self, channel: &str, message: Vec<u8>) -> Result<(), IssuerdError> {
            self.inner.publish(channel, message).await
        }

        async fn subscribe(
            &self,
            channel: &str,
            handler: Box<dyn Fn(Vec<u8>) + Send + Sync>,
        ) -> Result<(), IssuerdError> {
            self.inner.subscribe(channel, handler).await
        }
    }

    #[tokio::test]
    async fn older_response_last_cannot_overwrite_newer_sequence() {
        let context = context();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let backing = Arc::new(BlockingCasCache {
            inner: InMemoryCache::new(),
            started: started.clone(),
            release: release.clone(),
            armed: std::sync::atomic::AtomicBool::new(true),
        });
        let cache = SpiffeBundleCache::new(backing);
        let old_cache = cache.clone();
        let old_context = context.clone();
        let old = tokio::spawn(async move {
            old_cache
                .store(
                    &old_context.realm,
                    &old_context.provider,
                    &old_context.config,
                    document(Some(1), "old"),
                    1_000,
                )
                .await
        });

        started.notified().await;
        cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(2), "new"),
                1_001,
            )
            .await
            .unwrap();
        release.notify_one();
        assert!(old.await.unwrap().is_err());

        let current = cache
            .get_fresh(&context.realm, &context.provider, &context.config, 1_020)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.bundle.sequence, Some(2));
        assert_eq!(current.bundle.raw()["pad"], "new");
    }

    fn assertion(kid: &str) -> String {
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"alg":"RS256","kid":"{kid}","typ":"JWT"}}"#));
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"sub":"spiffe://prod.example.org/workload","aud":"https://issuer.example/realms/prod","exp":2000}"#,
        );
        format!("{header}.{claims}.AAAA")
    }

    fn document_kid(document: &Value) -> &str {
        document["keys"][0]["kid"].as_str().unwrap()
    }

    #[tokio::test]
    async fn warm_covering_bundle_does_not_fetch() {
        let context = context();
        let broker = issuerd_core::MockBrokerClient::new();
        let refresher =
            SpiffeBundleRefresher::new(Arc::new(InMemoryCache::new()), Arc::new(broker));
        refresher
            .cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();
        let assertion = assertion(document_kid(&document(Some(1), "one")));
        let loaded = refresher
            .load_for_assertion(
                &context.realm,
                &context.provider,
                &context.config,
                &assertion,
                1_001,
            )
            .await
            .unwrap();
        assert_eq!(loaded.bundle.sequence, Some(1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn independent_refreshers_share_cold_single_flight() {
        let context = context();
        let mut broker = issuerd_core::MockBrokerClient::new();
        broker.expect_get_spiffe_bundle().once().returning(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            Ok(document(Some(1), "one"))
        });
        let broker = Arc::new(broker);
        let cache = Arc::new(InMemoryCache::new());
        let first = Arc::new(SpiffeBundleRefresher::new(cache.clone(), broker.clone()));
        let second = Arc::new(SpiffeBundleRefresher::new(cache, broker));
        let assertion = assertion(document_kid(&document(Some(1), "one")));
        let mut tasks = Vec::new();
        for index in 0..8 {
            let refresher = if index % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            };
            let context = context.clone();
            let assertion = assertion.clone();
            tasks.push(tokio::spawn(async move {
                refresher
                    .load_for_assertion(
                        &context.realm,
                        &context.provider,
                        &context.config,
                        &assertion,
                        1_000,
                    )
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn unknown_kid_uses_one_forced_refresh_then_cooldown() {
        let context = context();
        let backing = Arc::new(InMemoryCache::new());
        let refresher = SpiffeBundleRefresher::new(backing.clone(), {
            let mut broker = issuerd_core::MockBrokerClient::new();
            broker.expect_get_spiffe_bundle().once().returning(|_| {
                let mut rotated = document(Some(2), "rotated");
                rotated["keys"][0]["kid"] = Value::String("rotated-kid".into());
                Ok(rotated)
            });
            Arc::new(broker)
        });
        refresher
            .cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();
        let rotated_assertion = assertion("rotated-kid");
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let refresher = refresher.clone();
            let context = context.clone();
            let assertion = rotated_assertion.clone();
            tasks.push(tokio::spawn(async move {
                refresher
                    .load_for_assertion(
                        &context.realm,
                        &context.provider,
                        &context.config,
                        &assertion,
                        1_001,
                    )
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let different_assertion = assertion("different-kid");
        assert!(refresher
            .load_for_assertion(
                &context.realm,
                &context.provider,
                &context.config,
                &different_assertion,
                1_002,
            )
            .await
            .is_err());
        assert_eq!(
            backing
                .get(&spiffe_bundle_kid_miss_cache_key(&context.realm, &context.provider))
                .await
                .unwrap(),
            Some(b"2".to_vec())
        );
    }

    #[tokio::test]
    async fn cold_outage_shares_failure_cooldown_across_nodes() {
        let context = context();
        let backing = Arc::new(InMemoryCache::new());
        let mut broker = issuerd_core::MockBrokerClient::new();
        broker
            .expect_get_spiffe_bundle()
            .once()
            .returning(|_| Err(IssuerdError::TemporarilyUnavailable));
        let broker = Arc::new(broker);
        let first = SpiffeBundleRefresher::new(backing.clone(), broker.clone());
        let second = SpiffeBundleRefresher::new(backing.clone(), broker);
        for refresher in [&first, &second, &first, &second] {
            let result = refresher
                .load_for_assertion(
                    &context.realm,
                    &context.provider,
                    &context.config,
                    &assertion("unknown-kid"),
                    1_000,
                )
                .await;
            assert!(matches!(result, Err(IssuerdError::TemporarilyUnavailable)));
        }
        assert_eq!(
            backing
                .get(&spiffe_bundle_fetch_failure_cache_key(&context.realm, &context.provider))
                .await
                .unwrap(),
            Some(vec![1])
        );
    }

    #[tokio::test]
    async fn expired_cache_and_refresh_outage_fail_closed() {
        let context = context();
        let mut broker = issuerd_core::MockBrokerClient::new();
        broker
            .expect_get_spiffe_bundle()
            .once()
            .returning(|_| Err(IssuerdError::TemporarilyUnavailable));
        let refresher =
            SpiffeBundleRefresher::new(Arc::new(InMemoryCache::new()), Arc::new(broker));
        refresher
            .cache
            .store(
                &context.realm,
                &context.provider,
                &context.config,
                document(Some(1), "one"),
                1_000,
            )
            .await
            .unwrap();
        let result = refresher
            .load_for_assertion(
                &context.realm,
                &context.provider,
                &context.config,
                &assertion(document_kid(&document(Some(1), "one"))),
                1_030,
            )
            .await;
        assert!(matches!(result, Err(IssuerdError::TemporarilyUnavailable)));
    }

    #[tokio::test]
    async fn malformed_assertion_does_not_trigger_fetch() {
        let context = context();
        let broker = issuerd_core::MockBrokerClient::new();
        let refresher =
            SpiffeBundleRefresher::new(Arc::new(InMemoryCache::new()), Arc::new(broker));
        assert!(refresher
            .load_for_assertion(
                &context.realm,
                &context.provider,
                &context.config,
                "not-a-jwt",
                1_000,
            )
            .await
            .is_err());
    }
}
