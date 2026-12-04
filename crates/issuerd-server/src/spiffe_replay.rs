// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Per-provider replay protection for verified SPIFFE JWT-SVID claims.

use std::sync::Arc;

use issuerd_core::spiffe::SpiffeProviderConfig;
use issuerd_core::{ClientId, DistributedCache, IssuerdError, RealmId};
use issuerd_token::spiffe::VerifiedSpiffeClaims;
use sha2::{Digest, Sha256};

/// Client-scoped replay marker key. The raw `jti` is never retained in the key.
pub fn spiffe_assertion_jti_cache_key(realm: &RealmId, client_id: &ClientId, jti: &str) -> String {
    let digest = Sha256::digest(
        [
            b"issuerd:spiffe:assertion-jti:v1\0".as_slice(),
            jti.as_bytes(),
        ]
        .concat(),
    );
    let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("spiffe_assertion_jti:{realm}:{client_id}:{digest}")
}

/// Size the replay marker for the remaining acceptance window, including
/// clock-skew leeway. The maximum remaining window is the assertion lifetime
/// cap plus the skew allowed on both sides of that cap.
pub fn spiffe_replay_ttl_secs(
    claims: &VerifiedSpiffeClaims,
    provider: &SpiffeProviderConfig,
    now_unix: i64,
) -> Result<u64, IssuerdError> {
    if now_unix < 0 || provider.max_assertion_lifetime_secs == 0 {
        return Err(IssuerdError::InvalidRequest("invalid SPIFFE replay TTL inputs".into()));
    }
    let remaining = i128::from(claims.exp) - i128::from(now_unix)
        + i128::from(provider.allowed_clock_skew_secs);
    let max_acceptance_window = i128::from(provider.max_assertion_lifetime_secs)
        + 2 * i128::from(provider.allowed_clock_skew_secs);
    let ttl = remaining.clamp(1, max_acceptance_window);
    Ok(ttl as u64)
}

#[derive(Clone)]
pub struct SpiffeReplayGuard {
    cache: Arc<dyn DistributedCache>,
}

impl SpiffeReplayGuard {
    pub fn new(cache: Arc<dyn DistributedCache>) -> Self {
        Self { cache }
    }

    /// Consume a verified assertion's `jti` when required by its provider.
    /// This must run after signature and claim validation and before any grant
    /// state is created. Once called, downstream failure does not restore the
    /// assertion; every retry in unique mode needs a fresh SVID.
    pub async fn consume(
        &self,
        realm: &RealmId,
        client_id: &ClientId,
        provider: &SpiffeProviderConfig,
        claims: &VerifiedSpiffeClaims,
        now_unix: i64,
    ) -> Result<(), IssuerdError> {
        if !provider.require_unique_jti {
            return Ok(());
        }
        let Some(jti) = claims.jti.as_deref().filter(|jti| !jti.is_empty()) else {
            crate::spiffe_metrics::replay_rejected("missing_jti");
            return Err(IssuerdError::UnauthorizedClient);
        };
        let key = spiffe_assertion_jti_cache_key(realm, client_id, jti);
        let ttl = spiffe_replay_ttl_secs(claims, provider, now_unix)?;
        let uses = self
            .cache
            .increment(&key, Some(std::time::Duration::from_secs(ttl)))
            .await
            .map_err(|_| IssuerdError::TemporarilyUnavailable)?;
        if uses != 1 {
            crate::spiffe_metrics::replay_rejected("reused_jti");
            return Err(IssuerdError::UnauthorizedClient);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use issuerd_cluster::InMemoryCache;
    use issuerd_core::spiffe::{
        SpiffeId, CONFIG_ALLOWED_CLOCK_SKEW, CONFIG_BUNDLE_ENDPOINT, CONFIG_REQUIRE_UNIQUE_JTI,
        CONFIG_TRUST_DOMAIN,
    };

    use super::*;

    fn provider(unique: bool) -> SpiffeProviderConfig {
        let values = HashMap::from([
            (CONFIG_TRUST_DOMAIN.into(), "spiffe://prod.example.org".into()),
            (
                CONFIG_BUNDLE_ENDPOINT.into(),
                "https://spire-bundle.example.org/bundle.json".into(),
            ),
            (CONFIG_ALLOWED_CLOCK_SKEW.into(), "30".into()),
            (CONFIG_REQUIRE_UNIQUE_JTI.into(), if unique { "true" } else { "false" }.into()),
        ]);
        SpiffeProviderConfig::parse(&values, 600).unwrap()
    }

    fn claims(exp: i64, jti: Option<&str>) -> VerifiedSpiffeClaims {
        VerifiedSpiffeClaims {
            sub: SpiffeId::new("spiffe://prod.example.org/workload").unwrap(),
            exp,
            iat: Some(exp - 100),
            jti: jti.map(str::to_string),
        }
    }

    fn client(id: &str) -> ClientId {
        ClientId::new(id).unwrap()
    }

    #[test]
    fn replay_ttl_covers_remaining_window_skew_and_cap() {
        let provider = provider(true);
        assert_eq!(
            spiffe_replay_ttl_secs(&claims(1_000, Some("id")), &provider, 1_000).unwrap(),
            30
        );
        assert_eq!(spiffe_replay_ttl_secs(&claims(970, Some("id")), &provider, 1_000).unwrap(), 1);
        assert_eq!(
            spiffe_replay_ttl_secs(&claims(1_630, Some("id")), &provider, 1_000).unwrap(),
            660
        );
        assert_eq!(
            spiffe_replay_ttl_secs(&claims(2_000, Some("id")), &provider, 1_000).unwrap(),
            660
        );
        assert!(spiffe_replay_ttl_secs(&claims(1_000, Some("id")), &provider, -1).is_err());
    }

    #[test]
    fn replay_key_is_client_scoped_and_does_not_reveal_jti() {
        let realm = RealmId::new("realm-1").unwrap();
        let key = spiffe_assertion_jti_cache_key(&realm, &client("client-1"), "sensitive-jti");
        assert!(key.starts_with("spiffe_assertion_jti:realm-1:client-1:"));
        assert!(!key.contains("sensitive-jti"));
        assert_ne!(key, spiffe_assertion_jti_cache_key(&realm, &client("client-1"), "other-jti"));
        assert_ne!(
            key,
            spiffe_assertion_jti_cache_key(&realm, &client("client-2"), "sensitive-jti")
        );
    }

    #[tokio::test]
    async fn default_mode_accepts_missing_and_repeated_jti_without_markers() {
        let realm = RealmId::new("realm-1").unwrap();
        let guard = SpiffeReplayGuard::new(Arc::new(FailingCache));
        for claims in [claims(1_000, None), claims(1_000, Some("repeat"))] {
            guard
                .consume(&realm, &client("client-1"), &provider(false), &claims, 1_000)
                .await
                .unwrap();
            guard
                .consume(&realm, &client("client-1"), &provider(false), &claims, 1_000)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn unique_mode_requires_nonempty_jti() {
        let realm = RealmId::new("realm-1").unwrap();
        let guard = SpiffeReplayGuard::new(Arc::new(InMemoryCache::new()));
        for claims in [claims(1_000, None), claims(1_000, Some(""))] {
            assert!(matches!(
                guard
                    .consume(&realm, &client("client-1"), &provider(true), &claims, 1_000)
                    .await,
                Err(IssuerdError::UnauthorizedClient)
            ));
        }
    }

    #[tokio::test]
    async fn unique_mode_rejects_replay_across_guard_instances() {
        let realm = RealmId::new("realm-1").unwrap();
        let backing = Arc::new(InMemoryCache::new());
        let first = SpiffeReplayGuard::new(backing.clone());
        let second = SpiffeReplayGuard::new(backing);
        let claims = claims(1_030, Some("once"));
        first
            .consume(&realm, &client("client-1"), &provider(true), &claims, 1_000)
            .await
            .unwrap();
        assert!(matches!(
            second
                .consume(&realm, &client("client-1"), &provider(true), &claims, 1_000)
                .await,
            Err(IssuerdError::UnauthorizedClient)
        ));
    }

    #[tokio::test]
    async fn unique_mode_scopes_markers_by_internal_client_id() {
        let realm = RealmId::new("realm-1").unwrap();
        let guard = SpiffeReplayGuard::new(Arc::new(InMemoryCache::new()));
        let claims = claims(1_030, Some("shared"));
        guard
            .consume(&realm, &client("client-1"), &provider(true), &claims, 1_000)
            .await
            .unwrap();
        guard
            .consume(&realm, &client("client-2"), &provider(true), &claims, 1_000)
            .await
            .unwrap();
        assert!(guard
            .consume(&realm, &client("client-1"), &provider(true), &claims, 1_000)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn unique_marker_expires_after_remaining_acceptance_window() {
        let realm = RealmId::new("realm-1").unwrap();
        let guard = SpiffeReplayGuard::new(Arc::new(InMemoryCache::new()));
        guard
            .consume(
                &realm,
                &client("client-1"),
                &provider(true),
                &claims(970, Some("once")),
                1_000,
            )
            .await
            .unwrap();
        assert!(guard
            .consume(
                &realm,
                &client("client-1"),
                &provider(true),
                &claims(970, Some("once")),
                1_000,
            )
            .await
            .is_err());

        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        guard
            .consume(
                &realm,
                &client("client-1"),
                &provider(true),
                &claims(1_060, Some("once")),
                1_031,
            )
            .await
            .unwrap();
    }

    struct FailingCache;

    #[async_trait::async_trait]
    impl DistributedCache for FailingCache {
        async fn get(&self, _: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            unimplemented!()
        }
        async fn set(
            &self,
            _: &str,
            _: Vec<u8>,
            _: Option<std::time::Duration>,
        ) -> Result<(), IssuerdError> {
            unimplemented!()
        }
        async fn delete(&self, _: &str) -> Result<(), IssuerdError> {
            unimplemented!()
        }
        async fn compare_and_swap(
            &self,
            _: &str,
            _: Option<Vec<u8>>,
            _: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
            unimplemented!()
        }
        async fn increment(
            &self,
            _: &str,
            _: Option<std::time::Duration>,
        ) -> Result<u64, IssuerdError> {
            Err(IssuerdError::ServerError("cache unavailable".into()))
        }
        async fn publish(&self, _: &str, _: Vec<u8>) -> Result<(), IssuerdError> {
            unimplemented!()
        }
        async fn subscribe(
            &self,
            _: &str,
            _: Box<dyn Fn(Vec<u8>) + Send + Sync>,
        ) -> Result<(), IssuerdError> {
            unimplemented!()
        }
    }

    #[tokio::test]
    async fn cache_failure_fails_closed() {
        let realm = RealmId::new("realm-1").unwrap();
        let guard = SpiffeReplayGuard::new(Arc::new(FailingCache));
        assert!(matches!(
            guard
                .consume(
                    &realm,
                    &client("client-1"),
                    &provider(true),
                    &claims(1_030, Some("once")),
                    1_000,
                )
                .await,
            Err(IssuerdError::TemporarilyUnavailable)
        ));
    }
}
