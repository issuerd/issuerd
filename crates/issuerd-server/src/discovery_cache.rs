// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Pre-rendered OIDC discovery document cache.

//! The discovery document is a pure function of the realm row (name, PAR
//! policy, registration toggle, authorization-details types), the active
//! signing-key set, and the node's SPIFFE/mTLS capabilities, yet was rebuilt — a
//! dozen URL parses plus a full struct serialization — on every one of the hottest
//! requests an OIDC provider serves.
//!
//! Entries live under `discovery-resp:{realm_name}` in the shared
//! `DistributedCache` as `8-byte realm hash | 8-byte keyset generation |
//! 8-byte node-capability fingerprint | body`. The realm hash is SHA-256
//! (truncated) over the serialized realm row the handler just resolved, so any
//! realm mutation (which precise-deletes the `realm-by-name` entry) yields a
//! different hash on the very next request; key rotation/disable bumps the
//! keyset generation on reload (`ServerState.keyset_generation`). The node
//! fingerprint prevents mixed-capability nodes from sharing an incorrect
//! document. Any mismatch, including a legacy header, is a rebuild.
//!
//! Degradation mirrors the other read-model caches:
//! `[cache] read_cache_ttl_secs = 0` disables the layer; cache errors are a
//! miss + rebuild and skip the write.

use std::sync::Arc;
use std::time::Duration;

use issuerd_cluster::cache_keys;
use issuerd_core::Realm;
use tracing::warn;

use crate::state::ServerState;

const HEADER_LEN: usize = 24; // realm hash | keyset generation | node capabilities

fn truncated_sha256(bytes: &[u8]) -> u64 {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

/// SHA-256 over the serialized realm row, truncated to 8 bytes.
fn realm_hash(realm: &Realm) -> u64 {
    truncated_sha256(&serde_json::to_vec(realm).unwrap_or_default())
}

fn capability_fingerprint(state: &ServerState) -> u64 {
    let mut bytes = vec![u8::from(state.config.spiffe.enabled)];
    bytes.extend_from_slice(&serde_json::to_vec(&state.config.tls).unwrap_or_default());
    bytes.extend_from_slice(b"id-jag-v1");
    truncated_sha256(&bytes)
}

/// The cached discovery body when its (realm hash, keyset generation)
/// header matches the current values; `None` on miss, staleness, outage, or
/// a disabled cache.
pub async fn read(state: &Arc<ServerState>, realm: &Realm, keyset_gen: u64) -> Option<Vec<u8>> {
    let ttl = state.config.cache.read_cache_ttl_secs;
    if ttl == 0 {
        return None;
    }
    let key = cache_keys::discovery_response(realm.name.as_str());
    let bytes = match state.cache.get(&key).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return None,
        Err(e) => {
            warn!(realm = %realm.id, error = %e, "discovery cache read failed");
            return None;
        }
    };
    if bytes.len() < HEADER_LEN {
        return None;
    }
    let stored_hash = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let stored_gen = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
    let stored_capabilities = u64::from_be_bytes(bytes[16..24].try_into().ok()?);
    if stored_hash != realm_hash(realm)
        || stored_gen != keyset_gen
        || stored_capabilities != capability_fingerprint(state)
    {
        return None;
    }
    Some(bytes[HEADER_LEN..].to_vec())
}

/// Store the rendered discovery body. Best-effort: failures are logged and
/// swallowed.
pub async fn write(state: &Arc<ServerState>, realm: &Realm, keyset_gen: u64, body: &[u8]) {
    let ttl = state.config.cache.read_cache_ttl_secs;
    if ttl == 0 {
        return;
    }
    let key = cache_keys::discovery_response(realm.name.as_str());
    let mut bytes = Vec::with_capacity(HEADER_LEN + body.len());
    bytes.extend_from_slice(&realm_hash(realm).to_be_bytes());
    bytes.extend_from_slice(&keyset_gen.to_be_bytes());
    bytes.extend_from_slice(&capability_fingerprint(state).to_be_bytes());
    bytes.extend_from_slice(body);
    if let Err(e) = state.cache.set(&key, bytes, Some(Duration::from_secs(ttl))).await {
        warn!(realm = %realm.id, error = %e, "discovery cache write failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::{RealmId, RealmName};

    async fn setup() -> (Arc<ServerState>, Realm) {
        let state = Arc::new(
            ServerState::from_config(&crate::config::ServerConfig::default()).await.unwrap(),
        );
        let realm = Realm {
            id: RealmId::new("test").unwrap(),
            name: RealmName::new("test").unwrap(),
            ..Default::default()
        };
        (state, realm)
    }

    #[tokio::test]
    async fn write_then_read_roundtrip() {
        let (state, realm) = setup().await;
        write(&state, &realm, 0, b"{\"issuer\":\"x\"}").await;
        let body = read(&state, &realm, 0).await.expect("hit");
        assert_eq!(body, b"{\"issuer\":\"x\"}");
    }

    #[tokio::test]
    async fn realm_change_invalidates() {
        let (state, mut realm) = setup().await;
        write(&state, &realm, 0, b"{}").await;
        assert!(read(&state, &realm, 0).await.is_some());
        realm.display_name = Some(issuerd_core::DisplayName::new("renamed").unwrap());
        assert!(read(&state, &realm, 0).await.is_none(), "changed realm row misses");
    }

    #[tokio::test]
    async fn keyset_generation_bump_invalidates() {
        let (state, realm) = setup().await;
        write(&state, &realm, 0, b"{}").await;
        assert!(read(&state, &realm, 0).await.is_some());
        assert!(read(&state, &realm, 1).await.is_none(), "rotated keyset misses");
    }

    #[tokio::test]
    async fn disabled_cache_never_serves() {
        let mut cfg = crate::config::ServerConfig::default();
        cfg.cache.read_cache_ttl_secs = 0;
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = Realm {
            id: RealmId::new("test").unwrap(),
            name: RealmName::new("test").unwrap(),
            ..Default::default()
        };
        write(&state, &realm, 0, b"{}").await;
        assert!(read(&state, &realm, 0).await.is_none());
    }

    #[tokio::test]
    async fn spiffe_capability_change_invalidates_shared_entries() {
        let (state, realm) = setup().await;
        write(&state, &realm, 0, b"disabled").await;
        let mut enabled = state.as_ref().clone();
        enabled.config.spiffe.enabled = true;
        let enabled = Arc::new(enabled);
        assert!(
            read(&enabled, &realm, 0).await.is_none(),
            "disabled body cannot leak to an enabled node"
        );
        write(&enabled, &realm, 0, b"enabled").await;
        assert!(
            read(&state, &realm, 0).await.is_none(),
            "enabled body cannot leak to a disabled node"
        );
        assert_eq!(read(&enabled, &realm, 0).await.unwrap(), b"enabled");
    }

    #[tokio::test]
    async fn mtls_configuration_change_invalidates_shared_entries() {
        let (state, realm) = setup().await;
        write(&state, &realm, 0, b"no mtls").await;
        let mut enabled = state.as_ref().clone();
        enabled.config.tls = Some(crate::config::TlsConfig {
            cert_path: "server.pem".to_string(),
            key_path: "server.key".to_string(),
            mtls: Some(crate::config::MtlsConfig {
                client_ca_path: "clients.pem".to_string(),
                mode: crate::config::MtlsMode::Optional,
                allow_self_signed: true,
            }),
            mtls_alias: Some(crate::config::MtlsAliasConfig {
                port: 8444,
                client_ca_path: "clients.pem".to_string(),
                mode: crate::config::MtlsMode::Required,
                allow_self_signed: true,
            }),
        });
        let enabled = Arc::new(enabled);
        assert!(read(&enabled, &realm, 0).await.is_none());
        write(&enabled, &realm, 0, b"mtls").await;
        assert!(read(&state, &realm, 0).await.is_none());
        assert_eq!(read(&enabled, &realm, 0).await.unwrap(), b"mtls");

        let mut different_port = enabled.as_ref().clone();
        different_port.config.tls.as_mut().unwrap().mtls_alias.as_mut().unwrap().port = 9444;
        assert!(read(&Arc::new(different_port), &realm, 0).await.is_none());
    }

    #[tokio::test]
    async fn pre_id_jag_capability_body_is_rejected() {
        let (state, realm) = setup().await;
        let mut legacy_capabilities = vec![u8::from(state.config.spiffe.enabled)];
        legacy_capabilities
            .extend_from_slice(&serde_json::to_vec(&state.config.tls).unwrap_or_default());
        let legacy_fingerprint = truncated_sha256(&legacy_capabilities);
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&realm_hash(&realm).to_be_bytes());
        legacy.extend_from_slice(&0_u64.to_be_bytes());
        legacy.extend_from_slice(&legacy_fingerprint.to_be_bytes());
        legacy.extend_from_slice(b"previous metadata");
        state
            .cache
            .set(&cache_keys::discovery_response(realm.name.as_str()), legacy, None)
            .await
            .unwrap();
        assert!(read(&state, &realm, 0).await.is_none());

        write(&state, &realm, 0, b"ID-JAG metadata").await;
        assert_eq!(read(&state, &realm, 0).await.unwrap(), b"ID-JAG metadata");
    }

    #[tokio::test]
    async fn legacy_header_without_capability_fingerprint_is_rejected() {
        let (state, realm) = setup().await;
        write(&state, &realm, 0, b"{}").await;
        let key = cache_keys::discovery_response(realm.name.as_str());
        let mut legacy = state.cache.get(&key).await.unwrap().unwrap();
        legacy.truncate(HEADER_LEN - 8);
        state.cache.set(&key, legacy, None).await.unwrap();
        assert!(read(&state, &realm, 0).await.is_none());
    }
}
