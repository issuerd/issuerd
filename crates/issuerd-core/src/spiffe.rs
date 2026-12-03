// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Strict SPIFFE identity, configuration, and client-binding validation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use url::Url;

use sha2::{Digest, Sha256};

use crate::{
    Alias, Client, ClientAuthenticatorType, ClientId, IdentityProviderConfig, IssuerdError,
    RealmId, Storage,
};

pub const SPIFFE_PROVIDER_ID: &str = "spiffe";
pub const SPIFFE_SCHEME: &str = "spiffe://";
pub const CONFIG_TRUST_DOMAIN: &str = "trustDomain";
pub const CONFIG_BUNDLE_ENDPOINT: &str = "bundleEndpoint";
pub const CONFIG_ALLOWED_CLOCK_SKEW: &str = "allowedClockSkew";
pub const CONFIG_MAX_ASSERTION_LIFETIME: &str = "federatedClientAssertionMaxExpiration";
pub const CONFIG_KEYCLOAK_KEY_COMPATIBILITY: &str = "keycloakKeyCompatibility";
pub const CONFIG_REQUIRE_UNIQUE_JTI: &str = "requireUniqueJti";
pub const CLIENT_PROVIDER_ALIAS_ATTRIBUTE: &str = "jwt.credential.issuer";
pub const CLIENT_SUBJECT_ATTRIBUTE: &str = "jwt.credential.sub";
pub const DEFAULT_MAX_ASSERTION_LIFETIME_SECS: u64 = 600;
pub const MAX_ASSERTION_LIFETIME_SECS: u64 = 3600;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Stable cache key for a provider's verified JWT-SVID bundle.
pub fn spiffe_bundle_cache_key(realm: &RealmId, provider: &IdentityProviderConfig) -> String {
    format!("spiffe_bundle:{}:{}", realm, provider.id)
}

/// Stable cache key for a provider's unknown-key refresh cooldown.
pub fn spiffe_bundle_kid_miss_cache_key(
    realm: &RealmId,
    provider: &IdentityProviderConfig,
) -> String {
    format!("spiffe_bundle_kid_miss:{}:{}", realm, provider.id)
}

/// Stable cache key for a provider's failed cold/expired-bundle refresh.
pub fn spiffe_bundle_fetch_failure_cache_key(
    realm: &RealmId,
    provider: &IdentityProviderConfig,
) -> String {
    format!("spiffe_bundle_fetch_failure:{}:{}", realm, provider.id)
}

/// Domain-separated negative-cache key for reverse-subject misses.
pub fn spiffe_subject_client_miss_cache_key(realm: &RealmId, subject: &str) -> String {
    let digest = Sha256::digest(
        [
            b"issuerd:spiffe:subject-client-miss:v1\0".as_slice(),
            subject.as_bytes(),
        ]
        .concat(),
    );
    let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("spiffe_subject_client_miss:{}:{digest}", realm.0)
}

fn invalid(message: impl Into<String>) -> IssuerdError {
    IssuerdError::InvalidRequest(message.into())
}

/// A canonical lowercase SPIFFE trust-domain name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TrustDomain(String);

impl TrustDomain {
    pub const MAX_LEN: usize = 255;

    /// Parse either a bare trust-domain name or its `spiffe://` rendering.
    pub fn new(value: impl Into<String>) -> Result<Self, IssuerdError> {
        let value = value.into();
        let host = value.strip_prefix(SPIFFE_SCHEME).unwrap_or(value.as_str());
        if host.is_empty() {
            return Err(invalid("SPIFFE trust domain must not be empty"));
        }
        if host.len() > Self::MAX_LEN {
            return Err(invalid("SPIFFE trust domain must not exceed 255 bytes"));
        }
        if !host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        }) {
            return Err(invalid(
                "SPIFFE trust domain must contain only lowercase letters, digits, dots, dashes, and underscores",
            ));
        }
        Ok(Self(host.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn spiffe_uri(&self) -> String {
        format!("{SPIFFE_SCHEME}{}", self.0)
    }

    pub fn contains(&self, id: &SpiffeId) -> bool {
        id.trust_domain() == self.0
    }
}

impl TryFrom<String> for TrustDomain {
    type Error = IssuerdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for TrustDomain {
    type Error = IssuerdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TrustDomain> for String {
    fn from(value: TrustDomain) -> Self {
        value.0
    }
}

impl std::fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for TrustDomain {
    type Err = IssuerdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// A canonical SPIFFE ID with a non-empty workload path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpiffeId(String);

impl SpiffeId {
    pub const MAX_LEN: usize = 2048;

    pub fn new(value: impl Into<String>) -> Result<Self, IssuerdError> {
        let value = value.into();
        if value.len() > Self::MAX_LEN {
            return Err(invalid("SPIFFE ID must not exceed 2048 bytes"));
        }
        let remainder = value
            .strip_prefix(SPIFFE_SCHEME)
            .ok_or_else(|| invalid("SPIFFE ID must use the canonical spiffe:// scheme"))?;
        let (trust_domain, path) = remainder
            .split_once('/')
            .ok_or_else(|| invalid("SPIFFE ID must contain a non-empty workload path"))?;
        TrustDomain::new(trust_domain)?;
        validate_workload_path(path)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn trust_domain(&self) -> &str {
        let start = SPIFFE_SCHEME.len();
        let remainder = &self.0[start..];
        let end = remainder
            .find('/')
            .expect("a validated SPIFFE ID always contains a workload path");
        &remainder[..end]
    }

    pub fn belongs_to(&self, trust_domain: &TrustDomain) -> bool {
        trust_domain.contains(self)
    }
}

fn validate_workload_path(path: &str) -> Result<(), IssuerdError> {
    if path.is_empty() || path.ends_with('/') {
        return Err(invalid(
            "SPIFFE ID workload path must be non-empty and must not end with a slash",
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || matches!(segment, "." | "..") {
            return Err(invalid("SPIFFE ID workload path contains an empty or dot segment"));
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        {
            return Err(invalid(
                "SPIFFE ID workload path contains a forbidden or non-ASCII character",
            ));
        }
    }
    Ok(())
}

impl TryFrom<String> for SpiffeId {
    type Error = IssuerdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for SpiffeId {
    type Error = IssuerdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SpiffeId> for String {
    fn from(value: SpiffeId) -> Self {
        value.0
    }
}

impl std::fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for SpiffeId {
    type Err = IssuerdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// Validated SPIFFE identity-provider settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeProviderConfig {
    pub trust_domain: TrustDomain,
    pub bundle_endpoint: Url,
    pub allowed_clock_skew_secs: u64,
    pub max_assertion_lifetime_secs: u64,
    pub keycloak_key_compatibility: bool,
    pub require_unique_jti: bool,
}

impl SpiffeProviderConfig {
    pub fn parse(
        config: &HashMap<String, String>,
        server_max_assertion_lifetime_secs: u64,
    ) -> Result<Self, IssuerdError> {
        if !(1..=MAX_ASSERTION_LIFETIME_SECS).contains(&server_max_assertion_lifetime_secs) {
            return Err(invalid(
                "SPIFFE server maximum assertion lifetime must be in 1..=3600 seconds",
            ));
        }
        let trust_domain = TrustDomain::new(
            config
                .get(CONFIG_TRUST_DOMAIN)
                .ok_or_else(|| invalid("SPIFFE provider trustDomain is required"))?,
        )?;
        let bundle_endpoint = parse_bundle_endpoint(
            config
                .get(CONFIG_BUNDLE_ENDPOINT)
                .ok_or_else(|| invalid("SPIFFE provider bundleEndpoint is required"))?,
        )?;
        let allowed_clock_skew_secs = parse_u64(config, CONFIG_ALLOWED_CLOCK_SKEW, 0)?;
        if allowed_clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(invalid("SPIFFE provider allowedClockSkew must be in 0..=300 seconds"));
        }
        let max_assertion_lifetime_secs =
            parse_u64(config, CONFIG_MAX_ASSERTION_LIFETIME, server_max_assertion_lifetime_secs)?;
        if !(1..=server_max_assertion_lifetime_secs).contains(&max_assertion_lifetime_secs) {
            return Err(invalid(
                "SPIFFE provider maximum assertion lifetime must be positive and no greater than the server limit",
            ));
        }
        Ok(Self {
            trust_domain,
            bundle_endpoint,
            allowed_clock_skew_secs,
            max_assertion_lifetime_secs,
            keycloak_key_compatibility: parse_bool(
                config,
                CONFIG_KEYCLOAK_KEY_COMPATIBILITY,
                false,
            )?,
            require_unique_jti: parse_bool(config, CONFIG_REQUIRE_UNIQUE_JTI, false)?,
        })
    }
}

fn parse_bundle_endpoint(value: &str) -> Result<Url, IssuerdError> {
    let url = Url::parse(value)
        .map_err(|_| invalid("SPIFFE bundle endpoint must be an absolute HTTPS URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() || url.cannot_be_a_base() {
        return Err(invalid("SPIFFE bundle endpoint must be an absolute HTTPS URL"));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            "SPIFFE bundle endpoint must not contain userinfo, query, or fragment",
        ));
    }
    Ok(url)
}

fn parse_u64(
    config: &HashMap<String, String>,
    key: &str,
    default: u64,
) -> Result<u64, IssuerdError> {
    match config.get(key) {
        Some(value) => value
            .parse()
            .map_err(|_| invalid(format!("SPIFFE provider {key} must be an unsigned integer"))),
        None => Ok(default),
    }
}

fn parse_bool(
    config: &HashMap<String, String>,
    key: &str,
    default: bool,
) -> Result<bool, IssuerdError> {
    match config.get(key).map(String::as_str) {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(invalid(format!("SPIFFE provider {key} must be literal true or false"))),
        None => Ok(default),
    }
}

/// Validated Keycloak-compatible client-to-provider mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeClientConfig {
    pub provider_alias: Alias,
    pub subject: SpiffeId,
}

impl SpiffeClientConfig {
    pub fn parse(config: &HashMap<String, String>) -> Result<Self, IssuerdError> {
        let raw_alias = config
            .get(CLIENT_PROVIDER_ALIAS_ATTRIBUTE)
            .ok_or_else(|| invalid("SPIFFE client jwt.credential.issuer is required"))?;
        let provider_alias = Alias::new(raw_alias)?;
        if provider_alias.as_str() != raw_alias {
            return Err(invalid(
                "SPIFFE client provider alias must not have surrounding whitespace",
            ));
        }
        let subject = SpiffeId::new(
            config
                .get(CLIENT_SUBJECT_ATTRIBUTE)
                .ok_or_else(|| invalid("SPIFFE client jwt.credential.sub is required"))?,
        )?;
        Ok(Self {
            provider_alias,
            subject,
        })
    }

    pub fn validate_for_provider(
        &self,
        provider: &SpiffeProviderConfig,
    ) -> Result<(), IssuerdError> {
        if !self.subject.belongs_to(&provider.trust_domain) {
            return Err(invalid("SPIFFE client subject is outside the provider trust domain"));
        }
        Ok(())
    }
}

/// Validate a client against an explicitly selected provider without I/O.
pub fn validate_spiffe_client_binding(
    client: &Client,
    provider: &IdentityProviderConfig,
    server_max_assertion_lifetime_secs: u64,
) -> Result<(), IssuerdError> {
    if client.client_authenticator_type != ClientAuthenticatorType::FederatedJwt {
        return Ok(());
    }
    if client.public_client {
        return Err(invalid("SPIFFE federated-jwt requires a confidential client"));
    }
    if !provider.enabled || provider.provider_id.as_str() != SPIFFE_PROVIDER_ID {
        return Err(invalid("SPIFFE client must reference an enabled SPIFFE provider"));
    }
    let mapping = SpiffeClientConfig::parse(&client.attributes)?;
    let provider =
        SpiffeProviderConfig::parse(&provider.config, server_max_assertion_lifetime_secs)?;
    mapping.validate_for_provider(&provider)
}

/// Validate the stored client/provider binding and detect duplicate subjects.
pub async fn validate_spiffe_client(
    storage: &dyn Storage,
    realm: &RealmId,
    client: &Client,
    own_id: Option<&ClientId>,
    server_max_assertion_lifetime_secs: u64,
) -> Result<(), IssuerdError> {
    if client.client_authenticator_type != ClientAuthenticatorType::FederatedJwt {
        return Ok(());
    }
    let mapping = SpiffeClientConfig::parse(&client.attributes)?;
    let provider = storage
        .get_identity_provider_by_alias(realm, mapping.provider_alias.as_str())
        .await?
        .ok_or_else(|| invalid("SPIFFE client provider does not exist"))?;
    validate_spiffe_client_binding(client, &provider, server_max_assertion_lifetime_secs)?;

    match storage.find_clients_by_federated_subject(realm, mapping.subject.as_str()).await {
        Ok(clients) => {
            if clients.iter().any(|other| {
                own_id != Some(&other.id)
                    && other.enabled
                    && other.client_authenticator_type == ClientAuthenticatorType::FederatedJwt
            }) {
                return Err(IssuerdError::Conflict);
            }
        }
        // External stores without reverse lookup retain the runtime ambiguity check.
        Err(IssuerdError::UnsupportedOperation) => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn cache_keys_preserve_scopes_and_hide_subjects() {
        let realm = RealmId::new("master").unwrap();
        let provider = IdentityProviderConfig {
            id: crate::IdentityProviderId::new("provider-1").unwrap(),
            alias: Alias::new("spire").unwrap(),
            provider_id: crate::ProviderId::new(SPIFFE_PROVIDER_ID),
            enabled: true,
            config: HashMap::new(),
        };
        assert_eq!(spiffe_bundle_cache_key(&realm, &provider), "spiffe_bundle:master:provider-1");
        assert_eq!(
            spiffe_bundle_kid_miss_cache_key(&realm, &provider),
            "spiffe_bundle_kid_miss:master:provider-1"
        );
        assert_eq!(
            spiffe_bundle_fetch_failure_cache_key(&realm, &provider),
            "spiffe_bundle_fetch_failure:master:provider-1"
        );
        let subject = "spiffe://example.org/ns/payments/sa/api";
        let key = spiffe_subject_client_miss_cache_key(&realm, subject);
        assert!(key.starts_with("spiffe_subject_client_miss:master:"));
        assert_eq!(key.len(), "spiffe_subject_client_miss:master:".len() + 64);
        assert!(!key.contains(subject));
        assert_ne!(key, spiffe_subject_client_miss_cache_key(&realm, "other"));
        assert_ne!(
            key,
            spiffe_subject_client_miss_cache_key(&RealmId::new("other").unwrap(), subject)
        );
    }

    #[test]
    fn valid_spiffe_ids_and_trust_domains_roundtrip() {
        for value in [
            "spiffe://example.org/workload",
            "spiffe://prod.example.org/ns/payments/sa/api",
            "spiffe://prod_example-9/Workload",
            "spiffe://example.org/ns/payments.api_v1-test",
        ] {
            let id = SpiffeId::new(value).unwrap();
            assert_eq!(id.as_str(), value);
            assert_eq!(id.to_string(), value);
            assert_eq!(SpiffeId::new(id.as_str()).unwrap(), id);
        }
        let trust_domain = TrustDomain::new("spiffe://prod.example.org").unwrap();
        assert_eq!(trust_domain.as_str(), "prod.example.org");
        assert_eq!(trust_domain.spiffe_uri(), "spiffe://prod.example.org");
        assert!(
            trust_domain.contains(&SpiffeId::new("spiffe://prod.example.org/ns/payments").unwrap())
        );
    }

    #[test]
    fn workload_paths_reject_uri_pchar_outside_the_spiffe_grammar() {
        for forbidden in [
            '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@',
        ] {
            let value = format!("spiffe://example.org/workload{forbidden}");
            assert!(SpiffeId::new(&value).is_err(), "accepted invalid ID: {value}");
        }
    }

    #[test]
    fn spiffe_id_length_limits_are_bytes() {
        let trust_domain = "a".repeat(TrustDomain::MAX_LEN);
        assert!(TrustDomain::new(&trust_domain).is_ok());
        assert!(TrustDomain::new("a".repeat(TrustDomain::MAX_LEN + 1)).is_err());

        let path_len = SpiffeId::MAX_LEN - SPIFFE_SCHEME.len() - "example.org".len() - 1;
        let valid = format!("spiffe://example.org/{}", "a".repeat(path_len));
        assert_eq!(valid.len(), SpiffeId::MAX_LEN);
        assert!(SpiffeId::new(valid).is_ok());
        let oversized = format!("spiffe://example.org/{}", "a".repeat(path_len + 1));
        assert!(SpiffeId::new(oversized).is_err());
    }

    #[test]
    fn invalid_spiffe_ids_fail_without_normalization() {
        for value in [
            "",
            "example.org/workload",
            "https://example.org/workload",
            "SPIFFE://example.org/workload",
            "spiffe://EXAMPLE.org/workload",
            "spiffe://example.org",
            "spiffe://example.org/",
            "spiffe:///workload",
            "spiffe://user@example.org/workload",
            "spiffe://example.org:443/workload",
            "spiffe://[::1]/workload",
            "spiffe://example.org/workload?query=yes",
            "spiffe://example.org/workload#fragment",
            "spiffe://example%2eorg/workload",
            "spiffe://example.org/work%2fload",
            "spiffe://example.org/ns//workload",
            "spiffe://example.org/./workload",
            "spiffe://example.org/ns/../workload",
            "spiffe://example.org/workload/",
            "spiffe://example.org/wörkload",
            "spiffe://example.org/work load",
            "spiffe://example.org/workload\\other",
            "spiffe://example.org/workload\nother",
        ] {
            assert!(SpiffeId::new(value).is_err(), "accepted invalid ID: {value:?}");
        }
    }

    #[test]
    fn workload_paths_remain_case_sensitive() {
        let upper = SpiffeId::new("spiffe://example.org/Workload").unwrap();
        let lower = SpiffeId::new("spiffe://example.org/workload").unwrap();
        assert_ne!(upper, lower);
        assert!(!upper.belongs_to(&TrustDomain::new("other.example").unwrap()));
    }

    #[test]
    fn serde_validates_spiffe_ids() {
        let id: SpiffeId = serde_json::from_str("\"spiffe://example.org/workload\"").unwrap();
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"spiffe://example.org/workload\"");
        assert!(serde_json::from_str::<SpiffeId>("\"https://example.org/workload\"").is_err());
    }

    fn provider_map() -> HashMap<String, String> {
        HashMap::from([
            (CONFIG_TRUST_DOMAIN.into(), "spiffe://prod.example.org".into()),
            (
                CONFIG_BUNDLE_ENDPOINT.into(),
                "https://spire-bundle.example.org/bundle.json".into(),
            ),
        ])
    }

    #[test]
    fn provider_config_uses_safe_defaults() {
        let config = SpiffeProviderConfig::parse(&provider_map(), 600).unwrap();
        assert_eq!(config.trust_domain.as_str(), "prod.example.org");
        assert_eq!(config.allowed_clock_skew_secs, 0);
        assert_eq!(config.max_assertion_lifetime_secs, 600);
        assert!(!config.keycloak_key_compatibility);
        assert!(!config.require_unique_jti);
    }

    #[test]
    fn provider_config_validates_numeric_and_boolean_fields() {
        for (key, value) in [
            (CONFIG_ALLOWED_CLOCK_SKEW, "-1"),
            (CONFIG_ALLOWED_CLOCK_SKEW, "1.5"),
            (CONFIG_ALLOWED_CLOCK_SKEW, "301"),
            (CONFIG_MAX_ASSERTION_LIFETIME, "0"),
            (CONFIG_MAX_ASSERTION_LIFETIME, "601"),
            (CONFIG_KEYCLOAK_KEY_COMPATIBILITY, "TRUE"),
            (CONFIG_REQUIRE_UNIQUE_JTI, "1"),
        ] {
            let mut map = provider_map();
            map.insert(key.into(), value.into());
            assert!(SpiffeProviderConfig::parse(&map, 600).is_err(), "accepted {key}={value}");
        }
        for limit in [0, 3601] {
            assert!(SpiffeProviderConfig::parse(&provider_map(), limit).is_err());
        }
    }

    #[test]
    fn provider_config_enforces_https_endpoint_shape() {
        for value in [
            "http://spire.example.org/bundle.json",
            "spire.example.org/bundle.json",
            "https://user@spire.example.org/bundle.json",
            "https://user:password@spire.example.org/bundle.json",
            "https://spire.example.org/bundle.json?token=value",
            "https://spire.example.org/bundle.json#fragment",
        ] {
            let mut map = provider_map();
            map.insert(CONFIG_BUNDLE_ENDPOINT.into(), value.into());
            assert!(
                SpiffeProviderConfig::parse(&map, 600).is_err(),
                "accepted invalid endpoint: {value}"
            );
        }
    }

    #[test]
    fn client_config_requires_exact_mapping_in_provider_domain() {
        let attributes = HashMap::from([
            (CLIENT_PROVIDER_ALIAS_ATTRIBUTE.into(), "spire-prod".into()),
            (
                CLIENT_SUBJECT_ATTRIBUTE.into(),
                "spiffe://prod.example.org/ns/payments/sa/api".into(),
            ),
        ]);
        let client = SpiffeClientConfig::parse(&attributes).unwrap();
        let provider = SpiffeProviderConfig::parse(&provider_map(), 600).unwrap();
        client.validate_for_provider(&provider).unwrap();

        let mut wrong_domain = provider_map();
        wrong_domain.insert(CONFIG_TRUST_DOMAIN.into(), "other.example".into());
        let wrong_domain = SpiffeProviderConfig::parse(&wrong_domain, 600).unwrap();
        assert!(client.validate_for_provider(&wrong_domain).is_err());
    }

    #[test]
    fn client_config_rejects_missing_or_noncanonical_values() {
        for (key, value) in [
            (CLIENT_PROVIDER_ALIAS_ATTRIBUTE, " spire-prod"),
            (CLIENT_PROVIDER_ALIAS_ATTRIBUTE, ""),
            (CLIENT_SUBJECT_ATTRIBUTE, "spiffe://prod.example.org"),
            (CLIENT_SUBJECT_ATTRIBUTE, "SPIFFE://prod.example.org/workload"),
        ] {
            let mut attributes = HashMap::from([
                (CLIENT_PROVIDER_ALIAS_ATTRIBUTE.into(), "spire-prod".into()),
                (CLIENT_SUBJECT_ATTRIBUTE.into(), "spiffe://prod.example.org/workload".into()),
            ]);
            attributes.insert(key.into(), value.into());
            assert!(SpiffeClientConfig::parse(&attributes).is_err());
        }
        assert!(SpiffeClientConfig::parse(&HashMap::new()).is_err());
    }

    proptest! {
        #[test]
        fn arbitrary_spiffe_id_input_never_panics(raw in ".*") {
            let _ = SpiffeId::new(raw);
        }

        #[test]
        fn generated_canonical_ids_roundtrip(
            host in "[a-z0-9._-]{1,64}",
            path in "[A-Za-z0-9._-]{1,64}"
        ) {
            let value = format!("spiffe://{host}/workload-{path}");
            let id = SpiffeId::new(value).unwrap();
            let reparsed = SpiffeId::new(id.as_str()).unwrap();
            prop_assert_eq!(id, reparsed);
        }
    }
}
