// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Shared client and identity-provider policy for typed ID-JAG receivers.

use crate::{Alias, Client, IdentityProviderConfig, IssuerdError, ProviderId};

pub const CLIENT_GRANT_ENABLED_ATTRIBUTE: &str = "oauth2.jwt.authorization.grant.enabled";
pub const CLIENT_GRANT_IDP_ATTRIBUTE: &str = "oauth2.jwt.authorization.grant.idp";
pub const IDP_GRANT_ENABLED_CONFIG: &str = "jwtAuthorizationGrantEnabled";
pub const IDP_ASSERTION_REUSE_CONFIG: &str = "jwtAuthorizationGrantAssertionReuseAllowed";
pub const IDP_MAX_LIFETIME_CONFIG: &str = "jwtAuthorizationGrantMaxAllowedAssertionExpiration";
pub const GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";
pub const DEFAULT_MAX_ASSERTION_LIFETIME_SECS: u64 = 300;
pub const MAX_MAX_ASSERTION_LIFETIME_SECS: u64 = DEFAULT_MAX_ASSERTION_LIFETIME_SECS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdJagProviderPolicy {
    pub issuer: String,
    pub max_assertion_lifetime_secs: u64,
}

fn invalid(message: &str) -> IssuerdError {
    IssuerdError::InvalidRequest(message.to_string())
}

fn boolean(
    values: &std::collections::HashMap<String, String>,
    key: &str,
    default: bool,
) -> Result<bool, IssuerdError> {
    match values.get(key).map(String::as_str) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(invalid("invalid ID-JAG boolean configuration")),
    }
}

pub fn client_provider_alias(client: &Client) -> Result<Option<Alias>, IssuerdError> {
    if !boolean(&client.attributes, CLIENT_GRANT_ENABLED_ATTRIBUTE, false)? {
        return Ok(None);
    }
    if client.public_client {
        return Err(invalid("ID-JAG requires a confidential client"));
    }
    let alias = client
        .attributes
        .get(CLIENT_GRANT_IDP_ATTRIBUTE)
        .ok_or_else(|| invalid("ID-JAG client requires exactly one provider alias"))?;
    Alias::new(alias).map(Some)
}

pub fn provider_policy(
    idp: &IdentityProviderConfig,
) -> Result<Option<IdJagProviderPolicy>, IssuerdError> {
    if !boolean(&idp.config, IDP_GRANT_ENABLED_CONFIG, false)? {
        return Ok(None);
    }
    if !matches!(idp.provider_id, ProviderId::Oidc) && idp.provider_id.as_str() != "keycloak-oidc" {
        return Err(invalid("ID-JAG requires an OIDC identity provider"));
    }
    if boolean(&idp.config, IDP_ASSERTION_REUSE_CONFIG, false)? {
        return Err(invalid("ID-JAG assertion reuse is not supported"));
    }
    let max_assertion_lifetime_secs = match idp.config.get(IDP_MAX_LIFETIME_CONFIG) {
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|value| (1..=MAX_MAX_ASSERTION_LIFETIME_SECS).contains(value))
            .ok_or_else(|| invalid("invalid ID-JAG assertion lifetime cap"))?,
        None => DEFAULT_MAX_ASSERTION_LIFETIME_SECS,
    };
    let issuer = idp
        .config
        .get("issuer")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("ID-JAG provider requires an issuer"))?;
    validate_https_url(issuer, "ID-JAG issuer")?;
    let use_discovery = boolean(&idp.config, "useDiscovery", true)?;
    if !use_discovery && !idp.config.contains_key("jwksUrl") {
        return Err(invalid("ID-JAG provider requires discovery or an explicit JWKS URL"));
    }
    if let Some(jwks_url) = idp.config.get("jwksUrl") {
        validate_https_url(jwks_url, "ID-JAG JWKS URL")?;
    }
    Ok(Some(IdJagProviderPolicy {
        issuer: issuer.clone(),
        max_assertion_lifetime_secs,
    }))
}

fn validate_https_url(value: &str, name: &str) -> Result<(), IssuerdError> {
    let url = url::Url::parse(value).map_err(|_| invalid("invalid ID-JAG provider URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientAuthenticatorType, ClientId, ClientIdentifier, ClientProtocol, IdentityProviderId,
        RealmId, Scope,
    };
    use std::collections::HashMap;

    fn client() -> Client {
        Client {
            id: ClientId::new("client-uuid").unwrap(),
            realm_id: RealmId::new("realm").unwrap(),
            client_id: ClientIdentifier::new("client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::empty(),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: vec![],
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        }
    }

    fn provider() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderId::new("idp-uuid").unwrap(),
            alias: Alias::new("enterprise").unwrap(),
            provider_id: ProviderId::Oidc,
            enabled: true,
            config: HashMap::from([
                ("issuer".into(), "https://idp.example".into()),
                (IDP_GRANT_ENABLED_CONFIG.into(), "true".into()),
            ]),
        }
    }

    #[test]
    fn client_policy_is_opt_in_and_returns_exact_alias() {
        let mut client = client();
        assert_eq!(client_provider_alias(&client).unwrap(), None);
        client.attributes.insert(CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "true".into());
        client.attributes.insert(CLIENT_GRANT_IDP_ATTRIBUTE.into(), "enterprise".into());
        assert_eq!(client_provider_alias(&client).unwrap().unwrap().as_str(), "enterprise");
    }

    #[test]
    fn client_policy_rejects_public_missing_alias_and_bad_boolean() {
        let mut client = client();
        client.attributes.insert(CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "true".into());
        assert!(client_provider_alias(&client).is_err());
        client.attributes.insert(CLIENT_GRANT_IDP_ATTRIBUTE.into(), "enterprise".into());
        client.public_client = true;
        assert!(client_provider_alias(&client).is_err());
        client.public_client = false;
        client.attributes.insert(CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "yes".into());
        assert!(client_provider_alias(&client).is_err());
    }

    #[test]
    fn provider_policy_accepts_valid_oidc_configuration() {
        let policy = provider_policy(&provider()).unwrap().unwrap();
        assert_eq!(policy.issuer, "https://idp.example");
        assert_eq!(policy.max_assertion_lifetime_secs, 300);

        let mut explicit = provider();
        explicit.config.insert("useDiscovery".into(), "false".into());
        explicit.config.insert("jwksUrl".into(), "https://idp.example/jwks".into());
        explicit.config.insert(IDP_MAX_LIFETIME_CONFIG.into(), "120".into());
        assert_eq!(provider_policy(&explicit).unwrap().unwrap().max_assertion_lifetime_secs, 120);
    }

    #[test]
    fn provider_policy_rejects_unsafe_or_ambiguous_configuration() {
        for (key, value) in [
            (IDP_ASSERTION_REUSE_CONFIG, "true"),
            (IDP_MAX_LIFETIME_CONFIG, "0"),
            (IDP_MAX_LIFETIME_CONFIG, "301"),
            (IDP_MAX_LIFETIME_CONFIG, "many"),
            (IDP_GRANT_ENABLED_CONFIG, "yes"),
        ] {
            let mut idp = provider();
            idp.config.insert(key.into(), value.into());
            assert!(provider_policy(&idp).is_err(), "{key}={value}");
        }

        let mut wrong_type = provider();
        wrong_type.provider_id = ProviderId::Ldap;
        assert!(provider_policy(&wrong_type).is_err());

        let mut no_jwks = provider();
        no_jwks.config.insert("useDiscovery".into(), "false".into());
        assert!(provider_policy(&no_jwks).is_err());

        let mut http = provider();
        http.config.insert("issuer".into(), "http://idp.example".into());
        assert!(provider_policy(&http).is_err());
    }
}
