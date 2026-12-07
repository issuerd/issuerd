// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Opt-in FAPI 2.0 realm policy shared by authorization and token endpoints.

use base64::Engine as _;
use issuerd_core::{Client, ClientAuthenticatorType, IssuerdError, Realm};
use issuerd_protocol::{
    authorization::{AuthorizationRequest, ResponseMode, ResponseType},
    token::GrantType,
};

pub const REALM_PROFILE_ATTRIBUTE: &str = issuerd_core::Realm::FAPI_PROFILE_ATTRIBUTE;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FapiProfile {
    #[default]
    Disabled,
    SecurityProfile,
    MessageSigning,
    Invalid,
}

pub fn profile(realm: &Realm) -> FapiProfile {
    match realm.attributes.get(REALM_PROFILE_ATTRIBUTE).map(String::as_str) {
        None | Some("disabled") => FapiProfile::Disabled,
        Some("security-profile") => FapiProfile::SecurityProfile,
        Some("message-signing") => FapiProfile::MessageSigning,
        Some(_) => FapiProfile::Invalid,
    }
}

pub fn enabled(realm: &Realm) -> bool {
    realm.fapi_enabled()
}

pub fn validate(realm: &Realm) -> Result<FapiProfile, IssuerdError> {
    match profile(realm) {
        FapiProfile::Invalid => Err(IssuerdError::InvalidRequest(
            "fapi_profile must be disabled, security-profile, or message-signing".to_string(),
        )),
        profile => Ok(profile),
    }
}

pub fn validate_client(realm: &Realm, client: &Client) -> Result<(), IssuerdError> {
    client.validate_mtls_metadata()?;
    if validate(realm)? == FapiProfile::Disabled {
        return Ok(());
    }
    if client.public_client {
        return Err(IssuerdError::UnauthorizedClient);
    }
    match client.client_authenticator_type {
        ClientAuthenticatorType::ClientJwt | ClientAuthenticatorType::ClientX509 => Ok(()),
        _ => Err(IssuerdError::UnauthorizedClient),
    }
}

pub fn validate_token_request(
    realm: &Realm,
    client: &Client,
    grant_type: GrantType,
    certificate_thumbprint: Option<&str>,
    dpop_jkt: Option<&str>,
) -> Result<(), IssuerdError> {
    validate_client(realm, client)?;
    if !enabled(realm) {
        return Ok(());
    }
    if !matches!(
        grant_type,
        GrantType::AuthorizationCode | GrantType::RefreshToken | GrantType::ClientCredentials
    ) {
        return Err(IssuerdError::UnauthorizedClient);
    }
    if crate::mtls::certificate_bound_access_tokens(client)? {
        if certificate_thumbprint.is_none() {
            return Err(IssuerdError::InvalidRequest(
                "FAPI requires the certificate matching the bound token".to_string(),
            ));
        }
    } else if dpop_jkt.is_none() {
        return Err(IssuerdError::InvalidRequest(
            "FAPI requires DPoP or certificate-bound access tokens".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_authorization_request(
    realm: &Realm,
    client: &Client,
    request: &AuthorizationRequest,
) -> Result<(), IssuerdError> {
    let profile = validate(realm)?;
    validate_client(realm, client)?;
    if profile == FapiProfile::Disabled {
        return Ok(());
    }
    if request.response_type != ResponseType::Code {
        return Err(IssuerdError::UnsupportedResponseType);
    }
    if request.code_challenge.is_none()
        || request.code_challenge_method != Some(issuerd_core::PkceCodeChallengeMethod::S256)
    {
        return Err(IssuerdError::InvalidRequest(
            "FAPI requires a PKCE code challenge using S256".to_string(),
        ));
    }
    if profile == FapiProfile::MessageSigning
        && !request.response_mode.is_some_and(|mode| {
            matches!(
                mode,
                ResponseMode::Jwt
                    | ResponseMode::QueryJwt
                    | ResponseMode::FragmentJwt
                    | ResponseMode::FormPostJwt
            )
        })
    {
        return Err(IssuerdError::InvalidRequest(
            "FAPI Message Signing requires a JARM response mode".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_signed_jws(realm: &Realm, token: &str) -> Result<(), IssuerdError> {
    if !enabled(realm) {
        return Ok(());
    }
    let header = jsonwebtoken::decode_header(token)
        .map_err(|_| IssuerdError::InvalidRequest("FAPI requires a signed JWT".to_string()))?;
    match header.alg {
        jsonwebtoken::Algorithm::ES256 | jsonwebtoken::Algorithm::EdDSA => Ok(()),
        _ => Err(IssuerdError::InvalidRequest(
            "FAPI requires ES256 or EdDSA for signed JWTs".to_string(),
        )),
    }
}

pub fn validate_request_object_claims(
    realm: &Realm,
    claims: &serde_json::Map<String, serde_json::Value>,
    issuer: &str,
) -> Result<(), IssuerdError> {
    if profile(realm) != FapiProfile::MessageSigning {
        return Ok(());
    }
    let audience_matches = match claims.get("aud") {
        Some(serde_json::Value::String(audience)) => audience == issuer,
        Some(serde_json::Value::Array(audiences)) => {
            audiences.iter().any(|audience| audience.as_str() == Some(issuer))
        }
        _ => false,
    };
    if !audience_matches {
        return Err(IssuerdError::InvalidRequest(
            "FAPI request object aud must contain the realm issuer".to_string(),
        ));
    }
    let exp = claims.get("exp").and_then(serde_json::Value::as_i64).ok_or_else(|| {
        IssuerdError::InvalidRequest("FAPI request object exp is required".to_string())
    })?;
    let nbf = claims.get("nbf").and_then(serde_json::Value::as_i64).ok_or_else(|| {
        IssuerdError::InvalidRequest("FAPI Message Signing requires request object nbf".to_string())
    })?;
    let now = issuerd_core::Timestamp::now().timestamp();
    if nbf < now - 3600 || nbf > now + 60 {
        return Err(IssuerdError::InvalidRequest(
            "FAPI request object nbf is outside the accepted window".to_string(),
        ));
    }
    if exp < nbf || exp - nbf > 3600 {
        return Err(IssuerdError::InvalidRequest(
            "FAPI request object lifetime must not exceed 60 minutes".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_assertion_audience(
    realm: &Realm,
    assertion: &str,
    issuer: &str,
) -> Result<(), IssuerdError> {
    if !enabled(realm) {
        return Ok(());
    }
    let payload = assertion
        .split('.')
        .nth(1)
        .and_then(|part| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .ok_or_else(|| IssuerdError::InvalidRequest("invalid client assertion".to_string()))?;
    if payload.get("aud").and_then(serde_json::Value::as_str) != Some(issuer) {
        return Err(IssuerdError::InvalidRequest(
            "FAPI client assertion aud must be exactly the realm issuer string".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::{ClientId, ClientIdentifier, ClientProtocol, RealmId, Scope};
    use std::collections::HashMap;

    fn realm(profile: Option<&str>) -> Realm {
        let mut realm = Realm::default();
        if let Some(profile) = profile {
            realm
                .attributes
                .insert(REALM_PROFILE_ATTRIBUTE.to_string(), profile.to_string());
        }
        realm
    }

    fn client(authenticator: ClientAuthenticatorType) -> Client {
        let attributes = if authenticator == ClientAuthenticatorType::ClientX509 {
            HashMap::from([(
                "tls_client_auth_subject_dn".to_string(),
                "CN=fapi-client".to_string(),
            )])
        } else {
            HashMap::new()
        };
        Client {
            id: ClientId::new("client-uuid").unwrap(),
            realm_id: RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("fapi-client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: authenticator,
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
            attributes,
        }
    }

    #[test]
    fn profile_is_opt_in_and_invalid_values_fail_closed() {
        assert_eq!(profile(&realm(None)), FapiProfile::Disabled);
        assert!(!enabled(&realm(None)));
        assert!(validate(&realm(None)).is_ok());
        assert!(enabled(&realm(Some("security-profile"))));
        assert!(enabled(&realm(Some("message-signing"))));
        assert_eq!(profile(&realm(Some("unknown"))), FapiProfile::Invalid);
        assert!(enabled(&realm(Some("unknown"))));
        assert!(validate(&realm(Some("unknown"))).is_err());
    }

    #[test]
    fn fapi_requires_confidential_private_key_or_certificate_clients() {
        let realm = realm(Some("security-profile"));
        assert!(validate_client(&realm, &client(ClientAuthenticatorType::ClientJwt)).is_ok());
        assert!(validate_client(&realm, &client(ClientAuthenticatorType::ClientX509)).is_ok());
        for authenticator in [
            ClientAuthenticatorType::ClientSecret,
            ClientAuthenticatorType::ClientSecretJwt,
            ClientAuthenticatorType::FederatedJwt,
        ] {
            assert!(validate_client(&realm, &client(authenticator)).is_err());
        }
        let mut public = client(ClientAuthenticatorType::ClientJwt);
        public.public_client = true;
        assert!(validate_client(&realm, &public).is_err());
        assert!(validate_client(&Realm::default(), &public).is_ok());
    }

    #[test]
    fn fapi_token_grants_and_sender_constraints_are_enforced() {
        let realm = realm(Some("security-profile"));
        let client = client(ClientAuthenticatorType::ClientJwt);
        for grant in [
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
        ] {
            assert!(validate_token_request(&realm, &client, grant, None, Some("key")).is_ok());
        }
        for grant in [
            GrantType::Password,
            GrantType::Ciba,
            GrantType::DeviceCode,
            GrantType::TokenExchange,
        ] {
            assert!(validate_token_request(&realm, &client, grant, None, Some("key")).is_err());
        }
        assert!(
            validate_token_request(&realm, &client, GrantType::AuthorizationCode, None, None,)
                .is_err()
        );
        assert!(validate_token_request(
            &Realm::default(),
            &client,
            GrantType::Password,
            None,
            None,
        )
        .is_ok());
    }

    #[test]
    fn certificate_bound_tokens_accept_matching_certificate_or_dpop_hardening() {
        let realm = realm(Some("security-profile"));
        let mut client = client(ClientAuthenticatorType::ClientX509);
        client.attributes.insert(
            crate::mtls::ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS.to_string(),
            "true".to_string(),
        );
        assert!(validate_token_request(
            &realm,
            &client,
            GrantType::AuthorizationCode,
            Some("certificate"),
            None,
        )
        .is_ok());
        assert!(validate_token_request(
            &realm,
            &client,
            GrantType::AuthorizationCode,
            Some("certificate"),
            Some("dpop"),
        )
        .is_ok());
        assert!(validate_token_request(
            &realm,
            &client,
            GrantType::AuthorizationCode,
            None,
            Some("dpop"),
        )
        .is_err());
    }

    #[test]
    fn fapi_assertion_audience_is_one_exact_issuer_string() {
        let realm = realm(Some("security-profile"));
        let token = |audience: serde_json::Value| {
            let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&serde_json::json!({"aud": audience})).unwrap());
            format!("e30.{payload}.signature")
        };
        let issuer = "https://op.example/realms/fapi";
        assert!(
            validate_assertion_audience(&realm, &token(serde_json::json!(issuer)), issuer).is_ok()
        );
        for audience in [
            serde_json::json!([issuer]),
            serde_json::json!("https://op.example/realms/fapi/protocol/openid-connect/token"),
            serde_json::json!(["https://elsewhere.example", issuer]),
        ] {
            assert!(validate_assertion_audience(&realm, &token(audience), issuer).is_err());
        }
        assert!(validate_assertion_audience(
            &Realm::default(),
            &token(serde_json::json!([issuer])),
            issuer,
        )
        .is_ok());
    }

    #[test]
    fn fapi_signing_policy_accepts_only_implemented_approved_algorithms() {
        let realm = realm(Some("message-signing"));
        for algorithm in ["ES256", "EdDSA"] {
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&serde_json::json!({"alg": algorithm})).unwrap());
            assert!(validate_signed_jws(&realm, &format!("{header}.e30.signature")).is_ok());
        }
        for algorithm in ["RS256", "HS256", "none"] {
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&serde_json::json!({"alg": algorithm})).unwrap());
            assert!(validate_signed_jws(&realm, &format!("{header}.e30.signature")).is_err());
        }
    }

    #[test]
    fn fapi_request_object_requires_exact_audience_exp_and_bounded_lifetime() {
        let realm = realm(Some("message-signing"));
        let issuer = "https://op.example/realms/fapi";
        let now = issuerd_core::Timestamp::now().timestamp();
        let claims = |audience, exp, nbf| {
            serde_json::json!({"aud": audience, "exp": exp, "nbf": nbf})
                .as_object()
                .unwrap()
                .clone()
        };
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), now + 60, now),
            issuer,
        )
        .is_ok());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(["https://elsewhere.example", issuer]), now + 60, now),
            issuer,
        )
        .is_ok());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(["https://elsewhere.example"]), now + 60, now),
            issuer,
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), now + 3600, now),
            issuer
        )
        .is_ok());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), now + 3601, now),
            issuer
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), now, now + 61),
            issuer
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), now, now - 3601),
            issuer
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &serde_json::json!({"aud": issuer, "exp": now + 300})
                .as_object()
                .unwrap()
                .clone(),
            issuer,
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &claims(serde_json::json!(issuer), 99, 100),
            issuer
        )
        .is_err());
        assert!(validate_request_object_claims(
            &realm,
            &serde_json::json!({"aud": issuer}).as_object().unwrap().clone(),
            issuer,
        )
        .is_err());
        let security_profile = self::realm(Some("security-profile"));
        assert!(
            validate_request_object_claims(&security_profile, &serde_json::Map::new(), issuer,)
                .is_ok()
        );
        assert!(
            validate_request_object_claims(&Realm::default(), &serde_json::Map::new(), issuer,)
                .is_ok()
        );
    }

    #[test]
    fn fapi_authorization_requires_code_s256_and_message_signing_jarm() {
        let realm = realm(Some("message-signing"));
        let client = client(ClientAuthenticatorType::ClientJwt);
        let request = |response_type: &str, response_mode: Option<&str>, pkce: bool| {
            let mut params = HashMap::from([
                ("response_type".to_string(), response_type.to_string()),
                ("client_id".to_string(), "fapi-client".to_string()),
                ("redirect_uri".to_string(), "https://client.example/cb".to_string()),
                ("scope".to_string(), "openid".to_string()),
            ]);
            if let Some(mode) = response_mode {
                params.insert("response_mode".to_string(), mode.to_string());
            }
            if pkce {
                params.insert("code_challenge".to_string(), "a".repeat(43));
                params.insert("code_challenge_method".to_string(), "S256".to_string());
            }
            AuthorizationRequest::parse(&params).unwrap()
        };
        assert!(validate_authorization_request(
            &realm,
            &client,
            &request("code", Some("jwt"), true)
        )
        .is_ok());
        assert!(
            validate_authorization_request(&realm, &client, &request("code", None, true)).is_err()
        );
        assert!(validate_authorization_request(
            &realm,
            &client,
            &request("code id_token", Some("jwt"), true)
        )
        .is_err());
        assert!(validate_authorization_request(
            &realm,
            &client,
            &request("code", Some("jwt"), false)
        )
        .is_err());
        assert!(validate_authorization_request(
            &Realm::default(),
            &client,
            &request("code id_token", None, false),
        )
        .is_ok());
    }
}
