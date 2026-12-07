// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Client-certificate extraction and RFC 8705 client metadata.

use std::sync::Arc;

use axum_server::tls::TlsInfo;
use base64::Engine as _;
use issuerd_core::{Client, ClientAuthenticatorType, IssuerdError};
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};

pub const ATTR_TLS_CLIENT_AUTH_SUBJECT_DN: &str = "tls_client_auth_subject_dn";
pub const ATTR_TLS_CLIENT_AUTH_SAN_DNS: &str = "tls_client_auth_san_dns";
pub const ATTR_TLS_CLIENT_AUTH_SAN_IP: &str = "tls_client_auth_san_ip";
pub const ATTR_TLS_CLIENT_AUTH_SAN_EMAIL: &str = "tls_client_auth_san_email";
pub const ATTR_TLS_CLIENT_AUTH_SAN_URI: &str = "tls_client_auth_san_uri";
pub const ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS: &str =
    "tls_client_certificate_bound_access_tokens";
pub const ATTR_USE_MTLS_ENDPOINT_ALIASES: &str = "use_mtls_endpoint_aliases";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateClientAuthMethod {
    Pki,
    SelfSigned,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MtlsTransport {
    pub allow_self_signed: bool,
    pub alias_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct ClientCertificateChain {
    end_entity: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    pki_allowed: bool,
    self_signed_allowed: bool,
}

impl ClientCertificateChain {
    pub fn end_entity(&self) -> &CertificateDer<'static> {
        &self.end_entity
    }

    pub fn intermediates(&self) -> &[CertificateDer<'static>] {
        &self.intermediates
    }

    pub fn with_transport(mut self, transport: Option<MtlsTransport>) -> Self {
        if let Some(transport) = transport {
            self.pki_allowed = !transport.allow_self_signed;
            self.self_signed_allowed = transport.allow_self_signed;
        }
        self
    }

    pub fn pki_allowed(&self) -> bool {
        self.pki_allowed
    }

    pub fn self_signed_allowed(&self) -> bool {
        self.self_signed_allowed
    }
}

/// Return only the certificate chain established by the direct TLS connection.
pub fn peer_certificate_chain(
    extensions: &axum::http::Extensions,
) -> Option<ClientCertificateChain> {
    peer_certificate_chain_from_tls_info(extensions.get::<Arc<TlsInfo>>()?)
}

pub fn peer_certificate_chain_from_tls_info(info: &TlsInfo) -> Option<ClientCertificateChain> {
    let (end_entity, intermediates) = info.peer_certificates.split_first()?;
    Some(ClientCertificateChain {
        end_entity: CertificateDer::from(end_entity.clone()),
        intermediates: intermediates
            .iter()
            .map(|certificate| CertificateDer::from(certificate.clone()))
            .collect(),
        pki_allowed: true,
        self_signed_allowed: true,
    })
}

pub fn certificate_thumbprint_sha256(certificate: &CertificateDer<'_>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(certificate.as_ref()))
}

/// Authenticate a self-signed client by its registered certificate and matching public JWK.
pub fn verify_self_signed_certificate(
    client: &Client,
    certificate: &CertificateDer<'_>,
    now: i64,
) -> Result<(), IssuerdError> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    let now = x509_parser::time::ASN1Time::from_timestamp(now)
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    if !parsed.validity().is_valid_at(now) {
        return Err(IssuerdError::UnauthorizedClient);
    }
    let jwks = crate::client_assertion::inline_client_jwks(client)?
        .ok_or(IssuerdError::UnauthorizedClient)?;
    let keys = jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or(IssuerdError::UnauthorizedClient)?;
    if keys.iter().any(|key| {
        registered_certificate(key)
            .is_some_and(|registered| registered.as_slice() == certificate.as_ref())
            && jwk_matches_certificate(key, &parsed)
    }) {
        Ok(())
    } else {
        Err(IssuerdError::UnauthorizedClient)
    }
}

fn registered_certificate(jwk: &serde_json::Value) -> Option<Vec<u8>> {
    if jwk.get("d").is_some() {
        return None;
    }
    let encoded = jwk.get("x5c")?.as_array()?.first()?.as_str()?;
    base64::engine::general_purpose::STANDARD.decode(encoded).ok()
}

fn jwk_matches_certificate(
    jwk: &serde_json::Value,
    certificate: &x509_parser::certificate::X509Certificate<'_>,
) -> bool {
    let spki = certificate.public_key();
    match jwk.get("kty").and_then(serde_json::Value::as_str) {
        Some("EC") => {
            if jwk.get("crv").and_then(serde_json::Value::as_str) != Some("P-256")
                || spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
                || spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|parameters| parameters.as_oid().ok())
                    .is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
            {
                return false;
            }
            let Some(x) = decode_jwk_component(jwk, "x") else {
                return false;
            };
            let Some(y) = decode_jwk_component(jwk, "y") else {
                return false;
            };
            let point = spki.subject_public_key.data.as_ref();
            point.len() == 65 && point[0] == 4 && point[1..33] == x && point[33..] == y
        }
        Some("RSA") => {
            let (Some(modulus), Some(exponent)) =
                (decode_jwk_component(jwk, "n"), decode_jwk_component(jwk, "e"))
            else {
                return false;
            };
            spki.parsed().is_ok_and(|key| match key {
                x509_parser::public_key::PublicKey::RSA(key) => {
                    key.modulus.strip_prefix(&[0]).unwrap_or(key.modulus) == modulus
                        && key.exponent.strip_prefix(&[0]).unwrap_or(key.exponent) == exponent
                }
                _ => false,
            })
        }
        Some("OKP") => {
            jwk.get("crv").and_then(serde_json::Value::as_str) == Some("Ed25519")
                && spki.algorithm.algorithm.to_id_string() == "1.3.101.112"
                && decode_jwk_component(jwk, "x")
                    .is_some_and(|x| spki.subject_public_key.data.as_ref() == x)
        }
        _ => false,
    }
}

fn decode_jwk_component(jwk: &serde_json::Value, name: &str) -> Option<Vec<u8>> {
    let encoded = jwk.get(name)?.as_str()?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

pub fn required_certificate_thumbprint(
    client: &Client,
    chain: Option<&ClientCertificateChain>,
) -> Result<Option<String>, IssuerdError> {
    if certificate_bound_access_tokens(client)? && chain.is_none() {
        return Err(IssuerdError::UnauthorizedClient);
    }
    Ok(chain.map(|chain| certificate_thumbprint_sha256(chain.end_entity())))
}

pub fn bind_certificate_overlay(
    overlay: Option<serde_json::Map<String, serde_json::Value>>,
    thumbprint: Option<&str>,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    match (overlay, thumbprint) {
        (overlay, None) => overlay,
        (overlay, Some(thumbprint)) => {
            let mut map = overlay.unwrap_or_default();
            let cnf = map.entry("cnf".to_string()).or_insert_with(|| serde_json::json!({}));
            if !cnf.is_object() {
                *cnf = serde_json::json!({});
            }
            cnf.as_object_mut()
                .expect("confirmation was normalized to an object")
                .insert("x5t#S256".to_string(), serde_json::Value::String(thumbprint.to_string()));
            Some(map)
        }
    }
}

pub fn certificate_client_auth_method(
    client: &Client,
) -> Result<Option<CertificateClientAuthMethod>, IssuerdError> {
    if client.client_authenticator_type != ClientAuthenticatorType::ClientX509 {
        return Ok(None);
    }
    match client
        .attributes
        .get(crate::client_metadata::ATTR_TOKEN_ENDPOINT_AUTH_METHOD)
        .map(String::as_str)
    {
        None | Some("tls_client_auth") => Ok(Some(CertificateClientAuthMethod::Pki)),
        Some("self_signed_tls_client_auth") => Ok(Some(CertificateClientAuthMethod::SelfSigned)),
        Some(_) => Err(IssuerdError::InvalidRequest(
            "unsupported X.509 client authentication method".to_string(),
        )),
    }
}

pub fn certificate_bound_access_tokens(client: &Client) -> Result<bool, IssuerdError> {
    client_flag(client, ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS)
}

pub fn use_mtls_endpoint_aliases(client: &Client) -> Result<bool, IssuerdError> {
    client_flag(client, ATTR_USE_MTLS_ENDPOINT_ALIASES)
}

fn client_flag(client: &Client, key: &str) -> Result<bool, IssuerdError> {
    match client.attributes.get(key).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(IssuerdError::InvalidRequest(format!("{key} must be true or false"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::{ClientId, ClientIdentifier, ClientProtocol, RealmId, Scope};
    use std::collections::HashMap;

    #[test]
    fn extracts_only_tls_peer_certificates_and_computes_thumbprint() {
        let mut info = TlsInfo::default();
        info.peer_certificates = vec![b"abc".to_vec(), b"intermediate".to_vec()];
        let mut request = axum::http::Request::new(());
        request.extensions_mut().insert(Arc::new(info));
        let chain = peer_certificate_chain(request.extensions()).unwrap();
        assert_eq!(chain.end_entity().as_ref(), b"abc");
        assert_eq!(chain.intermediates().len(), 1);
        assert_eq!(
            certificate_thumbprint_sha256(chain.end_entity()),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
        assert!(peer_certificate_chain(&axum::http::Extensions::new()).is_none());
    }

    fn make_client(auth: ClientAuthenticatorType, attributes: &[(&str, &str)]) -> Client {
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
            client_authenticator_type: auth,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::empty(),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::from_iter(
                attributes.iter().map(|(key, value)| (key.to_string(), value.to_string())),
            ),
        }
    }

    #[test]
    fn x509_metadata_has_safe_defaults_and_explicit_modes() {
        let default_client = make_client(ClientAuthenticatorType::ClientX509, &[]);
        assert_eq!(
            certificate_client_auth_method(&default_client).unwrap(),
            Some(CertificateClientAuthMethod::Pki)
        );
        assert!(!certificate_bound_access_tokens(&default_client).unwrap());
        assert!(!use_mtls_endpoint_aliases(&default_client).unwrap());
        let client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[
                (
                    crate::client_metadata::ATTR_TOKEN_ENDPOINT_AUTH_METHOD,
                    "self_signed_tls_client_auth",
                ),
                (ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS, "true"),
                (ATTR_USE_MTLS_ENDPOINT_ALIASES, "true"),
            ],
        );
        assert_eq!(
            certificate_client_auth_method(&client).unwrap(),
            Some(CertificateClientAuthMethod::SelfSigned)
        );
        assert!(certificate_bound_access_tokens(&client).unwrap());
        assert!(use_mtls_endpoint_aliases(&client).unwrap());
    }

    #[test]
    fn confirmation_claim_preserves_dpop_and_adds_certificate_binding() {
        let dpop = issuerd_core::ConfirmationClaim {
            jkt: "dpop-key".to_string(),
            x5t_s256: None,
        };
        assert_eq!(serde_json::to_value(&dpop).unwrap(), serde_json::json!({"jkt": "dpop-key"}));
        let bound = issuerd_core::ConfirmationClaim {
            jkt: String::new(),
            x5t_s256: Some("certificate-thumbprint".to_string()),
        };
        assert_eq!(
            serde_json::to_value(&bound).unwrap(),
            serde_json::json!({"x5t#S256": "certificate-thumbprint"})
        );
        let overlay = bind_certificate_overlay(
            Some(serde_json::Map::from_iter([(
                "cnf".to_string(),
                serde_json::json!({"jkt": "dpop-key"}),
            )])),
            Some("certificate-thumbprint"),
        )
        .unwrap();
        assert_eq!(
            overlay["cnf"],
            serde_json::json!({"jkt": "dpop-key", "x5t#S256": "certificate-thumbprint"})
        );
        let legacy: issuerd_core::ConfirmationClaim =
            serde_json::from_value(serde_json::json!({"jkt": "legacy"})).unwrap();
        assert_eq!(legacy.jkt, "legacy");
        assert_eq!(legacy.x5t_s256, None);

        let malformed_mapper_cnf = bind_certificate_overlay(
            Some(serde_json::Map::from_iter([("cnf".to_string(), serde_json::json!(null))])),
            Some("certificate-thumbprint"),
        )
        .unwrap();
        assert_eq!(
            malformed_mapper_cnf["cnf"],
            serde_json::json!({"x5t#S256": "certificate-thumbprint"})
        );
    }

    fn self_signed_fixture(expired: bool) -> (rcgen::Certificate, serde_json::Value) {
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::pkcs8::EncodePrivateKey;
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let secret = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let key = rcgen::KeyPair::from_der_and_sign_algo(
            &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                secret.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            )),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let mut params = rcgen::CertificateParams::default();
        if expired {
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(2);
            params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        }
        let certificate = params.self_signed(&key).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            "kid": "self-signed-client",
            "x5c": [base64::engine::general_purpose::STANDARD.encode(certificate.der())],
        });
        (certificate, jwk)
    }

    #[test]
    fn self_signed_certificate_requires_exact_registration_and_matching_jwk() {
        let (certificate, jwk) = self_signed_fixture(false);
        let client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[
                (crate::client_assertion::ATTR_USE_JWKS_STRING, "true"),
                (
                    crate::client_assertion::ATTR_JWKS_STRING,
                    &serde_json::to_string(&serde_json::json!({"keys": [jwk.clone()]})).unwrap(),
                ),
            ],
        );
        verify_self_signed_certificate(
            &client,
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .unwrap();

        let (different_certificate, _) = self_signed_fixture(false);
        assert!(verify_self_signed_certificate(
            &client,
            different_certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());

        let mut mismatched_jwk = jwk.clone();
        mismatched_jwk["x"] = serde_json::Value::String("A".repeat(43));
        let mismatched_client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[
                (crate::client_assertion::ATTR_USE_JWKS_STRING, "true"),
                (
                    crate::client_assertion::ATTR_JWKS_STRING,
                    &serde_json::to_string(&serde_json::json!({"keys": [mismatched_jwk]})).unwrap(),
                ),
            ],
        );
        assert!(verify_self_signed_certificate(
            &mismatched_client,
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());

        let mut private_jwk = jwk;
        private_jwk["d"] = serde_json::Value::String("AA".to_string());
        let private_client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[
                (crate::client_assertion::ATTR_USE_JWKS_STRING, "true"),
                (
                    crate::client_assertion::ATTR_JWKS_STRING,
                    &serde_json::to_string(&serde_json::json!({"keys": [private_jwk]})).unwrap(),
                ),
            ],
        );
        assert!(verify_self_signed_certificate(
            &private_client,
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());
    }

    #[test]
    fn self_signed_certificate_rejects_expired_certificate() {
        let (certificate, jwk) = self_signed_fixture(true);
        let client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[
                (crate::client_assertion::ATTR_USE_JWKS_STRING, "true"),
                (
                    crate::client_assertion::ATTR_JWKS_STRING,
                    &serde_json::to_string(&serde_json::json!({"keys": [jwk]})).unwrap(),
                ),
            ],
        );
        assert!(verify_self_signed_certificate(
            &client,
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());
    }

    #[test]
    fn non_x509_and_invalid_metadata_do_not_enable_certificate_authentication() {
        let client = make_client(ClientAuthenticatorType::ClientSecret, &[]);
        assert_eq!(certificate_client_auth_method(&client).unwrap(), None);
        let client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[(crate::client_metadata::ATTR_TOKEN_ENDPOINT_AUTH_METHOD, "client_secret_basic")],
        );
        assert!(certificate_client_auth_method(&client).is_err());
        let client = make_client(
            ClientAuthenticatorType::ClientX509,
            &[(ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS, "yes")],
        );
        assert!(certificate_bound_access_tokens(&client).is_err());
    }
}
