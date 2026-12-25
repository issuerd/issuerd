// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Pure validation for the typed Identity Assertion JWT Authorization Grant.

use base64::Engine;
use issuerd_core::IssuerdError;
use jsonwebtoken::Validation;
use serde_json::Value;

use crate::external::{alg_matches_kty, decoding_key, map_alg, ExternalJwk};

const MAX_ASSERTION_LEN: usize = 64 * 1024;
const MAX_CANDIDATE_KEYS: usize = 32;
const ID_JAG_TYP: &str = "oauth-id-jag+jwt";
const UNSUPPORTED_CLAIMS: [&str; 6] = [
    "act",
    "authorization_details",
    "tenant",
    "aud_tenant",
    "aud_sub",
    "sub_id",
];

#[derive(Debug, Clone)]
pub struct UnverifiedIdJag {
    pub algorithm: jsonwebtoken::Algorithm,
    pub kid: Option<String>,
    pub issuer: String,
    claims: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdJag {
    pub issuer: String,
    pub subject: String,
    pub client_id: String,
    pub jti: String,
    pub exp: i64,
    pub iat: i64,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IdJagRequirements<'a> {
    pub expected_issuer: &'a str,
    pub expected_audience: &'a str,
    pub expected_client_id: &'a str,
    pub expected_resource: Option<&'a str>,
    pub now_unix: i64,
    pub leeway_secs: u64,
    pub max_lifetime_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdJagValidationError {
    UnknownKey,
    InvalidGrant,
    InvalidTarget,
}

#[derive(Debug, serde::Deserialize)]
struct IdJagHeader {
    alg: String,
    kid: Option<String>,
    typ: String,
}

#[derive(Debug, serde::Deserialize)]
struct IdJagJwk {
    #[serde(flatten)]
    crypto: ExternalJwk,
    #[serde(rename = "use")]
    use_: Option<String>,
    alg: Option<String>,
    key_ops: Option<Vec<String>>,
}

#[derive(Debug, serde::Deserialize)]
struct IdJagJwkSet {
    keys: Vec<IdJagJwk>,
}

fn invalid() -> IssuerdError {
    IssuerdError::InvalidGrant
}

fn parse_unverified(assertion: &str) -> Result<UnverifiedIdJag, IssuerdError> {
    if assertion.len() > MAX_ASSERTION_LEN {
        return Err(invalid());
    }
    let mut segments = assertion.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return Err(invalid());
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(invalid());
    }
    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| invalid())?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid())?;
    let header_value = crate::strict_json::parse(&header_bytes)?;
    if header_value.as_object().is_some_and(|object| {
        object.keys().any(|name| !matches!(name.as_str(), "alg" | "kid" | "typ"))
    }) {
        return Err(invalid());
    }
    let header: IdJagHeader = serde_json::from_value(header_value).map_err(|_| invalid())?;
    let claims = crate::strict_json::parse(&payload_bytes)?;
    if !claims.is_object() {
        return Err(invalid());
    }
    if header.typ != ID_JAG_TYP {
        return Err(invalid());
    }
    if header.kid.as_ref().is_some_and(|kid| kid.is_empty()) {
        return Err(invalid());
    }
    let algorithm = map_alg(&header.alg)?;
    let issuer = required_string(&claims, "iss")?.to_string();
    Ok(UnverifiedIdJag {
        algorithm,
        kid: header.kid,
        issuer,
        claims,
    })
}

/// Parse only the bounded JOSE data needed for configured-provider selection.
pub fn provider_hint(
    assertion: &str,
) -> Result<(jsonwebtoken::Algorithm, Option<String>, String), IssuerdError> {
    let parsed = parse_unverified(assertion)?;
    Ok((parsed.algorithm, parsed.kid, parsed.issuer))
}

pub fn validate_id_jag(
    assertion: &str,
    jwks: &Value,
    requirements: &IdJagRequirements<'_>,
) -> Result<VerifiedIdJag, IdJagValidationError> {
    let parsed = parse_unverified(assertion).map_err(|_| IdJagValidationError::InvalidGrant)?;
    let verified = validate_claims(&parsed.claims, requirements).map_err(|error| match error {
        IssuerdError::InvalidTarget(_) => IdJagValidationError::InvalidTarget,
        _ => IdJagValidationError::InvalidGrant,
    })?;
    let candidates = candidate_keys(&parsed, jwks)?;
    if candidates.is_empty() {
        return Err(if parsed.kid.is_some() {
            IdJagValidationError::UnknownKey
        } else {
            IdJagValidationError::InvalidGrant
        });
    }
    let mut validation = Validation::new(parsed.algorithm);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.leeway = 0;
    for key in candidates {
        if jsonwebtoken::decode::<Value>(assertion, &key, &validation).is_ok() {
            return Ok(verified);
        }
    }
    Err(IdJagValidationError::InvalidGrant)
}

/// Validate the structural JWKS document before it enters a shared cache.
pub fn validate_jwks_document(jwks: &Value) -> Result<(), IssuerdError> {
    serde_json::from_value::<IdJagJwkSet>(jwks.clone())
        .map(|_| ())
        .map_err(|_| invalid())
}

fn candidate_keys(
    parsed: &UnverifiedIdJag,
    jwks: &Value,
) -> Result<Vec<jsonwebtoken::DecodingKey>, IdJagValidationError> {
    let jwks: IdJagJwkSet =
        serde_json::from_value(jwks.clone()).map_err(|_| IdJagValidationError::InvalidGrant)?;
    let candidates: Vec<jsonwebtoken::DecodingKey> = jwks
        .keys
        .iter()
        .filter(|key| key.use_.as_deref().is_none_or(|value| value == "sig"))
        .filter(|key| {
            key.alg
                .as_deref()
                .is_none_or(|value| map_alg(value).ok() == Some(parsed.algorithm))
        })
        .filter(|key| {
            key.key_ops
                .as_ref()
                .is_none_or(|operations| operations.iter().any(|operation| operation == "verify"))
        })
        .filter(|key| alg_matches_kty(&key.crypto.kty, parsed.algorithm))
        .filter(|key| match (&parsed.kid, &key.crypto.kid) {
            (Some(expected), Some(actual)) => expected == actual,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .filter_map(|key| decoding_key(&key.crypto).ok())
        .collect();
    if candidates.len() > MAX_CANDIDATE_KEYS {
        return Err(IdJagValidationError::InvalidGrant);
    }
    Ok(candidates)
}

fn required_string<'a>(claims: &'a Value, name: &str) -> Result<&'a str, IssuerdError> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)
}

fn optional_string<'a>(claims: &'a Value, name: &str) -> Result<Option<&'a str>, IssuerdError> {
    match claims.get(name) {
        Some(value) => {
            value.as_str().filter(|value| !value.is_empty()).map(Some).ok_or_else(invalid)
        }
        None => Ok(None),
    }
}

fn required_timestamp(claims: &Value, name: &str) -> Result<i64, IssuerdError> {
    claims.get(name).and_then(Value::as_i64).ok_or_else(invalid)
}

fn optional_timestamp(claims: &Value, name: &str) -> Result<Option<i64>, IssuerdError> {
    match claims.get(name) {
        Some(value) => value.as_i64().map(Some).ok_or_else(invalid),
        None => Ok(None),
    }
}

fn validate_claims(
    claims: &Value,
    requirements: &IdJagRequirements<'_>,
) -> Result<VerifiedIdJag, IssuerdError> {
    for name in UNSUPPORTED_CLAIMS {
        if claims.get(name).is_some() {
            return Err(invalid());
        }
    }
    let issuer = required_string(claims, "iss")?;
    if issuer != requirements.expected_issuer {
        return Err(invalid());
    }
    let subject = required_string(claims, "sub")?.to_string();
    let client_id = required_string(claims, "client_id")?;
    if client_id != requirements.expected_client_id {
        return Err(invalid());
    }
    let jti = required_string(claims, "jti")?.to_string();
    match claims.get("aud") {
        Some(Value::String(value)) if value == requirements.expected_audience => {}
        Some(Value::Array(values))
            if values.len() == 1 && values[0].as_str() == Some(requirements.expected_audience) => {}
        _ => return Err(invalid()),
    }
    let exp = required_timestamp(claims, "exp")?;
    let iat = required_timestamp(claims, "iat")?;
    let nbf = optional_timestamp(claims, "nbf")?;
    validate_times(exp, iat, nbf, requirements)?;
    let scope = optional_string(claims, "scope")?.map(str::to_string);
    let resource = match claims.get("resource") {
        Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
        Some(_) => return Err(IssuerdError::InvalidTarget("unsupported ID-JAG resource".into())),
        None => None,
    };
    if resource.is_some() && resource.as_deref() != requirements.expected_resource {
        return Err(IssuerdError::InvalidTarget("unsupported ID-JAG resource".into()));
    }
    let dpop_jkt = match claims.get("cnf") {
        Some(Value::Object(confirmation))
            if confirmation.len() == 1
                && confirmation
                    .get("jkt")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()) =>
        {
            confirmation["jkt"].as_str().map(str::to_string)
        }
        Some(_) => return Err(invalid()),
        None => None,
    };
    Ok(VerifiedIdJag {
        issuer: issuer.to_string(),
        subject,
        client_id: client_id.to_string(),
        jti,
        exp,
        iat,
        scope,
        resource,
        dpop_jkt,
    })
}

fn validate_times(
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    requirements: &IdJagRequirements<'_>,
) -> Result<(), IssuerdError> {
    if requirements.max_lifetime_secs == 0
        || exp < 0
        || iat < 0
        || nbf.is_some_and(|value| value < 0)
    {
        return Err(invalid());
    }
    let now = i128::from(requirements.now_unix);
    let exp128 = i128::from(exp);
    let iat128 = i128::from(iat);
    let skew = i128::from(requirements.leeway_secs);
    let max = i128::from(requirements.max_lifetime_secs);
    if exp128 <= now || exp128 <= iat128 || exp128 - iat128 > max || exp128 - now > max {
        return Err(invalid());
    }
    if iat128 > now + skew || nbf.is_some_and(|value| i128::from(value) > now + skew) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_provider::{KeyStore, SigningKey};
    use issuerd_core::Algorithm;
    use serde_json::json;

    const ISSUER: &str = "https://idp.example";
    const AUDIENCE: &str = "https://issuer.example/realms/demo";
    const CLIENT: &str = "mcp-client";
    const RESOURCE: &str = "https://issuer.example/realms/demo/mcp";

    struct Fixture {
        alg: Algorithm,
        key: SigningKey,
        jwks: Value,
    }

    impl Fixture {
        fn new(alg: Algorithm) -> Self {
            let key = KeyStore::generate_key(alg, 2048).unwrap();
            let jwks = json!({"keys": [key.public_jwk]});
            Self { alg, key, jwks }
        }

        fn sign(&self, claims: Value) -> String {
            let header = jsonwebtoken::Header {
                alg: map_alg(self.alg.as_str()).unwrap(),
                typ: Some(ID_JAG_TYP.into()),
                kid: Some(self.key.public_jwk.kid.to_string()),
                ..Default::default()
            };
            let key = match self.alg {
                Algorithm::Rs256 | Algorithm::Rs384 | Algorithm::Rs512 => {
                    jsonwebtoken::EncodingKey::from_rsa_der(&self.key.private_der)
                }
                Algorithm::Es256 | Algorithm::Es384 => {
                    jsonwebtoken::EncodingKey::from_ec_der(&self.key.private_der)
                }
                Algorithm::EdDsa => jsonwebtoken::EncodingKey::from_ed_der(&self.key.private_der),
                other => panic!("unsupported test algorithm {other}"),
            };
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        }
    }

    fn now() -> i64 {
        1_800_000_000
    }

    fn valid_claims() -> Value {
        json!({
            "iss": ISSUER,
            "sub": "external-subject",
            "aud": AUDIENCE,
            "client_id": CLIENT,
            "jti": "unique-id",
            "exp": now() + 240,
            "iat": now() - 10,
            "nbf": now() - 10,
            "scope": "mcp:read",
            "resource": RESOURCE,
            "cnf": {"jkt": "proof-thumbprint"}
        })
    }

    fn requirements<'a>(resource: Option<&'a str>) -> IdJagRequirements<'a> {
        IdJagRequirements {
            expected_issuer: ISSUER,
            expected_audience: AUDIENCE,
            expected_client_id: CLIENT,
            expected_resource: resource,
            now_unix: now(),
            leeway_secs: 60,
            max_lifetime_secs: 300,
        }
    }

    #[test]
    fn valid_rs256_es256_and_eddsa_assertions_pass() {
        for alg in [Algorithm::Rs256, Algorithm::Es256, Algorithm::EdDsa] {
            let fixture = Fixture::new(alg);
            let verified = validate_id_jag(
                &fixture.sign(valid_claims()),
                &fixture.jwks,
                &requirements(Some(RESOURCE)),
            )
            .unwrap();
            assert_eq!(verified.subject, "external-subject");
            assert_eq!(verified.resource.as_deref(), Some(RESOURCE));
            assert_eq!(verified.dpop_jkt.as_deref(), Some("proof-thumbprint"));
        }
    }

    #[test]
    fn string_and_single_element_audience_and_generic_lane_work() {
        let fixture = Fixture::new(Algorithm::Rs256);
        let mut claims = valid_claims();
        claims["aud"] = json!([AUDIENCE]);
        claims.as_object_mut().unwrap().remove("resource");
        let verified =
            validate_id_jag(&fixture.sign(claims), &fixture.jwks, &requirements(Some(RESOURCE)))
                .unwrap();
        assert_eq!(verified.resource, None);
    }

    #[test]
    fn wrong_signature_and_unknown_key_are_distinct() {
        let fixture = Fixture::new(Algorithm::Rs256);
        let other = Fixture::new(Algorithm::Rs256);
        let assertion = fixture.sign(valid_claims());
        assert_eq!(
            validate_id_jag(&assertion, &other.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::UnknownKey)
        );
        assert_eq!(
            validate_id_jag(&assertion, &json!({"keys": []}), &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::UnknownKey)
        );
        assert_eq!(
            validate_id_jag(&assertion, &other.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::UnknownKey)
        );

        let mut wrong_key = other.jwks.clone();
        wrong_key["keys"][0]["kid"] = json!(fixture.key.public_jwk.kid.to_string());
        assert_eq!(
            validate_id_jag(&assertion, &wrong_key, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );
    }

    #[test]
    fn claim_policy_rejects_wrong_audience_client_time_and_unsupported_claims() {
        let fixture = Fixture::new(Algorithm::Rs256);
        for (name, value) in [
            ("aud", json!("https://other.example")),
            ("client_id", json!("other-client")),
            ("iss", json!("https://other.example")),
            ("exp", json!(now() - 1)),
            ("iat", json!(now() + 61)),
            ("nbf", json!(now() + 61)),
            ("act", json!({"sub": "actor"})),
            ("tenant", json!("tenant")),
        ] {
            let mut claims = valid_claims();
            claims[name] = value;
            assert_eq!(
                validate_id_jag(
                    &fixture.sign(claims),
                    &fixture.jwks,
                    &requirements(Some(RESOURCE))
                ),
                Err(IdJagValidationError::InvalidGrant),
                "{name}"
            );
        }

        let mut excessive = valid_claims();
        excessive["exp"] = json!(now() + 301);
        assert_eq!(
            validate_id_jag(&fixture.sign(excessive), &fixture.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );

        let mut array_resource = valid_claims();
        array_resource["resource"] = json!([RESOURCE]);
        assert_eq!(
            validate_id_jag(
                &fixture.sign(array_resource),
                &fixture.jwks,
                &requirements(Some(RESOURCE))
            ),
            Err(IdJagValidationError::InvalidTarget)
        );
    }

    #[test]
    fn supported_rsa_and_ec_variants_pass() {
        for alg in [Algorithm::Rs384, Algorithm::Rs512, Algorithm::Es384] {
            let fixture = Fixture::new(alg);
            assert!(validate_id_jag(
                &fixture.sign(valid_claims()),
                &fixture.jwks,
                &requirements(Some(RESOURCE)),
            )
            .is_ok());
        }
    }

    #[test]
    fn missing_kid_and_filtered_keys_never_look_like_a_rotation() {
        let fixture = Fixture::new(Algorithm::Rs256);
        let mut header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::RS256,
            typ: Some(ID_JAG_TYP.into()),
            kid: None,
            ..Default::default()
        };
        let assertion = jsonwebtoken::encode(
            &header,
            &valid_claims(),
            &jsonwebtoken::EncodingKey::from_rsa_der(&fixture.key.private_der),
        )
        .unwrap();
        assert_eq!(
            validate_id_jag(&assertion, &fixture.jwks, &requirements(Some(RESOURCE))),
            Ok(VerifiedIdJag {
                issuer: ISSUER.into(),
                subject: "external-subject".into(),
                client_id: CLIENT.into(),
                jti: "unique-id".into(),
                exp: now() + 240,
                iat: now() - 10,
                scope: Some("mcp:read".into()),
                resource: Some(RESOURCE.into()),
                dpop_jkt: Some("proof-thumbprint".into()),
            })
        );
        assert_eq!(
            validate_id_jag(&assertion, &json!({"keys": []}), &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );

        header.kid = Some(fixture.key.public_jwk.kid.to_string());
        let assertion = jsonwebtoken::encode(
            &header,
            &valid_claims(),
            &jsonwebtoken::EncodingKey::from_rsa_der(&fixture.key.private_der),
        )
        .unwrap();
        let mut filtered = fixture.jwks.clone();
        filtered["keys"][0]["use"] = json!("enc");
        assert_eq!(
            validate_id_jag(&assertion, &filtered, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::UnknownKey)
        );
        assert!(validate_jwks_document(&filtered).is_ok());
        assert!(validate_jwks_document(&json!({"keys": "invalid"})).is_err());
    }

    #[test]
    fn malformed_claim_types_and_unsupported_resources_fail() {
        let fixture = Fixture::new(Algorithm::Rs256);
        for (name, value) in [
            ("sub", json!("")),
            ("aud", json!([AUDIENCE, "https://other.example"])),
            ("aud", json!("https://issuer.example/realms/demo/protocol/openid-connect/token")),
            ("client_id", json!("internal-uuid")),
            ("jti", json!(null)),
            ("exp", json!((now() + 100).to_string())),
            ("iat", json!(now() as f64 + 0.5)),
            ("nbf", json!(u64::MAX)),
            ("authorization_details", json!([])),
            ("aud_tenant", json!("tenant")),
            ("aud_sub", json!("subject")),
            ("sub_id", json!("subject")),
        ] {
            let mut claims = valid_claims();
            claims[name] = value;
            assert_eq!(
                validate_id_jag(
                    &fixture.sign(claims),
                    &fixture.jwks,
                    &requirements(Some(RESOURCE))
                ),
                Err(IdJagValidationError::InvalidGrant),
                "{name}"
            );
        }
        let mut generic = valid_claims();
        generic.as_object_mut().unwrap().remove("resource");
        assert!(validate_id_jag(
            &fixture.sign(generic),
            &fixture.jwks,
            &requirements(Some(RESOURCE)),
        )
        .is_ok());
        let mut wrong = valid_claims();
        wrong["resource"] = json!("https://issuer.example/realms/other/mcp");
        assert_eq!(
            validate_id_jag(&fixture.sign(wrong), &fixture.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidTarget)
        );
    }

    #[test]
    fn embedded_jose_trust_and_unsupported_header_parameters_are_rejected() {
        let fixture = Fixture::new(Algorithm::Rs256);
        for name in ["crit", "b64", "jwk", "jku", "x5c", "x5u"] {
            let mut header = json!({
                "alg": "RS256",
                "typ": ID_JAG_TYP,
                "kid": fixture.key.public_jwk.kid,
            });
            header[name] = json!("unsupported");
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).unwrap());
            let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&valid_claims()).unwrap());
            let assertion = format!("{header}.{payload}.signature");
            assert_eq!(
                validate_id_jag(&assertion, &fixture.jwks, &requirements(Some(RESOURCE))),
                Err(IdJagValidationError::InvalidGrant),
                "{name}"
            );
            assert!(provider_hint(&assertion).is_err());
        }
    }

    #[test]
    fn malformed_jose_and_duplicate_members_are_rejected() {
        let fixture = Fixture::new(Algorithm::Rs256);
        for assertion in ["", "a.b", "a.b.c", "a.b.c.d"] {
            assert_eq!(
                validate_id_jag(assertion, &fixture.jwks, &requirements(Some(RESOURCE))),
                Err(IdJagValidationError::InvalidGrant)
            );
        }
        let too_long = "a".repeat(MAX_ASSERTION_LEN + 1);
        assert_eq!(
            validate_id_jag(&too_long, &fixture.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"oauth-id-jag+jwt","typ":"oauth-id-jag+jwt"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://idp.example"}"#);
        let assertion = format!("{header}.{payload}.signature");
        assert_eq!(
            validate_id_jag(&assertion, &fixture.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );

        let mut claims = valid_claims();
        claims["cnf"] = json!({"jkt": "one", "other": "two"});
        assert_eq!(
            validate_id_jag(&fixture.sign(claims), &fixture.jwks, &requirements(Some(RESOURCE))),
            Err(IdJagValidationError::InvalidGrant)
        );
    }
}
