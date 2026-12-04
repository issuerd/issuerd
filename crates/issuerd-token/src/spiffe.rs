// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Pure SPIFFE JWT-SVID and bundle validation for OAuth client authentication.

use std::collections::{BTreeMap, HashSet};

use base64::Engine;
use issuerd_core::spiffe::{SpiffeId, TrustDomain};
use issuerd_core::IssuerdError;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

pub const MAX_ASSERTION_LEN: usize = 64 * 1024;
const PRIVATE_JWK_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

fn invalid(reason: &'static str) -> IssuerdError {
    IssuerdError::InvalidRequest(format!("invalid JWT-SVID: {reason}"))
}

fn invalid_bundle(reason: &'static str) -> IssuerdError {
    IssuerdError::InvalidRequest(format!("invalid SPIFFE bundle: {reason}"))
}

pub const MAX_BUNDLE_JSON_LEN: usize = 1024 * 1024;

#[derive(Debug, Deserialize, serde::Serialize)]
struct RawBundleDocument {
    keys: Vec<UniqueObject>,
    #[serde(rename = "spiffe_sequence", skip_serializing_if = "Option::is_none")]
    sequence: Option<Value>,
    #[serde(
        rename = "spiffe_refresh_hint",
        skip_serializing_if = "Option::is_none"
    )]
    refresh_hint: Option<Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Parse raw bundle JSON while rejecting duplicate object members that could
/// create parser differentials in trust-critical fields.
pub fn parse_spiffe_bundle_json(input: &[u8]) -> Result<SpiffeBundle, IssuerdError> {
    if input.len() > MAX_BUNDLE_JSON_LEN {
        return Err(invalid_bundle("document exceeds 1 MiB"));
    }
    let raw: RawBundleDocument = serde_json::from_slice(input)
        .map_err(|_| invalid_bundle("document is malformed or contains duplicate members"))?;
    let value =
        serde_json::to_value(raw).map_err(|_| invalid_bundle("document normalization failed"))?;
    parse_spiffe_bundle(&value)
}

/// A parsed SPIFFE bundle. Its document contains public key material only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeBundle {
    keys: Vec<SpiffeJwk>,
    pub sequence: Option<u64>,
    pub refresh_hint_secs: Option<u64>,
    raw: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SpiffeJwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    alg: Option<String>,
    key_ops: Option<Vec<String>>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl SpiffeBundle {
    /// Whether the bundle has at least one potentially usable key under the
    /// selected strict or Keycloak-compatible use policy.
    pub fn has_usable_keys(&self, keycloak_key_compatibility: bool) -> bool {
        [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::ES256,
            Algorithm::ES384,
        ]
        .into_iter()
        .any(|alg| {
            candidate_keys(self, alg, None, keycloak_key_compatibility)
                .is_ok_and(|keys| keys.into_iter().any(|key| decoding_key(key).is_ok()))
        })
    }

    /// The validated public bundle document, retained for cache sequence
    /// comparisons. Assertion and private key material are never stored here.
    pub fn raw(&self) -> &Value {
        &self.raw
    }
}

/// Parse a SPIFFE bundle without performing network or signature operations.
pub fn parse_spiffe_bundle(value: &Value) -> Result<SpiffeBundle, IssuerdError> {
    let object = value.as_object().ok_or(invalid_bundle("document is not an object"))?;
    let key_values = object
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(invalid_bundle("keys must be an array"))?;
    if key_values.is_empty() {
        return Err(invalid_bundle("keys must not be empty"));
    }
    let mut keys = Vec::with_capacity(key_values.len());
    for value in key_values {
        let key = value.as_object().ok_or(invalid_bundle("key is not an object"))?;
        if PRIVATE_JWK_MEMBERS.iter().any(|member| key.contains_key(*member)) {
            return Err(invalid_bundle("private key material is forbidden"));
        }
        keys.push(
            serde_json::from_value::<SpiffeJwk>(value.clone())
                .map_err(|_| invalid_bundle("malformed key"))?,
        );
    }
    let strict_keys: Vec<SpiffeJwk> = keys
        .iter()
        .filter(|key| key.use_.as_deref() == Some("jwt-svid"))
        .cloned()
        .collect();
    reject_duplicate_key_ids(strict_keys.iter())?;
    let sequence = optional_unsigned(object.get("spiffe_sequence"), "spiffe_sequence")?;
    let refresh_hint_secs =
        optional_unsigned(object.get("spiffe_refresh_hint"), "spiffe_refresh_hint")?;
    Ok(SpiffeBundle {
        keys,
        sequence,
        refresh_hint_secs,
        raw: value.clone(),
    })
}

fn optional_unsigned(
    value: Option<&Value>,
    name: &'static str,
) -> Result<Option<u64>, IssuerdError> {
    match value {
        Some(Value::Number(number)) => {
            number.as_u64().map(Some).ok_or_else(|| invalid_bundle(name))
        }
        Some(_) => Err(invalid_bundle(name)),
        None => Ok(None),
    }
}

fn reject_duplicate_key_ids<'a>(
    keys: impl IntoIterator<Item = &'a SpiffeJwk>,
) -> Result<(), IssuerdError> {
    let mut ids = HashSet::new();
    for kid in keys
        .into_iter()
        .filter_map(|key| key.kid.as_deref())
        .filter(|kid| !kid.is_empty())
    {
        if !ids.insert(kid) {
            return Err(invalid_bundle("duplicate kid in eligible key set"));
        }
    }
    Ok(())
}

/// Validation requirements for one realm, client, and provider.
#[derive(Debug, Clone)]
pub struct SpiffeValidationRequirements<'a> {
    pub expected_subject: &'a SpiffeId,
    pub expected_trust_domain: &'a TrustDomain,
    pub expected_issuer: &'a str,
    pub leeway_secs: u64,
    pub max_lifetime_secs: u64,
    pub keycloak_key_compatibility: bool,
    pub now_unix: i64,
}

/// Claims returned only after successful signature and policy validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSpiffeClaims {
    pub sub: SpiffeId,
    pub exp: i64,
    pub iat: Option<i64>,
    pub jti: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct UniqueObject(BTreeMap<String, Value>);

impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueObjectVisitor;

        impl<'de> Visitor<'de> for UniqueObjectVisitor {
            type Value = UniqueObject;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object without duplicate members")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, Value>()? {
                    if values.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format_args!(
                            "duplicate JSON member: {key}"
                        )));
                    }
                }
                Ok(UniqueObject(values))
            }
        }

        deserializer.deserialize_map(UniqueObjectVisitor)
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedHeader {
    alg: Algorithm,
}

#[derive(Debug)]
struct ParsedAssertion {
    header: ParsedHeader,
    kid: Option<String>,
    claims: UniqueObject,
}

fn parse_compact_jws(assertion: &str) -> Result<ParsedAssertion, IssuerdError> {
    if assertion.len() > MAX_ASSERTION_LEN {
        return Err(invalid("assertion exceeds 64 KiB"));
    }
    let mut segments = assertion.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return Err(invalid("compact JWS must have exactly three segments"));
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(invalid("compact JWS segments must not be empty"));
    }
    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| invalid("header is not base64url"))?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid("claims are not base64url"))?;
    let header: UniqueObject = serde_json::from_slice(&header_bytes)
        .map_err(|_| invalid("header is malformed or contains duplicate members"))?;
    let claims: UniqueObject = serde_json::from_slice(&payload_bytes)
        .map_err(|_| invalid("claims are malformed or contain duplicate members"))?;
    let (header, kid) = parse_header(header)?;
    Ok(ParsedAssertion {
        header,
        kid,
        claims,
    })
}

fn parse_header(object: UniqueObject) -> Result<(ParsedHeader, Option<String>), IssuerdError> {
    if object.0.keys().any(|name| !matches!(name.as_str(), "alg" | "kid" | "typ")) {
        return Err(invalid("unsupported JOSE header parameter"));
    }
    let alg = required_string(&object, "alg")?;
    let alg = spiffe_algorithm(alg)?;
    if let Some(typ) = optional_string(&object, "typ")? {
        if !matches!(typ, "JWT" | "JOSE") {
            return Err(invalid("typ must be JWT or JOSE"));
        }
    }
    let kid = optional_string(&object, "kid")?;
    if kid.is_some_and(str::is_empty) {
        return Err(invalid("kid must not be empty"));
    }
    Ok((ParsedHeader { alg }, kid.map(str::to_string)))
}

fn spiffe_algorithm(name: &str) -> Result<Algorithm, IssuerdError> {
    match name {
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        _ => Err(invalid("unsupported algorithm")),
    }
}

fn required_string<'a>(object: &'a UniqueObject, name: &str) -> Result<&'a str, IssuerdError> {
    object
        .0
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("required string member is missing or malformed"))
}

fn optional_string<'a>(
    object: &'a UniqueObject,
    name: &str,
) -> Result<Option<&'a str>, IssuerdError> {
    match object.0.get(name) {
        Some(value) => {
            value.as_str().map(Some).ok_or_else(|| invalid("string member is malformed"))
        }
        None => Ok(None),
    }
}

fn optional_timestamp(object: &UniqueObject, name: &str) -> Result<Option<i64>, IssuerdError> {
    match object.0.get(name) {
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid("NumericDate must be a signed integer")),
        None => Ok(None),
    }
}

/// Extract an unverified, strictly parsed subject for client candidate lookup.
/// The caller must still verify the assertion before authenticating the client.
pub fn extract_unverified_subject(assertion: &str) -> Result<SpiffeId, IssuerdError> {
    let parsed = parse_compact_jws(assertion)?;
    parse_subject(&parsed.claims)
}

fn parse_subject(claims: &UniqueObject) -> Result<SpiffeId, IssuerdError> {
    SpiffeId::new(required_string(claims, "sub")?)
        .map_err(|_| invalid("subject is not a SPIFFE ID"))
}

/// Verify a JWT-SVID against an explicitly configured bundle and OAuth profile.
pub fn validate_jwt_svid(
    assertion: &str,
    bundle: &SpiffeBundle,
    requirements: &SpiffeValidationRequirements<'_>,
) -> Result<VerifiedSpiffeClaims, IssuerdError> {
    let parsed = parse_compact_jws(assertion)?;
    let candidates = candidate_keys(
        bundle,
        parsed.header.alg,
        parsed.kid.as_deref(),
        requirements.keycloak_key_compatibility,
    )?;
    if candidates.is_empty() {
        return Err(invalid("no eligible bundle key"));
    }
    let mut validation = Validation::new(parsed.header.alg);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.leeway = 0;

    let mut last_error = invalid("signature validation failed");
    for candidate in candidates {
        let key = match decoding_key(candidate) {
            Ok(key) => key,
            Err(error) => {
                last_error = error;
                continue;
            }
        };
        match jsonwebtoken::decode::<UniqueObject>(assertion, &key, &validation) {
            Ok(_) => return validate_claims(&parsed.claims, requirements),
            Err(_) => last_error = invalid("signature validation failed"),
        }
    }
    Err(last_error)
}

fn validate_claims(
    claims: &UniqueObject,
    requirements: &SpiffeValidationRequirements<'_>,
) -> Result<VerifiedSpiffeClaims, IssuerdError> {
    let subject = parse_subject(claims)?;
    if &subject != requirements.expected_subject
        || !subject.belongs_to(requirements.expected_trust_domain)
    {
        return Err(invalid("subject mismatch"));
    }
    validate_audience(claims, requirements.expected_issuer)?;
    let _iss = optional_string(claims, "iss")?;
    let exp = optional_timestamp(claims, "exp")?.ok_or_else(|| invalid("exp is required"))?;
    let iat = optional_timestamp(claims, "iat")?;
    let nbf = optional_timestamp(claims, "nbf")?;
    let jti = optional_string(claims, "jti")?.map(str::to_string);
    validate_times(exp, iat, nbf, requirements)?;
    Ok(VerifiedSpiffeClaims {
        sub: subject,
        exp,
        iat,
        jti,
    })
}

fn validate_audience(claims: &UniqueObject, expected_issuer: &str) -> Result<(), IssuerdError> {
    let audience = claims.0.get("aud").ok_or_else(|| invalid("aud is required"))?;
    let valid = match audience {
        Value::String(value) => value == expected_issuer,
        Value::Array(values) if values.len() == 1 => values[0].as_str() == Some(expected_issuer),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(invalid("audience must contain only the realm issuer"))
    }
}

fn validate_times(
    exp: i64,
    iat: Option<i64>,
    nbf: Option<i64>,
    requirements: &SpiffeValidationRequirements<'_>,
) -> Result<(), IssuerdError> {
    let now = i128::from(requirements.now_unix);
    let exp = i128::from(exp);
    let skew = i128::from(requirements.leeway_secs);
    let max = i128::from(requirements.max_lifetime_secs);
    if exp < now - skew || exp > now + max + skew {
        return Err(invalid("expiration is outside the acceptance window"));
    }
    if nbf.is_some_and(|value| i128::from(value) > now + skew) {
        return Err(invalid("assertion is not yet valid"));
    }
    if let Some(iat) = iat.map(i128::from) {
        if iat > now + skew || iat < now - max - skew {
            return Err(invalid("issue time is outside the acceptance window"));
        }
        if exp < iat || exp - iat > max + skew {
            return Err(invalid("total issued lifetime exceeds the limit"));
        }
    }
    Ok(())
}

fn eligible_keys(
    bundle: &SpiffeBundle,
    keycloak_key_compatibility: bool,
) -> Result<Vec<&SpiffeJwk>, IssuerdError> {
    let primary: Vec<&SpiffeJwk> = bundle
        .keys
        .iter()
        .filter(|key| {
            key.use_.as_deref() == Some("jwt-svid")
                || (keycloak_key_compatibility && key.use_.is_none())
        })
        .collect();
    let selected = if primary.is_empty() && keycloak_key_compatibility {
        bundle
            .keys
            .iter()
            .filter(|key| matches!(key.use_.as_deref(), Some("sig") | None))
            .collect()
    } else {
        primary
    };
    reject_duplicate_key_ids(selected.iter().copied())?;
    Ok(selected)
}

fn candidate_keys<'a>(
    bundle: &'a SpiffeBundle,
    alg: Algorithm,
    assertion_kid: Option<&str>,
    keycloak_key_compatibility: bool,
) -> Result<Vec<&'a SpiffeJwk>, IssuerdError> {
    Ok(eligible_keys(bundle, keycloak_key_compatibility)?
        .into_iter()
        .filter(|key| {
            key.kid.as_deref().is_some_and(|kid| {
                !kid.is_empty() && assertion_kid.is_none_or(|expected| expected == kid)
            })
        })
        .filter(|key| key_matches_algorithm(key, alg))
        .filter(|key| {
            key.key_ops
                .as_ref()
                .is_none_or(|operations| operations.iter().any(|operation| operation == "verify"))
        })
        .collect())
}

fn key_matches_algorithm(key: &SpiffeJwk, alg: Algorithm) -> bool {
    let algorithm_matches = key
        .alg
        .as_deref()
        .is_none_or(|name| spiffe_algorithm(name).is_ok_and(|candidate| candidate == alg));
    if !algorithm_matches {
        return false;
    }
    match alg {
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => key.kty == "RSA",
        Algorithm::ES256 => key.kty == "EC" && key.crv.as_deref() == Some("P-256"),
        Algorithm::ES384 => key.kty == "EC" && key.crv.as_deref() == Some("P-384"),
        _ => false,
    }
}

fn decoding_key(key: &SpiffeJwk) -> Result<DecodingKey, IssuerdError> {
    match key.kty.as_str() {
        "RSA" if key.crv.is_none() => {
            let (n, e) = match (key.n.as_deref(), key.e.as_deref()) {
                (Some(n), Some(e)) => (n, e),
                _ => return Err(invalid_bundle("RSA key is incomplete")),
            };
            DecodingKey::from_rsa_components(n, e)
                .map_err(|_| invalid_bundle("RSA key components are malformed"))
        }
        "EC" if matches!(key.crv.as_deref(), Some("P-256") | Some("P-384")) => {
            let (x, y) = match (key.x.as_deref(), key.y.as_deref()) {
                (Some(x), Some(y)) => (x, y),
                _ => return Err(invalid_bundle("EC key is incomplete")),
            };
            DecodingKey::from_ec_components(x, y)
                .map_err(|_| invalid_bundle("EC key components are malformed"))
        }
        _ => Err(invalid_bundle("unsupported key type or curve")),
    }
}

/// Whether a bundle contains a potentially matching strict JWT-SVID key.
pub fn bundle_covers_assertion(bundle: &SpiffeBundle, assertion: &str) -> bool {
    bundle_covers_assertion_with_policy(bundle, assertion, false)
}

/// Policy-aware variant of [`bundle_covers_assertion`].
pub fn bundle_covers_assertion_with_policy(
    bundle: &SpiffeBundle,
    assertion: &str,
    keycloak_key_compatibility: bool,
) -> bool {
    let Ok(parsed) = parse_compact_jws(assertion) else {
        return false;
    };
    candidate_keys(bundle, parsed.header.alg, parsed.kid.as_deref(), keycloak_key_compatibility)
        .is_ok_and(|candidates| !candidates.is_empty())
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use issuerd_core::Algorithm as CoreAlgorithm;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::sign::Signer;
    use proptest::prelude::*;
    use serde_json::{json, Value};

    use super::*;
    use crate::crypto_provider::{KeyStore, SigningKey};

    const NOW: i64 = 1_760_000_000;
    const SUBJECT: &str = "spiffe://prod.example.org/ns/payments/sa/api";
    const ISSUER: &str = "https://issuer.example.org/realms/prod";

    struct Fixture {
        key: SigningKey,
        jwk: Value,
    }

    impl Fixture {
        fn new(alg: CoreAlgorithm) -> Self {
            let key = KeyStore::generate_key(alg, 2048).unwrap();
            let mut jwk = serde_json::to_value(&key.public_jwk).unwrap();
            jwk["use"] = json!("jwt-svid");
            Self { key, jwk }
        }

        fn bundle(&self) -> SpiffeBundle {
            bundle_from_keys(vec![self.jwk.clone()])
        }

        fn bundle_with_use(&self, use_: Option<&str>) -> SpiffeBundle {
            let mut jwk = self.jwk.clone();
            match use_ {
                Some(use_) => jwk["use"] = json!(use_),
                None => {
                    jwk.as_object_mut().unwrap().remove("use");
                }
            }
            bundle_from_keys(vec![jwk])
        }

        fn sign(&self, claims: Value) -> String {
            self.sign_with_header(claims, true, Some("JWT"))
        }

        fn sign_with_header(&self, claims: Value, include_kid: bool, typ: Option<&str>) -> String {
            let alg = jwt_algorithm(self.key.alg);
            let mut header = jsonwebtoken::Header::new(alg);
            header.kid = include_kid.then(|| self.key.kid.to_string());
            header.typ = typ.map(str::to_string);
            let encoding_key = match self.key.alg {
                CoreAlgorithm::Rs256 | CoreAlgorithm::Rs384 | CoreAlgorithm::Rs512 => {
                    jsonwebtoken::EncodingKey::from_rsa_der(&self.key.private_der)
                }
                CoreAlgorithm::Es256 | CoreAlgorithm::Es384 => {
                    jsonwebtoken::EncodingKey::from_ec_der(&self.key.private_der)
                }
                other => panic!("unsupported test algorithm: {other}"),
            };
            jsonwebtoken::encode(&header, &claims, &encoding_key).unwrap()
        }

        fn sign_raw(&self, header: &str, claims: &str) -> String {
            assert_eq!(self.key.alg, CoreAlgorithm::Rs256);
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header);
            let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
            let input = format!("{header}.{claims}");
            let rsa = Rsa::private_key_from_der(&self.key.private_der).unwrap();
            let pkey = PKey::from_rsa(rsa).unwrap();
            let mut signer = Signer::new(MessageDigest::sha256(), &pkey).unwrap();
            signer.update(input.as_bytes()).unwrap();
            let signature = signer.sign_to_vec().unwrap();
            format!(
                "{input}.{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
            )
        }
    }

    fn jwt_algorithm(alg: CoreAlgorithm) -> Algorithm {
        match alg {
            CoreAlgorithm::Rs256 => Algorithm::RS256,
            CoreAlgorithm::Rs384 => Algorithm::RS384,
            CoreAlgorithm::Rs512 => Algorithm::RS512,
            CoreAlgorithm::Es256 => Algorithm::ES256,
            CoreAlgorithm::Es384 => Algorithm::ES384,
            other => panic!("unsupported test algorithm: {other}"),
        }
    }

    fn valid_claims() -> Value {
        json!({
            "sub": SUBJECT,
            "aud": ISSUER,
            "exp": NOW + 300,
            "iat": NOW,
            "jti": "assertion-1"
        })
    }

    fn subject() -> SpiffeId {
        SpiffeId::new(SUBJECT).unwrap()
    }

    fn trust_domain() -> TrustDomain {
        TrustDomain::new("prod.example.org").unwrap()
    }

    fn requirements<'a>(
        subject: &'a SpiffeId,
        trust_domain: &'a TrustDomain,
        now: i64,
        compatibility: bool,
    ) -> SpiffeValidationRequirements<'a> {
        SpiffeValidationRequirements {
            expected_subject: subject,
            expected_trust_domain: trust_domain,
            expected_issuer: ISSUER,
            leeway_secs: 30,
            max_lifetime_secs: 600,
            keycloak_key_compatibility: compatibility,
            now_unix: now,
        }
    }

    fn validate(
        token: &str,
        bundle: &SpiffeBundle,
        now: i64,
        compatibility: bool,
    ) -> Result<VerifiedSpiffeClaims, IssuerdError> {
        let subject = subject();
        let trust_domain = trust_domain();
        validate_jwt_svid(token, bundle, &requirements(&subject, &trust_domain, now, compatibility))
    }

    fn bundle_from_keys(keys: Vec<Value>) -> SpiffeBundle {
        parse_spiffe_bundle(&json!({"keys": keys})).unwrap()
    }

    #[test]
    fn supported_algorithms_validate_real_signatures() {
        for alg in [
            CoreAlgorithm::Rs256,
            CoreAlgorithm::Rs384,
            CoreAlgorithm::Rs512,
            CoreAlgorithm::Es256,
            CoreAlgorithm::Es384,
        ] {
            let fixture = Fixture::new(alg);
            let token = fixture.sign(valid_claims());
            let claims = validate(&token, &fixture.bundle(), NOW, false).unwrap();
            assert_eq!(claims.sub.as_str(), SUBJECT);
            assert_eq!(claims.jti.as_deref(), Some("assertion-1"));
        }
    }

    #[test]
    fn wrong_signature_is_rejected_even_when_kid_matches() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let other = Fixture::new(CoreAlgorithm::Rs256);
        let mut other_jwk = other.jwk.clone();
        other_jwk["kid"] = json!(fixture.key.kid.to_string());
        let bundle = bundle_from_keys(vec![other_jwk]);
        let token = fixture.sign(valid_claims());
        assert!(bundle_covers_assertion(&bundle, &token));
        assert!(validate(&token, &bundle, NOW, false).is_err());
    }

    #[test]
    fn assertion_shape_and_size_are_bounded() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        for token in [
            "not-a-jwt".to_string(),
            "a.b.c.d".to_string(),
            "..".to_string(),
            "!!!.e30.AAAA".to_string(),
            "e30.e30.".to_string(),
            "a".repeat(MAX_ASSERTION_LEN + 1),
        ] {
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err());
        }
    }

    #[test]
    fn unsupported_algorithms_are_explicitly_rejected() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        for alg in [
            "none", "HS256", "HS384", "HS512", "EdDSA", "PS256", "PS384", "PS512", "ES512",
            "ML-DSA", "unknown",
        ] {
            let header = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
            let token = fixture.sign_raw(&header, &valid_claims().to_string());
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err(), "{alg}");
        }
    }

    #[test]
    fn jose_header_allowlist_and_typ_are_enforced() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        for header in [
            r#"{"alg":"RS256","crit":["kid"]}"#,
            r#"{"alg":"RS256","b64":false}"#,
            r#"{"alg":"RS256","jwk":{}}"#,
            r#"{"alg":"RS256","x5c":[]}"#,
            r#"{"alg":"RS256","cty":"JWT"}"#,
            r#"{"alg":"RS256","unknown":true}"#,
        ] {
            let token = fixture.sign_raw(header, &valid_claims().to_string());
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err(), "{header}");
        }
        for typ in [None, Some("JWT"), Some("JOSE")] {
            let token = fixture.sign_with_header(valid_claims(), true, typ);
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_ok());
        }
        for typ in ["jwt", "dpop+jwt", "secevent+jwt"] {
            let token = fixture.sign_with_header(valid_claims(), true, Some(typ));
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err());
        }
    }

    #[test]
    fn duplicate_header_and_claim_members_fail_with_valid_signatures() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let kid = fixture.key.kid.to_string();
        for header in [
            format!(r#"{{"alg":"RS256","alg":"RS256","kid":"{kid}"}}"#),
            format!(r#"{{"alg":"RS256","kid":"{kid}","kid":"{kid}"}}"#),
            format!(r#"{{"alg":"RS256","typ":"JWT","typ":"JOSE","kid":"{kid}"}}"#),
        ] {
            let token = fixture.sign_raw(&header, &valid_claims().to_string());
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err());
        }
        let exp = NOW + 300;
        for claims in [
            format!(r#"{{"sub":"{SUBJECT}","sub":"{SUBJECT}","aud":"{ISSUER}","exp":{exp}}}"#),
            format!(r#"{{"sub":"{SUBJECT}","aud":"{ISSUER}","aud":"{ISSUER}","exp":{exp}}}"#),
            format!(r#"{{"sub":"{SUBJECT}","aud":"{ISSUER}","exp":{exp},"exp":{exp}}}"#),
            format!(
                r#"{{"sub":"{SUBJECT}","aud":"{ISSUER}","exp":{exp},"iat":{NOW},"iat":{NOW}}}"#
            ),
            format!(
                r#"{{"sub":"{SUBJECT}","aud":"{ISSUER}","exp":{exp},"nbf":{NOW},"nbf":{NOW}}}"#
            ),
            format!(r#"{{"sub":"{SUBJECT}","aud":"{ISSUER}","exp":{exp},"jti":"a","jti":"b"}}"#),
        ] {
            let header = format!(r#"{{"alg":"RS256","kid":"{kid}","typ":"JWT"}}"#);
            let token = fixture.sign_raw(&header, &claims);
            assert!(validate(&token, &fixture.bundle(), NOW, false).is_err(), "{claims}");
        }
    }

    #[test]
    fn exact_subject_and_singleton_audience_are_required() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let bundle = fixture.bundle();
        for (claim, value) in [
            ("sub", json!("spiffe://prod.example.org/ns/other")),
            ("sub", json!("spiffe://other.example/ns/payments/sa/api")),
            ("sub", json!("https://prod.example.org/ns/payments/sa/api")),
            ("aud", json!("https://issuer.example.org/realms/other")),
            ("aud", json!(format!("{ISSUER}/protocol/openid-connect/token"))),
            ("aud", json!([ISSUER, "https://attacker.example"])),
            ("aud", json!([])),
            ("aud", json!(42)),
        ] {
            let mut claims = valid_claims();
            claims[claim] = value;
            let token = fixture.sign(claims);
            assert!(validate(&token, &bundle, NOW, false).is_err(), "{claim}");
        }
        for claim in ["sub", "aud", "exp"] {
            let mut claims = valid_claims();
            claims.as_object_mut().unwrap().remove(claim);
            let token = fixture.sign(claims);
            assert!(validate(&token, &bundle, NOW, false).is_err());
        }
        let mut claims = valid_claims();
        claims["aud"] = json!([ISSUER]);
        let token = fixture.sign(claims);
        assert!(validate(&token, &bundle, NOW, false).is_ok());
    }

    #[test]
    fn expiration_issue_time_and_not_before_boundaries_are_deterministic() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let bundle = fixture.bundle();
        let check = |claims: Value, expected: bool| {
            let token = fixture.sign(claims.clone());
            assert_eq!(validate(&token, &bundle, NOW, false).is_ok(), expected, "{claims}");
        };
        let mut claims = valid_claims();
        claims["exp"] = json!(NOW - 30);
        claims["iat"] = json!(NOW - 300);
        check(claims.clone(), true);
        claims["exp"] = json!(NOW - 31);
        check(claims, false);

        let mut claims = valid_claims();
        claims["exp"] = json!(NOW + 630);
        check(claims.clone(), true);
        claims["exp"] = json!(NOW + 631);
        check(claims, false);

        let mut claims = valid_claims();
        claims["iat"] = json!(NOW + 30);
        check(claims.clone(), true);
        claims["iat"] = json!(NOW + 31);
        check(claims, false);

        let mut claims = valid_claims();
        claims["iat"] = json!(NOW - 630);
        claims["exp"] = json!(NOW - 30);
        check(claims.clone(), true);
        claims["iat"] = json!(NOW - 631);
        check(claims, false);

        let mut claims = valid_claims();
        claims["iat"] = json!(NOW - 600);
        claims["exp"] = json!(NOW + 30);
        check(claims.clone(), true);
        claims["iat"] = json!(NOW - 601);
        check(claims, false);

        let mut claims = valid_claims();
        claims["iat"] = json!(NOW + 10);
        claims["exp"] = json!(NOW + 5);
        check(claims, false);

        let mut claims = valid_claims();
        claims["nbf"] = json!(NOW + 30);
        check(claims.clone(), true);
        claims["nbf"] = json!(NOW + 31);
        check(claims, false);
    }

    #[test]
    fn extreme_and_non_integer_numeric_dates_fail_without_overflow() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let bundle = fixture.bundle();
        for (claim, value) in [
            ("exp", json!(i64::MAX)),
            ("exp", json!(i64::MIN)),
            ("exp", json!(1.5)),
            ("exp", json!(format!("{}", NOW + 300))),
            ("iat", json!(i64::MIN)),
            ("iat", json!(i64::MAX)),
            ("nbf", json!(i64::MAX)),
            ("nbf", json!(1.5)),
        ] {
            let mut claims = valid_claims();
            claims[claim] = value;
            let token = fixture.sign(claims);
            assert!(validate(&token, &bundle, NOW, false).is_err(), "{claim}");
        }
    }

    #[test]
    fn strict_key_selection_rejects_wrong_metadata_and_components() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let token = fixture.sign(valid_claims());
        for use_ in [Some("sig"), Some("x509-svid"), Some("wit-svid"), None] {
            let bundle = fixture.bundle_with_use(use_);
            assert!(validate(&token, &bundle, NOW, false).is_err());
            assert!(!bundle.has_usable_keys(false));
        }
        for (member, value) in [
            ("kty", json!("oct")),
            ("alg", json!("RS384")),
            ("kid", json!("")),
            ("key_ops", json!(["sign"])),
            ("n", json!("!!!")),
        ] {
            let mut jwk = fixture.jwk.clone();
            jwk[member] = value;
            let bundle = bundle_from_keys(vec![jwk]);
            assert!(validate(&token, &bundle, NOW, false).is_err(), "{member}");
        }
        let mut missing_kid = fixture.jwk.clone();
        missing_kid.as_object_mut().unwrap().remove("kid");
        let bundle = bundle_from_keys(vec![missing_kid]);
        assert!(!bundle.has_usable_keys(false));
        assert!(validate(&token, &bundle, NOW, false).is_err());

        let ec = Fixture::new(CoreAlgorithm::Es256);
        let mut wrong_curve = ec.jwk.clone();
        wrong_curve["crv"] = json!("P-384");
        let token = ec.sign(valid_claims());
        assert!(validate(&token, &bundle_from_keys(vec![wrong_curve]), NOW, false).is_err());
    }

    #[test]
    fn duplicate_eligible_kids_fail_but_unrelated_uses_are_ignored() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        assert!(parse_spiffe_bundle(&json!({
            "keys": [fixture.jwk.clone(), fixture.jwk.clone()]
        }))
        .is_err());
        let mut x509 = fixture.jwk.clone();
        x509["use"] = json!("x509-svid");
        let bundle = bundle_from_keys(vec![fixture.jwk.clone(), x509]);
        assert!(bundle.has_usable_keys(false));
    }

    #[test]
    fn keycloak_compatibility_has_a_narrow_use_fallback() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let token = fixture.sign(valid_claims());
        for use_ in [Some("sig"), None] {
            let bundle = fixture.bundle_with_use(use_);
            assert!(validate(&token, &bundle, NOW, false).is_err());
            assert!(validate(&token, &bundle, NOW, true).is_ok());
        }

        let other = Fixture::new(CoreAlgorithm::Rs256);
        let mut sig_jwk = fixture.jwk.clone();
        sig_jwk["use"] = json!("sig");
        let primary_shadows_fallback = bundle_from_keys(vec![other.jwk.clone(), sig_jwk.clone()]);
        assert!(validate(&token, &primary_shadows_fallback, NOW, true).is_err());

        let mut missing_use = fixture.jwk.clone();
        missing_use.as_object_mut().unwrap().remove("use");
        let missing_use_is_primary = bundle_from_keys(vec![other.jwk.clone(), missing_use]);
        assert!(validate(&token, &missing_use_is_primary, NOW, true).is_ok());
    }

    #[test]
    fn kidless_assertions_try_only_otherwise_matching_keys() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let token = fixture.sign_with_header(valid_claims(), false, Some("JWT"));
        let bundle = fixture.bundle();
        assert!(bundle_covers_assertion(&bundle, &token));
        assert!(validate(&token, &bundle, NOW, false).is_ok());

        let other = Fixture::new(CoreAlgorithm::Rs256);
        let multiple = bundle_from_keys(vec![other.jwk.clone(), fixture.jwk.clone()]);
        assert!(validate(&token, &multiple, NOW, false).is_ok());

        let sig_bundle = fixture.bundle_with_use(Some("sig"));
        assert!(!bundle_covers_assertion(&sig_bundle, &token));
        assert!(bundle_covers_assertion_with_policy(&sig_bundle, &token, true));
        assert!(validate(&token, &sig_bundle, NOW, true).is_ok());
    }

    #[test]
    fn bundle_coverage_detects_unknown_kid_without_verifying_claims() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let other = Fixture::new(CoreAlgorithm::Rs256);
        let token = fixture.sign(valid_claims());
        assert!(!bundle_covers_assertion(&other.bundle(), &token));
        assert!(!bundle_covers_assertion(&fixture.bundle(), "not-a-jwt"));
    }

    #[test]
    fn duplicate_bundle_json_members_are_rejected() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let key = fixture.jwk.to_string();
        let valid = format!(r#"{{"keys":[{key}],"spiffe_sequence":7,"spiffe_refresh_hint":30}}"#);
        let parsed = parse_spiffe_bundle_json(valid.as_bytes()).unwrap();
        assert_eq!(parsed.sequence, Some(7));
        assert_eq!(parsed.refresh_hint_secs, Some(30));
        assert_eq!(
            parsed.raw(),
            &json!({"keys": [fixture.jwk.clone()], "spiffe_sequence": 7, "spiffe_refresh_hint": 30})
        );

        let duplicate_use =
            key.replacen(r#""use":"jwt-svid""#, r#""use":"sig","use":"jwt-svid""#, 1);
        let duplicate_kid = key.replacen(r#""kid":"#, r#""kid":"first","kid":"#, 1);
        let duplicate_kty = key.replacen(r#""kty":"RSA""#, r#""kty":"RSA","kty":"RSA""#, 1);
        for document in [
            r#"{"keys":[],"keys":[]}"#.to_string(),
            format!(r#"{{"keys":[{key}],"spiffe_sequence":1,"spiffe_sequence":2}}"#),
            format!(r#"{{"keys":[{duplicate_use}]}}"#),
            format!(r#"{{"keys":[{duplicate_kid}]}}"#),
            format!(r#"{{"keys":[{duplicate_kty}]}}"#),
        ] {
            assert!(parse_spiffe_bundle_json(document.as_bytes()).is_err(), "{document}");
        }
        assert!(parse_spiffe_bundle_json(&vec![b' '; MAX_BUNDLE_JSON_LEN + 1]).is_err());
    }

    #[test]
    fn bundle_metadata_and_public_only_shape_are_validated() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let value = json!({
            "keys": [fixture.jwk.clone()],
            "spiffe_sequence": 7,
            "spiffe_refresh_hint": 30
        });
        let bundle = parse_spiffe_bundle(&value).unwrap();
        assert_eq!(bundle.sequence, Some(7));
        assert_eq!(bundle.refresh_hint_secs, Some(30));
        assert_eq!(bundle.raw(), &value);

        for (member, value) in [
            ("spiffe_sequence", json!(-1)),
            ("spiffe_sequence", json!(1.5)),
            ("spiffe_refresh_hint", json!("30")),
            ("spiffe_refresh_hint", json!(null)),
        ] {
            let mut document = json!({"keys": [fixture.jwk.clone()]});
            document[member] = value;
            assert!(parse_spiffe_bundle(&document).is_err(), "{member}");
        }
        assert!(parse_spiffe_bundle(&json!({"keys": []})).is_err());
        let mut private = fixture.jwk.clone();
        private["d"] = json!("private");
        assert!(parse_spiffe_bundle(&json!({"keys": [private]})).is_err());
    }

    #[test]
    fn subject_extraction_is_explicitly_unverified_but_strict() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let token = fixture.sign(valid_claims());
        assert_eq!(extract_unverified_subject(&token).unwrap().as_str(), SUBJECT);

        let mut claims = valid_claims();
        claims["sub"] = json!("https://prod.example.org/not-spiffe");
        let token = fixture.sign(claims);
        assert!(extract_unverified_subject(&token).is_err());
        assert!(extract_unverified_subject("not-a-jwt").is_err());
    }

    #[test]
    fn optional_issuer_and_jti_follow_spiffe_rules() {
        let fixture = Fixture::new(CoreAlgorithm::Rs256);
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("jti");
        claims["iss"] = json!("https://spire.example.org");
        let token = fixture.sign(claims.clone());
        let verified = validate(&token, &fixture.bundle(), NOW, false).unwrap();
        assert_eq!(verified.jti, None);

        claims["iss"] = json!(42);
        let token = fixture.sign(claims);
        assert!(validate(&token, &fixture.bundle(), NOW, false).is_err());
    }

    proptest! {
        #[test]
        fn arbitrary_assertion_and_bundle_input_never_panics(raw in ".*") {
            let _ = extract_unverified_subject(&raw);
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                let _ = parse_spiffe_bundle(&value);
            }
        }
    }
}
