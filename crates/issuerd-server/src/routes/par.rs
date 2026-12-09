// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! Pushed Authorization Requests (PAR, RFC 9126).
//!
//! The PAR endpoint lets a client push the payload of an authorization
//! request directly to the server (client-authenticated, like the token
//! endpoint) and receive a `request_uri` reference in exchange. The
//! authorization endpoint then resolves that reference into the stored
//! parameters and runs the unchanged authorization pipeline on them.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use issuerd_core::{Client, EventType, IssuerdError, Realm, RealmId};
use issuerd_protocol::authorization::{AuthorizationRequest, ResponseType};
use serde::{Deserialize, Serialize};
use tracing::{debug, error, instrument, warn};

use crate::{middleware::realm::ResolvedRealm, routes::oidc, state::ServerState};

/// URN prefix of request URIs minted by this server (RFC 9126 §2.2).
pub(crate) const PAR_REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// Lifetime of a pushed authorization request (RFC 9126 suggests 5–600 s).
pub(crate) const PAR_TTL_SECS: u64 = 90;

/// Realm attribute (`"true"`) that refuses any authorization request not made
/// via PAR (RFC 9126 §4/§5). Keycloak-compatible name.
pub(crate) const REALM_REQUIRE_PAR_ATTRIBUTE: &str = "require_pushed_authorization_requests";

/// Client attribute (`"true"`) pinning a single client to PAR (RFC 9126 §6).
/// Keycloak spelling (`ParConfig.REQUIRE_PUSHED_AUTHORIZATION_REQUESTS`).
pub(crate) const CLIENT_REQUIRE_PAR_ATTRIBUTE: &str = "require.pushed.authorization.requests";

/// A stored pushed authorization request: the full parameter set (with
/// client-authentication parameters stripped) bound to the pushing client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ParData {
    pub client_id: String,
    pub params: HashMap<String, String>,
}

/// Cache key for a pushed authorization request.
pub(crate) fn par_cache_key(realm_id: &RealmId, request_id: &str) -> String {
    format!("par:{}:{request_id}", realm_id.0)
}

/// Whether the realm refuses non-PAR authorization requests (default false).
pub(crate) fn realm_requires_par(realm: &Realm) -> bool {
    crate::fapi::enabled(realm)
        || realm.attributes.get(REALM_REQUIRE_PAR_ATTRIBUTE).is_some_and(|v| v == "true")
}

/// Whether the client is pinned to PAR (default false).
pub(crate) fn client_requires_par(client: &Client) -> bool {
    client.attributes.get(CLIENT_REQUIRE_PAR_ATTRIBUTE).is_some_and(|v| v == "true")
}

/// `true` when `request_uri` is a PAR reference minted by this server (and not
/// a JAR-by-reference URL, which the authorization endpoint resolves against
/// the client's registered `request_uris` instead — see `routes::jar`).
pub(crate) fn is_par_request_uri(request_uri: &str) -> bool {
    request_uri.starts_with(PAR_REQUEST_URI_PREFIX)
}

// ---------------------------------------------------------------------------
// PAR endpoint
// ---------------------------------------------------------------------------

/// `POST /realms/{realm}/protocol/openid-connect/ext/par` (RFC 9126 §2).
///
/// Authenticates the client exactly like the token endpoint, validates the
/// pushed payload as an authorization request (§2.1 rule 3), stores it in the
/// distributed cache (90 s, single-use), and answers `201` with the
/// `request_uri` reference.
#[cfg(test)]
pub async fn par_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    par_handler_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        headers,
        None,
        None,
        body,
    )
    .await
}

#[instrument(skip(state, headers, body, tls_info), fields(realm = ?realm))]
pub async fn par_handler_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    tls_info: Option<axum::extract::Extension<Arc<axum_server::tls::TlsInfo>>>,
    transport: Option<axum::extract::Extension<crate::mtls::MtlsTransport>>,
    body: String,
) -> Response {
    let realm_name = match realm {
        Some(r) => r,
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };

    // Look up realm by name so we have the correct realm ID for storage queries.
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        _ => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm not found"})))
                .into_response();
        }
    };
    let realm_id = realm.id.clone();

    let form_pairs: Vec<(String, String)> = match serde_urlencoded::from_str(&body) {
        Ok(pairs) => pairs,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };
    if let Err(e) = crate::spiffe_client::validate_spiffe_form_pairs(&form_pairs) {
        return oidc::spiffe_auth_error_response(e);
    }
    if form_pairs.iter().filter(|(name, _)| name == "dpop_jkt").count() > 1 {
        return par_endpoint_error(&IssuerdError::InvalidRequest(
            "dpop_jkt must not be repeated".to_string(),
        ));
    }
    let mut params: HashMap<String, String> = form_pairs.into_iter().collect();

    if let Err(e) = issuerd_protocol::resource::validate_resource_parameter_count(
        issuerd_protocol::resource::resource_parameter_count(&body),
    ) {
        return par_endpoint_error(&e);
    }

    // Client credentials may arrive via Basic auth instead of the form body
    // (same rules as the token endpoint, RFC 9126 §2). A body `client_id`
    // next to the Basic header is legal (RFC 9126 §1.1's example); a
    // contradicting one is rejected inside `fold_basic_auth`.
    let basic_present = oidc::extract_basic_auth(&headers).is_some();
    if let Err(resp) = oidc::fold_basic_auth(&headers, &mut params) {
        return resp;
    }

    // RFC 9126 §2.1 rule 1: authenticate the client as at the token endpoint.
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    let client = match oidc::authenticate_form_client_with_certificate(
        &state,
        &realm,
        &params,
        basic_present,
        tls_info,
        transport,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if crate::fapi::profile(&realm) == crate::fapi::FapiProfile::MessageSigning
        && !params.contains_key("request")
    {
        return par_endpoint_error(&IssuerdError::InvalidRequest(
            "FAPI Message Signing requires a signed request object".into(),
        ));
    }

    // RFC 9126 §2.1 rule 2: a pushed request MUST NOT contain request_uri.
    if params.contains_key("request_uri") {
        return par_endpoint_error(&IssuerdError::InvalidRequest(
            "request_uri must not be present in a pushed authorization request".into(),
        ));
    }

    // JAR over PAR: a pushed `request` object is validated NOW —
    // the client is authenticated and its verification material is at hand —
    // and its claims are stored instead of the JWT, so the authorize endpoint
    // consumes a plain parameter map either way.
    if params.contains_key("request") {
        // PAR has an authenticated client even when the form does not repeat
        // its identifier. JAR validation still binds the signed iss/client_id
        // to this identity; browser authorization retains its own requirement.
        params
            .entry("client_id".to_string())
            .or_insert_with(|| client.client_id.as_str().to_string());
    }
    let mut params = if params.contains_key("request") {
        match crate::routes::jar::extract_request_object_params(&state, &realm, &client, &params)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                warn!(realm = %realm_id, error = %e, "pushed request object validation failed");
                return par_endpoint_error(&IssuerdError::InvalidRequestObject(
                    "invalid request object".into(),
                ));
            }
        }
    } else {
        params
    };

    let dpop = match crate::dpop::verify_proof_header_with_policy(
        &state,
        &realm_id,
        Some(realm.name.as_ref()),
        &headers,
        "POST",
        &["protocol/openid-connect/ext/par"],
        None,
        crate::dpop::DpopRequestPolicy {
            fapi: crate::fapi::enabled(&realm),
            alias_port: transport.and_then(|transport| transport.alias_port),
        },
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(crate::dpop::DpopRejection::UseDpopNonce(nonce)) => {
            return crate::dpop::use_dpop_nonce_response(&nonce);
        }
        Err(crate::dpop::DpopRejection::TemporarilyUnavailable) => {
            return oidc::cache_failure_response(&IssuerdError::TemporarilyUnavailable);
        }
        Err(crate::dpop::DpopRejection::InvalidProof(nonce)) => {
            let response = par_endpoint_error(&IssuerdError::InvalidDpopProof);
            return crate::dpop::with_nonce_header(response, nonce.as_deref());
        }
    };
    let dpop_jkt = dpop.proof.map(|proof| proof.jkt);
    let dpop_response_nonce = dpop.response_nonce;
    if let Some(proof_jkt) = dpop_jkt.as_deref() {
        if let Err(e) = crate::dpop::verify_jkt_binding(
            params.get("dpop_jkt").map(String::as_str),
            Some(proof_jkt),
        ) {
            return par_endpoint_error(&e);
        }
    }
    // RFC 9449 §10: a PAR proof alone also binds the authorization code.
    if let Some(jkt) = dpop_jkt {
        params.entry("dpop_jkt".to_string()).or_insert(jkt);
    }

    // RFC 9126 §2.1 rule 3: validate the pushed request as an authorization
    // request. It is validated again when consumed (§7.4), so a policy change
    // in the 90 s window cannot smuggle anything through.
    let auth_req = match AuthorizationRequest::parse(&params) {
        Ok(r) => r,
        Err(e) => return par_endpoint_error(&e),
    };
    if let Err(e) = auth_req
        .validate_with_mcp(&realm, &client, state.config.mcp.enabled)
        .and_then(|()| crate::fapi::validate_authorization_request(&realm, &client, &auth_req))
        .and_then(|()| {
            // RFC 8707 §2.1: a pushed `resource` faces the same fail-closed
            // allowlist as at the authorization endpoint (gated on
            // `[mcp] enabled`); it is re-checked when the request is consumed.
            crate::routes::protected_resource::validate_resource_param(
                &state.config,
                realm.name.as_str(),
                auth_req.resource.as_deref(),
            )
        })
    {
        return par_endpoint_error(&e);
    }
    // Reject unimplemented response types at push time, mirroring the
    // authorization endpoint (bare `token` is OAuth2-only; every
    // implicit/hybrid combination is accepted).
    match &auth_req.response_type {
        ResponseType::Code
        | ResponseType::IdToken
        | ResponseType::IdTokenToken
        | ResponseType::CodeIdToken
        | ResponseType::CodeToken
        | ResponseType::CodeIdTokenToken => {}
        _ => return par_endpoint_error(&IssuerdError::UnsupportedResponseType),
    }

    // Client-authentication parameters are relied upon only for the
    // authentication above (RFC 9126 §2.1) and are never stored.
    params.remove("client_secret");
    params.remove("client_assertion");
    params.remove("client_assertion_type");

    let request_id = issuerd_core::utils::generate_id();
    let data = ParData {
        client_id: client.client_id.to_string(),
        params,
    };
    let bytes = match serde_json::to_vec(&data) {
        Ok(b) => b,
        Err(e) => {
            error!(realm = %realm_id, error = %e, "failed to serialize pushed authorization request");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(oidc::error_response(&IssuerdError::ServerError(e.to_string()))),
            )
                .into_response();
        }
    };
    if bytes.len() > oidc::MAX_CACHED_AUTH_PAYLOAD_BYTES {
        return par_endpoint_error(&IssuerdError::InvalidRequest(
            "pushed authorization request exceeds the 64 KiB cache limit".into(),
        ));
    }
    if let Err(e) = state
        .cache
        .set(
            &par_cache_key(&realm_id, &request_id),
            bytes,
            Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
        )
        .await
    {
        error!(realm = %realm_id, error = %e, "failed to store pushed authorization request");
        return oidc::cache_failure_response(&e);
    }

    debug!(realm = %realm_id, client_id = %client.log_label(), "pushed authorization request stored");
    let mut response = (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "request_uri": format!("{PAR_REQUEST_URI_PREFIX}{request_id}"),
            "expires_in": PAR_TTL_SECS,
        })),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(axum::http::header::PRAGMA, "no-cache".parse().unwrap());
    crate::dpop::with_nonce_header(response, dpop_response_nonce.as_deref())
}

/// Token-endpoint-style error body (RFC 9126 §2.3 → RFC 6749 §5.2).
fn par_endpoint_error(error: &IssuerdError) -> Response {
    let status = StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut response = (status, Json(oidc::error_response(error))).into_response();
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(axum::http::header::PRAGMA, "no-cache".parse().unwrap());
    response
}

// ---------------------------------------------------------------------------
// Authorization endpoint consumption
// ---------------------------------------------------------------------------

/// Resolve a PAR `request_uri` into the stored authorization request
/// parameters, or enforce the realm-wide require-PAR policy when the request
/// carries no `request_uri`. A non-PAR `request_uri` (an https URL) is
/// JAR-by-reference (OIDC Core §6.2): it passes through untouched for the
/// JAR branch downstream, except under the require-PAR policy, which a
/// by-reference object does not satisfy.
///
/// Returns the (possibly replaced) parameter map plus a flag telling the
/// caller whether the request came through PAR (the per-client require-PAR
/// check needs it after client validation). Errors are rendered like the
/// other pre-validation authorization-endpoint errors (error page for
/// browsers, JSON otherwise) — no client redirect is possible at this point
/// because no redirect_uri has been validated yet.
#[allow(clippy::result_large_err)]
pub(crate) async fn resolve_par_params(
    state: &Arc<ServerState>,
    realm: &Realm,
    realm_name: &str,
    ip: &std::net::IpAddr,
    headers: &axum::http::HeaderMap,
    params: HashMap<String, String>,
) -> Result<(HashMap<String, String>, bool), Response> {
    let Some(request_uri) = params.get("request_uri").cloned() else {
        // RFC 9126 §4: realm policy may dictate PAR for every request.
        if realm_requires_par(realm) {
            let e = IssuerdError::InvalidRequest(
                "pushed authorization request required (request_uri missing)".into(),
            );
            if let Some(response) =
                oidc::try_auth_error_redirect(state, realm_name, &params, &e).await
            {
                return Err(response);
            }
            return Err(
                par_resolution_error(state, realm, realm_name, ip, headers, &params, e).await
            );
        }
        return Ok((params, false));
    };

    macro_rules! reject {
        ($e:expr) => {
            return Err(
                par_resolution_error(state, realm, realm_name, ip, headers, &params, $e).await
            )
        };
    }

    if params.contains_key("request") {
        reject!(IssuerdError::InvalidRequest(
            "request and request_uri parameters must not be combined".into(),
        ));
    }
    if !is_par_request_uri(&request_uri) {
        // A non-PAR request_uri is JAR-by-reference (OIDC Core §6.2): leave
        // the parameter map untouched for the JAR branch downstream — unless
        // the realm mandates PAR, which a by-reference object does not
        // satisfy.
        if realm_requires_par(realm) {
            reject!(IssuerdError::InvalidRequest(
                "pushed authorization request required (request_uri is not a PAR reference)".into(),
            ));
        }
        return Ok((params, false));
    }
    // OIDC Core requires selected request parameters to be repeated alongside
    // a request object reference. Repeated values must be identical to the
    // pushed request; no query parameter may extend or replace it.
    let client_id = match params.get("client_id") {
        Some(c) if !c.is_empty() => c,
        _ => reject!(IssuerdError::InvalidRequest("client_id is required with request_uri".into())),
    };
    let request_id = &request_uri[PAR_REQUEST_URI_PREFIX.len()..];
    if request_id.is_empty() {
        reject!(IssuerdError::InvalidRequest("malformed request_uri".into()));
    }

    // Browser preloads may revisit the authorization endpoint before login.
    // Consume the reference only when the flow issues an authorization code,
    // as recommended by FAPI 2.0 Security Profile Final §5.3.2.2 Note 3.
    // Unknown, expired, and already-consumed references are indistinguishable.
    let entry = match state.cache.get(&par_cache_key(&realm.id, request_id)).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            reject!(IssuerdError::InvalidRequestUri(
                "request_uri is unknown, expired, or already used".into(),
            ));
        }
        Err(e) => {
            warn!(realm = %realm.id, error = %e, "PAR cache lookup failed");
            reject!(IssuerdError::InvalidRequest("request_uri lookup failed".into()));
        }
    };
    let data: ParData = match serde_json::from_slice(&entry) {
        Ok(d) => d,
        Err(e) => {
            warn!(realm = %realm.id, error = %e, "corrupt PAR cache entry");
            reject!(IssuerdError::InvalidRequest("corrupt request_uri entry".into()));
        }
    };

    // RFC 9126 §2.2: the request_uri is bound to the client that posted it.
    if data.client_id != *client_id {
        warn!(realm = %realm.id, client_id = %crate::spiffe_client::pseudonymous_client_id(client_id), "PAR request_uri presented by a different client");
        reject!(IssuerdError::InvalidRequest("request_uri was not issued to this client".into()));
    }

    if params.iter().any(|(key, value)| {
        key != "client_id" && key != "request_uri" && data.params.get(key) != Some(value)
    }) {
        let error = IssuerdError::InvalidRequest(
            "parameters accompanying request_uri must match the pushed authorization request"
                .into(),
        );
        if let Some(response) =
            oidc::try_auth_error_redirect(state, realm_name, &data.params, &error).await
        {
            return Err(response);
        }
        reject!(error);
    }

    debug!(realm = %realm.id, client_id = %crate::spiffe_client::pseudonymous_client_id(client_id), "pushed authorization request consumed");
    Ok((data.params, true))
}

/// Render a PAR resolution failure for which no validated stored redirect
/// exists: an error-page redirect for browsers, a JSON OAuth2 error otherwise.
/// Also records a login-error event.
async fn par_resolution_error(
    state: &Arc<ServerState>,
    realm: &Realm,
    realm_name: &str,
    ip: &std::net::IpAddr,
    headers: &axum::http::HeaderMap,
    params: &HashMap<String, String>,
    error: IssuerdError,
) -> Response {
    warn!(realm = %realm.id, error = %error, "PAR resolution failed");
    let mut details = HashMap::new();
    details.insert("error".to_string(), error.to_string());
    let event_client_id = oidc::resolve_oidc_event_client_id(
        state,
        &realm.id,
        params.get("client_id").map(String::as_str),
    )
    .await;
    oidc::emit_oidc_event(
        state,
        &realm.id,
        EventType::LoginError,
        ip,
        event_client_id,
        None,
        None,
        Some(error.to_string()),
        details,
    )
    .await;
    if let Some(response) = oidc::try_auth_error_redirect(state, realm_name, params, &error).await {
        return response;
    }
    if oidc::wants_html(headers) {
        let mut redirect = url::form_urlencoded::Serializer::new(String::new());
        redirect.append_pair("error", error.oauth_error_code().as_ref());
        redirect.append_pair("realm", realm_name);
        return axum::response::Redirect::to(&format!("/login.html?{}", redirect.finish()))
            .into_response();
    }
    (StatusCode::BAD_REQUEST, Json(oidc::error_response(&error))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;

    #[test]
    fn par_request_uri_prefix_detection() {
        assert!(is_par_request_uri("urn:ietf:params:oauth:request_uri:abc-123"));
        assert!(!is_par_request_uri("https://example.com/request.jwt"));
        assert!(!is_par_request_uri("urn:ietf:params:oauth:other:abc"));
        // Prefix-only value: recognized as PAR, rejected later as malformed.
        assert!(is_par_request_uri("urn:ietf:params:oauth:request_uri:"));
    }

    fn make_client() -> Client {
        Client {
            id: issuerd_core::ClientId::new("client-1").unwrap(),
            realm_id: RealmId::new("realm-1").unwrap(),
            client_id: issuerd_core::ClientIdentifier::new("client1").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: issuerd_core::ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: issuerd_core::ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: issuerd_core::Scope::empty(),
            optional_scopes: issuerd_core::Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        }
    }

    #[test]
    fn realm_and_client_require_par_flags() {
        let mut realm = Realm::default();
        assert!(!realm_requires_par(&realm));
        realm
            .attributes
            .insert(REALM_REQUIRE_PAR_ATTRIBUTE.to_string(), "true".to_string());
        assert!(realm_requires_par(&realm));
        realm
            .attributes
            .insert(REALM_REQUIRE_PAR_ATTRIBUTE.to_string(), "false".to_string());
        assert!(!realm_requires_par(&realm));

        let mut client = make_client();
        assert!(!client_requires_par(&client));
        client
            .attributes
            .insert(CLIENT_REQUIRE_PAR_ATTRIBUTE.to_string(), "true".to_string());
        assert!(client_requires_par(&client));
    }

    #[test]
    fn par_data_roundtrip() {
        let mut params = HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("redirect_uri".to_string(), "http://localhost:8080/cb".to_string());
        let data = ParData {
            client_id: "client1".to_string(),
            params,
        };
        let bytes = serde_json::to_vec(&data).unwrap();
        let back: ParData = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.client_id, "client1");
        assert_eq!(back.params["response_type"], "code");
    }

    #[tokio::test]
    async fn jar_validation_failure_uses_invalid_request_object() {
        let response = par_endpoint_error(&IssuerdError::InvalidRequestObject(
            "invalid request object".into(),
        ));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(json["error"], "invalid_request_object");
    }

    fn dpop_proof(state: &ServerState) -> (String, String) {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;

        let rng = ring::rand::SystemRandom::new();
        let document = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let jwk = serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "x": b64(pair.public_key().as_ref()),
        });
        let thumbprint = issuerd_token::jwk_thumbprint(&jwk).unwrap();
        let header = serde_json::json!({"alg": "EdDSA", "typ": "dpop+jwt", "jwk": jwk});
        let claims = serde_json::json!({
            "jti": issuerd_core::utils::generate_id(),
            "htm": "POST",
            "htu": format!("{}/realms/master/protocol/openid-connect/ext/par", state.config.issuer_url),
            "iat": issuerd_core::Timestamp::now().timestamp(),
        });
        let input = format!(
            "{}.{}",
            b64(&serde_json::to_vec(&header).unwrap()),
            b64(&serde_json::to_vec(&claims).unwrap()),
        );
        let proof = format!("{input}.{}", b64(pair.sign(input.as_bytes()).as_ref()));
        (proof, thumbprint)
    }

    #[tokio::test]
    async fn par_dpop_proof_and_jkt_binding_are_verified() {
        let state = Arc::new(ServerState::from_config(&ServerConfig::default()).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let mut client = state
            .storage
            .get_client_by_client_id(
                &realm.id,
                &issuerd_core::ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        client.redirect_uris =
            vec![issuerd_core::RedirectUri::new("http://localhost:8080/cb").unwrap()];
        state.storage.update_client(&realm.id, &client).await.unwrap();
        let base = format!(
            "client_id=admin-cli&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcb&response_type=code&scope=openid&code_challenge={}&code_challenge_method=S256",
            "a".repeat(43),
        );
        let params = serde_urlencoded::from_str(&format!("{base}&dpop_jkt=thumbprint")).unwrap();
        let auth_request = AuthorizationRequest::parse(&params).unwrap();
        auth_request.validate_with_mcp(&realm, &client, false).unwrap();
        let request = |requested_jkt: Option<&str>, include_proof: bool, duplicate: bool| {
            let state = state.clone();
            let base = base.clone();
            let requested_jkt = requested_jkt.map(str::to_string);
            async move {
                let (proof, thumbprint) = dpop_proof(&state);
                let requested_jkt = requested_jkt.unwrap_or(thumbprint);
                let mut body = format!("{base}&dpop_jkt={requested_jkt}");
                if duplicate {
                    body.push_str(&format!("&dpop_jkt={requested_jkt}"));
                }
                let mut headers = axum::http::HeaderMap::new();
                if include_proof {
                    headers.insert("dpop", proof.parse().unwrap());
                }
                par_handler(
                    State(state),
                    axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                    headers,
                    body,
                )
                .await
            }
        };

        let mismatch = request(Some("other-key"), true, false).await;
        assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(mismatch.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(json["error"], "invalid_request");

        let without_proof = request(None, false, false).await;
        assert_eq!(
            without_proof.status(),
            StatusCode::CREATED,
            "an explicit binding without a PAR proof is checked at token redemption"
        );

        let duplicate = request(None, true, true).await;
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);

        let accepted = request(None, true, false).await;
        if accepted.status() != StatusCode::CREATED {
            let body = axum::body::to_bytes(accepted.into_body(), usize::MAX).await.unwrap();
            panic!("matching DPoP PAR rejected: {}", String::from_utf8_lossy(&body));
        }
    }

    #[tokio::test]
    async fn par_proof_without_explicit_jkt_binds_the_stored_request() {
        let state = Arc::new(ServerState::from_config(&ServerConfig::default()).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let mut client = make_client();
        client.realm_id = realm.id.clone();
        client.public_client = true;
        client.redirect_uris =
            vec![issuerd_core::RedirectUri::new("http://localhost:8080/cb").unwrap()];
        state.storage.create_client(&realm.id, &client).await.unwrap();
        let (proof, thumbprint) = dpop_proof(&state);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("dpop", proof.parse().unwrap());
        let body = format!(
            "client_id=client1&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcb&response_type=code&scope=openid&code_challenge={}&code_challenge_method=S256",
            "a".repeat(43),
        );
        let response = par_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        let request_uri = body["request_uri"].as_str().unwrap();
        let request_id = request_uri.strip_prefix(PAR_REQUEST_URI_PREFIX).unwrap();
        let stored = state.cache.get(&par_cache_key(&realm.id, request_id)).await.unwrap().unwrap();
        let stored: ParData = serde_json::from_slice(&stored).unwrap();
        assert_eq!(stored.params.get("dpop_jkt"), Some(&thumbprint));
    }

    #[tokio::test]
    async fn oversized_pushed_request_is_rejected_before_cache_write() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let challenge = "a".repeat(43);
        let state_value = "x".repeat(70 * 1024);
        let body = format!(
            "client_id=admin-cli&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2F&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state={state_value}"
        );
        let response = par_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn expired_request_uri_is_rejected() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        // Insert an entry that expires almost immediately, then consume it
        // after expiry — the resolution must fail with invalid_request.
        let request_id = "expired-entry";
        let data = ParData {
            client_id: "admin-cli".to_string(),
            params: HashMap::new(),
        };
        state
            .cache
            .set(
                &par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_millis(1)),
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut params = HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
        let result = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await;
        let Err(resp) = result else {
            panic!("expired request_uri must be rejected");
        };
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid_request_uri");
    }

    #[tokio::test]
    async fn realm_require_par_rejects_plain_request() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let mut realm = state.resolve_realm("master").await.unwrap().unwrap();
        realm
            .attributes
            .insert(REALM_REQUIRE_PAR_ATTRIBUTE.to_string(), "true".to_string());

        let params = HashMap::new();
        let result = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn plain_request_passes_through_when_par_not_required() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        let mut params = HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        let (out, used_par) = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await
        .unwrap();
        assert!(!used_par);
        assert_eq!(out["response_type"], "code");
    }

    #[tokio::test]
    async fn fapi_plain_request_returns_invalid_request_to_registered_redirect() {
        let state = Arc::new(ServerState::from_config(&ServerConfig::default()).await.unwrap());
        let mut realm = state.resolve_realm("master").await.unwrap().unwrap();
        realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        let mut client = make_client();
        client.realm_id = realm.id.clone();
        client.redirect_uris =
            vec![issuerd_core::RedirectUri::new("https://client.example/callback").unwrap()];
        state.storage.create_client(&realm.id, &client).await.unwrap();
        let params = HashMap::from([
            ("client_id".to_string(), client.client_id.to_string()),
            ("redirect_uri".to_string(), "https://client.example/callback".to_string()),
            ("response_type".to_string(), "code".to_string()),
            ("state".to_string(), "expected-state".to_string()),
        ]);
        let response = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await
        .unwrap_err();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get(axum::http::header::LOCATION).unwrap();
        let location = url::Url::parse(location.to_str().unwrap()).unwrap();
        let query: HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(query.get("error").map(String::as_str), Some("invalid_request"));
        assert_eq!(query.get("state").map(String::as_str), Some("expected-state"));
        assert_eq!(
            query.get("iss").map(String::as_str),
            Some("http://localhost:8080/realms/master")
        );
    }

    #[tokio::test]
    async fn repeated_parameters_must_match_the_pushed_request() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let stored = HashMap::from([
            ("response_type".to_string(), "code".to_string()),
            ("scope".to_string(), "openid".to_string()),
            ("redirect_uri".to_string(), "http://localhost:8080/".to_string()),
            ("state".to_string(), "expected-state".to_string()),
        ]);
        let request_id = "matching-repeated-parameters";
        let data = ParData {
            client_id: "admin-cli".to_string(),
            params: stored.clone(),
        };
        state
            .cache
            .set(
                &par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
            )
            .await
            .unwrap();
        let mut params = stored.clone();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
        let (resolved, used_par) = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await
        .unwrap();
        assert!(used_par);
        assert_eq!(resolved, stored);

        for (key, value) in [
            ("state", "different-state"),
            ("redirect_uri", "https://attacker.example/callback"),
            ("unknown", "value"),
        ] {
            let request_id = format!("mismatched-{key}");
            state
                .cache
                .set(
                    &par_cache_key(&realm.id, &request_id),
                    serde_json::to_vec(&data).unwrap(),
                    Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
                )
                .await
                .unwrap();
            let mut params = stored.clone();
            params.insert("client_id".to_string(), "admin-cli".to_string());
            params
                .insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
            params.insert(key.to_string(), value.to_string());
            let result = resolve_par_params(
                &state,
                &realm,
                "master",
                &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &axum::http::HeaderMap::new(),
                params,
            )
            .await;
            assert!(result.is_err(), "{key} mismatch must be rejected");
        }
    }

    #[tokio::test]
    async fn unknown_request_uri_returns_protocol_error_to_registered_redirect() {
        let state = Arc::new(ServerState::from_config(&ServerConfig::default()).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let mut client = make_client();
        client.realm_id = realm.id.clone();
        client.redirect_uris =
            vec![issuerd_core::RedirectUri::new("https://client.example/callback").unwrap()];
        state.storage.create_client(&realm.id, &client).await.unwrap();
        let params = HashMap::from([
            ("client_id".to_string(), client.client_id.to_string()),
            ("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}missing")),
            ("redirect_uri".to_string(), "https://client.example/callback".to_string()),
            ("state".to_string(), "expected-state".to_string()),
        ]);
        let response = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await
        .unwrap_err();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get(axum::http::header::LOCATION).unwrap();
        let location = url::Url::parse(location.to_str().unwrap()).unwrap();
        let query: HashMap<_, _> = location.query_pairs().into_owned().collect();
        assert_eq!(query.get("error").map(String::as_str), Some("invalid_request_uri"));
        assert_eq!(query.get("state").map(String::as_str), Some("expected-state"));
    }

    #[tokio::test]
    async fn reuse_before_code_issuance_preserves_reference() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        let request_id = "once-only";
        let mut stored = HashMap::new();
        stored.insert("response_type".to_string(), "code".to_string());
        let data = ParData {
            client_id: "admin-cli".to_string(),
            params: stored,
        };
        state
            .cache
            .set(
                &par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
            )
            .await
            .unwrap();

        let make_params = || {
            let mut p = HashMap::new();
            p.insert("client_id".to_string(), "admin-cli".to_string());
            p.insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
            p
        };
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let first = resolve_par_params(
            &state,
            &realm,
            "master",
            &ip,
            &axum::http::HeaderMap::new(),
            make_params(),
        )
        .await;
        let (stored_params, used_par) = first.unwrap();
        assert!(used_par);
        assert_eq!(stored_params["response_type"], "code");

        let second = resolve_par_params(
            &state,
            &realm,
            "master",
            &ip,
            &axum::http::HeaderMap::new(),
            make_params(),
        )
        .await;
        assert!(second.is_ok(), "the same PAR must survive a browser preload");
        state
            .cache
            .get_and_delete(&par_cache_key(&realm.id, request_id))
            .await
            .unwrap()
            .expect("completion consumes the PAR reference");
        let after_completion = resolve_par_params(
            &state,
            &realm,
            "master",
            &ip,
            &axum::http::HeaderMap::new(),
            make_params(),
        )
        .await;
        assert!(after_completion.is_err());
    }

    #[tokio::test]
    async fn non_par_request_uri_passes_through_for_the_jar_branch() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        // A non-PAR request_uri is JAR-by-reference (OIDC Core §6.2): the PAR
        // resolver leaves the parameter map untouched for the JAR branch.
        let mut params = HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("request_uri".to_string(), "https://example.com/request.jwt".to_string());
        let result = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await;
        let (passed, used_par) = result.expect("a non-PAR request_uri passes through");
        assert!(!used_par);
        assert_eq!(passed["request_uri"], "https://example.com/request.jwt");
    }

    #[tokio::test]
    async fn empty_client_id_with_request_uri_is_rejected() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        // Even with a resolvable entry bound to the empty client id, an empty
        // `client_id` parameter next to a request_uri is malformed.
        let request_id = "empty-client-id";
        let data = ParData {
            client_id: String::new(),
            params: HashMap::new(),
        };
        state
            .cache
            .set(
                &par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
            )
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("client_id".to_string(), String::new());
        params.insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
        let result = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await;
        let Err(resp) = result else {
            panic!("an empty client_id must be rejected");
        };
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn client_id_mismatch_is_rejected() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let realm = state.resolve_realm("master").await.unwrap().unwrap();

        let request_id = "bound-to-other-client";
        let data = ParData {
            client_id: "other-client".to_string(),
            params: HashMap::new(),
        };
        state
            .cache
            .set(
                &par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_secs(PAR_TTL_SECS)),
            )
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("request_uri".to_string(), format!("{PAR_REQUEST_URI_PREFIX}{request_id}"));
        let result = resolve_par_params(
            &state,
            &realm,
            "master",
            &std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &axum::http::HeaderMap::new(),
            params,
        )
        .await;
        assert!(result.is_err());
    }
}
