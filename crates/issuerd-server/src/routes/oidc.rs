// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// OIDC/OAuth2 protocol endpoints: authorize, token, discovery, userinfo, logout, device, CIBA.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use issuerd_auth_flow::typestate::FlowOutput;
use issuerd_core::{
    AccessTokenClaims, AuthMethod, Challenge, ClientAuthenticatorType, ClientIdentifier, EventType,
    FlowStageId, IssuerdError, PkceCodeChallengeMethod, Realm, RealmId, SessionId, UserId,
    Username,
};
use issuerd_protocol::{
    authorization::{AuthorizationRequest, Prompt, ResponseMode, ResponseType},
    device::{DeviceAuthorizationRequest, DeviceAuthorizationResponse},
    discovery::DiscoveryResponse,
    introspection::{IntrospectionRequest, RevocationRequest},
    token::{GrantType, TokenRequest},
};
use tracing::{debug, error, info, instrument, warn};

use crate::{
    middleware::{proxy_ip::ClientIp, realm::ResolvedRealm},
    state::{default_browser_flow, ServerState},
};

pub(crate) async fn resolve_oidc_event_client_id(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    client_id: Option<&str>,
) -> Option<issuerd_core::ClientId> {
    let identifier = client_id.and_then(|value| ClientIdentifier::new(value).ok())?;
    match state.storage.get_client_by_client_id(realm_id, &identifier).await {
        Ok(client) => client.map(|client| client.id),
        Err(e) => {
            warn!(realm = %realm_id, error = %e, "audit event client resolution failed");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_oidc_event(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    event_type: issuerd_core::EventType,
    ip: &std::net::IpAddr,
    client_id: Option<issuerd_core::ClientId>,
    user_id: Option<issuerd_core::UserId>,
    session_id: Option<issuerd_core::SessionId>,
    error: Option<String>,
    details: std::collections::HashMap<String, String>,
) {
    // Local audit storage and the existing listener list honor `events_enabled`.
    // A realm re-read failure fails OPEN for audit persistence, but the legacy
    // listener list is unknown and therefore skipped. Webhook subscriptions are
    // independent of local audit retention and are always offered the event.
    let realm = match state.storage.get_realm(realm_id).await {
        Ok(realm) => realm,
        Err(e) => {
            warn!(realm = %realm_id, error = %e, "event gating: realm reload failed; recording event anyway");
            None
        }
    };
    let event = issuerd_core::Event {
        id: issuerd_core::EventId::new(issuerd_core::utils::generate_id()).unwrap(),
        realm_id: realm_id.clone(),
        event_time: issuerd_core::Timestamp::now(),
        event_type,
        ip_address: Some(*ip),
        client_id,
        user_id,
        session_id,
        error,
        details,
    };
    if realm.as_ref().is_none_or(|realm| realm.events_enabled) {
        if let Err(e) = state.storage.save_event(realm_id, &event).await {
            warn!(realm = %realm_id, error = %e, "audit event write failed");
        }
    }
    if let Some(realm) = realm.filter(|realm| realm.events_enabled) {
        for name in &realm.events_listeners {
            match state.event_listeners.get(name) {
                Some(listener) => {
                    if let Err(e) = listener.on_event(&event).await {
                        warn!(realm = %realm_id, listener = %name, error = %e, "event listener dispatch failed");
                    }
                }
                None => {
                    warn!(realm = %realm_id, listener = %name, "unknown event listener ignored")
                }
            }
        }
    }
    if let Err(e) =
        issuerd_storage::webhooks::publish_user_event(state.storage.as_ref(), &event).await
    {
        warn!(realm = %realm_id, error = %e, "webhook event publication failed");
    }
}

// ---------------------------------------------------------------------------
// Discovery & JWKS
// ---------------------------------------------------------------------------

pub async fn discovery_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
) -> Response {
    let realm_name = realm.unwrap_or_else(|| "master".to_string());
    // Tokens are issued with `iss = {issuer_url}/realms/{realm.name}` (see
    // TokenManager::issuer_for_realm), so discovery must advertise the same
    // issuer.
    match state.resolve_realm(&realm_name).await {
        Ok(Some(realm)) => {
            // Pre-rendered body cache: the document is a pure function of
            // the realm row, active signing-key set, and SPIFFE/mTLS capabilities
            // (see `discovery_cache`); validated per request, so realm edits,
            // key rotations, and capability changes take effect immediately.
            let keyset_gen = state.keyset_generation.load(std::sync::atomic::Ordering::Relaxed);
            if let Some(body) = crate::discovery_cache::read(&state, &realm, keyset_gen).await {
                return raw_json_response(body);
            }
            let mut discovery =
                DiscoveryResponse::for_realm(&state.config.issuer_url, realm.name.as_str())
                    .with_spiffe_client_auth(state.config.spiffe.enabled);
            if let Some(tls) = state.config.tls.as_ref() {
                let pki = tls.mtls.as_ref().is_some_and(|m| !m.allow_self_signed)
                    || tls.mtls_alias.as_ref().is_some_and(|m| !m.allow_self_signed);
                let self_signed = tls.mtls.as_ref().is_some_and(|m| m.allow_self_signed)
                    || tls.mtls_alias.as_ref().is_some_and(|m| m.allow_self_signed);
                discovery = discovery.with_mtls_client_auth(pki, self_signed);
                if let Some(alias) = tls.mtls_alias.as_ref() {
                    discovery = discovery.with_mtls_endpoint_aliases(
                        &state.config.issuer_url,
                        realm.name.as_str(),
                        alias.port,
                    );
                }
            }
            // RFC 9126 §5: advertise the realm's PAR policy (default false).
            discovery.require_pushed_authorization_requests =
                crate::routes::par::realm_requires_par(&realm);
            let fapi_profile = crate::fapi::profile(&realm);
            if fapi_profile != crate::fapi::FapiProfile::Disabled {
                discovery.response_types_supported =
                    vec![issuerd_protocol::authorization::ResponseType::Code];
                discovery.grant_types_supported = vec![
                    GrantType::AuthorizationCode,
                    GrantType::RefreshToken,
                    GrantType::ClientCredentials,
                ];
                discovery.authorization_grant_profiles_supported = None;
                discovery.request_object_signing_alg_values_supported = vec![
                    issuerd_core::Algorithm::Es256,
                    issuerd_core::Algorithm::EdDsa,
                ];
                discovery.token_endpoint_auth_signing_alg_values_supported = vec![
                    issuerd_core::Algorithm::Es256,
                    issuerd_core::Algorithm::EdDsa,
                ];
                discovery.dpop_signing_alg_values_supported = vec![
                    issuerd_core::Algorithm::Es256,
                    issuerd_core::Algorithm::EdDsa,
                ];
                for methods in [
                    &mut discovery.token_endpoint_auth_methods_supported,
                    &mut discovery.revocation_endpoint_auth_methods_supported,
                    &mut discovery.introspection_endpoint_auth_methods_supported,
                ] {
                    methods.retain(|method| {
                        matches!(
                            method,
                            issuerd_protocol::discovery::TokenEndpointAuthMethod::PrivateKeyJwt
                                | issuerd_protocol::discovery::TokenEndpointAuthMethod::TlsClientAuth
                                | issuerd_protocol::discovery::TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                        )
                    });
                }
                if fapi_profile == crate::fapi::FapiProfile::MessageSigning {
                    discovery.require_signed_request_object = Some(true);
                    discovery
                        .response_modes_supported
                        .retain(issuerd_protocol::authorization::ResponseMode::is_jwt_secured);
                }
            }
            // RFC 9396 §10: advertise the realm's supported
            // authorization-details types when the deployment pins them via
            // the `authorization_details_types` attribute. Unset = generic
            // mode (any type accepted) and the metadata stays omitted.
            if let Some(types) = realm.authorization_details_types() {
                discovery.authorization_details_types_supported = types;
            }
            // RFC 7591 §3: the registration endpoint is
            // advertised only for realms that opted in via the
            // `dynamic_client_registration_enabled` attribute.
            if realm.dynamic_client_registration_enabled() {
                discovery.registration_endpoint = Some(
                    issuerd_core::urls::RealmUrlBuilder::new(
                        &state.config.issuer_url,
                        realm.name.as_str(),
                    )
                    .expect("the configured base URL and a stored realm name form canonical URLs")
                    .path(&["clients-registrations", "openid-connect"]),
                );
            }
            // Advertise exactly the algorithms of the active
            // (server-global) signing keys. Any of them may sign this realm's
            // tokens depending on its `default_signature_algorithm` attribute.
            match state.crypto.active_signing_algorithms().await {
                Ok(algs) if !algs.is_empty() => {
                    let algs = if crate::fapi::enabled(&realm) {
                        algs.into_iter()
                            .filter(|alg| {
                                matches!(
                                    alg,
                                    issuerd_core::Algorithm::Es256 | issuerd_core::Algorithm::EdDsa
                                )
                            })
                            .collect()
                    } else {
                        algs
                    };
                    discovery.id_token_signing_alg_values_supported = algs.clone();
                    // JARM responses sign with the same key set.
                    discovery.authorization_signing_alg_values_supported = algs.clone();
                    // Signed userinfo (per-client `userinfo_signed_response_alg`)
                    // signs with the same key set.
                    discovery.userinfo_signing_alg_values_supported = algs;
                }
                _ => {}
            }
            match serde_json::to_vec(&discovery) {
                Ok(body) => {
                    crate::discovery_cache::write(&state, &realm, keyset_gen, &body).await;
                    raw_json_response(body)
                }
                Err(e) => {
                    error!(realm = %realm.id, error = %e, "discovery serialization failed");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "serialization_failed"})),
                    )
                        .into_response()
                }
            }
        }
        _ => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm_not_found"})))
            .into_response(),
    }
}

pub async fn certs_handler(State(state): State<Arc<ServerState>>) -> Response {
    match state.crypto.get_public_keys().await {
        Ok(jwks) => Json(jwks).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Authorization endpoint
// ---------------------------------------------------------------------------

fn default_anonymous_tag() -> String {
    "anonymous".to_string()
}

/// Cache key for a pending (in-flight) browser login flow.
///
/// Keyed by realm id and a cryptographically random per-flow id so concurrent
/// logins — in the same realm or across realms — can never share a slot.
pub(crate) const MAX_CACHED_AUTH_PAYLOAD_BYTES: usize = 64 * 1024;

pub(crate) fn pending_auth_cache_key(realm_id: &RealmId, flow_id: &str) -> String {
    format!("pending_auth:{}:{}", realm_id.0, flow_id)
}

/// Name of the correlation cookie that binds a pending login flow to the
/// browser that started it. One cookie per flow keeps multi-tab logins working.
pub(crate) fn flow_cookie_name(flow_id: &str) -> String {
    format!("issuerd_flow_{flow_id}")
}

/// Whether a request-supplied flow id has the shape of a server-minted one
/// (ASCII alphanumerics and `-`, at most 64 bytes) and may therefore name a
/// flow cookie. Path segments arrive percent-decoded, so an unchecked id could
/// carry `;`, `=` or spaces and inject `Set-Cookie` attributes (e.g. `Domain`).
pub(crate) fn is_valid_flow_id(flow_id: &str) -> bool {
    (1..=64).contains(&flow_id.len())
        && flow_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `Set-Cookie` value for the flow correlation cookie (matches the pending
/// entry's 10-minute TTL).
///
/// `secure` (pass [`crate::config::ServerConfig::secure_cookies`]) selects the
/// SameSite posture:
///
/// - TLS deployments get `SameSite=None; Secure`: the cookie must ride the
///   external IdP's `form_post` broker callback, which is a cross-site POST a
///   `Lax` cookie would be stripped from — without it the callback's
///   browser-correlation check could never pass for form_post IdPs. The
///   cookie is a presence-only marker for an unguessable flow id, so the
///   cross-site allowance does not weaken the CSRF binding.
/// - Plain-HTTP development rigs keep `SameSite=Lax` (browsers reject
///   `SameSite=None` without `Secure`). Their cross-site form_post broker
///   callbacks therefore arrive without the cookie and are refused — the
///   default query response mode is unaffected.
///
/// Deliberately NOT renamed to a `__Host-` prefix: that would harden against
/// cookie injection from sibling domains, but renaming any cookie breaks
/// in-flight login flows on upgrade unless a compat read path accepts both
/// names — deferred as follow-up work (same conclusion for the SSO and
/// remember-me cookies).
pub(crate) fn flow_cookie_header(flow_id: &str, secure: bool) -> String {
    let same_site = if secure {
        "SameSite=None; Secure"
    } else {
        "SameSite=Lax"
    };
    format!("{}=1; Path=/; HttpOnly; {same_site}; Max-Age=600", flow_cookie_name(flow_id))
}

/// Check whether the request carries the correlation cookie for `flow_id`.
pub(crate) fn has_flow_cookie(headers: &axum::http::HeaderMap, flow_id: &str) -> bool {
    let name = flow_cookie_name(flow_id);
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(';'))
        .any(|cookie| cookie.trim().split_once('=').is_some_and(|(n, _)| n == name))
}

/// Name of the per-realm SSO session cookie. Realm-ID scoped (UUIDs are
/// always cookie-name safe), so logging into one realm no longer clobbers
/// another realm's SSO session. Reads fall back to the legacy single
/// `issuerd_session` name for cookies minted before the switch.
pub(crate) fn session_cookie_name(realm_id: &RealmId) -> String {
    format!("issuerd_session_{realm_id}")
}

/// Name of the per-realm remember-me cookie (see [`session_cookie_name`]).
pub(crate) fn remember_cookie_name(realm_id: &RealmId) -> String {
    format!("issuerd_remember_{realm_id}")
}

/// Whether `name` is a valid RFC 6265 cookie-name component: RFC 7230 token
/// chars only. `RealmName` allows characters browsers reject in cookie names
/// (`;`, `,`, `"`, whitespace, …) — a Set-Cookie with such a name is silently
/// dropped, which would strand the session-state companion cookie.
fn is_cookie_token_safe(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
        })
}

/// Name of the per-realm session-state companion cookie (OIDC Session
/// Management 1.0). Realm-NAME scoped (the `check_session_iframe` route
/// resolves realms by name) when the name is cookie-safe; otherwise falls
/// back to the realm id (a UUID — always cookie-name safe).
pub(crate) fn session_state_cookie_name(realm: &Realm) -> String {
    let name = realm.name.as_str();
    if is_cookie_token_safe(name) {
        format!("issuerd_session_state_{name}")
    } else {
        format!("issuerd_session_state_{}", realm.id)
    }
}

/// `Set-Cookie` value for the session-state companion cookie. NOT HttpOnly —
/// the OP iframe's JS reads it (`document.cookie`). `SameSite=None; Secure`
/// under TLS so the RP's cross-site iframe context keeps it; plain-HTTP
/// development rigs keep `SameSite=Lax` (browsers reject `SameSite=None`
/// without `Secure`).
pub(crate) fn session_state_cookie_header(
    realm: &Realm,
    session_state: &str,
    secure: bool,
) -> String {
    let same_site = if secure {
        "SameSite=None; Secure"
    } else {
        "SameSite=Lax"
    };
    format!("{}={session_state}; Path=/; {same_site}", session_state_cookie_name(realm))
}

/// `Set-Cookie` clear for the companion cookie. The SameSite/Secure posture
/// matches the write so the browser honors the clear in the same contexts.
pub(crate) fn session_state_cookie_clear(realm: &Realm, secure: bool) -> String {
    let same_site = if secure {
        "SameSite=None; Secure"
    } else {
        "SameSite=Lax"
    };
    format!("{}=; Path=/; Max-Age=0; {same_site}", session_state_cookie_name(realm))
}

/// Append the session-state companion-cookie clear to a logout response
/// (OIDC Session Management 1.0): after a logout the RP iframe's next poll
/// must answer "changed". Teardowns with no response channel (admin session
/// delete, SSO idle cleanup) leave the cookie stale by design — the next
/// browser-present logout or login refreshes it.
pub(crate) fn with_session_state_cleared(
    mut resp: Response,
    realm: &Realm,
    secure: bool,
) -> Response {
    if let Ok(v) = axum::http::HeaderValue::from_str(&session_state_cookie_clear(realm, secure)) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
    }
    resp
}

/// Look up a realm-scoped cookie value: the per-realm name first, then the
/// legacy single-name variant used before the switch.
pub(crate) fn find_realm_cookie(
    headers: &axum::http::HeaderMap,
    realm_id: &RealmId,
    legacy_name: &str,
) -> Option<String> {
    let per_realm = format!("{legacy_name}_{realm_id}");
    let mut legacy = None;
    for cookie in headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(';'))
    {
        let Some((name, value)) = cookie.trim().split_once('=') else {
            continue;
        };
        if name == per_realm {
            return Some(value.to_string());
        }
        if name == legacy_name {
            legacy = Some(value.to_string());
        }
    }
    legacy
}

/// Collect both cookie generations for revocation, rather than selecting only
/// the preferred one for authentication.
fn realm_cookie_values(
    headers: &axum::http::HeaderMap,
    realm_id: &RealmId,
    legacy_name: &str,
) -> Vec<String> {
    let per_realm = format!("{legacy_name}_{realm_id}");
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(name, _)| *name == legacy_name || *name == per_realm)
        .map(|(_, value)| value.to_string())
        .collect()
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingAuthData {
    pub realm_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<issuerd_core::Nonce>,
    pub response_type: String,
    pub code_challenge: Option<issuerd_core::Base64Url>,
    pub code_challenge_method: Option<issuerd_core::PkceCodeChallengeMethod>,
    pub ip_address: Option<std::net::IpAddr>,
    pub execution_id: FlowStageId,
    pub acr_values: Vec<String>,
    pub claims: Option<serde_json::Value>,
    #[serde(default = "default_anonymous_tag")]
    pub _typestate_tag: String,
    /// Number of failed login attempts for this pending auth flow. Used to
    /// break redirect loops when the same error repeats.
    #[serde(default)]
    pub attempt_count: u8,
    /// Remember-me checkbox state captured at the login POST (already ANDed
    /// with the realm toggle), or the remember-cookie provenance flag on the
    /// SSO re-authentication path.
    #[serde(default)]
    pub remember_me: bool,
    /// User bound to the paused flow when a second-factor challenge pauses
    /// AFTER a successful first factor. `None` while the flow is
    /// still anonymous (initial login-form challenge).
    #[serde(default)]
    pub user_id: Option<String>,
    /// `prompt=consent` from the original authorization request:
    /// forces the consent page even when a stored grant already covers the
    /// requested scopes.
    #[serde(default)]
    pub prompt_consent: bool,
    /// UI locale resolved from `ui_locales` / `Accept-Language` / the realm
    /// default at the start of the flow; `None` = not resolved
    /// (legacy cache entries, non-browser callers).
    #[serde(default)]
    pub locale: Option<String>,
    /// `response_mode` requested by the client; `None` = the
    /// spec default for the response type applies. Drives the final
    /// authorization-response packaging (query/fragment/form_post/JARM) on
    /// every continuation path.
    #[serde(default)]
    pub response_mode: Option<ResponseMode>,
    /// RAR authorization details granted by this authorization request (RFC
    /// 9396 §2); carried verbatim through every continuation into
    /// the authorization code.
    #[serde(default)]
    pub authorization_details: Option<Vec<serde_json::Value>>,
    /// Resource indicator granted by this authorization request (RFC 8707
    /// §2); carried verbatim through every continuation into the
    /// authorization code.
    #[serde(default)]
    pub resource: Option<String>,
    /// DPoP authorization-code binding from the authorization request (RFC 9449 §10).
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// PAR reference to consume when this flow successfully issues a code.
    #[serde(default)]
    pub par_request_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuthCodeData {
    #[serde(default)]
    pub realm_id: String,
    pub user_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<issuerd_core::Nonce>,
    pub code_challenge: Option<issuerd_core::Base64Url>,
    pub code_challenge_method: Option<issuerd_core::PkceCodeChallengeMethod>,
    pub session_id: Option<String>,
    pub auth_time: Option<issuerd_core::Timestamp>,
    pub acr_values: Vec<String>,
    pub claims: Option<serde_json::Value>,
    /// RAR authorization details attached to the grant.
    /// `#[serde(default)]` keeps codes minted before a rolling upgrade
    /// (auth-code TTL window) deserializable.
    #[serde(default)]
    pub authorization_details: Option<Vec<serde_json::Value>>,
    /// RFC 8707 resource indicator attached to the grant; `#[serde(default)]`
    /// for the same rolling-upgrade window as `authorization_details`.
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

impl AuthCodeData {
    /// Build from a paused/resumed login flow after successful authentication.
    pub(crate) fn from_pending(
        pending: &PendingAuthData,
        user_id: &issuerd_core::UserId,
        session_id: &issuerd_core::SessionId,
        auth_time: issuerd_core::Timestamp,
    ) -> Self {
        Self {
            realm_id: pending.realm_id.clone(),
            user_id: user_id.0.clone(),
            client_id: pending.client_id.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            scope: pending.scope.clone(),
            state: pending.state.clone(),
            nonce: pending.nonce.clone(),
            code_challenge: pending.code_challenge.clone(),
            code_challenge_method: pending.code_challenge_method,
            session_id: Some(session_id.0.clone()),
            auth_time: Some(auth_time),
            acr_values: pending.acr_values.clone(),
            claims: pending.claims.clone(),
            authorization_details: pending.authorization_details.clone(),
            resource: pending.resource.clone(),
            dpop_jkt: pending.dpop_jkt.clone(),
        }
    }
}

fn auth_code_cache_key(realm_id: &str, code: &str) -> String {
    format!("auth_code:{realm_id}:{code}")
}

/// Persist an authorization code for the token endpoint under its realm-scoped
/// `auth_code:{realm}:{code}` key.
///
/// `ttl` is the code's redemption window — callers pass
/// [`crate::config::OAuthConfig::auth_code_ttl`] (`[oauth]
/// auth_code_ttl_secs`, optionally overridden per realm).
///
/// Fail-closed: the cache write must be confirmed before the code leaves the
/// server — a code that was never persisted can never be exchanged, so the
/// caller must surface the error instead of emitting the code.
pub(crate) async fn store_auth_code(
    cache: &Arc<dyn issuerd_core::DistributedCache>,
    code: &str,
    data: &AuthCodeData,
    ttl: std::time::Duration,
) -> Result<(), IssuerdError> {
    RealmId::new(&data.realm_id)
        .map_err(|_| IssuerdError::InvalidRequest("authorization code realm is invalid".into()))?;
    // Serialization cannot fail: every field is a plain String/Option/Vec.
    let value = serde_json::to_vec(data).unwrap();
    cache.set(&auth_code_cache_key(&data.realm_id, code), value, Some(ttl)).await
}

/// Fail-closed surface for a failed [`store_auth_code`] write on the
/// redirect-based login paths: ERROR log plus `login_error` event, then
/// package `temporarily_unavailable` as an authorization error redirect
/// (RFC 6749 §4.1.2.1 — the redirect URI was validated when the flow
/// started). The authorization code is never emitted.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn auth_code_store_failure(
    state: &Arc<ServerState>,
    realm: &issuerd_core::Realm,
    client: &issuerd_core::Client,
    user_id: &issuerd_core::UserId,
    session_id: &issuerd_core::SessionId,
    ip: &std::net::IpAddr,
    pending: &PendingAuthData,
    error: &IssuerdError,
) -> Response {
    error!(realm = %realm.id, client_id = %client.log_label(), error = %error, "failed to persist authorization code");
    let mut details = std::collections::HashMap::new();
    details.insert("error".to_string(), "temporarily_unavailable".to_string());
    emit_oidc_event(
        state,
        &realm.id,
        EventType::LoginError,
        ip,
        Some(client.id.clone()),
        Some(user_id.clone()),
        Some(session_id.clone()),
        Some("temporarily_unavailable".to_string()),
        details,
    )
    .await;
    crate::routes::auth_response::oauth_error_redirect(
        state,
        &pending.redirect_uri,
        &IssuerdError::TemporarilyUnavailable,
        pending.state.as_deref(),
        &crate::routes::auth_response::ResponsePackaging::from_pending(realm, pending),
    )
    .await
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UsedAuthCode {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix expiry of the issued access token — sizes the revocation TTL so
    /// the marker cannot expire before the token it invalidates.
    pub access_exp: u64,
    /// Unix expiry of the issued refresh token, if one was issued.
    pub refresh_exp: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceCodeData {
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub realm_id: String,
    pub scope: Vec<String>,
    pub user_id: Option<String>,
    pub authorized: bool,
    pub last_polled_at: Option<issuerd_core::Timestamp>,
    /// Absolute expiry; polling must not extend it.
    pub expires_at: issuerd_core::Timestamp,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct CibaAuthReqData {
    pub auth_req_id: String,
    pub client_id: String,
    pub realm_id: String,
    pub scope: Vec<String>,
    pub user_id: Option<String>,
    pub authorized: bool,
    pub denied: bool,
    pub binding_message: Option<String>,
    pub client_notification_token: Option<String>,
    pub last_polled_at: Option<issuerd_core::Timestamp>,
    /// Absolute expiry; polling/approval must not extend it.
    pub expires_at: issuerd_core::Timestamp,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub operation: Option<issuerd_mcp::step_up::PendingOperation>,
    #[serde(default)]
    pub requested_acr_values: Option<Vec<String>>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub approval_auth_time: Option<i64>,
    #[serde(default)]
    pub approval_acr: Option<String>,
    #[serde(default)]
    pub approval_amr: Option<Vec<String>>,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default = "default_ciba_poll_interval")]
    pub poll_interval_secs: u64,
}

fn default_ciba_poll_interval() -> u64 {
    5
}

/// Remaining TTL for a device/CIBA cache entry, or `None` once expired.
pub(crate) fn remaining_ttl(expires_at: issuerd_core::Timestamp) -> Option<std::time::Duration> {
    std::time::Duration::try_from(expires_at - issuerd_core::Timestamp::now()).ok()
}

/// Registration-page counterpart of the login-page challenge redirect: when
/// the authorize request carries the `registration=true` hint and the realm
/// allows self-registration, the browser is sent to the registration form
/// with the paused flow's execution id instead of the login page. The
/// registration POST resumes the flow afterwards (see `registration.rs`).
fn register_challenge_location(realm_name: &str, flow_id: &str) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("execution_id", flow_id);
    format!("/realms/{realm_name}/login/register?{}", ser.finish())
}

/// Build a redirect URL appending parameters either in the query string or fragment.
pub(crate) fn build_redirect_url(
    base: &str,
    params: &[(&str, &str)],
    use_fragment: bool,
) -> String {
    let mut url = base.to_string();
    let mut pairs = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        pairs.append_pair(k, v);
    }
    let encoded = pairs.finish();
    if use_fragment {
        url.push('#');
        url.push_str(&encoded);
    } else if url.contains('?') {
        url.push('&');
        url.push_str(&encoded);
    } else {
        url.push('?');
        url.push_str(&encoded);
    }
    url
}

/// Try to look up the client and validate the redirect URI so we can redirect safely.
/// Per RFC 6749 §4.1.2.1, an error MUST NOT be redirected to a missing or
/// unregistered redirect_uri — and the OIDC conformance suite explicitly rejects
/// falling back to a default/registered redirect_uri in that case
/// (`oidcc-ensure-request-object-with-redirect-uri`), so we return `None` and let
/// the caller render an error page instead.
///
/// Even on this pre-parse error path an explicitly requested (and parseable)
/// `response_mode` is honored: a request missing `response_type`
/// but carrying `response_mode=form_post` gets its error POSTed to the client —
/// the Form Post OP conformance module (`oidcc-response-type-missing`) requires
/// exactly that. JARM works here too: the realm and the client's redirect_uri
/// are both validated by this point.
pub(crate) async fn try_auth_error_redirect(
    state: &Arc<ServerState>,
    realm_name: &str,
    params: &HashMap<String, String>,
    error: &IssuerdError,
) -> Option<Response> {
    let client_id = params.get("client_id")?;
    let redirect_uri = params.get("redirect_uri")?;
    let redirect_uri = redirect_uri.parse::<url::Url>().ok()?;
    let realm = state.resolve_realm(realm_name).await.ok()??;
    let client_identifier = match ClientIdentifier::new(client_id) {
        Ok(id) => id,
        Err(_) => return None,
    };
    let client = match state.storage.get_client_by_client_id(&realm.id, &client_identifier).await {
        Ok(Some(c)) => c,
        _ => return None,
    };
    let strict_mcp = state.config.mcp.enabled && params.contains_key("resource");
    let redirect_registered = client.redirect_uris.iter().any(|registered| {
        if strict_mcp {
            registered.matches_mcp(redirect_uri.as_str())
        } else {
            registered.matches(redirect_uri.as_str())
        }
    });
    if !redirect_registered {
        return None;
    }
    let requested_mode = params.get("response_mode").and_then(|s| s.parse::<ResponseMode>().ok());
    let default_fragment = params
        .get("response_type")
        .and_then(|s| s.parse::<ResponseType>().ok())
        .is_some_and(|rt| rt.default_response_mode_is_fragment());
    let packaging = crate::routes::auth_response::ResponsePackaging {
        realm: &realm,
        client_id: client.client_id.as_str(),
        requested_mode,
        default_fragment,
    };
    Some(
        crate::routes::auth_response::oauth_error_redirect(
            state,
            redirect_uri.as_ref(),
            error,
            params.get("state").map(|s| s.as_str()),
            &packaging,
        )
        .await,
    )
}

/// Check whether the request appears to come from a browser (Accept: text/html).
pub(crate) fn wants_html(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/html"))
        .unwrap_or(false)
}

pub(crate) async fn resolve_session_from_cookie(
    state: &Arc<ServerState>,
    headers: &axum::http::HeaderMap,
    realm: &issuerd_core::Realm,
) -> Option<issuerd_core::UserSession> {
    let realm_id = &realm.id;
    let cookie_value = find_realm_cookie(headers, realm_id, "issuerd_session")?;
    tracing::debug!("resolve_session_from_cookie: found issuerd_session cookie");

    let validated = match state.token_service.validate_sso_session_token(&cookie_value) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(error = %e, "resolve_session_from_cookie: token validation failed");
            return None;
        }
    };

    // Verify the cookie belongs to the requested realm. Issuers are
    // realm-NAME based, so compare against the realm name.
    let issuer_realm =
        issuerd_core::typestate::extract_realm_from_issuer(validated.claims.iss.as_str());
    if !issuer_matches_realm(validated.claims.iss.as_str(), realm.name.as_str()) {
        tracing::debug!(
            issuer_realm = ?issuer_realm,
            realm = %realm.name,
            "resolve_session_from_cookie: cookie issuer realm does not match requested realm"
        );
        return None;
    }

    tracing::debug!(session_id = ?validated.claims.sid, "resolve_session_from_cookie: token validated");
    let sid = validated.claims.sid?;
    let session = state.storage.get_user_session(realm_id, &sid).await.ok().flatten()?;
    tracing::debug!("resolve_session_from_cookie: session lookup succeeded");

    // Offline sessions are not SSO sessions: they back offline
    // refresh tokens only. Never resolve them from a browser cookie — and in
    // particular never delete them via the SSO idle check below.
    if session.offline {
        return None;
    }
    match state.storage.get_user(realm_id, &session.user_id).await {
        Ok(Some(user)) if user.enabled => {}
        _ => return None,
    }

    // SSO idle-timeout enforcement: remembered sessions get the realm's
    // (longer) remember-me idle window, plain sessions the SSO idle window.
    let idle_secs = if session.remember_me {
        realm.remember_me_session_idle_secs.get()
    } else {
        realm.sso_session_idle_timeout.get()
    };
    let idle = time::Duration::seconds(idle_secs as i64);
    if issuerd_core::Timestamp::now() - session.last_session_refresh > idle {
        debug!(realm = %realm_id, session_id = %session.id, "SSO session idle timeout exceeded; deleting session");
        let _ = state.storage.delete_user_session(realm_id, &session.id).await;
        crate::session_cache::invalidate_session(state, realm_id, &session.id).await;
        return None;
    }
    Some(session)
}

fn no_store_auth_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
        .headers_mut()
        .insert(axum::http::header::PRAGMA, axum::http::HeaderValue::from_static("no-cache"));
    response
}

pub async fn auth_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    no_store_auth_response(handle_auth_request(state, realm, ip, headers, params, 1).await)
}

/// Production GET wrapper that retains raw-query multiplicity before `Query`
/// collapses repeated keys. The original handler remains for direct callers.
pub async fn auth_handler_with_resource_count(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let resource_count =
        issuerd_protocol::resource::resource_parameter_count(uri.query().unwrap_or(""));
    if resource_count <= 1 {
        return auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(realm)),
            axum::extract::Extension(ClientIp(ip)),
            headers,
            Query(params),
        )
        .await;
    }
    no_store_auth_response(
        handle_auth_request(state, realm, ip, headers, params, resource_count).await,
    )
}

pub async fn auth_handler_post(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    Query(query_params): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let mut params: HashMap<String, String> = match serde_urlencoded::from_str(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };
    // Merge query parameters; body parameters take precedence.
    for (k, v) in query_params {
        params.entry(k).or_insert(v);
    }
    no_store_auth_response(handle_auth_request(state, realm, ip, headers, params, 1).await)
}

/// Production POST wrapper covering duplicates across both query and body.
pub async fn auth_handler_post_with_resource_count(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    Query(query_params): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let resource_count =
        issuerd_protocol::resource::resource_parameter_count(uri.query().unwrap_or(""))
            + issuerd_protocol::resource::resource_parameter_count(&body);
    if resource_count <= 1 {
        return auth_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(realm)),
            axum::extract::Extension(ClientIp(ip)),
            headers,
            Query(query_params),
            body,
        )
        .await;
    }
    let mut params: HashMap<String, String> = match serde_urlencoded::from_str(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };
    for (k, v) in query_params {
        params.entry(k).or_insert(v);
    }
    no_store_auth_response(
        handle_auth_request(state, realm, ip, headers, params, resource_count).await,
    )
}

#[instrument(skip(state, headers, params, ip), fields(realm = ?realm))]
async fn handle_auth_request(
    state: Arc<ServerState>,
    realm: Option<String>,
    ip: std::net::IpAddr,
    headers: axum::http::HeaderMap,
    params: HashMap<String, String>,
    resource_count: usize,
) -> Response {
    let realm_name = match realm {
        Some(r) => r,
        None => {
            if wants_html(&headers) {
                return Redirect::to("/login.html?error=missing_realm").into_response();
            }
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };

    // Look up realm by name so we have the correct realm ID for storage queries.
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            if wants_html(&headers) {
                let mut redirect = url::form_urlencoded::Serializer::new(String::new());
                redirect.append_pair("error", "realm_not_found");
                redirect.append_pair("realm", &realm_name);
                return Redirect::to(&format!("/login.html?{}", redirect.finish())).into_response();
            }
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm not found"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };
    let realm_id = realm.id.clone();

    // PAR (RFC 9126): a `request_uri` reference resolves into the
    // stored pushed authorization request before normal parsing; the realm's
    // require-PAR policy is enforced when no `request_uri` is present.
    let par_request_id = params
        .get("request_uri")
        .and_then(|uri| uri.strip_prefix(crate::routes::par::PAR_REQUEST_URI_PREFIX))
        .map(str::to_string);
    let (params, used_par) = match crate::routes::par::resolve_par_params(
        &state,
        &realm,
        &realm_name,
        &ip,
        &headers,
        params,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let par_request_id = used_par.then_some(par_request_id).flatten();

    // JAR (RFC 9101): a signed Request Object carries the
    // authorization request — inline via `request`, or by reference via a
    // client-registered `request_uri` (OIDC Core §6.2: fetched SSRF-guarded,
    // then taking the exact same validation + merge path). The two parameters
    // never combine (RFC 9101 §4). Failures render an error page/JSON —
    // nothing inside an unvalidated object (including redirect_uri) may be
    // trusted, so no client redirect is possible.
    if params.contains_key("request") && params.contains_key("request_uri") {
        return crate::routes::jar::jar_resolution_error(
            &state,
            &realm,
            &realm_name,
            &ip,
            &headers,
            &params,
            IssuerdError::InvalidRequest(
                "the request and request_uri parameters are mutually exclusive".into(),
            ),
        )
        .await;
    }
    let params = if params.contains_key("request") || params.contains_key("request_uri") {
        let jar_result = async {
            let client_id_str = params.get("client_id").cloned().ok_or_else(|| {
                IssuerdError::InvalidRequest(
                    "client_id is required with the request parameter".into(),
                )
            })?;
            let identifier = ClientIdentifier::new(&client_id_str)?;
            let client = state
                .storage
                .get_client_by_client_id(&realm_id, &identifier)
                .await?
                .ok_or_else(|| IssuerdError::InvalidRequest("unknown client".into()))?;
            match params.get("request_uri") {
                // By reference: fetch the object from the client-registered
                // URI, then run the shared inline-object path.
                Some(uri) => {
                    let object =
                        crate::routes::jar::fetch_request_uri(&state, &client, uri).await?;
                    let mut with_object = params.clone();
                    with_object.remove("request_uri");
                    with_object.insert("request".to_string(), object);
                    crate::routes::jar::extract_request_object_params(
                        &state,
                        &realm,
                        &client,
                        &with_object,
                    )
                    .await
                }
                None => {
                    crate::routes::jar::extract_request_object_params(
                        &state, &realm, &client, &params,
                    )
                    .await
                }
            }
        }
        .await;
        match jar_result {
            Ok(p) => p,
            Err(e) => {
                return crate::routes::jar::jar_resolution_error(
                    &state,
                    &realm,
                    &realm_name,
                    &ip,
                    &headers,
                    &params,
                    e,
                )
                .await;
            }
        }
    } else {
        params
    };

    let auth_req =
        match issuerd_protocol::resource::validate_resource_parameter_count(resource_count)
            .and_then(|()| AuthorizationRequest::parse(&params))
        {
            Ok(r) => r,
            Err(e) => {
                if let Some(resp) = try_auth_error_redirect(&state, &realm_name, &params, &e).await
                {
                    let event_client_id = resolve_oidc_event_client_id(
                        &state,
                        &realm_id,
                        params.get("client_id").map(String::as_str),
                    )
                    .await;
                    let mut details = std::collections::HashMap::new();
                    details.insert("error".to_string(), e.to_string());
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::LoginError,
                        &ip,
                        event_client_id,
                        None,
                        None,
                        Some(e.to_string()),
                        details,
                    )
                    .await;
                    return resp;
                }
                if wants_html(&headers) {
                    let mut redirect = url::form_urlencoded::Serializer::new(String::new());
                    redirect.append_pair("error", e.oauth_error_code().as_ref());
                    redirect.append_pair("realm", &realm_name);
                    if let Some(desc) = params.get("error_description") {
                        redirect.append_pair("error_description", desc);
                    }
                    return Redirect::to(&format!("/login.html?{}", redirect.finish()))
                        .into_response();
                }
                return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
            }
        };

    // Resolve the UI locale once per flow (`ui_locales` beats
    // `Accept-Language` beats the realm default) and pin it on every pending
    // entry this request creates so continuation pages render in the same
    // language.
    let resolved_locale = crate::i18n::resolve_locale(
        &realm,
        &auth_req.ui_locales,
        headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()),
    );

    let client = match state.storage.get_client_by_client_id(&realm_id, &auth_req.client_id).await {
        // Disabled clients are rejected exactly like unknown ones (Keycloak
        // blocks disabled clients at every endpoint).
        Ok(Some(c)) if c.enabled => c,
        Ok(_) => {
            if wants_html(&headers) {
                let mut redirect = url::form_urlencoded::Serializer::new(String::new());
                redirect.append_pair("error", "invalid_client");
                redirect.append_pair("realm", &realm_name);
                return Redirect::to(&format!("/login.html?{}", redirect.finish())).into_response();
            }
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid client"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };

    if let Err(e) = auth_req
        .validate_with_mcp(&realm, &client, state.config.mcp.enabled)
        .and_then(|()| crate::fapi::validate_authorization_request(&realm, &client, &auth_req))
        .and_then(|()| {
            // RFC 8707 §2.1: a present `resource` must be on the server's
            // allowlist (fail-closed; gated on `[mcp] enabled`).
            crate::routes::protected_resource::validate_resource_param(
                &state.config,
                realm.name.as_str(),
                auth_req.resource.as_deref(),
            )
        })
    {
        warn!(realm = %realm_id, client_id = %crate::spiffe_client::pseudonymous_client_id(&auth_req.client_id), error = %e, "authorization request validation failed");
        let mut details = std::collections::HashMap::new();
        details.insert("error".to_string(), e.to_string());
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::LoginError,
            &ip,
            Some(client.id.clone()),
            None,
            None,
            Some(e.to_string()),
            details,
        )
        .await;
        // Per RFC 6749 §4.1.2.1 / OIDC Core 3.1.2.1, when the redirect_uri is not
        // registered for the client the error MUST NOT be sent via redirect — not to
        // the requested URI, and not to a default registered URI either (the OIDC
        // conformance suite rejects both: oidcc-ensure-registered-redirect-uri and
        // oidcc-ensure-request-object-with-redirect-uri). Render an error instead.
        // Other validation failures (scope, response_type, ...) still redirect to the
        // requested redirect_uri, which is known to be registered at that point.
        let strict_mcp = state.config.mcp.enabled && auth_req.resource.is_some();
        let redirect_registered = client.redirect_uris.iter().any(|registered| {
            if strict_mcp {
                registered.matches_mcp(auth_req.redirect_uri.as_str())
            } else {
                registered.matches(auth_req.redirect_uri.as_str())
            }
        });
        if !redirect_registered {
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
        return crate::routes::auth_response::oauth_error_redirect(
            &state,
            auth_req.redirect_uri.as_ref(),
            &e,
            auth_req.state.as_deref(),
            &crate::routes::auth_response::ResponsePackaging::from_request(
                &realm,
                client.client_id.as_str(),
                &auth_req,
            ),
        )
        .await;
    }

    // Only bare `token` (OAuth2-only, never part of an OIDC flow) is rejected
    // among the parseable response types; every implicit/hybrid combination
    // is implemented. The redirect target is safe here: `validate` already
    // verified the redirect_uri is registered on this client.
    match &auth_req.response_type {
        ResponseType::Code
        | ResponseType::IdToken
        | ResponseType::IdTokenToken
        | ResponseType::CodeIdToken
        | ResponseType::CodeToken
        | ResponseType::CodeIdTokenToken => {}
        unsupported => {
            let e = IssuerdError::UnsupportedResponseType;
            warn!(realm = %realm_id, client_id = %crate::spiffe_client::pseudonymous_client_id(&auth_req.client_id), response_type = %unsupported.as_str(), "unsupported response_type requested");
            let mut details = std::collections::HashMap::new();
            details.insert("error".to_string(), e.to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::LoginError,
                &ip,
                Some(client.id.clone()),
                None,
                None,
                Some(e.to_string()),
                details,
            )
            .await;
            return crate::routes::auth_response::oauth_error_redirect(
                &state,
                auth_req.redirect_uri.as_ref(),
                &e,
                auth_req.state.as_deref(),
                &crate::routes::auth_response::ResponsePackaging::from_request(
                    &realm,
                    client.client_id.as_str(),
                    &auth_req,
                ),
            )
            .await;
        }
    }

    // OIDC Core §3.2.2.1/§3.3.2.1: response types that issue an ID token
    // straight from the authorization endpoint (implicit + hybrid) REQUIRE a
    // nonce — it is the replay binding the pure code flow gets from the
    // back-channel code redemption. `code` and `code token` stay
    // nonce-optional. The realm's `compat.nonceless_hybrid` attribute opts
    // back into the pre-tightening behavior during the deprecation window.
    if auth_req.response_type.has_id_token()
        && auth_req.nonce.is_none()
        && !realm.compat_nonceless_hybrid()
    {
        let e = IssuerdError::InvalidRequest(
            "nonce is required for implicit and hybrid response types".into(),
        );
        warn!(realm = %realm_id, client_id = %crate::spiffe_client::pseudonymous_client_id(&auth_req.client_id), response_type = %auth_req.response_type.as_str(), "missing nonce for id_token-bearing response type");
        let mut details = std::collections::HashMap::new();
        details.insert("error".to_string(), e.to_string());
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::LoginError,
            &ip,
            Some(client.id.clone()),
            None,
            None,
            Some(e.to_string()),
            details,
        )
        .await;
        return crate::routes::auth_response::oauth_error_redirect(
            &state,
            auth_req.redirect_uri.as_ref(),
            &e,
            auth_req.state.as_deref(),
            &crate::routes::auth_response::ResponsePackaging::from_request(
                &realm,
                client.client_id.as_str(),
                &auth_req,
            ),
        )
        .await;
    }

    // RFC 9126 §6: a client pinned to PAR may not start a plain authorization
    // request. `validate` already verified the redirect_uri is registered, so
    // the error can be safely redirected.
    if !used_par && crate::routes::par::client_requires_par(&client) {
        let e = IssuerdError::InvalidRequest(
            "client is required to use pushed authorization requests".into(),
        );
        warn!(realm = %realm_id, client_id = %crate::spiffe_client::pseudonymous_client_id(&auth_req.client_id), "client requires PAR but sent a plain authorization request");
        let mut details = std::collections::HashMap::new();
        details.insert("error".to_string(), e.to_string());
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::LoginError,
            &ip,
            Some(client.id.clone()),
            None,
            None,
            Some(e.to_string()),
            details,
        )
        .await;
        return crate::routes::auth_response::oauth_error_redirect(
            &state,
            auth_req.redirect_uri.as_ref(),
            &e,
            auth_req.state.as_deref(),
            &crate::routes::auth_response::ResponsePackaging::from_request(
                &realm,
                client.client_id.as_str(),
                &auth_req,
            ),
        )
        .await;
    }

    // Resolve existing session for prompt/max_age checks
    let existing_session = resolve_session_from_cookie(&state, &headers, &realm).await;
    debug!(
        prompt = ?auth_req.prompt,
        max_age = ?auth_req.max_age,
        existing_session = existing_session.is_some(),
        "auth request state"
    );

    // prompt=none handling: if no valid session or max_age exceeded, return login_required
    if auth_req.prompt.contains(&Prompt::None) {
        let max_age_exceeded = auth_req.max_age.is_some_and(|max_age| {
            existing_session.as_ref().is_some_and(|sess| {
                // Clamp at zero: a future auth_time (clock skew) must not wrap
                // into a huge elapsed value and force spurious re-auth.
                let elapsed =
                    (issuerd_core::Timestamp::now() - sess.auth_time).whole_seconds().max(0) as u64;
                elapsed > max_age
            })
        });
        debug!(
            existing_session = existing_session.is_some(),
            max_age_exceeded, "prompt=none handling"
        );
        if existing_session.is_none() || max_age_exceeded {
            let redirect = crate::routes::auth_response::oauth_error_redirect(
                &state,
                auth_req.redirect_uri.as_ref(),
                &IssuerdError::LoginRequired,
                auth_req.state.as_deref(),
                &crate::routes::auth_response::ResponsePackaging::from_request(
                    &realm,
                    client.client_id.as_str(),
                    &auth_req,
                ),
            )
            .await;
            let mut details = std::collections::HashMap::new();
            details.insert("error".to_string(), "login_required".to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::LoginError,
                &ip,
                Some(client.id.clone()),
                existing_session.as_ref().map(|s| s.user_id.clone()),
                existing_session.as_ref().map(|s| s.id.clone()),
                Some("login_required".to_string()),
                details,
            )
            .await;
            debug!("returning login_required redirect");
            return redirect;
        }
    }

    // Determine if we should force re-authentication
    let force_reauth = auth_req.prompt.contains(&Prompt::Login)
        || auth_req.max_age.is_some_and(|max_age| {
            existing_session.as_ref().is_some_and(|sess| {
                let elapsed =
                    (issuerd_core::Timestamp::now() - sess.auth_time).whole_seconds().max(0) as u64;
                elapsed > max_age
            })
        });
    debug!(force_reauth, "auth request re-authentication decision");

    // Build typed auth context
    let mut ctx = issuerd_core::typestate::TypedAuthContext::new_anonymous(realm_id.clone());
    ctx.client_id = Some(client.id.clone());
    ctx.ip_address = Some(ip);
    if realm.verify_email_enabled {
        ctx.attributes
            .insert("realm_verify_email_enabled".to_string(), "true".to_string());
    }

    // Extract session cookie for SSO (only if not forcing re-auth).
    // Validate the cookie's issuer realm first so that a cookie issued by
    // another realm is never injected into the auth context.
    if !force_reauth {
        if let Some(value) = find_realm_cookie(&headers, &realm_id, "issuerd_session") {
            if let Ok(validated) = state.token_service.validate_sso_session_token(&value) {
                let issuer_realm = issuerd_core::typestate::extract_realm_from_issuer(
                    validated.claims.iss.as_str(),
                );
                // Issuers are realm-NAME based: the segment is
                // the realm name, not the id.
                if !issuer_matches_realm(validated.claims.iss.as_str(), realm.name.as_str()) {
                    tracing::debug!(
                        "auth_handler: ignoring cross-realm issuerd_session cookie for realm {:?}",
                        issuer_realm
                    );
                } else {
                    // W2: SSO via cookie only when the cookie's sid
                    // maps to a live stored session — otherwise a
                    // logged-out (deleted) session would keep
                    // re-authenticating until the cookie JWT expires.
                    let live = match (&existing_session, &validated.claims.sid) {
                        (Some(sess), Some(sid)) => sess.id == *sid,
                        _ => false,
                    };
                    if live {
                        ctx.attributes.insert("session_cookie".to_string(), value.to_string());
                    } else {
                        tracing::debug!(
                            "auth_handler: ignoring issuerd_session cookie without a live session"
                        );
                    }
                }
            }
        }
    }

    // Remember-me re-authentication: no live SSO session, but a valid
    // long-lived `issuerd_remember` cookie re-establishes the user silently. Any
    // failure (missing/invalid/expired/revoked token, revocation-store outage,
    // unknown or disabled user) is silent — the flow falls through to the login
    // form rather than restoring an identity without proof of current state.
    if !force_reauth && existing_session.is_none() && realm.remember_me_enabled {
        if let Some(value) = find_realm_cookie(&headers, &realm_id, "issuerd_remember") {
            let verified = issuerd_token::action_tokens::verify_action_token(
                state.crypto.as_ref(),
                &value,
                issuerd_core::ACTION_TOKEN_PURPOSE_REMEMBER_ME,
                &realm_id,
            )
            .await;
            if let Ok(claims) = verified {
                let revoked =
                    crate::session_cache::remember_token_revoked(&state, &realm_id, &claims.jti)
                        .await;
                let user = if revoked {
                    None
                } else {
                    match issuerd_core::UserId::new(claims.sub.clone()) {
                        Ok(id) => state.storage.get_user(&realm_id, &id).await.ok().flatten(),
                        Err(_) => None,
                    }
                };
                if let Some(user) = user.filter(|u| u.enabled) {
                    debug!(realm = %realm_id, user_id = %user.id, "re-authenticating via remember-me cookie");
                    ctx.attributes.insert("remember_me_user".to_string(), claims.sub);
                    ctx.attributes.insert(
                        "remember_me_auth_time".to_string(),
                        claims.auth_time.unwrap_or(claims.iat).to_string(),
                    );
                }
            }
        }
    }

    // Extract Authorization header for SPNEGO
    if let Some(authz) =
        headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())
    {
        ctx.attributes.insert("Authorization".to_string(), authz.to_string());
    }

    // Copy auth request params into context.parameters as Vec<String>
    ctx.parameters
        .insert("response_type".to_string(), vec![auth_req.response_type.as_str().to_string()]);
    ctx.parameters
        .insert("client_id".to_string(), vec![auth_req.client_id.to_string()]);
    ctx.parameters
        .insert("redirect_uri".to_string(), vec![auth_req.redirect_uri.to_string()]);
    if !auth_req.scope.is_empty() {
        ctx.parameters.insert("scope".to_string(), auth_req.scope.to_vec());
    }
    if let Some(ref s) = auth_req.state {
        ctx.parameters.insert("state".to_string(), vec![s.clone()]);
    }
    if let Some(ref n) = auth_req.nonce {
        ctx.parameters.insert("nonce".to_string(), vec![n.to_string()]);
    }
    if let Some(ref cc) = auth_req.code_challenge {
        ctx.parameters
            .insert("code_challenge".to_string(), vec![cc.as_str().to_string()]);
    }
    if let Some(ccm) = auth_req.code_challenge_method {
        ctx.parameters.insert(
            "code_challenge_method".to_string(),
            vec![serde_json::to_string(&ccm).unwrap().trim_matches('"').to_string()],
        );
    }

    // `kc_idp_hint` arms the identity-provider redirect stage of the
    // browser flow (the hint travels in the context, not the parameters, so a
    // resumed flow without the hint degrades gracefully to the login form).
    if let Some(hint) = params.get("kc_idp_hint") {
        ctx.attributes.insert("identity_provider_hint".to_string(), hint.clone());
    }

    // Run flow. The realm's browser-flow binding selects the top-level flow
    // from storage; only an unbound legacy realm may use the code default when
    // that default alias is absent. The executor retains the full stored flow
    // set so sub-flow stages resolve. The direct-grant / reset-credentials /
    // first-broker-login bindings are intentionally not consumed at runtime —
    // see `ServerState::bound_flow_executor`.
    let (flow, executor) = match state
        .try_bound_flow_executor(
            &realm,
            realm.browser_flow.as_deref(),
            "browser",
            default_browser_flow,
        )
        .await
    {
        Ok(resolved) => resolved,
        Err(e) => {
            error!(realm = %realm_id, error = %e, "browser flow resolution failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "server_error"})),
            )
                .into_response();
        }
    };

    match executor.execute(&flow, ctx).await {
        Ok(FlowOutput::Success { ctx, result }) => {
            info!(realm = %realm_id, user_id = %ctx.user_id, "authentication flow succeeded");

            // Remember-me re-authentication provenance, injected into the
            // context before the flow ran (only after the remember cookie
            // passed full server-side verification).
            let remember_me_reauth = ctx.attributes.contains_key("remember_me_user");
            let remember_me_auth_time = ctx
                .attributes
                .get("remember_me_auth_time")
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|ts| issuerd_core::Timestamp::from_timestamp(ts, 0));

            // Required actions pending (temporary password, unverified email,
            // admin-assigned actions detected during SSO/cookie auth): pause
            // into the required-action continuation before issuing anything.
            if !result.required_actions.is_empty() {
                let pending = PendingAuthData {
                    dpop_jkt: params.get("dpop_jkt").cloned(),
                    par_request_id: par_request_id.clone(),
                    realm_id: realm_id.0.clone(),
                    client_id: auth_req.client_id.to_string(),
                    redirect_uri: auth_req.redirect_uri.to_string(),
                    scope: auth_req.scope.to_vec(),
                    state: auth_req.state.clone(),
                    nonce: auth_req.nonce.clone(),
                    response_type: auth_req.response_type.as_str().to_string(),
                    code_challenge: auth_req.code_challenge.clone(),
                    code_challenge_method: auth_req.code_challenge_method,
                    ip_address: Some(ip),
                    execution_id: FlowStageId::new("required-actions").unwrap(),
                    acr_values: auth_req.acr_values.clone(),
                    claims: auth_req.claims.clone(),
                    _typestate_tag: "action_required".to_string(),
                    attempt_count: 0,
                    remember_me: remember_me_reauth,
                    user_id: None,
                    prompt_consent: auth_req.prompt.contains(&Prompt::Consent),
                    locale: Some(resolved_locale.clone()),
                    response_mode: auth_req.response_mode,
                    authorization_details: auth_req.authorization_details.clone(),
                    resource: auth_req.resource.clone(),
                };
                return super::required_actions::begin_actions_continuation(
                    &state,
                    &realm_name,
                    pending,
                    *result,
                    true,
                )
                .await;
            }

            // Look up user (needed for id_token flow)
            let user = match state.storage.get_user(&realm_id, &ctx.user_id).await {
                Ok(Some(u)) => u,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            // Typestate proof: clear required actions before authorization
            let user_id = ctx.user_id.clone();
            let session_id = result.session_id.clone();
            let result_auth_time = result.auth_time;
            let _cleared = result.into_cleared();

            // Preserve original auth_time when not forcing re-authentication:
            // from the live SSO session, or from the remember cookie's record
            // of the original authentication time.
            let auth_time = if force_reauth {
                result_auth_time
            } else if let Some(existing) = &existing_session {
                existing.auth_time
            } else {
                remember_me_auth_time.unwrap_or(result_auth_time)
            };

            // Consent gate: a consent-required client (or an explicit
            // prompt=consent) pauses here — after authentication but before
            // any session/code issuance — until the user grants the scopes.
            let prompt_consent = auth_req.prompt.contains(&Prompt::Consent);
            let pending = PendingAuthData {
                dpop_jkt: params.get("dpop_jkt").cloned(),
                par_request_id: par_request_id.clone(),
                realm_id: realm_id.0.clone(),
                client_id: auth_req.client_id.to_string(),
                redirect_uri: auth_req.redirect_uri.to_string(),
                scope: auth_req.scope.to_vec(),
                state: auth_req.state.clone(),
                nonce: auth_req.nonce.clone(),
                response_type: auth_req.response_type.as_str().to_string(),
                code_challenge: auth_req.code_challenge.clone(),
                code_challenge_method: auth_req.code_challenge_method,
                ip_address: Some(ip),
                // Resume position is inert on this completed flow; the pending
                // entry only materializes inside the consent continuation.
                execution_id: FlowStageId::new("consent").unwrap(),
                acr_values: auth_req.acr_values.clone(),
                claims: auth_req.claims.clone(),
                _typestate_tag: "challenged".to_string(),
                attempt_count: 0,
                remember_me: remember_me_reauth,
                user_id: Some(user_id.0.clone()),
                prompt_consent,
                locale: Some(resolved_locale.clone()),
                response_mode: auth_req.response_mode,
                authorization_details: auth_req.authorization_details.clone(),
                resource: auth_req.resource.clone(),
            };
            let needs_consent = match super::consent::consent_needed(
                &state,
                &realm_id,
                &client,
                &user_id,
                auth_req.scope.as_slice(),
                prompt_consent,
            )
            .await
            {
                Ok(needed) => needed,
                Err(e) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "consent lookup failed");
                    return crate::routes::auth_response::oauth_error_redirect(
                        &state,
                        auth_req.redirect_uri.as_ref(),
                        &IssuerdError::TemporarilyUnavailable,
                        auth_req.state.as_deref(),
                        &crate::routes::auth_response::ResponsePackaging::from_request(
                            &realm,
                            client.client_id.as_str(),
                            &auth_req,
                        ),
                    )
                    .await;
                }
            };
            if needs_consent {
                // prompt=none must never render an interactive page (OIDC Core
                // 3.1.2.6): report consent_required to the client instead.
                if auth_req.prompt.contains(&Prompt::None) {
                    return crate::routes::auth_response::oauth_error_redirect(
                        &state,
                        auth_req.redirect_uri.as_ref(),
                        &IssuerdError::ConsentRequired,
                        auth_req.state.as_deref(),
                        &crate::routes::auth_response::ResponsePackaging::from_request(
                            &realm,
                            client.client_id.as_str(),
                            &auth_req,
                        ),
                    )
                    .await;
                }
                let entry = super::consent::PendingConsentData {
                    pending,
                    user_id: user_id.0.clone(),
                    session_id: session_id.0.clone(),
                    result_auth_time,
                    auth_time,
                    is_browser_form: true,
                    sso_resume: true,
                    // Unused on the SSO resume path; the session merge there
                    // keeps its own method semantics.
                    auth_method: AuthMethod::Password,
                    method_label: "cookie".to_string(),
                    error: None,
                    _typestate_tag: "consent".to_string(),
                };
                return super::consent::begin_consent(&state, realm_name.as_str(), entry).await;
            }

            finish_sso_login(
                &state,
                &realm,
                &client,
                &user,
                &pending,
                existing_session,
                &session_id,
                result_auth_time,
                auth_time,
                ip,
                remember_me_reauth,
            )
            .await
        }
        Ok(FlowOutput::Challenge { paused }) => {
            let execution_id = paused.execution_id().clone();
            // Browser-facing flow id is a fresh random value; the flow stage id
            // stays inside the stored entry as the resume position only.
            let flow_id = issuerd_core::utils::generate_id();
            let pending = PendingAuthData {
                dpop_jkt: params.get("dpop_jkt").cloned(),
                par_request_id: par_request_id.clone(),
                realm_id: realm_id.0.clone(),
                client_id: auth_req.client_id.to_string(),
                redirect_uri: auth_req.redirect_uri.to_string(),
                scope: auth_req.scope.to_vec(),
                state: auth_req.state.clone(),
                nonce: auth_req.nonce.clone(),
                response_type: auth_req.response_type.as_str().to_string(),
                code_challenge: auth_req.code_challenge.clone(),
                code_challenge_method: auth_req.code_challenge_method,
                ip_address: Some(ip),
                execution_id: execution_id.clone(),
                acr_values: auth_req.acr_values.clone(),
                claims: auth_req.claims.clone(),
                _typestate_tag: "challenged".to_string(),
                attempt_count: 0,
                remember_me: false,
                user_id: paused.user_id().map(|u| u.0.clone()),
                prompt_consent: auth_req.prompt.contains(&Prompt::Consent),
                locale: Some(resolved_locale.clone()),
                response_mode: auth_req.response_mode,
                authorization_details: auth_req.authorization_details.clone(),
                resource: auth_req.resource.clone(),
            };
            let cache_key = pending_auth_cache_key(&realm_id, &flow_id);
            let cache_value = serde_json::to_vec(&pending).unwrap();
            if cache_value.len() > MAX_CACHED_AUTH_PAYLOAD_BYTES {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_response(&IssuerdError::InvalidRequest(
                        "pending authorization request exceeds the 64 KiB cache limit".into(),
                    ))),
                )
                    .into_response();
            }
            if let Some(response) = cache_operation_result(
                state
                    .cache
                    .set(&cache_key, cache_value, Some(std::time::Duration::from_secs(600)))
                    .await,
            ) {
                return response;
            }

            let mut redirect_params: Vec<(&str, &str)> = vec![
                ("execution_id", flow_id.as_ref()),
                ("realm", realm_name.as_ref()),
            ];
            if let Some(ref s) = auth_req.state {
                redirect_params.push(("state", s.as_str()));
            }
            // An identity-provider redirect challenge goes straight
            // to the broker login route (realm-relative challenge URL anchored
            // under /realms/{realm}) instead of the login page. The pending
            // entry stored above plus the flow cookie authorize the broker
            // kickoff; the callback consumes the entry and finalizes the login.
            let location = match paused.challenge() {
                Challenge::Redirect { url } if url.starts_with("/broker/") => {
                    let mut ser = url::form_urlencoded::Serializer::new(String::new());
                    ser.append_pair("flow", &flow_id);
                    format!("/realms/{}{}?{}", realm_name, url, ser.finish())
                }
                // The `registration=true` hint sends the browser to the
                // registration form instead of the login page; the pending
                // entry and flow cookie above let the registration POST
                // resume this flow afterwards.
                _ if auth_req.registration && realm.registration_enabled => {
                    register_challenge_location(&realm_name, &flow_id)
                }
                _ => build_redirect_url("/login.html", &redirect_params, false),
            };
            let mut resp = Redirect::to(&location).into_response();
            if let Ok(v) = axum::http::HeaderValue::from_str(&flow_cookie_header(
                &flow_id,
                state.config.secure_cookies(),
            )) {
                resp.headers_mut().insert(axum::http::header::SET_COOKIE, v);
            }
            resp
        }
        Ok(FlowOutput::Failure(IssuerdError::InvalidGrant)) => {
            // Treat missing credentials as a login challenge. The resume
            // position is the flow's username-password stage — resolved from
            // the loaded flow, not hardcoded, because copied/custom flows
            // carry their own stage ids (the literal only survives as a
            // fallback for flows without a password stage).
            let execution_id = flow
                .stages
                .iter()
                .find(|s| {
                    s.sub_flow_alias.is_none()
                        && s.authenticator.as_str() == "auth-username-password"
                        && !matches!(s.requirement, issuerd_core::Requirement::Disabled)
                })
                .map(|s| s.id.clone())
                .unwrap_or_else(|| FlowStageId::new("username-password").unwrap());
            let flow_id = issuerd_core::utils::generate_id();
            let pending = PendingAuthData {
                dpop_jkt: params.get("dpop_jkt").cloned(),
                par_request_id: par_request_id.clone(),
                realm_id: realm_id.0.clone(),
                client_id: auth_req.client_id.to_string(),
                redirect_uri: auth_req.redirect_uri.to_string(),
                scope: auth_req.scope.to_vec(),
                state: auth_req.state.clone(),
                nonce: auth_req.nonce.clone(),
                response_type: auth_req.response_type.as_str().to_string(),
                code_challenge: auth_req.code_challenge.clone(),
                code_challenge_method: auth_req.code_challenge_method,
                ip_address: Some(ip),
                execution_id: execution_id.clone(),
                acr_values: auth_req.acr_values.clone(),
                claims: auth_req.claims.clone(),
                _typestate_tag: "anonymous".to_string(),
                attempt_count: 0,
                remember_me: false,
                user_id: None,
                prompt_consent: auth_req.prompt.contains(&Prompt::Consent),
                locale: Some(resolved_locale.clone()),
                response_mode: auth_req.response_mode,
                authorization_details: auth_req.authorization_details.clone(),
                resource: auth_req.resource.clone(),
            };
            let cache_key = pending_auth_cache_key(&realm_id, &flow_id);
            let cache_value = serde_json::to_vec(&pending).unwrap();
            if cache_value.len() > MAX_CACHED_AUTH_PAYLOAD_BYTES {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_response(&IssuerdError::InvalidRequest(
                        "pending authorization request exceeds the 64 KiB cache limit".into(),
                    ))),
                )
                    .into_response();
            }
            if let Some(response) = cache_operation_result(
                state
                    .cache
                    .set(&cache_key, cache_value, Some(std::time::Duration::from_secs(600)))
                    .await,
            ) {
                return response;
            }

            let mut redirect_params: Vec<(&str, &str)> = vec![
                ("execution_id", flow_id.as_ref()),
                ("realm", realm_name.as_ref()),
            ];
            if let Some(ref s) = auth_req.state {
                redirect_params.push(("state", s.as_str()));
            }
            let location = if auth_req.registration && realm.registration_enabled {
                // Same `registration=true` hint as the challenge branch above.
                register_challenge_location(&realm_name, &flow_id)
            } else {
                build_redirect_url("/login.html", &redirect_params, false)
            };
            let mut resp = Redirect::to(&location).into_response();
            if let Ok(v) = axum::http::HeaderValue::from_str(&flow_cookie_header(
                &flow_id,
                state.config.secure_cookies(),
            )) {
                resp.headers_mut().insert(axum::http::header::SET_COOKIE, v);
            }
            resp
        }
        Ok(FlowOutput::Failure(e)) => {
            (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    }
}

/// The artifacts minted for one authorization response, per the response
/// type's legs: an authorization code (code-bearing types), an access token
/// (`token`-bearing types), and an ID token (`id_token`-bearing types).
pub(crate) struct AuthorizationArtifacts {
    pub code: Option<String>,
    pub id_token: Option<String>,
    pub access_token: Option<String>,
    /// Access-token validity in seconds (meaningful iff `access_token`).
    pub expires_in: u64,
}

/// Minting failure with the stage attached, so callers keep their distinct
/// error surfaces (a failed code persist is `temporarily_unavailable` via
/// `auth_code_store_failure`; token-issuance failures are a plain 500).
#[derive(Debug)]
pub(crate) enum MintFailure {
    CodeStore(IssuerdError),
    Issuance(IssuerdError),
}

/// Mint the artifacts for the pending flow's response type. Shared by
/// [`finish_sso_login`] (SSO-resume) and
/// `login_api::complete_login_with_method` (fresh login) so every path
/// assembles identical claims:
///
/// - the code leg persists a single-use authorization code;
/// - the access-token leg uses the same claims assembly as the token
///   endpoint (access-token mapper overlay + granted RAR authorization
///   details); implicit/hybrid access tokens never come with a refresh
///   token;
/// - the ID-token leg carries the FULL scope claim set (IdToken- AND
///   UserInfo-targeted claims) for the PURE implicit flow — no access token
///   is issued there, so userinfo is unreachable (OIDC Core §5.4) — and no
///   overlay when a code/access token rides along; it carries
///   `at_hash`/`c_hash` whenever an access token / code is issued alongside
///   (OIDC Core §3.3.2.11 — `issue_id_token` computes both from the minted
///   artifacts).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mint_authorization_artifacts(
    state: &Arc<ServerState>,
    realm: &issuerd_core::Realm,
    client: &issuerd_core::Client,
    user: &issuerd_core::User,
    pending: &PendingAuthData,
    session_id: &issuerd_core::SessionId,
    auth_time: issuerd_core::Timestamp,
) -> Result<AuthorizationArtifacts, MintFailure> {
    // Gated at the authorization endpoint; anything reaching here parses.
    let response_type = pending
        .response_type
        .parse::<ResponseType>()
        .map_err(|_| MintFailure::Issuance(IssuerdError::UnsupportedResponseType))?;

    // The code leg (code-bearing types): persist the authorization code.
    let code = if response_type.has_code() {
        if let Some(request_id) = pending.par_request_id.as_deref() {
            match state
                .cache
                .get_and_delete(&crate::routes::par::par_cache_key(&realm.id, request_id))
                .await
            {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(MintFailure::CodeStore(IssuerdError::InvalidRequestUri(
                        "pushed authorization request is expired or already consumed".to_string(),
                    )));
                }
                Err(e) => return Err(MintFailure::CodeStore(e)),
            }
        }
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData::from_pending(pending, &user.id, session_id, auth_time);
        store_auth_code(&state.cache, &code, &code_data, state.config.oauth.auth_code_ttl(realm))
            .await
            .map_err(MintFailure::CodeStore)?;
        Some(code)
    } else {
        None
    };

    // The access-token leg (`token`-bearing types): the same claims
    // assembly as the token endpoint. Front-channel artifact only — no
    // refresh token is ever minted here.
    let access_token: Option<issuerd_token::AccessToken> = if response_type.has_token() {
        let overlay = crate::claims::build_claims_overlay(
            state,
            &realm.id,
            Some(client),
            user,
            &pending.scope,
            issuerd_core::ClaimTarget::AccessToken,
        )
        .await
        .unwrap_or_default();
        // Attach the granted RAR authorization details, as at the token
        // endpoint (RFC 9396 §6).
        let overlay = crate::claims::bind_authorization_details_overlay(
            Some(overlay),
            pending.authorization_details.as_deref(),
        );
        // Attach the granted resource indicator as the access token's `aud`
        // (`[client_id, resource]`), as at the token endpoint (RFC 8707 §2.1).
        let overlay = crate::claims::bind_resource_aud_overlay(
            overlay,
            client.client_id.as_str(),
            pending.resource.as_deref(),
        );
        let token = state
            .token_manager
            .issue_access_token_with_roles(
                user,
                client,
                realm,
                &pending.scope,
                session_id,
                None,
                pending.claims.clone(),
                overlay,
            )
            .await
            .map_err(MintFailure::Issuance)?;
        Some(token)
    } else {
        None
    };

    // The ID-token leg.
    let id_token = if response_type.has_id_token() {
        // OIDC Core §5.4: when a code or access token rides along, the
        // userinfo endpoint serves the claims (no overlay). Pure implicit
        // (`id_token` alone) mints NO access token, so userinfo is
        // unreachable and the ID token carries the FULL scope claim set:
        // IdToken- AND UserInfo-targeted claims (Keycloak parity) — plus the
        // `claims` request parameter's userinfo section (§5.5), which has no
        // other delivery channel in this flow.
        let overlay = if response_type.has_code() || response_type.has_token() {
            // Code/hybrid legs: the scope claims are served by the userinfo
            // endpoint (OIDC Core §5.4), but the request's `claims.id_token`
            // section (§5.5) still applies to this ID token.
            let mut overlay = serde_json::Map::new();
            crate::claims::apply_requested_id_token_claims(
                &mut overlay,
                user,
                pending.claims.as_ref(),
                Some(client),
                &pending.scope,
            );
            (!overlay.is_empty()).then_some(overlay)
        } else {
            let mut overlay = crate::claims::build_claims_overlay_for_targets(
                state,
                &realm.id,
                Some(client),
                user,
                &pending.scope,
                &[
                    issuerd_core::ClaimTarget::IdToken,
                    issuerd_core::ClaimTarget::UserInfo,
                ],
            )
            .await
            .unwrap_or_default();
            crate::claims::apply_requested_userinfo_claims(
                &mut overlay,
                user,
                pending.claims.as_ref(),
                Some(client),
                &pending.scope,
            );
            crate::claims::apply_requested_id_token_claims(
                &mut overlay,
                user,
                pending.claims.as_ref(),
                Some(client),
                &pending.scope,
            );
            Some(overlay)
        };
        let token = state
            .token_manager
            .issue_id_token(
                user,
                client,
                realm,
                pending.nonce.as_deref(),
                auth_time,
                session_id,
                access_token.as_ref(),
                code.as_deref(),
                Some(&pending.acr_values),
                overlay,
            )
            .await
            .map_err(MintFailure::Issuance)?;
        Some(token.token)
    } else {
        None
    };

    Ok(AuthorizationArtifacts {
        code,
        id_token,
        access_token: access_token.map(|t| t.token),
        expires_in: realm.access_token_lifespan.get(),
    })
}

/// SSO/cookie-path login completion: merge the client session into the
/// (possibly pre-existing) SSO session, persist it, emit the login event, and
/// mint the response per the requested response type.
///
/// Extracted from `handle_auth_request` so the consent continuation
/// resumes into the exact same tail once the user approves.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finish_sso_login(
    state: &Arc<ServerState>,
    realm: &issuerd_core::Realm,
    client: &issuerd_core::Client,
    user: &issuerd_core::User,
    pending: &PendingAuthData,
    existing_session: Option<issuerd_core::UserSession>,
    session_id: &issuerd_core::SessionId,
    result_auth_time: issuerd_core::Timestamp,
    auth_time: issuerd_core::Timestamp,
    ip: std::net::IpAddr,
    remember_me_reauth: bool,
) -> Response {
    let realm_id = realm.id.clone();
    let user_id = user.id.clone();
    // Create session (common to all response types)
    let client_redirect_uri = match issuerd_core::RedirectUri::new(pending.redirect_uri.clone()) {
        Ok(u) => u,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e))).into_response();
        }
    };
    let client_session = issuerd_core::ClientSession {
        id: issuerd_core::ClientSessionId::new(issuerd_core::utils::generate_id()).unwrap(),
        client_id: client.id.clone(),
        session_id: session_id.clone(),
        redirect_uri: Some(client_redirect_uri),
        state: pending.state.clone(),
        auth_method: AuthMethod::Password,
        timestamp: result_auth_time,
    };
    // SSO login over an existing session must merge the client
    // sessions, not overwrite them (P3-3): other clients already
    // registered on this SSO session keep their entries.
    let (session, update_existing) = match &existing_session {
        Some(existing) if existing.id == *session_id => {
            let mut merged = existing.clone();
            merged.ip_address = ip;
            merged.login_username = user.username.clone();
            merged.last_session_refresh = result_auth_time;
            merged.auth_time = auth_time;
            match merged.clients.iter_mut().find(|cs| cs.client_id == client.id) {
                Some(cs) => *cs = client_session,
                None => merged.clients.push(client_session),
            }
            (merged, true)
        }
        _ => (
            issuerd_core::UserSession {
                id: session_id.clone(),
                realm_id: realm_id.clone(),
                user_id: user_id.clone(),
                ip_address: ip,
                login_username: user.username.clone(),
                auth_method: AuthMethod::Password,
                remember_me: remember_me_reauth,
                offline: false,
                started: result_auth_time,
                last_session_refresh: result_auth_time,
                auth_time,
                impersonator: None,
                clients: vec![client_session],
            },
            false,
        ),
    };
    if let Err(resp) = persist_session(state, &realm_id, &session, update_existing).await {
        return resp;
    }

    if existing_session.is_some() {
        let mut details = std::collections::HashMap::new();
        details.insert("method".to_string(), "cookie".to_string());
        emit_oidc_event(
            state,
            &realm_id,
            EventType::Login,
            &ip,
            Some(client.id.clone()),
            Some(session.user_id.clone()),
            Some(session.id.clone()),
            None,
            details,
        )
        .await;
    } else {
        let mut details = std::collections::HashMap::new();
        let method = if remember_me_reauth {
            "remember_me"
        } else {
            "password"
        };
        details.insert("method".to_string(), method.to_string());
        details.insert("username".to_string(), user.username.to_string());
        emit_oidc_event(
            state,
            &realm_id,
            EventType::Login,
            &ip,
            Some(client.id.clone()),
            Some(user.id.clone()),
            Some(session.id.clone()),
            None,
            details,
        )
        .await;
    }

    let artifacts = match mint_authorization_artifacts(
        state, realm, client, user, pending, session_id, auth_time,
    )
    .await
    {
        Ok(a) => a,
        Err(MintFailure::CodeStore(e)) => {
            return auth_code_store_failure(
                state, realm, client, &user_id, session_id, &ip, pending, &e,
            )
            .await;
        }
        Err(MintFailure::Issuance(e)) => {
            error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "failed to mint the authorization response");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e))).into_response();
        }
    };

    // Assemble the response parameter set for the minted legs; the packaging
    // (query/fragment/form_post/JARM) honors the requested response_mode —
    // the fragment is the default whenever an id_token or an access token
    // rides along (see `ResponsePackaging::from_pending`).
    let expires_in;
    let mut redirect_params: Vec<(&str, &str)> = Vec::new();
    if let Some(ref code) = artifacts.code {
        redirect_params.push(("code", code));
    }
    if let Some(ref id_token) = artifacts.id_token {
        redirect_params.push(("id_token", id_token));
    }
    if let Some(ref access_token) = artifacts.access_token {
        redirect_params.push(("access_token", access_token));
        redirect_params.push(("token_type", "Bearer"));
        expires_in = artifacts.expires_in.to_string();
        redirect_params.push(("expires_in", &expires_in));
    }
    if let Some(ref s) = pending.state {
        redirect_params.push(("state", s));
    }
    // OIDC Session Management 1.0: every success authorization response
    // carries `session_state` (the SSO session id — the same value the `sid`
    // claim exposes), so an RP iframe can poll session liveness.
    redirect_params.push(("session_state", session_id.as_ref()));
    crate::routes::auth_response::authorization_response(
        state,
        &pending.redirect_uri,
        &redirect_params,
        &crate::routes::auth_response::ResponsePackaging::from_pending(realm, pending),
    )
    .await
}

// ---------------------------------------------------------------------------
// Device authorization endpoint
// ---------------------------------------------------------------------------

fn generate_user_code() -> String {
    // User-friendly code: 8 chars, uppercase, no ambiguous characters
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    let chars: String = (0..8)
        .map(|_| {
            let idx = rand::RngExt::random_range(&mut rng, 0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect();
    format!("{}-{}", &chars[0..4], &chars[4..8])
}

#[instrument(skip(state, body), fields(realm = ?realm))]
pub async fn device_auth_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    body: String,
) -> Response {
    let realm_name = match realm {
        Some(r) => r,
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };

    // Resolve the realm by name so storage queries use the canonical realm ID.
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm not found"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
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
        return spiffe_auth_error_response(e);
    }
    let body_params: HashMap<String, String> = form_pairs.into_iter().collect();

    let device_req = match DeviceAuthorizationRequest::parse(&body_params) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    };

    let client = match state.storage.get_client_by_client_id(&realm_id, &device_req.client_id).await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_client"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };

    if let Err(e) = device_req.validate_with_mcp(&client, state.config.mcp.enabled) {
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }
    if client.client_authenticator_type == ClientAuthenticatorType::FederatedJwt {
        if let Err(e) = crate::client_assertion::verify_client_auth(
            &state,
            &realm_id,
            realm.name.as_str(),
            &client,
            &body_params,
        )
        .await
        {
            return spiffe_auth_error_response(e);
        }
    }

    let device_code = issuerd_core::utils::generate_id();
    let user_code = generate_user_code();
    let expires_in: u64 = 600;
    let interval: u64 = 5;

    let code_data = DeviceCodeData {
        device_code: device_code.clone(),
        user_code: user_code.clone(),
        client_id: device_req.client_id.to_string(),
        realm_id: realm_id.0.clone(),
        scope: device_req.scope.to_vec(),
        user_id: None,
        authorized: false,
        last_polled_at: None,
        expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(expires_in as i64),
    };

    let cache_value = serde_json::to_vec(&code_data).unwrap();
    if cache_value.len() > MAX_CACHED_AUTH_PAYLOAD_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(error_response(&IssuerdError::InvalidRequest(
                "device authorization request exceeds the 64 KiB cache limit".into(),
            ))),
        )
            .into_response();
    }
    let ttl = Some(std::time::Duration::from_secs(expires_in));

    if let Err(e) = state
        .cache
        .set(
            &issuerd_cluster::cache_keys::device_code(&device_code),
            cache_value.clone(),
            ttl,
        )
        .await
    {
        return cache_failure_response(&e);
    }
    if let Err(e) = state
        .cache
        .set(&issuerd_cluster::cache_keys::user_code(&user_code), cache_value, ttl)
        .await
    {
        return cache_failure_response(&e);
    }

    let verification_uri =
        issuerd_core::urls::RealmUrlBuilder::new(&state.config.issuer_url, realm.name.as_str())
            .expect("the configured base URL and a stored realm name form canonical URLs")
            .path(&["protocol", "openid-connect", "auth", "device-verify"])
            .to_string();
    let verification_uri_complete = Some(format!("{}?user_code={}", verification_uri, user_code));

    let resp = DeviceAuthorizationResponse {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
    };

    Json(resp).into_response()
}

// ---------------------------------------------------------------------------
// Device verification endpoint
// ---------------------------------------------------------------------------

#[instrument(skip(state, body, ip), fields(realm = ?realm))]
pub async fn device_verify_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    body: String,
) -> Response {
    let realm_name = match realm {
        Some(r) => r,
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };
    // Resolve by name so the storage realm ID is used (URLs carry the name).
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_realm"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };
    let realm_id = realm.id.clone();

    let body_params: HashMap<String, String> = match serde_urlencoded::from_str(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };

    let user_code = body_params
        .get("user_code")
        .map(|s| s.trim().to_uppercase())
        .unwrap_or_default();
    let username = body_params.get("username").map(|s| s.as_str()).unwrap_or("");
    let password = body_params.get("password").map(|s| s.as_str()).unwrap_or("");

    if user_code.is_empty() || username.is_empty() || password.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_request"})))
            .into_response();
    }

    // Look up device request by user_code
    let cache_key = issuerd_cluster::cache_keys::user_code(&user_code);
    let mut code_data: DeviceCodeData = match state.cache.get(&cache_key).await {
        Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
            Ok(d) => d,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "expired_token"})),
                )
                    .into_response();
            }
        },
        _ => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
                .into_response();
        }
    };

    if code_data.realm_id != realm_id.0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
            .into_response();
    }

    // Authenticate user with username/password
    let user = match state.storage.get_user_by_username(&realm_id, username).await {
        Ok(Some(u)) if u.enabled => u,
        _ => {
            super::login_api::dummy_password_verify(password);
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
                .into_response();
        }
    };

    // Brute-force lockout, keyed like the browser login flow (canonical
    // username + source IP). Realms without brute-force protection skip
    // failure tracking entirely.
    let brute_force = realm
        .brute_force_protected
        .then(|| issuerd_auth_flow::login_failures::LoginFailureConfig::from_realm(&realm));
    let ip_key = ip.to_string();
    if brute_force.is_some() {
        let locked = match state
            .login_failure_tracker
            .is_temporarily_locked(&realm_id, user.username.as_str(), &ip_key, state.cache.as_ref())
            .await
        {
            Ok(locked) => locked,
            Err(e) => return cache_failure_response(&e),
        };
        if locked {
            warn!(realm = %realm_id, username = %user.username, ip = %ip, "device verification rejected: account temporarily locked");
            super::login_api::dummy_password_verify(password);
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
                .into_response();
        }
    }

    // Verify the password with browser-flow parity: a federated user is
    // validated against the external directory first (an active rejection is
    // final, a provider error falls back to local credentials).
    let matched = verify_user_password(&state, &realm_id, &user, username, password).await;

    if !matched {
        warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), ip = %ip, "device verification failed: invalid user credentials");
        if let Some(ref config) = brute_force {
            if let Some(response) = cache_operation_result(
                state
                    .login_failure_tracker
                    .record_failure(
                        &realm_id,
                        user.username.as_str(),
                        &ip_key,
                        state.cache.as_ref(),
                        config,
                    )
                    .await,
            ) {
                return response;
            }
        }
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
            .into_response();
    }

    // Second factor — same contract as the password grant (Keycloak
    // direct-grant parity): an OTP-enrolled user must present a valid `totp`
    // code; a WebAuthn-only second factor cannot run out-of-band.
    if let Err(reject) = enforce_oob_second_factor(
        &state,
        &realm,
        &user,
        body_params.get("totp").map(|s| s.as_str()),
    )
    .await
    {
        match reject {
            OobSecondFactorReject::Internal(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                    .into_response();
            }
            OobSecondFactorReject::InvalidOtp => {
                warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), ip = %ip, "device verification failed: invalid OTP code");
                if let Some(ref config) = brute_force {
                    if let Some(response) = cache_operation_result(
                        state
                            .login_failure_tracker
                            .record_failure(
                                &realm_id,
                                user.username.as_str(),
                                &ip_key,
                                state.cache.as_ref(),
                                config,
                            )
                            .await,
                    ) {
                        return response;
                    }
                }
            }
            OobSecondFactorReject::MissingOtp => {
                debug!(realm = %realm_id, username = %user.username, "device verification rejected: OTP credential enrolled but no totp parameter");
            }
            OobSecondFactorReject::WebAuthnOnly => {
                warn!(realm = %realm_id, username = %user.username, "device verification rejected: WebAuthn second factor cannot run out-of-band");
            }
        }
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
            .into_response();
    }

    // Same contract as the password grant: an account with pending required
    // actions (e.g. temporary password, unverified email) must complete them
    // in the browser flow first.
    if !user.required_actions.is_empty() {
        warn!(realm = %realm_id, username = %user.username, actions = ?user.required_actions, "device verification rejected: required actions pending");
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
            .into_response();
    }

    // Successful authentication clears the failure counter.
    if brute_force.is_some() {
        let _ = state
            .login_failure_tracker
            .reset_failures(&realm_id, user.username.as_str(), &ip_key, state.cache.as_ref())
            .await;
    }

    // Update cache entry with authorization
    code_data.user_id = Some(user.id.0.clone());
    code_data.authorized = true;
    code_data.last_polled_at = None;

    let cache_value = serde_json::to_vec(&code_data).unwrap();
    let device_key = issuerd_cluster::cache_keys::device_code(&code_data.device_code);
    let user_key = issuerd_cluster::cache_keys::user_code(&code_data.user_code);

    // Re-set with the remaining TTL — approval must not extend the lifetime.
    let Some(ttl) = remaining_ttl(code_data.expires_at) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
            .into_response();
    };
    let _ = state.cache.set(&device_key, cache_value.clone(), Some(ttl)).await;
    let _ = state.cache.set(&user_key, cache_value, Some(ttl)).await;

    info!(realm = %realm_id, client_id = %crate::spiffe_client::pseudonymous_client_id(&code_data.client_id), "device authorization approved");

    Json(serde_json::json!({"status": "ok"})).into_response()
}

// ---------------------------------------------------------------------------
// CIBA backchannel authentication endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize)]
struct CibaAuthResponse {
    auth_req_id: String,
    expires_in: u64,
    interval: Option<u64>,
}

#[instrument(skip(state, body, ip), fields(realm = ?realm))]
pub async fn ciba_auth_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    body: String,
) -> Response {
    // Detect forward-field multiplicity before form deserialization collapses
    // repeated keys. Operation-bound requests are validated and dispatched below.
    for field in ["operation_id", "resource", "return_to"] {
        let count = url::form_urlencoded::parse(body.as_bytes())
            .filter(|(name, _)| name == field)
            .count();
        if count > 1 {
            let e = IssuerdError::InvalidRequest(format!("{field} must appear at most once"));
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    }

    let realm_name = match realm {
        Some(r) => r,
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };

    // Resolve the realm by name so storage queries use the canonical realm ID.
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm not found"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };
    let realm_id = realm.id.clone();

    let form_pairs: Vec<(String, String)> = match serde_urlencoded::from_str(&body) {
        Ok(pairs) => pairs,
        Err(_) => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                None,
                None,
                None,
                Some("invalid_form_data".to_string()),
                HashMap::new(),
            )
            .await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };
    if let Err(e) = crate::spiffe_client::validate_spiffe_form_pairs(&form_pairs) {
        return spiffe_auth_error_response(e);
    }
    let body_params: HashMap<String, String> = form_pairs.into_iter().collect();

    let ciba_req = match issuerd_protocol::ciba::CibaRequest::parse(&body_params) {
        Ok(r) => r,
        Err(e) => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                None,
                None,
                None,
                Some(e.oauth_error_code().to_string()),
                HashMap::new(),
            )
            .await;
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    };

    let (client, spiffe_authenticated) = if crate::spiffe_client::is_spiffe_request(&body_params) {
        match crate::spiffe_client::authenticate_spiffe_client(&state, &realm, &body_params).await {
            Ok(client) => (client, true),
            Err(e) => return spiffe_auth_error_response(e),
        }
    } else {
        // The client is identified by `client_id` or — absent that, per RFC 7523
        // §2.2 — by its JWT client assertion's iss/sub (verified afterwards).
        let client_identifier = match crate::client_assertion::resolve_form_client_id(&body_params)
            .and_then(|id| ClientIdentifier::new(id).ok())
        {
            Some(id) => id,
            None => {
                emit_oidc_event(
                    &state,
                    &realm_id,
                    EventType::CibaAuthError,
                    &ip,
                    None,
                    None,
                    None,
                    Some("invalid_client".to_string()),
                    HashMap::new(),
                )
                .await;
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid_client"})),
                )
                    .into_response();
            }
        };
        let client =
            match state.storage.get_client_by_client_id(&realm_id, &client_identifier).await {
                Ok(Some(c)) if c.enabled => c,
                // A disabled client must not start backchannel authentication either.
                Ok(c) => {
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::CibaAuthError,
                        &ip,
                        c.as_ref().map(|c| c.id.clone()),
                        None,
                        None,
                        Some("invalid_client".to_string()),
                        HashMap::new(),
                    )
                    .await;
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_client"})),
                    )
                        .into_response();
                }
                Err(e) => {
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::CibaAuthError,
                        &ip,
                        None,
                        None,
                        None,
                        Some(e.oauth_error_code().to_string()),
                        HashMap::new(),
                    )
                    .await;
                    return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
                }
            };
        (client, false)
    };

    // CIBA requires a confidential client
    if client.public_client {
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::CibaAuthError,
            &ip,
            Some(client.id.clone()),
            None,
            None,
            Some("unauthorized_client".to_string()),
            HashMap::new(),
        )
        .await;
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unauthorized_client"})),
        )
            .into_response();
    }

    if !spiffe_authenticated
        && crate::client_assertion::verify_client_auth(
            &state,
            &realm_id,
            realm.name.as_str(),
            &client,
            &body_params,
        )
        .await
        .is_err()
    {
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::CibaAuthError,
            &ip,
            Some(client.id.clone()),
            None,
            None,
            Some("invalid_client".to_string()),
            HashMap::new(),
        )
        .await;
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_client"})))
            .into_response();
    }

    if ciba_req.operation_id.is_none() {
        // Legacy CIBA retains its scope validation and errors. Strict requests
        // use the single-purpose scope validator in `ciba_step_up::initiate`.
        if let Err(e) = ciba_req.validate_scope_with_mcp(&client, state.config.mcp.enabled) {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                Some(client.id.clone()),
                None,
                None,
                Some(e.oauth_error_code().to_string()),
                HashMap::new(),
            )
            .await;
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    }

    if ciba_req.operation_id.is_some() {
        return crate::ciba_step_up::initiate(state, realm, client, ciba_req, ip).await;
    }
    if ciba_req.resource.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(error_response(&IssuerdError::InvalidTarget(
                "resource requires an operation-bound CIBA request".into(),
            ))),
        )
            .into_response();
    }

    // Resolve user from login_hint (simple username lookup for MVP)
    let login_hint = ciba_req.login_hint.as_deref().unwrap_or("");
    let user = match state.storage.get_user_by_username(&realm_id, login_hint).await {
        Ok(Some(u)) if u.enabled => u,
        _ => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                Some(client.id.clone()),
                None,
                None,
                Some("unknown_user_id".to_string()),
                HashMap::new(),
            )
            .await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "unknown_user_id"})),
            )
                .into_response();
        }
    };

    let auth_req_id = issuerd_mcp::step_up::secure_id();
    let expires_in: u64 = ciba_req.requested_expiry.unwrap_or(120).min(600);
    let interval: u64 = 5;

    let req_data = CibaAuthReqData {
        auth_req_id: auth_req_id.clone(),
        client_id: client.client_id.to_string(),
        realm_id: realm_id.0.clone(),
        scope: ciba_req.scope.to_vec(),
        user_id: Some(user.id.0.clone()),
        authorized: false,
        denied: false,
        binding_message: ciba_req.binding_message.clone(),
        client_notification_token: ciba_req.client_notification_token.clone(),
        last_polled_at: None,
        expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(expires_in as i64),
        resource: None,
        operation: None,
        requested_acr_values: Some(ciba_req.acr_values.clone()),
        approval_id: None,
        approval_auth_time: None,
        approval_acr: None,
        approval_amr: None,
        return_to: None,
        poll_interval_secs: interval,
    };

    let cache_key = issuerd_cluster::cache_keys::ciba_auth_req(&auth_req_id);
    let cache_value = serde_json::to_vec(&req_data).unwrap();
    let ttl = Some(std::time::Duration::from_secs(expires_in));
    if let Err(error) = state.cache.set(&cache_key, cache_value, ttl).await {
        return cache_failure_response(&error);
    }

    let mut details = HashMap::new();
    details.insert("scope".to_string(), ciba_req.scope.to_vec().join(" "));
    details.insert("expires_in".to_string(), expires_in.to_string());
    // The binding message is user-facing free text that can carry PII or
    // business data ("Refund $150 for order #123") — record only its
    // presence and length, never the text itself.
    if let Some(binding_message) = &ciba_req.binding_message {
        details.insert("binding_message_len".to_string(), binding_message.len().to_string());
    }
    emit_oidc_event(
        &state,
        &realm_id,
        EventType::CibaAuth,
        &ip,
        Some(client.id.clone()),
        Some(user.id.clone()),
        None,
        None,
        details,
    )
    .await;

    let resp = CibaAuthResponse {
        auth_req_id,
        expires_in,
        interval: Some(interval),
    };

    Json(resp).into_response()
}

// ---------------------------------------------------------------------------
// CIBA approval endpoint
//
// Approves or denies a CIBA request on behalf of the user identified by the
// request's login_hint, so it requires an SSO session (`issuerd_session` cookie)
// for exactly that user.
// ---------------------------------------------------------------------------

#[instrument(skip(state, headers, body, ip), fields(realm = ?realm))]
pub async fn ciba_approve_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let realm_name = match realm {
        Some(r) => r,
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };
    // Resolve by name so the storage realm ID is used (URLs carry the name).
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_realm"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };
    let realm_id = realm.id.clone();

    let body_params: HashMap<String, String> = match serde_urlencoded::from_str(&body) {
        Ok(p) => p,
        Err(_) => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                None,
                None,
                None,
                Some("invalid_form_data".to_string()),
                HashMap::new(),
            )
            .await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_form_data"})),
            )
                .into_response();
        }
    };

    let auth_req_id = body_params.get("auth_req_id").map(|s| s.as_str()).unwrap_or("");
    let action = body_params.get("action").map(|s| s.as_str()).unwrap_or("");

    if auth_req_id.is_empty() || action.is_empty() {
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::CibaAuthError,
            &ip,
            None,
            None,
            None,
            Some("invalid_request".to_string()),
            HashMap::new(),
        )
        .await;
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_request"})))
            .into_response();
    }

    let cache_key = issuerd_cluster::cache_keys::ciba_auth_req(auth_req_id);
    let original_bytes = match state.cache.get(&cache_key).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                None,
                None,
                None,
                Some("expired_token".to_string()),
                HashMap::new(),
            )
            .await;
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
                .into_response();
        }
        Err(error) => return cache_failure_response(&error),
    };
    let mut req_data: CibaAuthReqData = match serde_json::from_slice(&original_bytes) {
        Ok(data) => data,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"})))
                .into_response();
        }
    };
    if req_data.operation.is_some() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_request"})))
            .into_response();
    }
    if req_data.authorized || req_data.denied {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error": "invalid_request"})))
            .into_response();
    }

    if req_data.realm_id != realm_id.0 {
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::CibaAuthError,
            &ip,
            None,
            None,
            None,
            Some("expired_token".to_string()),
            HashMap::new(),
        )
        .await;
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
            .into_response();
    }

    // Approving or denying grants the client access as the bound user, so the
    // caller must hold an SSO session for exactly that user.
    let session = resolve_session_from_cookie(&state, &headers, &realm).await;
    let session_user = session.as_ref().map(|s| s.user_id.0.as_str());
    match (&req_data.user_id, session_user) {
        (Some(bound), Some(actual)) if bound == actual => {}
        _ => {
            // A valid SSO session deciding another user's request (or no
            // session at all) is security-relevant — audit it.
            let event_client_id =
                resolve_ciba_client_uuid(&state, &realm_id, &req_data.client_id).await;
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                event_client_id,
                session.as_ref().map(|s| s.user_id.clone()),
                session.as_ref().map(|s| s.id.clone()),
                Some("unauthorized".to_string()),
                HashMap::new(),
            )
            .await;
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"})))
                .into_response();
        }
    }

    let actual_amr = match session.as_ref().expect("session was required").auth_method {
        issuerd_core::AuthMethod::Password => "pwd",
        issuerd_core::AuthMethod::Spnego => "kba",
        issuerd_core::AuthMethod::IdentityProvider => "idp",
        issuerd_core::AuthMethod::Ciba | issuerd_core::AuthMethod::Impersonation => {
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"})))
                .into_response();
        }
    };
    if action == "approve"
        && req_data
            .requested_acr_values
            .as_ref()
            .is_some_and(|values| !values.is_empty() && !values.iter().any(|value| value == "0"))
    {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "access_denied"})))
            .into_response();
    }
    let event_type = match action {
        "approve" => {
            req_data.authorized = true;
            EventType::CibaApprove
        }
        "deny" => {
            req_data.denied = true;
            EventType::CibaDeny
        }
        _ => {
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CibaAuthError,
                &ip,
                None,
                session.as_ref().map(|s| s.user_id.clone()),
                session.as_ref().map(|s| s.id.clone()),
                Some("invalid_request".to_string()),
                HashMap::new(),
            )
            .await;
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid_request"})),
            )
                .into_response();
        }
    };
    req_data.approval_auth_time =
        Some(session.as_ref().expect("session was required").auth_time.timestamp());
    req_data.approval_acr = Some("0".into());
    req_data.approval_amr = Some(vec![actual_amr.into()]);

    let cache_value = serde_json::to_vec(&req_data).unwrap();
    // Approval must not extend the request's lifetime.
    let Some(_ttl) = remaining_ttl(req_data.expires_at) else {
        emit_oidc_event(
            &state,
            &realm_id,
            EventType::CibaAuthError,
            &ip,
            None,
            session.as_ref().map(|s| s.user_id.clone()),
            session.as_ref().map(|s| s.id.clone()),
            Some("expired_token".to_string()),
            HashMap::new(),
        )
        .await;
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "expired_token"})))
            .into_response();
    };
    match state
        .cache
        .compare_and_swap(&cache_key, Some(original_bytes), cache_value)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::CONFLICT, Json(serde_json::json!({"error": "invalid_request"})))
                .into_response();
        }
        Err(error) => return cache_failure_response(&error),
    }

    let event_client_id = resolve_ciba_client_uuid(&state, &realm_id, &req_data.client_id).await;
    let mut details = HashMap::new();
    details.insert("scope".to_string(), req_data.scope.join(" "));
    emit_oidc_event(
        &state,
        &realm_id,
        event_type,
        &ip,
        event_client_id,
        session.as_ref().map(|s| s.user_id.clone()),
        session.as_ref().map(|s| s.id.clone()),
        None,
        details,
    )
    .await;

    Json(serde_json::json!({"status": "ok"})).into_response()
}

/// Resolve the internal client UUID for an audit event from the client
/// identifier stored on a pending CIBA request. `None` when the client is
/// gone or the lookup fails — the event is still recorded without it.
async fn resolve_ciba_client_uuid(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    client_id: &str,
) -> Option<issuerd_core::ClientId> {
    let identifier = ClientIdentifier::new(client_id).ok()?;
    state
        .storage
        .get_client_by_client_id(realm_id, &identifier)
        .await
        .ok()
        .flatten()
        .map(|c| c.id)
}

/// Emit a `login_error` event for a failed CIBA poll (`expired_token`,
/// `access_denied`, cross-client `invalid_grant`). `authorization_pending`
/// and `slow_down` are protocol chatter and never reach this helper.
pub(crate) async fn emit_ciba_poll_error(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    ip: &std::net::IpAddr,
    client: &issuerd_core::Client,
    user_id: Option<&str>,
    error: &str,
) {
    let mut details = HashMap::new();
    details.insert("method".to_string(), "ciba".to_string());
    emit_oidc_event(
        state,
        realm_id,
        EventType::LoginError,
        ip,
        Some(client.id.clone()),
        user_id.and_then(|uid| UserId::new(uid).ok()),
        None,
        Some(error.to_string()),
        details,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    pub(crate) token_type: String,
    pub(crate) expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<String>,
    /// RFC 8693 §2.2 `issued_token_type` — only set by the token-exchange
    /// grant; skipped everywhere else so the other grants'
    /// response shape is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) issued_token_type: Option<String>,
    /// RFC 9396 §7 `authorization_details` echo — the details assigned to the
    /// issued access token, set by the authorization_code and refresh_token
    /// grants when the grant carries RAR authorization details;
    /// skipped everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) authorization_details: Option<Vec<serde_json::Value>>,
    /// RFC 8707 resource granted to this access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<String>,
}

pub(crate) fn token_response(resp: TokenResponse) -> Response {
    let mut response = Json(resp).into_response();
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(axum::http::header::PRAGMA, "no-cache".parse().unwrap());
    response
}

pub(crate) fn extract_basic_auth(headers: &axum::http::HeaderMap) -> Option<(String, String)> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let creds = auth.strip_prefix("Basic ")?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, creds).ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let mut parts = decoded_str.splitn(2, ':');
    let client_id = parts.next()?.to_string();
    let client_secret = parts.next()?.to_string();
    Some((client_id, client_secret))
}

/// Merge HTTP Basic client credentials into the form params (RFC 6749
/// §2.3.1). A body `client_id` alongside the Basic header is legal — the
/// header authenticates and the parameter merely identifies the client
/// (RFC 9126 §1.1's own example pushes with Basic auth AND a body
/// `client_id`) — but a mismatched body `client_id`, or a contradicting body
/// `client_secret`, is rejected as `invalid_client` with a 401 and a
/// `WWW-Authenticate` challenge (RFC 6749 §5.2).
///
/// The `Err` payload is a ready-made response; `Response` is large, but this
/// helper is called at most once per request, so the lint's performance
/// concern does not apply.
#[allow(clippy::result_large_err)]
pub(crate) fn fold_basic_auth(
    headers: &axum::http::HeaderMap,
    params: &mut HashMap<String, String>,
) -> Result<(), Response> {
    let Some((basic_id, basic_secret)) = extract_basic_auth(headers) else {
        return Ok(());
    };
    let mismatch = params.get("client_id").is_some_and(|id| *id != basic_id)
        || params.get("client_secret").is_some_and(|s| *s != basic_secret);
    if mismatch {
        return Err((
            StatusCode::UNAUTHORIZED,
            [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"issuerd\"")],
            Json(serde_json::json!({"error": "invalid_client"})),
        )
            .into_response());
    }
    params.insert("client_id".to_string(), basic_id);
    params.insert("client_secret".to_string(), basic_secret);
    Ok(())
}

#[cfg(test)]
#[instrument(skip(state, headers, body, ip), fields(realm = ?realm))]
pub async fn token_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    token_handler_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        axum::extract::Extension(ClientIp(ip)),
        headers,
        None,
        None,
        body,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/realms/{realm}/protocol/openid-connect/token",
    tag = "Protocol",
    summary = "OAuth2/OIDC token endpoint",
    description = "Exchanges an authorization code (with PKCE verifier) or a refresh token for tokens. Content type is `application/x-www-form-urlencoded`.",
    operation_id = "token_endpoint",
    params(("realm" = String, Path, description = "Realm name")),
    request_body(content = crate::openapi::TokenEndpointForm, content_type = "application/x-www-form-urlencoded", description = "Grant-specific form fields (all optional; the grant_type drives which are required)"),
    responses(
        (status = 200, description = "Issued tokens", body = TokenResponse),
        (status = 400, description = "OAuth2 error response", body = crate::openapi::OAuth2ErrorResponse),
    ),
    security(()),
)]
#[instrument(skip(state, headers, body, ip, tls_info), fields(realm = ?realm))]
pub async fn token_handler_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    tls_info: Option<axum::extract::Extension<Arc<axum_server::tls::TlsInfo>>>,
    transport: Option<axum::extract::Extension<crate::mtls::MtlsTransport>>,
    body: String,
) -> Response {
    // RFC 6749 §5.1: the no-store/no-cache directive applies to error
    // responses too — decorate every response that does not already carry it
    // (the success path sets it in `token_response`).
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    let mut resp =
        token_handler_inner_with_certificate(state, realm, ip, headers, body, tls_info, transport)
            .await;
    let h = resp.headers_mut();
    h.entry(axum::http::header::CACHE_CONTROL)
        .or_insert(axum::http::HeaderValue::from_static("no-store"));
    h.entry(axum::http::header::PRAGMA)
        .or_insert(axum::http::HeaderValue::from_static("no-cache"));
    resp
}

pub(crate) fn spiffe_auth_error_response(error: IssuerdError) -> Response {
    if matches!(error, IssuerdError::TemporarilyUnavailable) {
        (StatusCode::SERVICE_UNAVAILABLE, Json(error_response(&error))).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_client"})))
            .into_response()
    }
}

async fn token_handler_inner_with_certificate(
    state: Arc<ServerState>,
    realm: Option<String>,
    ip: std::net::IpAddr,
    headers: axum::http::HeaderMap,
    body: String,
    tls_info: Option<Arc<axum_server::tls::TlsInfo>>,
    transport: Option<crate::mtls::MtlsTransport>,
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
        return spiffe_auth_error_response(e);
    }
    if form_pairs.iter().filter(|(name, _)| name == "dpop_jkt").count() > 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(error_response(&IssuerdError::InvalidRequest(
                "dpop_jkt must not be repeated".to_string(),
            ))),
        )
            .into_response();
    }
    let mut body_params: HashMap<String, String> = form_pairs.into_iter().collect();

    // Token exchange accepted and ignored `resource` before RFC 8707 support.
    // Preserve that behavior only while the new MCP surface is disabled;
    // every other request enforces the single-resource profile before the
    // form map can collapse repeated keys.
    let legacy_token_exchange_resource = !state.config.mcp.enabled
        && body_params
            .get("grant_type")
            .is_some_and(|value| value == GrantType::TokenExchange.as_str());
    if legacy_token_exchange_resource {
        body_params.remove("resource");
    } else if let Err(e) = issuerd_protocol::resource::validate_resource_parameter_count(
        issuerd_protocol::resource::resource_parameter_count(&body),
    ) {
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }

    // Extract client credentials from the Basic Auth header, folding them
    // into the form params. A body `client_id` next to Basic auth is legal
    // and common; contradictions are rejected as `invalid_client`.
    if let Err(resp) = fold_basic_auth(&headers, &mut body_params) {
        return resp;
    }

    let token_req = match TokenRequest::parse(&body_params) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    };

    let (client, spiffe_authenticated) = if crate::spiffe_client::is_spiffe_request(&body_params) {
        match crate::spiffe_client::authenticate_spiffe_client(&state, &realm, &body_params).await {
            Ok(client) => (client, true),
            Err(e) => return spiffe_auth_error_response(e),
        }
    } else {
        let client_identifier = match token_req.client_id.clone() {
            Some(id) => id,
            // RFC 7523 §2.2: without a `client_id` form field, a JWT client
            // assertion identifies the client from its (unverified) iss/sub —
            // signature verification against the resolved client's keys still
            // gates below.
            None => match crate::client_assertion::resolve_form_client_id(&body_params)
                .and_then(|id| ClientIdentifier::new(id).ok())
            {
                Some(id) => id,
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_client"})),
                    )
                        .into_response();
                }
            },
        };
        let client =
            match state.storage.get_client_by_client_id(&realm_id, &client_identifier).await {
                // A disabled client must not redeem codes, passwords, or refresh
                // tokens — disabling is the administrative containment action.
                Ok(Some(c)) if c.enabled => c,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_client"})),
                    )
                        .into_response();
                }
            };
        (client, false)
    };

    // Authenticate confidential clients per their configured
    // `client_authenticator_type`: shared secret (default) or a JWT client
    // assertion (`private_key_jwt` / `client_secret_jwt`). SPIFFE was already
    // resolved and verified above and is never authenticated a second time.
    if let Err(e) = crate::fapi::validate_client(&realm, &client) {
        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "client metadata is inconsistent");
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_client"})))
            .into_response();
    }
    let certificate_chain = tls_info
        .as_deref()
        .and_then(crate::mtls::peer_certificate_chain_from_tls_info)
        .map(|chain| chain.with_transport(transport));
    let certificate_thumbprint = match crate::mtls::required_certificate_thumbprint(
        &client,
        certificate_chain.as_ref(),
    ) {
        Ok(thumbprint) => thumbprint,
        Err(e) => {
            warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "certificate-bound token issuance rejected");
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_client"})))
                .into_response();
        }
    };
    let bind_certificate_thumbprint =
        if crate::mtls::certificate_bound_access_tokens(&client).unwrap_or(false) {
            certificate_thumbprint.clone()
        } else {
            None
        };
    if !client.public_client && !spiffe_authenticated {
        if let Err(e) = crate::client_assertion::verify_client_auth_with_certificate(
            &state,
            &realm_id,
            realm.name.as_str(),
            &client,
            &body_params,
            certificate_chain.as_ref(),
        )
        .await
        {
            warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "token endpoint client authentication failed");
            // RFC 6749 §5.2: a client that attempted HTTP Basic
            // authentication gets a 401 with a WWW-Authenticate challenge.
            if extract_basic_auth(&headers).is_some() {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"issuerd\"")],
                    Json(serde_json::json!({"error": "invalid_client"})),
                )
                    .into_response();
            }
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_client"})))
                .into_response();
        }
    }

    // DPoP (RFC 9449): when the request carries a `DPoP` proof
    // header, verify it (htm/htu/iat/jti single-use, plus the server-nonce
    // gate when `[dpop.nonce]` is enabled) — tokens issued below are
    // then bound to the proof key via `cnf.jkt`. No header: plain Bearer flow.
    let dpop = match crate::dpop::verify_proof_header_with_policy(
        &state,
        &realm_id,
        Some(realm.name.as_ref()),
        &headers,
        "POST",
        &["protocol/openid-connect/token"],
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
            debug!(realm = %realm_id, client_id = %client.log_label(), "DPoP proof without a live server nonce at token endpoint — challenging");
            return crate::dpop::use_dpop_nonce_response(&nonce);
        }
        Err(crate::dpop::DpopRejection::TemporarilyUnavailable) => {
            return cache_failure_response(&IssuerdError::TemporarilyUnavailable);
        }
        Err(crate::dpop::DpopRejection::InvalidProof(nonce)) => {
            warn!(realm = %realm_id, client_id = %client.log_label(), "DPoP proof rejected at token endpoint");
            let response =
                (StatusCode::BAD_REQUEST, Json(error_response(&IssuerdError::InvalidDpopProof)))
                    .into_response();
            return crate::dpop::with_nonce_header(response, nonce.as_deref());
        }
    };
    let dpop_jkt: Option<String> = dpop.proof.map(|p| p.jkt);
    let dpop_response_nonce = dpop.response_nonce;
    if let Err(e) =
        crate::dpop::verify_jkt_binding(token_req.dpop_jkt.as_deref(), dpop_jkt.as_deref())
    {
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }

    if let Err(e) = token_req.validate_with_mcp(&realm, &client, state.config.mcp.enabled) {
        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "token request validation failed");
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }
    if let Err(e) = crate::fapi::validate_token_request(
        &realm,
        &client,
        token_req.grant_type,
        certificate_thumbprint.as_deref(),
        dpop_jkt.as_deref(),
    ) {
        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "FAPI token request rejected");
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }

    // RFC 9396 §6: `authorization_details` in the token request
    // narrows the details of the underlying grant — only the
    // authorization_code and refresh_token grants carry a RAR grant to narrow.
    // Every other grant has no RAR entitlement, so the parameter is refused
    // (like `invalid_scope`) rather than silently ignored.
    if token_req.authorization_details.is_some()
        && !matches!(token_req.grant_type, GrantType::AuthorizationCode | GrantType::RefreshToken)
    {
        let e = IssuerdError::InvalidAuthorizationDetails(
            "authorization_details is only supported for the authorization_code and refresh_token grants"
                .into(),
        );
        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
    }

    // Resource indicators are accepted on code, refresh, and CIBA grants.
    // Every CIBA restatement is checked against the initiating request below.
    if let Some(resource) = token_req.resource.as_deref() {
        if !matches!(
            token_req.grant_type,
            GrantType::AuthorizationCode
                | GrantType::RefreshToken
                | GrantType::Ciba
                | GrantType::JwtBearer
        ) {
            let e = IssuerdError::InvalidTarget(
                "resource is only supported for authorization_code, refresh_token, CIBA, and JWT bearer grants"
                    .into(),
            );
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
        if let Err(e) = crate::routes::protected_resource::validate_resource_param(
            &state.config,
            realm.name.as_str(),
            Some(resource),
        ) {
            warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "token request resource validation failed");
            return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
        }
    }

    if token_req.grant_type == GrantType::Ciba {
        let response =
            crate::ciba_step_up::poll(state, realm, client, token_req, dpop_jkt, ip).await;
        return crate::dpop::with_nonce_header(response, dpop_response_nonce.as_deref());
    }

    let response = match token_req.grant_type {
        GrantType::AuthorizationCode => {
            let code = token_req.code.as_deref().unwrap_or("");
            let cache_key = auth_code_cache_key(&realm_id.0, code);
            // Atomic consume: an authorization code is single-use, so any
            // exchange attempt — successful or not — burns it.
            let code_data: Option<AuthCodeData> = match state.cache.get_and_delete(&cache_key).await
            {
                Ok(Some(bytes)) => serde_json::from_slice(&bytes).ok(),
                _ => None,
            };

            let code_data = match code_data {
                Some(d) => d,
                None => {
                    // Check if this code was previously used — if so, revoke the issued tokens
                    if let Ok(Some(bytes)) =
                        state.cache.get(&format!("used_auth_code:{code}")).await
                    {
                        if let Ok(used) = serde_json::from_slice::<UsedAuthCode>(&bytes) {
                            let now_secs = issuerd_core::Timestamp::now().timestamp().max(0) as u64;
                            let access_ttl = used.access_exp.saturating_sub(now_secs);
                            if access_ttl > 0 {
                                if let Err(e) = state
                                    .cache
                                    .set(
                                        &format!("revoked:{}", used.access_token),
                                        vec![1],
                                        Some(std::time::Duration::from_secs(access_ttl)),
                                    )
                                    .await
                                {
                                    return cache_failure_response(&e);
                                }
                            }
                            if let (Some(rt), Some(refresh_exp)) =
                                (used.refresh_token.as_ref(), used.refresh_exp)
                            {
                                let refresh_ttl = refresh_exp.saturating_sub(now_secs);
                                if refresh_ttl > 0 {
                                    if let Err(e) = state
                                        .cache
                                        .set(
                                            &format!("revoked_refresh:{rt}"),
                                            vec![1],
                                            Some(std::time::Duration::from_secs(refresh_ttl)),
                                        )
                                        .await
                                    {
                                        return cache_failure_response(&e);
                                    }
                                }
                            }
                        }
                    }
                    warn!(realm = %realm_id, client_id = %client.log_label(), "authorization code reuse detected — revoking previously issued tokens");
                    let mut details = std::collections::HashMap::new();
                    details.insert("grant_type".to_string(), "authorization_code".to_string());
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::CodeToTokenError,
                        &ip,
                        Some(client.id.clone()),
                        None,
                        None,
                        Some("invalid_grant".to_string()),
                        details,
                    )
                    .await;
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            if code_data.realm_id != realm_id.0 {
                warn!(realm = %realm_id, client_id = %client.log_label(), "authorization code presented in wrong realm");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // RFC 6749 §4.1.3 / OIDC Core 3.1.3.3: the code must have been
            // issued to the client that is redeeming it.
            if code_data.client_id != client.client_id.to_string() {
                warn!(realm = %realm_id, client_id = %client.log_label(), "authorization code presented by wrong client");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            if let Err(e) =
                crate::dpop::verify_jkt_binding(code_data.dpop_jkt.as_deref(), dpop_jkt.as_deref())
            {
                return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
            }

            // Verify redirect_uri matches
            if let Some(ref redirect_uri) = token_req.redirect_uri {
                if redirect_uri.to_string() != code_data.redirect_uri {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            }

            // RFC 8707 §2.2: the token request may restate the resource
            // granted with the code verbatim or (when the code carries none)
            // introduce an allowlisted one — but never contradict the grant.
            // (Allowlist validation ran in the grant gate above.)
            let resource = match (&token_req.resource, &code_data.resource) {
                (Some(requested), Some(granted)) if requested != granted => {
                    let e = IssuerdError::InvalidTarget(
                        "resource does not match the resource granted with the code".into(),
                    );
                    return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
                }
                (Some(requested), _) => Some(requested.clone()),
                (None, granted) => granted.clone(),
            };

            // Any effective resource selects the strict MCP code profile,
            // including one introduced only by this token request. Redirects
            // issued under legacy wildcard rules cannot bypass that profile.
            if resource.is_some() {
                let redirect_is_valid = url::Url::parse(&code_data.redirect_uri)
                    .map(|uri| uri.fragment().is_none())
                    .unwrap_or(false)
                    && client
                        .redirect_uris
                        .iter()
                        .any(|registered| registered.matches_mcp(&code_data.redirect_uri));
                if !redirect_is_valid {
                    warn!(realm = %realm_id, client_id = %client.log_label(), "resource-bearing authorization grant has a non-MCP redirect URI");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            }

            // Legacy cache entries cannot bypass S256 either.
            if resource.is_some()
                && (code_data.code_challenge.is_none()
                    || code_data.code_challenge_method
                        != Some(issuerd_core::PkceCodeChallengeMethod::S256))
            {
                warn!(realm = %realm_id, client_id = %client.log_label(), "resource-bearing authorization grant has no S256 PKCE challenge");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // Verify PKCE if code_challenge was present
            if let Some(ref challenge) = code_data.code_challenge {
                let verifier = token_req.code_verifier.as_deref().unwrap_or("");
                if !verify_pkce(verifier, challenge.as_str(), code_data.code_challenge_method) {
                    warn!(realm = %realm_id, client_id = %client.log_label(), "PKCE verification failed");
                    let mut details = std::collections::HashMap::new();
                    details.insert("grant_type".to_string(), "authorization_code".to_string());
                    let user_id = UserId::new(&code_data.user_id).ok();
                    let session_id =
                        code_data.session_id.as_deref().and_then(|s| SessionId::new(s).ok());
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::CodeToTokenError,
                        &ip,
                        Some(client.id.clone()),
                        user_id,
                        session_id,
                        Some("invalid_grant".to_string()),
                        details,
                    )
                    .await;
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            }

            // Look up user
            let user_id = match UserId::new(&code_data.user_id) {
                Ok(id) => id,
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };
            let user = match state.storage.get_user(&realm_id, &user_id).await {
                Ok(Some(u)) if u.enabled => u,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            let session_id = code_data
                .session_id
                .as_deref()
                .and_then(|s| SessionId::new(s).ok())
                .unwrap_or_else(|| SessionId::new(issuerd_core::utils::generate_id()).unwrap());
            let auth_time = code_data.auth_time.unwrap_or_else(issuerd_core::Timestamp::now);
            let scope = code_data.scope.clone();
            if scope.iter().any(|s| s == issuerd_core::MCP_SCOPE_STEP_UP) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_response(&IssuerdError::InvalidScope)),
                )
                    .into_response();
            }

            // RFC 9396 §6: the token request may narrow the
            // authorization details granted with the code; without it, the
            // granted set applies. Narrowing is exact element containment
            // (no type-specific comparison logic exists).
            let authorization_details = match &token_req.authorization_details {
                None => code_data.authorization_details.clone(),
                Some(requested) => {
                    let granted = code_data.authorization_details.clone().unwrap_or_default();
                    if issuerd_protocol::authorization::authorization_details_is_subset(
                        requested, &granted,
                    ) {
                        Some(requested.clone())
                    } else {
                        let e = IssuerdError::InvalidAuthorizationDetails(
                            "requested authorization_details exceed the details granted with the code"
                                .into(),
                        );
                        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
                    }
                }
            };

            if let Err(e) = crate::routes::protected_resource::validate_resource_param(
                &state.config,
                realm.name.as_str(),
                resource.as_deref(),
            ) {
                return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
            }

            // Create and store session for auth code grant
            let redirect_uri = match issuerd_core::RedirectUri::new(code_data.redirect_uri.clone())
            {
                Ok(uri) => Some(uri),
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };
            let new_client_session = issuerd_core::ClientSession {
                id: issuerd_core::ClientSessionId::new(issuerd_core::utils::generate_id()).unwrap(),
                client_id: client.id.clone(),
                session_id: session_id.clone(),
                redirect_uri,
                state: code_data.state.clone(),
                auth_method: AuthMethod::Password,
                timestamp: issuerd_core::Timestamp::now(),
            };
            // The login ceremony (password form, remember-cookie re-auth,
            // SSO resume) already persisted the session this code points at,
            // with its fields (remember-me, login IP, auth time) set there.
            // Redemption must attach/refresh, never re-create: a blind create
            // clobbers those fields, drops previously attached client
            // sessions, and violates the sessions table's primary key on
            // PostgreSQL.
            let session = match state.storage.get_user_session(&realm_id, &session_id).await {
                Ok(Some(mut session)) => {
                    if !session.clients.iter().any(|cs| cs.client_id == client.id) {
                        session.clients.push(new_client_session);
                    }
                    session.last_session_refresh = issuerd_core::Timestamp::now();
                    if let Err(resp) = persist_session(&state, &realm_id, &session, true).await {
                        return resp;
                    }
                    session
                }
                _ => {
                    // No ceremony session (direct code issuance paths): create
                    // it fresh.
                    let session = issuerd_core::UserSession {
                        id: session_id.clone(),
                        realm_id: realm_id.clone(),
                        user_id: user.id.clone(),
                        login_username: user.username.clone(),
                        auth_method: AuthMethod::Password,
                        remember_me: false,
                        offline: false,
                        ip_address: ip,
                        started: issuerd_core::Timestamp::now(),
                        last_session_refresh: issuerd_core::Timestamp::now(),
                        auth_time,
                        impersonator: None,
                        clients: vec![new_client_session],
                    };
                    if let Err(resp) = persist_session(&state, &realm_id, &session, false).await {
                        return resp;
                    }
                    session
                }
            };

            // An `offline_access` grant additionally mints a
            // separate offline session (Keycloak's `createOrUpdateOfflineSession`
            // parity) that backs the offline refresh token. It is a distinct
            // session row (Keycloak reuses the online session's id in a
            // separate store; we key all sessions in one table, so the
            // offline session gets its own id) and it survives SSO session
            // expiry and browser logout. The issued tokens point at it.
            let offline = scope.iter().any(|s| s == issuerd_core::OFFLINE_ACCESS_SCOPE);
            let token_session_id = if offline {
                let offline_session_id =
                    SessionId::new(issuerd_core::utils::generate_id()).unwrap();
                let offline_session = issuerd_core::UserSession {
                    id: offline_session_id.clone(),
                    realm_id: realm_id.clone(),
                    user_id: user.id.clone(),
                    login_username: user.username.clone(),
                    auth_method: AuthMethod::Password,
                    remember_me: session.remember_me,
                    offline: true,
                    ip_address: ip,
                    started: issuerd_core::Timestamp::now(),
                    last_session_refresh: issuerd_core::Timestamp::now(),
                    auth_time,
                    impersonator: None,
                    clients: session
                        .clients
                        .iter()
                        .map(|cs| issuerd_core::ClientSession {
                            id: issuerd_core::ClientSessionId::new(
                                issuerd_core::utils::generate_id(),
                            )
                            .unwrap(),
                            session_id: offline_session_id.clone(),
                            ..cs.clone()
                        })
                        .collect(),
                };
                if let Err(resp) = persist_session(&state, &realm_id, &offline_session, false).await
                {
                    return resp;
                }
                offline_session_id
            } else {
                session_id.clone()
            };

            let overlay = crate::claims::build_claims_overlay(
                &state,
                &realm_id,
                Some(&client),
                &user,
                &scope,
                issuerd_core::ClaimTarget::AccessToken,
            )
            .await
            .unwrap_or_default();
            // Bind the issued tokens to the DPoP proof key.
            let overlay = crate::dpop::bind_cnf_overlay(Some(overlay), dpop_jkt.as_deref());
            let overlay = crate::mtls::bind_certificate_overlay(
                overlay,
                bind_certificate_thumbprint.as_deref(),
            );
            // Attach the granted (or narrowed) RAR authorization
            // details to the access token.
            let overlay = crate::claims::bind_authorization_details_overlay(
                overlay,
                authorization_details.as_deref(),
            );
            // Attach the granted resource indicator as the access token's
            // `aud` (`[client_id, resource]`, RFC 8707 §2.1).
            let overlay = crate::claims::bind_resource_aud_overlay(
                overlay,
                client.client_id.as_str(),
                resource.as_deref(),
            );

            let access_token = match state
                .token_manager
                .issue_access_token_with_roles(
                    &user,
                    &client,
                    &realm,
                    &scope,
                    &token_session_id,
                    None,
                    code_data.claims.clone(),
                    overlay,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    error!(realm = %realm_id, user_id = %user.id, error = %e, "failed to issue access token");
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                        .into_response();
                }
            };

            // Confidential FAPI clients may rotate their DPoP proof key at
            // refresh. Keep that key on the new access token, not the refresh
            // token, so an obsolete proof cannot block recovery of the grant.
            let refresh_confirmation = confirmation_for_refresh(
                &realm,
                dpop_jkt.as_deref(),
                bind_certificate_thumbprint.as_deref(),
            );
            let refresh_token = match state
                .token_manager
                .issue_refresh_token_with_resource_and_confirmation(
                    &user,
                    &client,
                    &realm,
                    &token_session_id,
                    scope.as_slice(),
                    offline,
                    refresh_confirmation,
                    // The refresh token carries the granted (not narrowed)
                    // details: narrowing at redemption only restricts the
                    // access token (RFC 9396 §6.1).
                    code_data.authorization_details.as_deref(),
                    // The refresh token carries the granted resource (RFC
                    // 8707 §2.2); a refresh request may restate it verbatim.
                    resource.as_deref(),
                )
                .await
            {
                Ok(t) => Some(t.token),
                Err(e) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "refresh token issuance failed; omitting from response");
                    None
                }
            };

            let id_token = if scope.contains(&"openid".to_string()) {
                // Code flow: userinfo claims via the userinfo endpoint (OIDC
                // Core §5.4); the request's `claims.id_token` section (§5.5)
                // applies here — it rode the authorization code along.
                let mut id_overlay = serde_json::Map::new();
                crate::claims::apply_requested_id_token_claims(
                    &mut id_overlay,
                    &user,
                    code_data.claims.as_ref(),
                    Some(&client),
                    &scope,
                );
                let id_overlay = (!id_overlay.is_empty()).then_some(id_overlay);
                match state
                    .token_manager
                    .issue_id_token(
                        &user,
                        &client,
                        &realm,
                        code_data.nonce.as_deref(),
                        auth_time,
                        &token_session_id,
                        Some(&access_token),
                        Some(code),
                        Some(&code_data.acr_values),
                        id_overlay,
                    )
                    .await
                {
                    Ok(t) => Some(t.token),
                    Err(e) if crate::fapi::enabled(&realm) => {
                        error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "FAPI ID token issuance failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                    Err(e) => {
                        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "ID token issuance failed; omitting from response");
                        None
                    }
                }
            } else {
                None
            };

            let resp = TokenResponse {
                access_token: access_token.token.clone(),
                token_type: crate::dpop::token_type(dpop_jkt.is_some()),
                expires_in: realm.access_token_lifespan.get(),
                refresh_token: refresh_token.clone(),
                id_token,
                scope: Some(scope.join(" ")),
                issued_token_type: None,
                // RFC 9396 §7: echo the details assigned to the access token.
                authorization_details: authorization_details.clone(),
                resource: None,
            };

            // Store mapping so we can revoke tokens if the code is reused.
            // The entry (and the revocation markers derived from it) must
            // outlive the issued tokens, so the TTL is sized from token
            // expiry rather than a fixed window.
            let now_secs = issuerd_core::Timestamp::now().timestamp().max(0) as u64;
            let access_exp = now_secs + realm.access_token_lifespan.get();
            let refresh_lifespan = if offline {
                realm.offline_session_idle_timeout.get()
            } else {
                realm.refresh_token_lifespan.get()
            };
            let refresh_exp = refresh_token.as_ref().map(|_| now_secs + refresh_lifespan);
            let used_code_data = UsedAuthCode {
                access_token: access_token.token,
                refresh_token,
                access_exp,
                refresh_exp,
            };
            let used_code_ttl = std::cmp::max(access_exp, refresh_exp.unwrap_or(0)) - now_secs;
            if let Err(e) = state
                .cache
                .set(
                    &format!("used_auth_code:{code}"),
                    serde_json::to_vec(&used_code_data).unwrap(),
                    Some(std::time::Duration::from_secs(used_code_ttl)),
                )
                .await
            {
                return cache_failure_response(&e);
            }

            info!(realm = %realm_id, client_id = %client.log_label(), user_id = %user.id, grant_type = "authorization_code", "token issued");
            let mut details = std::collections::HashMap::new();
            details.insert("grant_type".to_string(), "authorization_code".to_string());
            details.insert("username".to_string(), user.username.to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CodeToToken,
                &ip,
                Some(client.id.clone()),
                Some(user.id.clone()),
                Some(token_session_id.clone()),
                None,
                details,
            )
            .await;

            token_response(resp)
        }
        GrantType::Password => {
            // Resource Owner Password Credentials grant
            let username = token_req.username.as_deref().unwrap_or("");
            let password = token_req.password.as_deref().unwrap_or("");

            let user = match state.storage.get_user_by_username(&realm_id, username).await {
                Ok(Some(u)) if u.enabled => u,
                _ => {
                    super::login_api::dummy_password_verify(password);
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            // Brute-force lockout, keyed like the browser login flow
            // (canonical username + source IP). Realms without brute-force
            // protection skip failure tracking entirely.
            let brute_force = realm
                .brute_force_protected
                .then(|| issuerd_auth_flow::login_failures::LoginFailureConfig::from_realm(&realm));
            let ip_key = ip.to_string();
            if brute_force.is_some() {
                let locked = match state
                    .login_failure_tracker
                    .is_temporarily_locked(
                        &realm_id,
                        user.username.as_str(),
                        &ip_key,
                        state.cache.as_ref(),
                    )
                    .await
                {
                    Ok(locked) => locked,
                    Err(e) => return cache_failure_response(&e),
                };
                if locked {
                    warn!(realm = %realm_id, username = %user.username, "password grant rejected: account temporarily locked");
                    super::login_api::dummy_password_verify(password);
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::LoginError,
                        &ip,
                        Some(client.id.clone()),
                        Some(user.id.clone()),
                        None,
                        Some("temporarily_locked".to_string()),
                        std::collections::HashMap::new(),
                    )
                    .await;
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            }

            // Verify the password with browser-flow parity: a federated user
            // is validated against the external directory first (an active
            // rejection is final, a provider error falls back to local).
            let matched = verify_user_password(&state, &realm_id, &user, username, password).await;

            if !matched {
                warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), ip = %ip, "password grant failed: invalid user credentials");
                if let Some(ref config) = brute_force {
                    if let Some(response) = cache_operation_result(
                        state
                            .login_failure_tracker
                            .record_failure(
                                &realm_id,
                                user.username.as_str(),
                                &ip_key,
                                state.cache.as_ref(),
                                config,
                            )
                            .await,
                    ) {
                        return response;
                    }
                }
                emit_oidc_event(
                    &state,
                    &realm_id,
                    EventType::LoginError,
                    &ip,
                    Some(client.id.clone()),
                    Some(user.id.clone()),
                    None,
                    Some("invalid_user_credentials".to_string()),
                    std::collections::HashMap::new(),
                )
                .await;
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // Second factor — Keycloak direct-grant parity: an OTP-enrolled
            // user must present a valid `totp` code; a WebAuthn-only second
            // factor cannot be completed out-of-band and rejects the grant.
            if let Err(reject) =
                enforce_oob_second_factor(&state, &realm, &user, token_req.totp.as_deref()).await
            {
                match reject {
                    OobSecondFactorReject::Internal(e) => {
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                    OobSecondFactorReject::InvalidOtp => {
                        warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), ip = %ip, "password grant failed: invalid OTP code");
                        if let Some(ref config) = brute_force {
                            if let Some(response) = cache_operation_result(
                                state
                                    .login_failure_tracker
                                    .record_failure(
                                        &realm_id,
                                        user.username.as_str(),
                                        &ip_key,
                                        state.cache.as_ref(),
                                        config,
                                    )
                                    .await,
                            ) {
                                return response;
                            }
                        }
                        emit_oidc_event(
                            &state,
                            &realm_id,
                            EventType::LoginError,
                            &ip,
                            Some(client.id.clone()),
                            Some(user.id.clone()),
                            None,
                            Some("invalid_user_credentials".to_string()),
                            std::collections::HashMap::new(),
                        )
                        .await;
                    }
                    OobSecondFactorReject::MissingOtp => {
                        debug!(realm = %realm_id, username = %user.username, "password grant rejected: OTP credential enrolled but no totp parameter");
                    }
                    OobSecondFactorReject::WebAuthnOnly => {
                        warn!(realm = %realm_id, username = %user.username, "password grant rejected: WebAuthn second factor cannot run out-of-band");
                    }
                }
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // Successful authentication clears the failure counter.
            if brute_force.is_some() {
                let _ = state
                    .login_failure_tracker
                    .reset_failures(
                        &realm_id,
                        user.username.as_str(),
                        &ip_key,
                        state.cache.as_ref(),
                    )
                    .await;
            }

            // ROPC cannot render required-action pages: an account with
            // pending actions (e.g. temporary password, unverified email) is
            // rejected so the user is pushed through the browser flow, which
            // can. Keycloak parity: invalid_grant "Account is not fully set up".
            if !user.required_actions.is_empty() {
                warn!(realm = %realm_id, username = %user.username, actions = ?user.required_actions, "password grant rejected: required actions pending");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "Account is not fully set up",
                    })),
                )
                    .into_response();
            }

            let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
            let scope = token_req.scope.clone();
            // `offline_access` in the granted scopes makes this an
            // offline session backing an offline (`typ: Offline`) refresh
            // token with its own idle window.
            let offline = scope.contains(issuerd_core::OFFLINE_ACCESS_SCOPE);

            // Create and store session for password grant
            let session = issuerd_core::UserSession {
                id: session_id.clone(),
                realm_id: realm_id.clone(),
                user_id: user.id.clone(),
                login_username: user.username.clone(),
                auth_method: AuthMethod::Password,
                remember_me: false,
                offline,
                ip_address: ip,
                started: issuerd_core::Timestamp::now(),
                last_session_refresh: issuerd_core::Timestamp::now(),
                auth_time: issuerd_core::Timestamp::now(),
                impersonator: None,
                clients: vec![issuerd_core::ClientSession {
                    id: issuerd_core::ClientSessionId::new(issuerd_core::utils::generate_id())
                        .unwrap(),
                    client_id: client.id.clone(),
                    session_id: session_id.clone(),
                    redirect_uri: None,
                    state: None,
                    auth_method: AuthMethod::Password,
                    timestamp: issuerd_core::Timestamp::now(),
                }],
            };
            if let Err(resp) = persist_session(&state, &realm_id, &session, false).await {
                return resp;
            }

            let overlay = crate::claims::build_claims_overlay(
                &state,
                &realm_id,
                Some(&client),
                &user,
                scope.as_slice(),
                issuerd_core::ClaimTarget::AccessToken,
            )
            .await
            .unwrap_or_default();
            // Bind the issued tokens to the DPoP proof key.
            let overlay = crate::dpop::bind_cnf_overlay(Some(overlay), dpop_jkt.as_deref());
            let overlay = crate::mtls::bind_certificate_overlay(
                overlay,
                bind_certificate_thumbprint.as_deref(),
            );

            let access_token = match state
                .token_manager
                .issue_access_token_with_roles(
                    &user,
                    &client,
                    &realm,
                    scope.as_slice(),
                    &session_id,
                    None,
                    None,
                    overlay,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    error!(realm = %realm_id, user_id = %user.id, error = %e, "failed to issue access token");
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                        .into_response();
                }
            };

            let refresh_token = match state
                .token_manager
                .issue_refresh_token_with_resource_and_confirmation(
                    &user,
                    &client,
                    &realm,
                    &session_id,
                    scope.as_slice(),
                    offline,
                    confirmation_for_refresh(
                        &realm,
                        dpop_jkt.as_deref(),
                        bind_certificate_thumbprint.as_deref(),
                    ),
                    None,
                    None,
                )
                .await
            {
                Ok(t) => Some(t.token),
                Err(e) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "refresh token issuance failed; omitting from response");
                    None
                }
            };

            let id_token = if scope.contains("openid") {
                match state
                    .token_manager
                    .issue_id_token(
                        &user,
                        &client,
                        &realm,
                        None,
                        issuerd_core::Timestamp::now(),
                        &session_id,
                        Some(&access_token),
                        None,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(t) => Some(t.token),
                    Err(e) if crate::fapi::enabled(&realm) => {
                        error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "FAPI ID token issuance failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                    Err(e) => {
                        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "ID token issuance failed; omitting from response");
                        None
                    }
                }
            } else {
                None
            };

            let resp = TokenResponse {
                access_token: access_token.token,
                token_type: crate::dpop::token_type(dpop_jkt.is_some()),
                expires_in: realm.access_token_lifespan.get(),
                refresh_token,
                id_token,
                scope: Some(scope.join(" ")),
                issued_token_type: None,
                authorization_details: None,
                resource: None,
            };

            info!(realm = %realm_id, client_id = %client.log_label(), user_id = %user.id, grant_type = "password", "token issued");
            let mut details = std::collections::HashMap::new();
            details.insert("grant_type".to_string(), "password".to_string());
            details.insert("username".to_string(), user.username.to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::CodeToToken,
                &ip,
                Some(client.id.clone()),
                Some(user.id.clone()),
                Some(session_id.clone()),
                None,
                details,
            )
            .await;

            token_response(resp)
        }
        GrantType::RefreshToken => {
            let refresh_token = token_req.refresh_token.as_deref().unwrap_or("");

            // Check revocation list; an unavailable marker store is not proof
            // that the token is unrevoked.
            let revoked = match state.cache.get(&format!("revoked_refresh:{refresh_token}")).await {
                Ok(marker) => marker.is_some(),
                Err(e) => return cache_failure_response(&e),
            };
            let validated = match state.token_service.validate_refresh_token(refresh_token) {
                Ok(v) => v,
                Err(e) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "refresh token validation failed");
                    let mut details = std::collections::HashMap::new();
                    details.insert("grant_type".to_string(), "refresh_token".to_string());
                    emit_oidc_event(
                        &state,
                        &realm_id,
                        EventType::RefreshTokenError,
                        &ip,
                        Some(client.id.clone()),
                        None,
                        None,
                        Some("invalid_grant".to_string()),
                        details,
                    )
                    .await;
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            // Refresh token client binding: reject if presented by a different client
            if validated.claims.aud.as_str() != client.client_id.as_str() {
                warn!(realm = %realm_id, client_id = %client.log_label(), expected_aud = %validated.claims.aud.as_str(), "refresh token client binding mismatch");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            if validated.claims.scope.contains(issuerd_core::MCP_SCOPE_STEP_UP) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_response(&IssuerdError::InvalidScope)),
                )
                    .into_response();
            }

            // DPoP (RFC 9449 §5.1): a bound refresh token may only
            // be redeemed together with a proof from the same key, and the
            // rotated tokens keep the binding ("slide"). An unbound token
            // presented with a valid proof becomes bound going forward.
            // An empty `jkt` is the legacy representation of a
            // certificate-only confirmation, not a DPoP binding.
            let bound_jkt = validated.claims.cnf.as_ref().and_then(|confirmation| {
                (!confirmation.jkt.is_empty()).then_some(confirmation.jkt.as_str())
            });
            let dpop_jkt: Option<String> = match (bound_jkt, dpop_jkt) {
                (Some(bound), Some(proof)) if bound == proof => Some(proof),
                (Some(_), Some(_)) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), "DPoP proof key does not match the refresh token binding");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
                (Some(_), None) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), "DPoP-bound refresh token presented without a proof");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
                (None, proof) => proof,
            };

            if revoked {
                return refresh_replay_response(&state, &realm, &client, &ip, &validated.claims)
                    .await;
            }

            // Realm not_before: tokens issued before the realm's cutoff are
            // revoked wholesale (0 = no cutoff).
            if realm.not_before > 0 && validated.claims.iat < realm.not_before {
                warn!(realm = %realm_id, client_id = %client.log_label(), "refresh token predates realm not_before cutoff");
                let mut details = std::collections::HashMap::new();
                details.insert("grant_type".to_string(), "refresh_token".to_string());
                emit_oidc_event(
                    &state,
                    &realm_id,
                    EventType::RefreshTokenError,
                    &ip,
                    Some(client.id.clone()),
                    None,
                    None,
                    Some("invalid_grant".to_string()),
                    details,
                )
                .await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // Verify session still exists. Resolution is session-first:
            // pairwise refresh tokens carry a sector-scoped
            // `sub` that cannot be reversed to a user id, so the user is
            // loaded through the session (public `sub` values resolve to the
            // same user either way).
            let mut session =
                match state.storage.get_user_session(&realm_id, &validated.claims.sid).await {
                    Ok(Some(s)) => s,
                    _ => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid_grant"})),
                        )
                            .into_response();
                    }
                };

            let user = match state.storage.get_user(&realm_id, &session.user_id).await {
                Ok(Some(u)) if u.enabled => u,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            // Idle-timeout enforcement: offline sessions get the
            // realm's offline idle window — this is what lets an offline
            // refresh token outlive the SSO session it was born from.
            // Otherwise remembered sessions get the (longer) remember-me idle
            // window and plain sessions the SSO idle window. An idle-expired
            // session is deleted and rejected exactly like a missing one.
            let idle_secs = if session.offline {
                realm.offline_session_idle_timeout.get()
            } else if session.remember_me {
                realm.remember_me_session_idle_secs.get()
            } else {
                realm.sso_session_idle_timeout.get()
            };
            let idle = time::Duration::seconds(idle_secs as i64);
            if issuerd_core::Timestamp::now() - session.last_session_refresh > idle {
                warn!(realm = %realm_id, offline = session.offline, "refresh rejected: session idle timeout exceeded");
                let _ = state.storage.delete_user_session(&realm_id, &session.id).await;
                crate::session_cache::invalidate_session(&state, &realm_id, &session.id).await;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // A valid refresh extends the SSO idle window.
            session.last_session_refresh = issuerd_core::Timestamp::now();
            let _ = state.storage.update_user_session(&realm_id, &session).await;

            let scope = if token_req.scope.is_empty() {
                validated.claims.scope.clone()
            } else {
                // RFC 6749 §6: the requested scope must not exceed the scope
                // originally granted with this refresh token.
                let granted = &validated.claims.scope;
                if token_req.scope.iter().any(|s| !granted.contains(s)) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_scope"})),
                    )
                        .into_response();
                }
                token_req.scope.clone()
            };

            // RFC 9396 §6: like scope, the refresh request may
            // narrow the grant's authorization details for the new access
            // token. The resource owner's authorization is unchanged (§6.1),
            // so the rotated refresh token keeps the original set.
            let granted_details = validated.claims.authorization_details.clone();
            let authorization_details = match &token_req.authorization_details {
                None => granted_details.clone(),
                Some(requested) => {
                    let granted = granted_details.clone().unwrap_or_default();
                    if issuerd_protocol::authorization::authorization_details_is_subset(
                        requested, &granted,
                    ) {
                        Some(requested.clone())
                    } else {
                        let e = IssuerdError::InvalidAuthorizationDetails(
                            "requested authorization_details exceed the granted details".into(),
                        );
                        return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
                    }
                }
            };

            // RFC 8707 §2.2: the refresh request may restate the grant's
            // resource verbatim (or omit it to inherit); anything else
            // widens the grant and is refused. (Allowlist validation ran in
            // the grant gate above.)
            if let Some(requested) = &token_req.resource {
                if Some(requested) != validated.claims.resource.as_ref() {
                    let e = IssuerdError::InvalidTarget(
                        "resource does not match the resource granted with the refresh token"
                            .into(),
                    );
                    return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
                }
            }
            let resource = validated.claims.resource.clone();
            if let Err(e) = crate::routes::protected_resource::validate_resource_param(
                &state.config,
                realm.name.as_str(),
                resource.as_deref(),
            ) {
                return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response();
            }

            // FAPI 2.0 Security Profile Final §5.3.2.1-9 prohibits routine
            // refresh-token rotation. Sender-constrained FAPI refresh tokens
            // retain their validity; other realms use atomic rotation and
            // replay-triggered family revocation.
            if !crate::fapi::enabled(&realm) {
                let now = issuerd_core::utils::now_secs() as i64;
                let remaining = validated.claims.exp.saturating_sub(now).max(0) as u64;
                match state
                    .cache
                    .increment(
                        &format!("revoked_refresh:{refresh_token}"),
                        Some(std::time::Duration::from_secs(remaining.max(1))),
                    )
                    .await
                {
                    Ok(1) => {}
                    Ok(_) => {
                        return refresh_replay_response(
                            &state,
                            &realm,
                            &client,
                            &ip,
                            &validated.claims,
                        )
                        .await;
                    }
                    Err(e) => return cache_failure_response(&e),
                }
            }

            let mut overlay = crate::claims::build_claims_overlay(
                &state,
                &realm_id,
                Some(&client),
                &user,
                scope.as_slice(),
                issuerd_core::ClaimTarget::AccessToken,
            )
            .await
            .unwrap_or_default();

            // An impersonated session keeps the `impersonator`
            // claim on refreshed tokens (the overlay is rebuilt from scratch,
            // so re-inject it from the persisted session).
            if let Some(ref impersonator) = session.impersonator {
                overlay.insert(
                    "impersonator".to_string(),
                    serde_json::Value::String(impersonator.to_string()),
                );
            }

            let rotated_certificate_thumbprint = match validated
                .claims
                .cnf
                .as_ref()
                .and_then(|confirmation| confirmation.x5t_s256.as_deref())
            {
                Some(expected) if certificate_thumbprint.as_deref() == Some(expected) => {
                    Some(expected)
                }
                Some(_) => {
                    warn!(realm = %realm_id, client_id = %client.log_label(), "refresh token certificate binding mismatch");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(error_response(&IssuerdError::InvalidGrant)),
                    )
                        .into_response();
                }
                None => bind_certificate_thumbprint.as_deref(),
            };
            // Keep the DPoP binding on the rotated tokens.
            let overlay = crate::dpop::bind_cnf_overlay(Some(overlay), dpop_jkt.as_deref());
            let overlay =
                crate::mtls::bind_certificate_overlay(overlay, rotated_certificate_thumbprint);
            // The (possibly narrowed) RAR authorization details.
            let overlay = crate::claims::bind_authorization_details_overlay(
                overlay,
                authorization_details.as_deref(),
            );
            // The grant's resource indicator on the new access token's `aud`
            // (RFC 8707 §2.1).
            let overlay = crate::claims::bind_resource_aud_overlay(
                overlay,
                client.client_id.as_str(),
                resource.as_deref(),
            );

            let access_token = match state
                .token_manager
                .issue_access_token_with_roles(
                    &user,
                    &client,
                    &realm,
                    scope.as_slice(),
                    &session.id,
                    None,
                    None,
                    overlay,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "failed to issue access token");
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                        .into_response();
                }
            };

            // A FAPI refresh retains the original grant and sender constraint.
            // Other realms rotate it; narrowing restricts only the new access
            // token (RFC 6749 §6 / RFC 9396 §6.1).
            let refresh_confirmation =
                if dpop_jkt.is_some() || rotated_certificate_thumbprint.is_some() {
                    Some(issuerd_core::ConfirmationClaim {
                        jkt: dpop_jkt.clone().unwrap_or_default(),
                        x5t_s256: rotated_certificate_thumbprint.map(str::to_string),
                    })
                } else {
                    None
                };
            let new_refresh_token = if crate::fapi::enabled(&realm) {
                Some(refresh_token.to_string())
            } else {
                match state
                    .token_manager
                    .issue_refresh_token_with_resource_and_confirmation(
                        &user,
                        &client,
                        &realm,
                        &session.id,
                        validated.claims.scope.as_slice(),
                        session.offline,
                        refresh_confirmation,
                        granted_details.as_deref(),
                        resource.as_deref(),
                    )
                    .await
                {
                    Ok(t) => Some(t.token),
                    Err(e) => {
                        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "refresh token issuance failed; omitting from response");
                        None
                    }
                }
            };

            let id_token = if scope.contains("openid") {
                match state
                    .token_manager
                    .issue_id_token(
                        &user,
                        &client,
                        &realm,
                        None,
                        session.auth_time,
                        &session.id,
                        Some(&access_token),
                        None,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(t) => Some(t.token),
                    Err(e) if crate::fapi::enabled(&realm) => {
                        error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "FAPI ID token issuance failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                    Err(e) => {
                        warn!(realm = %realm_id, client_id = %client.log_label(), error = %e, "ID token issuance failed; omitting from response");
                        None
                    }
                }
            } else {
                None
            };

            let resp = TokenResponse {
                access_token: access_token.token,
                token_type: crate::dpop::token_type(dpop_jkt.is_some()),
                expires_in: realm.access_token_lifespan.get(),
                refresh_token: new_refresh_token,
                id_token,
                scope: Some(scope.join(" ")),
                issued_token_type: None,
                // RFC 9396 §7: echo the details assigned to the access token.
                authorization_details: authorization_details.clone(),
                resource: None,
            };

            debug!(realm = %realm_id, client_id = %client.log_label(), user_id = %user.id, grant_type = "refresh_token", "token refreshed");
            let mut details = std::collections::HashMap::new();
            details.insert("grant_type".to_string(), "refresh_token".to_string());
            details.insert("username".to_string(), user.username.to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::RefreshToken,
                &ip,
                Some(client.id.clone()),
                Some(user.id.clone()),
                Some(session.id.clone()),
                None,
                details,
            )
            .await;

            token_response(resp)
        }
        GrantType::ClientCredentials => {
            // Public clients may not use this grant. Confidential clients were already
            // authenticated by the shared secret check before grant dispatch.
            if client.public_client {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "unauthorized_client"})),
                )
                    .into_response();
            }

            let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
            let scope = token_req.scope.clone();

            // Service accounts: when enabled on the client, the grant is backed
            // by its dedicated user — `service-account-{client_id}` for ordinary
            // clients or the internal UUID for federated clients. Its role mappings
            // flow into the token via the claims overlay, and `sub` is that user's id.
            // Otherwise the legacy synthetic shape is kept (sub = client_id,
            // no role claims).
            let service_account = if client.service_accounts_enabled {
                match issuerd_core::service_account::ensure_service_account_user(
                    state.storage.as_ref(),
                    &realm_id,
                    &client,
                )
                .await
                {
                    Ok(user) => {
                        if !user.enabled {
                            warn!(realm = %realm_id, client_id = %client.log_label(), "client credentials rejected: service account is disabled");
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({"error": "invalid_grant"})),
                            )
                                .into_response();
                        }
                        Some(user)
                    }
                    Err(e) => {
                        error!(realm = %realm_id, client_id = %client.log_label(), error = %e,
                            "service-account provisioning failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                }
            } else {
                None
            };

            let (token_user, overlay) = match &service_account {
                Some(sa_user) => {
                    let overlay = crate::claims::build_claims_overlay(
                        &state,
                        &realm_id,
                        Some(&client),
                        sa_user,
                        scope.as_slice(),
                        issuerd_core::ClaimTarget::AccessToken,
                    )
                    .await
                    .unwrap_or_default();
                    (sa_user.clone(), Some(overlay))
                }
                None => {
                    // Synthetic user for client credentials (sub = client_id).
                    let synthetic_user = issuerd_core::User {
                        id: issuerd_core::UserId::new(client.client_id.as_str()).unwrap(),
                        realm_id: realm_id.clone(),
                        username: Username::new(client.client_id.as_str())
                            .expect("client client_id must be valid"),
                        email: None,
                        email_verified: false,
                        first_name: None,
                        last_name: None,
                        enabled: true,
                        federation_link: None,
                        attributes: std::collections::HashMap::new(),
                        required_actions: Vec::new(),
                        created_at: issuerd_core::Timestamp::now(),
                        updated_at: issuerd_core::Timestamp::now(),
                    };
                    (synthetic_user, None)
                }
            };
            // Bind the issued token to the DPoP proof key (the
            // synthetic-user arm has no mapper overlay; binding creates one).
            let overlay = crate::dpop::bind_cnf_overlay(overlay, dpop_jkt.as_deref());
            let overlay = crate::mtls::bind_certificate_overlay(
                overlay,
                bind_certificate_thumbprint.as_deref(),
            );

            let access_token = match state
                .token_manager
                .issue_access_token_with_roles(
                    &token_user,
                    &client,
                    &realm,
                    scope.as_slice(),
                    &session_id,
                    None,
                    None,
                    overlay,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    error!(realm = %realm_id, client_id = %client.log_label(), error = %e, "failed to issue access token");
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                        .into_response();
                }
            };

            let resp = TokenResponse {
                access_token: access_token.token,
                token_type: crate::dpop::token_type(dpop_jkt.is_some()),
                expires_in: realm.access_token_lifespan.get(),
                refresh_token: None,
                id_token: None,
                scope: Some(scope.join(" ")),
                issued_token_type: None,
                authorization_details: None,
                resource: None,
            };

            debug!(realm = %realm_id, client_id = %client.log_label(), user_id = %token_user.id, grant_type = "client_credentials", "token issued");
            let mut details = std::collections::HashMap::new();
            details.insert("grant_type".to_string(), "client_credentials".to_string());
            details.insert("username".to_string(), client.client_id.to_string());
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::ClientLogin,
                &ip,
                Some(client.id.clone()),
                service_account.as_ref().map(|user| user.id.clone()),
                Some(session_id.clone()),
                None,
                details,
            )
            .await;

            token_response(resp)
        }
        GrantType::DeviceCode => {
            let device_code = token_req.device_code.as_deref().unwrap_or("");
            let cache_key = issuerd_cluster::cache_keys::device_code(device_code);

            let mut code_data: DeviceCodeData = match state.cache.get(&cache_key).await {
                Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
                    Ok(d) => d,
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "expired_token"})),
                        )
                            .into_response();
                    }
                },
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "expired_token"})),
                    )
                        .into_response();
                }
            };

            // Slow-down check: if polled too recently, return slow_down
            let now = issuerd_core::Timestamp::now();
            if let Some(last_polled) = code_data.last_polled_at {
                let interval = time::Duration::seconds(5);
                if now - last_polled < interval {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "slow_down"})),
                    )
                        .into_response();
                }
            }
            code_data.last_polled_at = Some(now);

            // Absolute expiry: polling must not extend the code's lifetime.
            let Some(remaining) = remaining_ttl(code_data.expires_at) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "expired_token"})),
                )
                    .into_response();
            };

            // RFC 8628 §3.4: only the client that initiated the device flow
            // may redeem its device code.
            if code_data.client_id != client.client_id.to_string() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }

            // Update last_polled_at in cache, preserving the remaining TTL
            let cache_value = serde_json::to_vec(&code_data).unwrap();
            let _ = state.cache.set(&cache_key, cache_value.clone(), Some(remaining)).await;
            let _ = state
                .cache
                .set(
                    &issuerd_cluster::cache_keys::user_code(&code_data.user_code),
                    cache_value,
                    Some(remaining),
                )
                .await;

            if !code_data.authorized {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "authorization_pending"})),
                )
                    .into_response();
            }

            // User authorized — issue tokens
            let user_id = match code_data.user_id {
                Some(ref uid) => match UserId::new(uid) {
                    Ok(id) => id,
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid_grant"})),
                        )
                            .into_response();
                    }
                },
                None => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            let user = match state.storage.get_user(&realm_id, &user_id).await {
                Ok(Some(u)) if u.enabled => u,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };

            let device_client_id = match ClientIdentifier::new(&code_data.client_id) {
                Ok(id) => id,
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_grant"})),
                    )
                        .into_response();
                }
            };
            let device_client =
                match state.storage.get_client_by_client_id(&realm_id, &device_client_id).await {
                    Ok(Some(c)) => c,
                    _ => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid_grant"})),
                        )
                            .into_response();
                    }
                };

            // Atomic consume: an approved device code is single-use, so any
            // poll that reaches this point burns it. Only the first
            // concurrent consumer observes the entry; the rest get
            // `expired_token`, matching an unknown/expired device code.
            let consumed: Option<DeviceCodeData> =
                match state.cache.get_and_delete(&cache_key).await {
                    Ok(Some(bytes)) => serde_json::from_slice(&bytes).ok(),
                    _ => None,
                };
            let Some(consumed) = consumed else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "expired_token"})),
                )
                    .into_response();
            };
            // The consumed entry may not be the exact write this poller read
            // (a concurrent approval/pacing write can land between the read
            // and the consume) — re-validate the payload before issuing:
            // client binding, user binding, still authorized, not expired.
            if consumed.client_id != client.client_id.to_string()
                || consumed.user_id != code_data.user_id
                || !consumed.authorized
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }
            if remaining_ttl(consumed.expires_at).is_none() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "expired_token"})),
                )
                    .into_response();
            }
            // Burn the user-code mirror entry too (best effort — the device
            // code entry above was the redeemable one).
            let _ = state
                .cache
                .delete(&issuerd_cluster::cache_keys::user_code(&consumed.user_code))
                .await;

            let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
            let scope = consumed.scope.clone();
            if scope.iter().any(|s| s == issuerd_core::MCP_SCOPE_STEP_UP) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_response(&IssuerdError::InvalidScope)),
                )
                    .into_response();
            }
            let offline = scope.iter().any(|s| s == issuerd_core::OFFLINE_ACCESS_SCOPE);

            let session = issuerd_core::UserSession {
                id: session_id.clone(),
                realm_id: realm_id.clone(),
                user_id: user.id.clone(),
                login_username: user.username.clone(),
                auth_method: AuthMethod::Password,
                remember_me: false,
                offline,
                ip_address: ip,
                started: issuerd_core::Timestamp::now(),
                last_session_refresh: issuerd_core::Timestamp::now(),
                auth_time: issuerd_core::Timestamp::now(),
                impersonator: None,
                clients: vec![issuerd_core::ClientSession {
                    id: issuerd_core::ClientSessionId::new(issuerd_core::utils::generate_id())
                        .unwrap(),
                    client_id: device_client.id.clone(),
                    session_id: session_id.clone(),
                    redirect_uri: None,
                    state: None,
                    auth_method: AuthMethod::Password,
                    timestamp: issuerd_core::Timestamp::now(),
                }],
            };
            if let Err(resp) = persist_session(&state, &realm_id, &session, false).await {
                return resp;
            }

            let overlay = crate::claims::build_claims_overlay(
                &state,
                &realm_id,
                Some(&device_client),
                &user,
                scope.as_slice(),
                issuerd_core::ClaimTarget::AccessToken,
            )
            .await
            .unwrap_or_default();
            // Bind the issued tokens to the DPoP proof key.
            let overlay = crate::dpop::bind_cnf_overlay(Some(overlay), dpop_jkt.as_deref());
            let overlay = crate::mtls::bind_certificate_overlay(
                overlay,
                bind_certificate_thumbprint.as_deref(),
            );

            let access_token = match state
                .token_manager
                .issue_access_token_with_roles(
                    &user,
                    &device_client,
                    &realm,
                    scope.as_slice(),
                    &session_id,
                    None,
                    None,
                    overlay,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                        .into_response();
                }
            };

            let refresh_token = match state
                .token_manager
                .issue_refresh_token_with_resource_and_confirmation(
                    &user,
                    &device_client,
                    &realm,
                    &session_id,
                    &scope,
                    offline,
                    confirmation_for_refresh(
                        &realm,
                        dpop_jkt.as_deref(),
                        bind_certificate_thumbprint.as_deref(),
                    ),
                    None,
                    None,
                )
                .await
            {
                Ok(t) => Some(t.token),
                Err(e) => {
                    warn!(realm = %realm_id, client_id = %device_client.log_label(), error = %e, "refresh token issuance failed; omitting from response");
                    None
                }
            };

            let id_token = if scope.contains(&"openid".to_string()) {
                match state
                    .token_manager
                    .issue_id_token(
                        &user,
                        &device_client,
                        &realm,
                        None,
                        issuerd_core::Timestamp::now(),
                        &session_id,
                        Some(&access_token),
                        None,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(t) => Some(t.token),
                    Err(e) if crate::fapi::enabled(&realm) => {
                        error!(realm = %realm_id, client_id = %device_client.log_label(), error = %e, "FAPI ID token issuance failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                    Err(e) => {
                        warn!(realm = %realm_id, client_id = %device_client.log_label(), error = %e, "ID token issuance failed; omitting from response");
                        None
                    }
                }
            } else {
                None
            };

            let resp = TokenResponse {
                access_token: access_token.token,
                token_type: crate::dpop::token_type(dpop_jkt.is_some()),
                expires_in: realm.access_token_lifespan.get(),
                refresh_token,
                id_token,
                scope: Some(scope.join(" ")),
                issued_token_type: None,
                authorization_details: None,
                resource: None,
            };

            token_response(resp)
        }
        GrantType::Ciba => unreachable!("CIBA returned from the shared poll handler"),
        GrantType::TokenExchange => {
            crate::routes::token_exchange::token_exchange_grant(
                &state,
                &realm,
                &client,
                &token_req,
                &ip,
                dpop_jkt.as_deref(),
                certificate_thumbprint.as_deref(),
                bind_certificate_thumbprint.as_deref(),
            )
            .await
        }
        GrantType::JwtBearer => {
            crate::routes::jwt_bearer::jwt_bearer_grant(
                &state,
                &realm,
                &client,
                &token_req,
                &ip,
                dpop_jkt.as_deref(),
                bind_certificate_thumbprint.as_deref(),
            )
            .await
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unsupported_grant_type"})),
        )
            .into_response(),
    };
    // RFC 9449 §8/§9: when the nonce mode issued a fresh server nonce for a
    // proof-carrying request, advertise it on the response so the client
    // echoes it in its next proof. (Early error returns above skip the
    // header — RFC-required only on `use_dpop_nonce` responses, which carry
    // it at the verification site.)
    crate::dpop::with_nonce_header(response, dpop_response_nonce.as_deref())
}

async fn refresh_replay_response(
    state: &Arc<ServerState>,
    realm: &Realm,
    client: &issuerd_core::Client,
    ip: &std::net::IpAddr,
    claims: &issuerd_core::RefreshTokenClaims,
) -> Response {
    if issuer_matches_realm(claims.iss.as_str(), realm.name.as_str()) {
        if let Err(e) = state.storage.delete_user_session(&realm.id, &claims.sid).await {
            error!(realm = %realm.id, client_id = %client.log_label(), error = %e, "refresh replay family revocation failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(error_response(&IssuerdError::TemporarilyUnavailable)),
            )
                .into_response();
        }
        crate::session_cache::invalidate_session(state, &realm.id, &claims.sid).await;
    }

    warn!(realm = %realm.id, client_id = %client.log_label(), "revoked refresh token presented; token family revoked");
    let mut details = std::collections::HashMap::new();
    details.insert("grant_type".to_string(), "refresh_token".to_string());
    emit_oidc_event(
        state,
        &realm.id,
        EventType::RefreshTokenError,
        ip,
        Some(client.id.clone()),
        None,
        None,
        Some("invalid_grant".to_string()),
        details,
    )
    .await;
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_grant"}))).into_response()
}

fn confirmation_for_refresh(
    realm: &Realm,
    dpop_jkt: Option<&str>,
    certificate_thumbprint: Option<&str>,
) -> Option<issuerd_core::ConfirmationClaim> {
    if certificate_thumbprint.is_some() {
        Some(issuerd_core::ConfirmationClaim {
            jkt: dpop_jkt.unwrap_or_default().to_string(),
            x5t_s256: certificate_thumbprint.map(str::to_string),
        })
    } else if crate::fapi::enabled(realm) {
        None
    } else {
        dpop_jkt.map(|jkt| issuerd_core::ConfirmationClaim {
            jkt: jkt.to_string(),
            x5t_s256: None,
        })
    }
}

fn verify_pkce(verifier: &str, challenge: &str, method: Option<PkceCodeChallengeMethod>) -> bool {
    issuerd_protocol::pkce::PkceVerifier::verify(verifier, challenge, method).is_ok()
}

fn issuer_matches_realm(issuer: &str, realm_name: &str) -> bool {
    issuerd_core::typestate::extract_realm_from_issuer(issuer)
        .and_then(|segment| issuerd_core::urls::decode_realm_segment(segment).ok())
        .is_some_and(|name| name == realm_name)
}

/// Check whether an access token's underlying user session has been deleted.
///
/// Returns `true` if the token should be treated as invalid because the session
/// no longer exists in storage. Returns `false` if the session is still present,
/// or if the token is not bound to a user session (e.g. client credentials).
///
/// The existence check goes through the session-validity cache
/// (`crate::session_cache::session_snapshot`); invalidation on session
/// delete keeps revocation immediate, and the positive TTL bounds the rest.
pub(crate) async fn session_invalidated(
    state: &Arc<ServerState>,
    claims: &AccessTokenClaims,
) -> bool {
    let Some(ref sid) = claims.sid else {
        return false;
    };
    // Issuers are realm-NAME based: resolve the segment as a name, then use
    // the realm id for storage. An unresolvable segment (deleted realm, or a
    // pre-switch id-spelled issuer) invalidates the token; storage errors
    // fail closed.
    let realm = match state.resolve_issuer_realm(claims.iss.as_str()).await {
        Ok(Some(r)) => r,
        Ok(None) | Err(_) => return true,
    };
    let realm_id = realm.id;

    match crate::session_cache::session_snapshot(state, &realm_id, sid).await {
        Some(_) => false,
        None => {
            // Session missing or unreadable. A session-bearing user token
            // whose session is gone IS invalidated — logout, admin teardown,
            // idle cleanup. The exception is session-less client-credentials
            // tokens, which carry a synthetic, never-persisted sid; those are
            // recognized by shape (sub = client_id, or sub = the client's
            // service-account user), NOT by user resolution — pairwise subs
            // are keyed HMACs that never resolve to a user, and
            // must not slip through as "not invalidated".
            !is_sessionless_client_token(state, &realm_id, claims).await
        }
    }
}

/// Recognize session-less client-credentials tokens by shape: `sub` equals
/// the requesting client's own `client_id` (legacy synthetic shape), or the
/// id of the client-linked service-account user. An identifier collision with
/// a stored user is never treated as session-less: it may be a real user token
/// whose session was revoked, and resolving that ambiguity as a client token
/// would let a synthetic token impersonate the user.
async fn is_sessionless_client_token(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    claims: &AccessTokenClaims,
) -> bool {
    let client_name = claims.azp.clone().unwrap_or_else(|| claims.aud.as_str().to_string());
    if claims.sub.as_ref() == client_name {
        return match state.storage.get_user(realm_id, &claims.sub).await {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(e) => {
                warn!(realm = %realm_id, error = %e, "failed to resolve client-token subject; failing closed");
                false
            }
        };
    }
    let Ok(identifier) = ClientIdentifier::new(&client_name) else {
        return false;
    };
    let client = match crate::claims_cache::ClaimsReader::new(state, realm_id)
        .client(&identifier)
        .await
    {
        Some(c) if c.service_accounts_enabled => c,
        _ => return false,
    };
    matches!(
        issuerd_core::service_account::find_service_account_user(
            state.storage.as_ref(),
            realm_id,
            &client,
        )
        .await,
        Ok(Some(user)) if user.id == claims.sub && user.enabled
    )
}

/// Resolve the user behind access-token claims. Pairwise subjects are keyed
/// HMACs that cannot be reversed to a user id, so
/// the user is resolved through the token's session; public subjects
/// (including session-less client-credentials tokens) resolve directly.
///
/// `session` is the already-fetched validity snapshot when the caller ran the
/// session check first (userinfo); other callers pass `None` and the snapshot
/// is loaded here — through the session-validity cache either way. The user
/// row itself comes from the claims read-model cache (a miss or storage
/// error falls through to the public-sub lookup, as before).
pub(crate) async fn resolve_token_user(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    claims: &AccessTokenClaims,
    session: Option<crate::session_cache::SessionSnapshot>,
) -> Option<issuerd_core::User> {
    let session = match (session, claims.sid.as_ref()) {
        (Some(s), _) => Some(s),
        (None, Some(sid)) => crate::session_cache::session_snapshot(state, realm_id, sid).await,
        (None, None) => None,
    };
    let reader = crate::claims_cache::ClaimsReader::new(state, realm_id);
    if let Some(session) = session {
        if let Some(bundle) = reader.user_claims(&session.user_id).await {
            return Some(bundle.user).filter(|user| user.enabled);
        }
    }
    reader
        .user_claims(&claims.sub)
        .await
        .map(|bundle| bundle.user)
        .filter(|user| user.enabled)
}

// ---------------------------------------------------------------------------
// Shared direct-grant authentication helpers
//
// The ROPC password grant and the device-verification endpoint authenticate
// the user outside the browser flow. Both run through the same helpers so
// their password, federation, and second-factor semantics cannot drift apart.
// ---------------------------------------------------------------------------

/// Verify a user's password with browser-flow parity
/// (`UsernamePasswordAuthenticator`): a federated user is validated against
/// the external directory first — an active rejection is final (no local
/// fallback), while a provider error or a dead link falls back to local
/// credentials.
async fn verify_user_password(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    user: &issuerd_core::User,
    username: &str,
    password: &str,
) -> bool {
    let mut matched = false;
    let mut federated_rejected = false;
    if let Some(ref link) = user.federation_link {
        match state.federation_manager.providers_for_realm(realm_id).await {
            Ok(providers) => {
                for provider in providers {
                    if provider.id() == *link {
                        match provider.validate_password(username, password).await {
                            Ok(true) => matched = true,
                            Ok(false) => federated_rejected = true,
                            Err(e) => {
                                warn!(realm = %realm_id, username = %user.username, error = %e, "direct grant: federation validation error; falling back to local password");
                            }
                        }
                        break;
                    }
                }
            }
            Err(e) => {
                warn!(realm = %realm_id, username = %user.username, error = %e, "direct grant: federation manager error; falling back to local password");
            }
        }
    }

    if matched || federated_rejected {
        return matched;
    }

    let creds = match state
        .storage
        .get_credentials(realm_id, &user.id, issuerd_core::CredentialType::Password)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            warn!(realm = %realm_id, username = %user.username, error = %e, "direct grant: password credential lookup failed");
            return false;
        }
    };
    super::login_api::verify_password_credentials(&creds, password)
}

/// Why a non-browser password grant was rejected at the second-factor gate.
pub(crate) enum OobSecondFactorReject {
    /// OTP credentials are enrolled but no `totp` code was presented.
    MissingOtp,
    /// The presented `totp` code matched no OTP credential.
    InvalidOtp,
    /// The account's only second factor is WebAuthn, which cannot run
    /// outside the browser flow.
    WebAuthnOnly,
    /// A storage read/write failed while checking; the grant fails closed.
    Internal(IssuerdError),
}

/// Second-factor gate for password-authenticated non-browser grants (ROPC,
/// device verification) — Keycloak direct-grant parity: a user with OTP
/// credentials must present a valid `totp` code; a WebAuthn-only second
/// factor cannot be completed out-of-band and rejects the grant. On a match
/// the credential's `last_used_step` replay watermark is persisted before
/// returning, so the same code cannot be reused for a later grant. Every
/// presented code spends an attempt from the user's one-time-code budget,
/// shared with the browser OTP stage.
pub(crate) async fn enforce_oob_second_factor(
    state: &Arc<ServerState>,
    realm: &Realm,
    user: &issuerd_core::User,
    totp_code: Option<&str>,
) -> Result<(), OobSecondFactorReject> {
    let realm_id = &realm.id;
    let otp_creds = {
        let mut creds = state
            .storage
            .get_credentials(realm_id, &user.id, issuerd_core::CredentialType::Totp)
            .await
            .map_err(|e| {
                warn!(realm = %realm_id, user_id = %user.id, error = %e, "direct grant: OTP credential lookup failed");
                OobSecondFactorReject::Internal(e)
            })?;
        // HOTP credentials cannot be verified here (no counter tracking);
        // their presence still forces the requirement so such an account
        // fails closed instead of silently dropping its second factor.
        let hotp = state
            .storage
            .get_credentials(realm_id, &user.id, issuerd_core::CredentialType::Hotp)
            .await
            .map_err(|e| {
                warn!(realm = %realm_id, user_id = %user.id, error = %e, "direct grant: OTP credential lookup failed");
                OobSecondFactorReject::Internal(e)
            })?;
        creds.extend(hotp);
        creds
    };

    if otp_creds.is_empty() {
        let webauthn_creds = state
            .storage
            .get_credentials(realm_id, &user.id, issuerd_core::CredentialType::WebAuthn)
            .await
            .map_err(|e| {
                warn!(realm = %realm_id, user_id = %user.id, error = %e, "direct grant: WebAuthn credential lookup failed");
                OobSecondFactorReject::Internal(e)
            })?;
        if webauthn_creds.is_empty() {
            return Ok(());
        }
        return Err(OobSecondFactorReject::WebAuthnOnly);
    }

    let code = totp_code.ok_or(OobSecondFactorReject::MissingOtp)?;

    // One per-user attempt budget shared with the browser OTP stage. A
    // refused reservation answers exactly like a wrong code (no lockout
    // oracle); an unreadable budget fails closed the same way.
    let username = user.username.as_str();
    let otp_config = issuerd_auth_flow::login_failures::otp_failure_config(realm);
    match state
        .login_failure_tracker
        .reserve_otp_attempt(realm_id, username, state.cache.as_ref(), &otp_config)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), "direct grant: OTP temporarily locked due to repeated wrong codes");
            return Err(OobSecondFactorReject::InvalidOtp);
        }
        Err(e) => {
            warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), error = %e, "direct grant: failed to count OTP attempt; refusing to verify the code");
            return Err(OobSecondFactorReject::InvalidOtp);
        }
    }

    let now = issuerd_core::utils::now_secs();
    for cred in &otp_creds {
        if cred.credential_type != issuerd_core::CredentialType::Totp {
            continue;
        }
        let secret = match std::str::from_utf8(&cred.secret_data) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let last_used_step = cred.credential_data.get("last_used_step").and_then(|v| v.as_u64());
        if let Some(matched_step) =
            issuerd_auth_flow::totp::verify(secret, code, now, &realm.otp_policy, last_used_step)
        {
            // Atomically claim this step before reporting success so a
            // concurrent submission of the same code cannot also succeed.
            match state
                .storage
                .consume_totp_step(realm_id, &user.id, &cred.id, matched_step)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(OobSecondFactorReject::InvalidOtp),
                Err(e) => {
                    warn!(realm = %realm_id, user_id = %user.id, error = %e, "direct grant: failed to persist TOTP replay watermark");
                    return Err(OobSecondFactorReject::Internal(e));
                }
            }
            if let Err(e) = state
                .login_failure_tracker
                .clear_otp_attempts(realm_id, username, state.cache.as_ref())
                .await
            {
                warn!(realm = %realm_id, username = %issuerd_core::utils::sanitize_log_str(username), error = %e, "direct grant: failed to reset OTP failure counter; stale lockout may persist");
            }
            return Ok(());
        }
    }
    Err(OobSecondFactorReject::InvalidOtp)
}

// ---------------------------------------------------------------------------
// Shared bearer-token validity gates
// ---------------------------------------------------------------------------

/// Token-validity gates shared by endpoints that serve bearer-token callers
/// (userinfo, the account API): explicit revocation (RFC 7009 / auth-code
/// reuse teardown), reserved step-up scope rejection, issuer-realm resolution,
/// backing-session existence, and realm `not_before`. Runs AFTER the stateless
/// cryptographic validation;
/// invalid tokens answer `401 invalid_token`; cache failures answer
/// `503 temporarily_unavailable`. Returns the issuer realm (when resolvable)
/// and the session snapshot (when the token carries a live session) so the
/// caller can reuse both without a second lookup.
///
/// The `Err` payload is a ready-made response; `Response` is large, but
/// this helper runs at most once per request, so the lint's performance
/// concern does not apply.
#[allow(clippy::result_large_err)]
pub(crate) async fn enforce_token_validity(
    state: &Arc<ServerState>,
    token: &str,
    claims: &AccessTokenClaims,
) -> Result<(Option<Realm>, Option<crate::session_cache::SessionSnapshot>), Response> {
    let invalid = || {
        (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_token"})))
            .into_response()
    };

    // Operation-bound step-up tokens are not general bearer credentials.
    // Only the dedicated MCP execution path may accept the reserved scope,
    // including from legacy token data.
    if claims.scope.contains(issuerd_core::MCP_SCOPE_STEP_UP) {
        return Err(invalid());
    }

    // Check revocation list first; marker-store failures fail closed.
    match state.cache.get(&format!("revoked:{token}")).await {
        Ok(Some(_)) => return Err(invalid()),
        Ok(None) => {}
        Err(e) => return Err(cache_failure_response(&e)),
    }

    // Resolve the token's issuing realm once — the session-validity check
    // and claims assembly both need it (each use site applies its own
    // failure policy; the lookup itself is cached).
    let issuer_realm = state.resolve_issuer_realm(claims.iss.as_str()).await.ok().flatten();

    // Verify the underlying user session still exists.
    let session = match (claims.sid.as_ref(), issuer_realm.as_ref()) {
        (Some(sid), Some(realm)) => {
            crate::session_cache::session_snapshot(state, &realm.id, sid).await
        }
        _ => None,
    };
    if claims.sid.is_some() {
        // An unresolvable issuer (deleted realm, pre-switch id-spelled
        // issuer, storage error) fails closed; a missing session invalidates
        // too — except session-less client-credentials tokens (synthetic,
        // never-persisted sid), recognized by shape.
        let invalidated = match issuer_realm.as_ref() {
            None => true,
            Some(realm) => match session.as_ref() {
                Some(_) => false,
                None => !is_sessionless_client_token(state, &realm.id, claims).await,
            },
        };
        if invalidated {
            return Err(invalid());
        }
    }

    // Realm not_before: tokens issued before the realm's cutoff are revoked
    // wholesale (0 = no cutoff).
    if let Some(realm) = issuer_realm.as_ref() {
        if realm.not_before > 0 && claims.iat < realm.not_before {
            return Err(invalid());
        }
    }

    Ok((issuer_realm, session))
}

/// Strict MCP authentication failures with their HTTP mappings.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpTokenError {
    InvalidToken,
    DisabledUser,
    DisabledClient,
    TemporarilyUnavailable,
}

#[allow(dead_code)]
impl McpTokenError {
    pub(crate) fn http_status(self) -> StatusCode {
        match self {
            Self::InvalidToken => StatusCode::UNAUTHORIZED,
            Self::DisabledUser | Self::DisabledClient => StatusCode::FORBIDDEN,
            Self::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// Issuer realm and interactive session validated together for MCP.
#[allow(dead_code)]
pub(crate) struct McpTokenValidity {
    pub realm: Realm,
    pub session: crate::session_cache::SessionSnapshot,
}

/// MCP-only validity gates. Unlike `enforce_token_validity`, this requires an
/// interactive persisted session and permits the reserved step-up scope only
/// on the MCP endpoint. Backend failures stay retryable.
#[allow(dead_code)]
pub(crate) async fn enforce_mcp_token_validity(
    state: &Arc<ServerState>,
    token: &str,
    claims: &AccessTokenClaims,
) -> Result<McpTokenValidity, McpTokenError> {
    match state.cache.get(&format!("revoked:{token}")).await {
        Ok(Some(_)) => return Err(McpTokenError::InvalidToken),
        Ok(None) => {}
        Err(e) => {
            warn!(error = %e, "MCP token revocation cache read failed");
            return Err(McpTokenError::TemporarilyUnavailable);
        }
    }

    let realm = match state.resolve_issuer_realm(claims.iss.as_str()).await {
        Ok(Some(realm)) => realm,
        Ok(None) => return Err(McpTokenError::InvalidToken),
        Err(e) => {
            warn!(error = %e, "MCP token issuer resolution failed");
            return Err(McpTokenError::TemporarilyUnavailable);
        }
    };
    let Some(sid) = claims.sid.as_ref() else {
        return Err(McpTokenError::InvalidToken);
    };
    let session = match crate::session_cache::session_snapshot_result(state, &realm.id, sid).await {
        Ok(Some(session)) => session,
        Ok(None) => return Err(McpTokenError::InvalidToken),
        Err(e) => {
            warn!(realm = %realm.id, error = %e, "MCP token session read failed");
            return Err(McpTokenError::TemporarilyUnavailable);
        }
    };
    if realm.not_before > 0 && claims.iat < realm.not_before {
        return Err(McpTokenError::InvalidToken);
    }

    Ok(McpTokenValidity { realm, session })
}

/// Resolve the internal user id from the validated session, never the pairwise
/// or otherwise externally visible token subject.
#[allow(dead_code)]
pub(crate) async fn resolve_mcp_token_user(
    state: &Arc<ServerState>,
    validity: &McpTokenValidity,
) -> Result<issuerd_core::User, McpTokenError> {
    match state.storage.get_user(&validity.realm.id, &validity.session.user_id).await {
        Ok(Some(user)) if user.enabled => Ok(user),
        Ok(Some(_)) => Err(McpTokenError::DisabledUser),
        Ok(None) => Err(McpTokenError::InvalidToken),
        Err(e) => {
            warn!(realm = %validity.realm.id, error = %e, "MCP token user resolution failed");
            Err(McpTokenError::TemporarilyUnavailable)
        }
    }
}

/// Resolve the authorized party as an enabled client. There is deliberately no
/// fallback to `aud`, which may contain the MCP resource or multiple audiences.
#[allow(dead_code)]
pub(crate) async fn resolve_mcp_azp_client(
    state: &Arc<ServerState>,
    validity: &McpTokenValidity,
    claims: &AccessTokenClaims,
) -> Result<issuerd_core::Client, McpTokenError> {
    let Some(azp) = claims.azp.as_deref() else {
        return Err(McpTokenError::InvalidToken);
    };
    let identifier = ClientIdentifier::new(azp).map_err(|_| McpTokenError::InvalidToken)?;
    match state.storage.get_client_by_client_id(&validity.realm.id, &identifier).await {
        Ok(Some(client)) if client.enabled => Ok(client),
        Ok(Some(_)) => Err(McpTokenError::DisabledClient),
        Ok(None) => Err(McpTokenError::InvalidToken),
        Err(e) => {
            warn!(realm = %validity.realm.id, error = %e, "MCP token azp client resolution failed");
            Err(McpTokenError::TemporarilyUnavailable)
        }
    }
}

// ---------------------------------------------------------------------------
// Userinfo endpoint
// ---------------------------------------------------------------------------

async fn userinfo_handler_inner(
    state: Arc<ServerState>,
    realm_name: Option<String>,
    headers: axum::http::HeaderMap,
    body: Option<String>,
    method: &'static str,
    tls_info: Option<Arc<axum_server::tls::TlsInfo>>,
    transport: Option<crate::mtls::MtlsTransport>,
) -> Response {
    // The access token arrives as `Authorization: Bearer|DPoP <token>` or
    // (form-body fallback) as `access_token`. Values without a recognized
    // scheme keyword are treated as the bare token (pre-24.6 leniency).
    let (dpop_scheme, token) = if let Some(auth_header) = headers.get("authorization") {
        match auth_header.to_str() {
            Ok(s) => match s.split_once(' ') {
                Some((scheme, credentials)) if scheme.eq_ignore_ascii_case("dpop") => {
                    (true, credentials.to_string())
                }
                Some((scheme, credentials)) if scheme.eq_ignore_ascii_case("bearer") => {
                    (false, credentials.to_string())
                }
                _ => (false, s.to_string()),
            },
            Err(_) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid_token"})),
                )
                    .into_response();
            }
        }
    } else if let Some(body_str) = body {
        // Check for access_token in POST body (form-encoded)
        let params: HashMap<String, String> =
            serde_urlencoded::from_str(&body_str).unwrap_or_default();
        (false, params.get("access_token").cloned().unwrap_or_default())
    } else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_token"})))
            .into_response();
    };

    if token.is_empty() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_token"})))
            .into_response();
    }

    match state.token_service.validate_access_token(&token) {
        Ok(validated) => {
            let claims = validated.claims;

            // Shared validity gates (explicit revocation, backing-session
            // existence, realm not_before). The resolved issuer realm and
            // session snapshot are reused by the DPoP check and claims
            // assembly below.
            let (issuer_realm, session) =
                match enforce_token_validity(&state, &token, &claims).await {
                    Ok(ctx) => ctx,
                    Err(resp) => return resp,
                };

            // DPoP (RFC 9449 §7.1): a token carrying `cnf.jkt`
            // must be presented with the `DPoP` scheme plus a fresh proof
            // whose key thumbprint matches the binding (`ath` ties the proof
            // to this very token). The DPoP scheme on an unbound token is
            // equally rejected.
            let mut dpop_response_nonce: Option<String> = None;
            if dpop_scheme || claims.cnf.as_ref().is_some_and(|cnf| !cnf.jkt.is_empty()) {
                // Issuers are realm-NAME based: resolve the segment as a
                // realm name, then use the realm id for the replay cache.
                let Some(realm) = issuer_realm.as_ref() else {
                    return crate::dpop::challenge_response(
                        "invalid_token",
                        "token issuer is not a realm",
                        None,
                    );
                };
                let realm_id = realm.id.clone();
                let dpop = match crate::dpop::verify_proof_header_with_policy(
                    &state,
                    &realm_id,
                    realm_name.as_deref(),
                    &headers,
                    method,
                    &["protocol/openid-connect/userinfo"],
                    Some(&token),
                    crate::dpop::DpopRequestPolicy {
                        fapi: issuer_realm.as_ref().is_some_and(crate::fapi::enabled),
                        alias_port: transport.and_then(|transport| transport.alias_port),
                    },
                )
                .await
                {
                    Ok(outcome) => outcome,
                    // RFC 9449 §9: the nonce challenge carries the fresh
                    // nonce in the `DPoP-Nonce` header.
                    Err(crate::dpop::DpopRejection::UseDpopNonce(nonce)) => {
                        return crate::dpop::challenge_response(
                            "use_dpop_nonce",
                            "Resource server requires nonce in DPoP proof",
                            Some(&nonce),
                        );
                    }
                    Err(crate::dpop::DpopRejection::TemporarilyUnavailable) => {
                        return cache_failure_response(&IssuerdError::TemporarilyUnavailable);
                    }
                    Err(crate::dpop::DpopRejection::InvalidProof(nonce)) => {
                        return crate::dpop::challenge_response(
                            "invalid_dpop_proof",
                            "the DPoP proof is invalid",
                            nonce.as_deref(),
                        );
                    }
                };
                let proof = match dpop.proof {
                    Some(proof) => proof,
                    None if dpop_scheme => {
                        return crate::dpop::challenge_response(
                            "invalid_dpop_proof",
                            "DPoP proof required",
                            None,
                        );
                    }
                    // Bearer presentation of a bound token (downgrade).
                    None => {
                        return crate::dpop::challenge_response(
                            "invalid_token",
                            "the token is DPoP-bound; present it with the DPoP scheme and a proof",
                            None,
                        );
                    }
                };
                dpop_response_nonce = dpop.response_nonce;
                if claims.cnf.as_ref().map(|c| c.jkt.as_str()) != Some(proof.jkt.as_str()) {
                    return crate::dpop::challenge_response(
                        "invalid_token",
                        "the token is not bound to the proof key",
                        dpop_response_nonce.as_deref(),
                    );
                }
            }

            if let Some(expected) =
                claims.cnf.as_ref().and_then(|confirmation| confirmation.x5t_s256.as_deref())
            {
                let Some(chain) =
                    tls_info.as_deref().and_then(crate::mtls::peer_certificate_chain_from_tls_info)
                else {
                    warn!("certificate-bound token presented without a TLS certificate");
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_token"})),
                    )
                        .into_response();
                };
                if crate::mtls::certificate_thumbprint_sha256(chain.end_entity()) != expected {
                    warn!("certificate-bound token presented with a different TLS certificate");
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_token"})),
                    )
                        .into_response();
                }
            }

            // A client registered with `userinfo_signed_response_alg` gets the
            // claims as a signed JWT (OIDC Core §5.3.2) instead of JSON —
            // resolved before the rendered-response cache so a signed body is
            // never served from (or written into) the JSON cache. The client
            // resolved here is reused by the claims assembly below.
            let resolved_client = match issuer_realm.as_ref() {
                Some(realm) => match ClientIdentifier::new(claims.aud.as_str()) {
                    Ok(cid) => {
                        crate::claims_cache::ClaimsReader::new(&state, &realm.id).client(&cid).await
                    }
                    Err(_) => None,
                },
                None => None,
            };
            let signed_userinfo_alg: Option<issuerd_core::Algorithm> = match resolved_client
                .as_ref()
                .and_then(|c| {
                    c.attributes.get(issuerd_core::Client::USERINFO_SIGNED_RESPONSE_ALG_ATTRIBUTE)
                }) {
                None => None,
                Some(raw) => match raw.parse::<issuerd_core::Algorithm>() {
                    Ok(alg) => Some(alg),
                    Err(_) => {
                        error!(client_id = %resolved_client.as_ref().unwrap().log_label(), "client has an unparseable userinfo_signed_response_alg");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": "server_error"})),
                        )
                            .into_response();
                    }
                },
            };

            // Rendered-response cache: the body built below is a pure
            // function of the resolved user, the issuing client, the token's
            // scope set, and its claims/authz parameters (see
            // `userinfo_cache`). The read is consulted only after every
            // validity gate above has passed, so a logged-out, revoked, or
            // expired token never reaches it.
            let cache_ctx = if signed_userinfo_alg.is_some() {
                None
            } else if let Some(realm) = issuer_realm.as_ref() {
                let user_id = session
                    .as_ref()
                    .map(|s| s.user_id.clone())
                    .unwrap_or_else(|| claims.sub.clone());
                let client_id = claims.aud.as_str().to_string();
                let fp = crate::userinfo_cache::fingerprint(&claims);
                let generation =
                    crate::userinfo_cache::counters(&state, &realm.id, &user_id, &client_id).await;
                Some((realm.id.clone(), user_id, client_id, fp, generation))
            } else {
                None
            };
            if let Some((realm_id, user_id, client_id, fp, _)) = &cache_ctx {
                if let Some(body) =
                    crate::userinfo_cache::read(&state, realm_id, user_id, client_id, fp).await
                {
                    return crate::dpop::with_nonce_header(
                        raw_json_response(body),
                        dpop_response_nonce.as_deref(),
                    );
                }
            }

            // Build base response with required sub claim
            let mut resp = serde_json::Map::new();
            resp.insert("sub".to_string(), serde_json::json!(claims.sub.0));
            // Set when the full user path ran — only then is the body cached
            // (a `{sub}`-only body of an unresolvable user is never cached).
            let mut cacheable = false;

            // RFC 9396 §9: echo the token's authorization details
            // (the client was authorized for them by the underlying grant).
            if let Some(ref details) = claims.authorization_details {
                resp.insert(
                    "authorization_details".to_string(),
                    serde_json::Value::Array(details.clone()),
                );
            }

            // Look up user to return scope-based claims. Issuers are
            // realm-NAME based: resolve the segment as a realm name. A
            // lookup failure fails open (serving userinfo must not depend on
            // this storage read).
            //
            // The realm is cloned for the signed-userinfo path below: the
            // branch consumes the option.
            let signing_realm = issuer_realm.clone();
            if let Some(realm) = issuer_realm {
                let realm_id = realm.id.clone();
                // Pairwise `sub` values cannot be reversed to a
                // user id — resolve the user through the token's session,
                // falling back to the public-sub lookup (client-credentials).
                if let Some(user) = resolve_token_user(&state, &realm_id, &claims, session).await {
                    cacheable = true;
                    // Scope claims are produced by protocol mappers
                    // on the client scopes matching the token's granted scope
                    // names (+ client-local mappers). The issuing client was
                    // resolved from `aud` above; if it was deleted since
                    // issuance, scope-resource mappers still apply.
                    let client = resolved_client.clone();
                    let scope_names = claims.scope.to_vec();
                    let overlay = crate::claims::build_claims_overlay(
                        &state,
                        &realm_id,
                        client.as_ref(),
                        &user,
                        &scope_names,
                        issuerd_core::ClaimTarget::UserInfo,
                    )
                    .await
                    .unwrap_or_default();
                    resp.extend(overlay);

                    // Include claims requested via the `claims` parameter
                    // (OIDC Core §5.5): presence-based; mapper-produced
                    // claims win; known-but-missing entries keep their
                    // null-entry shape; unknown claim names, and claims
                    // whose covering scope the client may not obtain, are
                    // ignored.
                    if let Some(ref claims_value) = claims.claims {
                        if let Some(userinfo_claims) =
                            claims_value.get("userinfo").and_then(|v| v.as_object())
                        {
                            for claim_name in userinfo_claims.keys() {
                                if resp.contains_key(claim_name) {
                                    continue;
                                }
                                if crate::claims::requested_claim_permitted(
                                    claim_name,
                                    client.as_ref(),
                                    &scope_names,
                                ) {
                                    resp.insert(
                                        claim_name.clone(),
                                        crate::claims::requested_claim_value(&user, claim_name)
                                            .unwrap_or(serde_json::Value::Null),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            let value = serde_json::Value::Object(resp);

            // Signed userinfo (OIDC Core §5.3.2): the JWT body is exactly
            // the JSON response's claims, signed with the client-registered
            // algorithm.
            if let (Some(alg), Some(client), Some(realm)) =
                (signed_userinfo_alg, resolved_client, signing_realm)
            {
                let claims_map = match &value {
                    serde_json::Value::Object(map) => map.clone(),
                    _ => unreachable!("the userinfo body is always a JSON object"),
                };
                let jwt = match state
                    .token_manager
                    .sign_userinfo_response(&client, &realm, &claims_map, alg)
                    .await
                {
                    Ok(token) => token,
                    Err(e) => {
                        error!(realm = %realm.id, client_id = %client.log_label(), error = %e, "userinfo signing failed");
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                            .into_response();
                    }
                };
                let mut response = jwt.into_response();
                response
                    .headers_mut()
                    .insert(axum::http::header::CONTENT_TYPE, "application/jwt".parse().unwrap());
                return crate::dpop::with_nonce_header(response, dpop_response_nonce.as_deref());
            }

            if cacheable {
                if let Some((realm_id, user_id, client_id, fp, generation)) = &cache_ctx {
                    if let Ok(body) = serde_json::to_vec(&value) {
                        crate::userinfo_cache::write(
                            &state,
                            realm_id,
                            user_id,
                            client_id,
                            fp,
                            *generation,
                            &body,
                        )
                        .await;
                        return crate::dpop::with_nonce_header(
                            raw_json_response(body),
                            dpop_response_nonce.as_deref(),
                        );
                    }
                }
            }
            crate::dpop::with_nonce_header(
                Json(value).into_response(),
                dpop_response_nonce.as_deref(),
            )
        }
        Err(e) => (StatusCode::UNAUTHORIZED, Json(error_response(&e))).into_response(),
    }
}

#[instrument(skip(state, headers))]
#[cfg(test)]
pub async fn userinfo_handler_get(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
) -> Response {
    userinfo_handler_get_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        headers,
        None,
        None,
    )
    .await
}

pub async fn userinfo_handler_get_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    tls_info: Option<axum::extract::Extension<Arc<axum_server::tls::TlsInfo>>>,
    transport: Option<axum::extract::Extension<crate::mtls::MtlsTransport>>,
) -> Response {
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    userinfo_handler_inner(state, realm, headers, None, "GET", tls_info, transport).await
}

#[instrument(skip(state, headers, body))]
#[cfg(test)]
pub async fn userinfo_handler_post(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    userinfo_handler_post_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        headers,
        None,
        None,
        body,
    )
    .await
}

pub async fn userinfo_handler_post_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    tls_info: Option<axum::extract::Extension<Arc<axum_server::tls::TlsInfo>>>,
    transport: Option<axum::extract::Extension<crate::mtls::MtlsTransport>>,
    body: String,
) -> Response {
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    userinfo_handler_inner(state, realm, headers, Some(body), "POST", tls_info, transport).await
}

// ---------------------------------------------------------------------------
// Logout endpoint (OIDC RP-Initiated Logout + Keycloak-compatible POST)
// ---------------------------------------------------------------------------

/// POST variant: parameters arrive as `application/x-www-form-urlencoded` body.
#[instrument(skip(state, headers, body, ip), fields(realm = ?realm))]
pub async fn logout_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let params: HashMap<String, String> = serde_urlencoded::from_str(&body).unwrap_or_default();
    logout_inner(state, realm, ip, headers, params).await
}

/// GET variant per OIDC RP-Initiated Logout: parameters arrive as query params.
#[instrument(skip(state, headers, params, ip), fields(realm = ?realm))]
pub async fn logout_handler_get(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    logout_inner(state, realm, ip, headers, params).await
}

async fn logout_inner(
    state: Arc<ServerState>,
    realm: Option<String>,
    ip: std::net::IpAddr,
    headers: axum::http::HeaderMap,
    params: HashMap<String, String>,
) -> Response {
    // The URL carries the human-readable realm name; storage is keyed by
    // realm id, which differs for admin-created (UUID-id) realms.
    let realm = match realm.as_deref() {
        Some(r) => match state.resolve_realm(r).await {
            Ok(Some(realm)) => realm,
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_realm"})),
                )
                    .into_response();
            }
        },
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
                .into_response();
        }
    };
    let realm_id = realm.id.clone();
    for token in realm_cookie_values(&headers, &realm_id, "issuerd_remember") {
        let result = crate::session_cache::revoke_remember_token(&state, &realm_id, &token).await;
        if let Some(response) = cache_operation_result(result) {
            return response;
        }
    }

    let mut session_id: Option<issuerd_core::SessionId> = None;
    let mut user_id: Option<issuerd_core::UserId> = None;
    let mut client: Option<issuerd_core::Client> = None;
    let mut invalid_id_token_hint = false;
    // Tracks whether `session_id` came from an explicitly presented refresh
    // token (vs. an `id_token_hint`): only the former may destroy an offline
    // session.
    let mut session_from_refresh_token = false;

    // Blacklist the presented refresh token. The entry only needs to outlive
    // the token itself, so size the TTL from its exp claim instead of a fixed
    // 24h window.
    if let Some(refresh_token) = params.get("refresh_token") {
        if let Ok(validated) = state.token_service.validate_refresh_token(refresh_token) {
            let now = issuerd_core::Timestamp::now().timestamp();
            let remaining = validated.claims.exp - now;
            if remaining > 0 {
                if let Err(e) = state
                    .cache
                    .set(
                        &format!("revoked_refresh:{refresh_token}"),
                        vec![1],
                        Some(std::time::Duration::from_secs(remaining as u64)),
                    )
                    .await
                {
                    return cache_failure_response(&e);
                }
            }
            session_id = Some(validated.claims.sid.clone());
            user_id = Some(validated.claims.sub.clone());
            session_from_refresh_token = true;
        }
    }

    // id_token_hint (RP-Initiated Logout): identifies the session and the
    // client used to validate post_logout_redirect_uri.
    if let Some(hint) = params.get("id_token_hint") {
        if let Ok(validated) = state.token_service.validate_access_token(hint) {
            if session_id.is_none() {
                session_id = validated.claims.sid.clone();
            }
            if user_id.is_none() {
                user_id = Some(validated.claims.sub.clone());
            }
            let aud = validated
                .claims
                .azp
                .clone()
                .unwrap_or_else(|| validated.claims.aud.as_str().to_string());
            if let Ok(identifier) = ClientIdentifier::new(&aud) {
                client = state
                    .storage
                    .get_client_by_client_id(&realm_id, &identifier)
                    .await
                    .ok()
                    .flatten();
            }
        } else if let Ok(id_claims) = state.token_service.validate_id_token_hint(hint) {
            // A genuine ID token: cryptographically validated (signature, exp,
            // issuer family); aud/azp are only read after validation succeeds.
            if session_id.is_none() {
                session_id = id_claims.sid.clone();
            }
            if user_id.is_none() {
                user_id = Some(id_claims.sub.clone());
            }
            let aud = id_claims.azp.clone().unwrap_or_else(|| id_claims.aud.as_str().to_string());
            if let Ok(identifier) = ClientIdentifier::new(&aud) {
                client = state
                    .storage
                    .get_client_by_client_id(&realm_id, &identifier)
                    .await
                    .ok()
                    .flatten();
            }
        } else {
            invalid_id_token_hint = true;
        }
    }

    // Fall back to an explicit client_id parameter for redirect validation.
    if client.is_none() {
        if let Some(client_id) = params.get("client_id") {
            if let Ok(identifier) = ClientIdentifier::new(client_id) {
                client = state
                    .storage
                    .get_client_by_client_id(&realm_id, &identifier)
                    .await
                    .ok()
                    .flatten();
            }
        }
    }

    // Invalidate sessions so subsequent userinfo / refresh attempts fail
    // rather than only the presented token being blacklisted. Fetch each
    // session first: the back-channel dispatcher and the front-channel
    // interstitial both need its client sessions.
    //
    // Offline-session semantics: an explicitly presented refresh token destroys
    // its own session, including an offline one (grant termination). An
    // `id_token_hint` alone never destroys an offline session — in the
    // offline_access flow the issued tokens point at the OFFLINE session
    // while the browser's `issuerd_session` cookie points at the ONLINE SSO
    // session, and a browser logout must end the online session while
    // leaving offline refresh tokens alive. Offline sessions otherwise end
    // via the revocation endpoint, admin action, or their own expiry.
    let mut destroyed_sessions: Vec<issuerd_core::UserSession> = Vec::new();
    if let Some(ref sid) = session_id {
        let session = state.storage.get_user_session(&realm_id, sid).await.ok().flatten();
        let destroy = session_from_refresh_token || session.as_ref().is_some_and(|s| !s.offline);
        if destroy {
            if let Err(e) = state.storage.delete_user_session(&realm_id, sid).await {
                error!(realm = %realm_id, error = %e, "logout failed: session deletion failed");
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                    .into_response();
            }
            crate::session_cache::invalidate_session(&state, &realm_id, sid).await;
            if let Some(s) = session {
                destroyed_sessions.push(s);
            }
        }
    }

    // The browser SSO session from the `issuerd_session` cookie — the session a
    // browser-driven logout is actually meant to terminate.
    // `resolve_session_from_cookie` never returns offline sessions.
    if let Some(cookie_session) = resolve_session_from_cookie(&state, &headers, &realm).await {
        if !destroyed_sessions.iter().any(|s| s.id == cookie_session.id) {
            if let Err(e) = state.storage.delete_user_session(&realm_id, &cookie_session.id).await {
                error!(realm = %realm_id, error = %e, "logout failed: session deletion failed");
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                    .into_response();
            }
            crate::session_cache::invalidate_session(&state, &realm_id, &cookie_session.id).await;
            destroyed_sessions.push(cookie_session);
        }
    }

    // Back-channel logout: notify every client with a `backchannel_logout_uri`
    // (fire-and-forget; never blocks this response).
    for destroyed in &destroyed_sessions {
        state.logout_notifier.notify_session_destroyed(&realm, destroyed).await;
    }

    // Front-channel logout: one hidden iframe per client session whose client
    // configured a `frontchannel_logout_uri`.
    let mut frontchannel_urls: Vec<String> = Vec::new();
    for destroyed in &destroyed_sessions {
        frontchannel_urls.extend(
            crate::routes::logout::frontchannel_logout_urls(
                &state.storage,
                &realm_id,
                &crate::routes::logout::issuer_for_realm(
                    &state.config.issuer_url,
                    realm.name.as_str(),
                ),
                destroyed,
            )
            .await,
        );
    }

    let mut details = std::collections::HashMap::new();
    if let Some(ref c) = client {
        details.insert("client_id".to_string(), c.client_id.to_string());
    }
    // The event records the internal user id: token-derived `user_id` may be
    // a pairwise subject, so a destroyed session — which
    // always knows the real user — wins when present.
    let event_user_id = destroyed_sessions.first().map(|s| s.user_id.clone()).or(user_id);
    emit_oidc_event(
        &state,
        &realm_id,
        EventType::Logout,
        &ip,
        client.as_ref().map(|c| c.id.clone()),
        event_user_id,
        session_id,
        None,
        details,
    )
    .await;

    // Optional post-logout redirect, validated against the client's
    // `post_logout_redirect_uris` attribute when that list is registered
    // (OIDC RP-Initiated Logout; RFC 7591 metadata), falling back to the
    // registered `redirect_uris` for clients that predate/do not set it.
    // Without a recognized client we cannot validate the target,
    // so we refuse the redirect rather than acting as an open redirector.
    if let Some(target) = params.get("post_logout_redirect_uri") {
        if invalid_id_token_hint {
            return with_session_state_cleared(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "invalid id_token_hint"
                    })),
                )
                    .into_response(),
                &realm,
                state.config.secure_cookies(),
            );
        }
        let registered = client
            .as_ref()
            .map(|c| {
                // Same Keycloak-compatible matching as the authorization
                // endpoint (exact or trailing-`*` wildcard); an unparseable
                // target never matches.
                let Some(target) = issuerd_core::RedirectUri::new(target).ok() else {
                    return false;
                };
                let post_logout_uris = crate::client_metadata::post_logout_redirect_uris(c);
                if post_logout_uris.is_empty() {
                    c.redirect_uris.iter().any(|u| u.matches(target.as_str()))
                } else {
                    post_logout_uris.iter().any(|registered| {
                        issuerd_core::RedirectUri::new(registered)
                            .ok()
                            .is_some_and(|u| u.matches(target.as_str()))
                    })
                }
            })
            .unwrap_or(false);
        if !registered {
            let error_description = if client.is_some() {
                "invalid post_logout_redirect_uri"
            } else if params.contains_key("client_id") {
                "invalid client_id"
            } else if params.contains_key("id_token_hint") {
                "invalid id_token_hint"
            } else {
                "missing id_token_hint"
            };
            // The session was still destroyed above — the companion cookie
            // must not outlive it.
            return with_session_state_cleared(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": error_description
                    })),
                )
                    .into_response(),
                &realm,
                state.config.secure_cookies(),
            );
        }
        let mut redirect_params: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = params.get("state") {
            redirect_params.push(("state", s.as_str()));
        }
        let url = build_redirect_url(target, &redirect_params, false);
        // Front-channel logout: give the client iframes a chance to run before
        // the browser continues to the post-logout target.
        if !frontchannel_urls.is_empty() {
            return with_session_state_cleared(
                crate::routes::logout::frontchannel_logout_page(
                    Some(&url),
                    &frontchannel_urls,
                    Some(realm.name.as_str()),
                ),
                &realm,
                state.config.secure_cookies(),
            );
        }
        return with_session_state_cleared(
            Redirect::to(&url).into_response(),
            &realm,
            state.config.secure_cookies(),
        );
    }

    if !frontchannel_urls.is_empty() {
        return with_session_state_cleared(
            crate::routes::logout::frontchannel_logout_page(
                None,
                &frontchannel_urls,
                Some(realm.name.as_str()),
            ),
            &realm,
            state.config.secure_cookies(),
        );
    }

    // No redirect target and no front-channel interstitial: render the
    // sign-out confirmation page (200 OK) so a browser lands on
    // human-readable feedback instead of an empty 204 (which would leave it
    // on the previous page — the OIDC RP-Initiated Logout negative modules
    // capture exactly this page). No links, no scripts, no further actions.
    with_session_state_cleared(
        crate::routes::logout::frontchannel_logout_page(
            None,
            &frontchannel_urls,
            Some(realm.name.as_str()),
        ),
        &realm,
        state.config.secure_cookies(),
    )
}

// ---------------------------------------------------------------------------
// Session Management iframe (OIDC Session Management 1.0 §4.2)
// ---------------------------------------------------------------------------

/// The OP-iframe page: per-realm static content — only the companion cookie
/// name varies. ES5-grade JS (the conformance suite's HtmlUnit executes it):
/// no modules, no `fetch`, no WebCrypto. The realm lands in the JS as a
/// JSON-quoted string literal, so a `"` in a name cannot break out of the
/// string.
pub(crate) fn check_session_iframe_page(realm: &Realm) -> String {
    let cookie_name = serde_json::to_string(&session_state_cookie_name(realm))
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('<', "\\u003c");
    format!(
        "<!DOCTYPE html>\n\
         <html>\n\
         <head><meta charset=\"utf-8\"/><title>check_session_iframe</title></head>\n\
         <body>\n\
         <script>\n\
         // OP iframe of OIDC Session Management 1.0 (§4.2): an RP iframe posts\n\
         // \"<client_id> <session_state>\"; the OP compares session_state against\n\
         // its own session cookie and answers via postMessage to the message\n\
         // origin: \"unchanged\" (session matches), \"changed\" (no cookie or a\n\
         // different session), \"error\" (malformed message).\n\
         (function () {{\n\
         \x20   var COOKIE_NAME = {cookie_name};\n\
         \x20   function readCookie() {{\n\
         \x20       var prefix = COOKIE_NAME + \"=\";\n\
         \x20       var parts = document.cookie ? document.cookie.split(\";\") : [];\n\
         \x20       for (var i = 0; i < parts.length; i++) {{\n\
         \x20           var c = parts[i].replace(/^\\s+/, \"\");\n\
         \x20           if (c.indexOf(prefix) === 0) {{\n\
         \x20               return c.substring(prefix.length);\n\
         \x20           }}\n\
         \x20       }}\n\
         \x20       return null;\n\
         \x20   }}\n\
         \x20   function onMessage(e) {{\n\
         \x20       if (!e.source || typeof e.data !== \"string\") {{\n\
         \x20           return;\n\
         \x20       }}\n\
         \x20       var reply = \"error\";\n\
         \x20       var parts = e.data.split(\" \");\n\
         \x20       if (parts.length === 2 && parts[0].length > 0 && parts[1].length > 0) {{\n\
         \x20           var current = readCookie();\n\
         \x20           reply = current !== null && current === parts[1] ? \"unchanged\" : \"changed\";\n\
         \x20       }}\n\
         \x20       e.source.postMessage(reply, e.origin);\n\
         \x20   }}\n\
         \x20   if (window.addEventListener) {{\n\
         \x20       window.addEventListener(\"message\", onMessage, false);\n\
         \x20   }} else if (window.attachEvent) {{\n\
         \x20       window.attachEvent(\"onmessage\", onMessage);\n\
         \x20   }}\n\
         }})();\n\
         </script>\n\
         </body>\n\
         </html>"
    )
}

/// `GET /realms/{realm}/protocol/openid-connect/check_session_iframe` — the
/// OP iframe of OIDC Session Management 1.0 §4.2. The page performs no
/// writes and reads only the realm's own session-state cookie, so it is
/// frameable by RP origins (no `X-Frame-Options` anywhere in this server).
#[instrument(skip(state), fields(realm = ?realm))]
pub async fn check_session_iframe_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
) -> Response {
    let Some(realm_name) = realm.as_deref() else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "missing realm"})))
            .into_response();
    };
    // Same 404 posture as the other protocol endpoints: unknown realm.
    let realm = match state.resolve_realm(realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "realm not found"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    };
    let mut resp = Html(check_session_iframe_page(&realm)).into_response();
    // Per-realm content; must never be cached cross-version.
    resp.headers_mut()
        .insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    resp
}

// ---------------------------------------------------------------------------
// Revoke endpoint
// ---------------------------------------------------------------------------

#[instrument(skip(state, headers, body, ip), fields(realm = ?realm))]
#[cfg(test)]
pub async fn revoke_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    revoke_handler_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        axum::extract::Extension(ClientIp(ip)),
        headers,
        None,
        None,
        body,
    )
    .await
}

pub async fn revoke_handler_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    axum::extract::Extension(ClientIp(ip)): axum::extract::Extension<ClientIp>,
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
    // Resolve by name so the storage realm ID is used (URLs carry the name).
    let realm = match state.resolve_realm(&realm_name).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_realm"})))
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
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
        return spiffe_auth_error_response(e);
    }
    let mut body_params: HashMap<String, String> = form_pairs.into_iter().collect();

    // RFC 7009 §2.1 allows the client to authenticate with HTTP Basic, like
    // at the token endpoint.
    let basic_present = extract_basic_auth(&headers).is_some();
    if let Err(resp) = fold_basic_auth(&headers, &mut body_params) {
        return resp;
    }

    // RFC 7009 §2.1: the revoking party must authenticate as a client.
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    let client = match authenticate_form_client_with_certificate(
        &state,
        &realm,
        &body_params,
        basic_present,
        tls_info,
        transport,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match RevocationRequest::parse(&body_params) {
        Ok(req) => {
            // The hint chooses lookup order, not the revocation bucket. If the
            // hinted type does not validate, RFC 7009 requires trying the other
            // supported type before deciding how to revoke the token.
            let now = issuerd_core::utils::now_secs() as i64;
            let default_ttl = std::time::Duration::from_secs(86400);
            let prefer_access =
                matches!(req.token_type_hint, Some(issuerd_core::TokenTypeHint::AccessToken));
            let mut as_refresh = if prefer_access {
                None
            } else {
                state.token_service.validate_refresh_token(&req.token).ok()
            };
            let as_access = if as_refresh.is_none() {
                state.token_service.validate_access_token(&req.token).ok()
            } else {
                None
            };
            if prefer_access && as_access.is_none() {
                as_refresh = state.token_service.validate_refresh_token(&req.token).ok();
            }

            let matches_client = |iss: &issuerd_core::Issuer, aud: &issuerd_core::Audience| {
                issuer_matches_realm(iss.as_str(), realm.name.as_str())
                    && aud.contains(client.client_id.as_ref())
            };
            let mut validated_token = false;
            let mut owned_token = false;
            let (cache_key, ttl) = match (&as_refresh, &as_access) {
                (Some(validated), _) => {
                    validated_token = true;
                    owned_token = matches_client(&validated.claims.iss, &validated.claims.aud);
                    let remaining = validated.claims.exp.saturating_sub(now).max(1) as u64;
                    (
                        format!("revoked_refresh:{}", req.token),
                        std::time::Duration::from_secs(remaining),
                    )
                }
                (None, Some(validated)) => {
                    validated_token = true;
                    owned_token = matches_client(&validated.claims.iss, &validated.claims.aud);
                    let remaining = validated.claims.exp.saturating_sub(now).max(1) as u64;
                    (format!("revoked:{}", req.token), std::time::Duration::from_secs(remaining))
                }
                (None, None) => (format!("revoked:{}", req.token), default_ttl),
            };
            if validated_token && !owned_token {
                warn!(realm = %realm_id, client_id = %client.log_label(), "revocation rejected: token belongs to another client or realm");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_client"})),
                )
                    .into_response();
            }
            if let Err(e) = state.cache.set(&cache_key, vec![1], Some(ttl)).await {
                return cache_failure_response(&e);
            }
            let mut details = std::collections::HashMap::new();
            if let Some(hint) = req.token_type_hint {
                details.insert(
                    "token_type_hint".to_string(),
                    serde_json::to_string(&hint).unwrap().trim_matches('"').to_string(),
                );
            }
            emit_oidc_event(
                &state,
                &realm_id,
                EventType::Logout,
                &ip,
                Some(client.id.clone()),
                None,
                None,
                None,
                details,
            )
            .await;
            StatusCode::OK.into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Introspect endpoint
// ---------------------------------------------------------------------------

#[instrument(skip(state, headers, body))]
#[cfg(test)]
pub async fn introspect_handler(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    introspect_handler_with_certificate(
        State(state),
        axum::extract::Extension(ResolvedRealm(realm)),
        headers,
        None,
        None,
        body,
    )
    .await
}

pub async fn introspect_handler_with_certificate(
    State(state): State<Arc<ServerState>>,
    axum::extract::Extension(ResolvedRealm(realm)): axum::extract::Extension<ResolvedRealm>,
    headers: axum::http::HeaderMap,
    tls_info: Option<axum::extract::Extension<Arc<axum_server::tls::TlsInfo>>>,
    transport: Option<axum::extract::Extension<crate::mtls::MtlsTransport>>,
    body: String,
) -> Response {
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
        return spiffe_auth_error_response(e);
    }
    let mut body_params: HashMap<String, String> = form_pairs.into_iter().collect();

    // RFC 7662 §2.1 allows the client to authenticate with HTTP Basic, like
    // at the token endpoint.
    let basic_present = extract_basic_auth(&headers).is_some();
    if let Err(resp) = fold_basic_auth(&headers, &mut body_params) {
        return resp;
    }

    let realm = match realm.as_deref() {
        Some(name) => match state.resolve_realm(name).await {
            Ok(Some(r)) => r,
            Ok(None) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_realm"})),
                )
                    .into_response();
            }
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e)))
                    .into_response();
            }
        },
        None => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid_realm"})))
                .into_response();
        }
    };

    // RFC 7662 §2.1: the introspecting party must authenticate as a client.
    let tls_info = tls_info.map(|axum::extract::Extension(info)| info);
    let transport = transport.map(|axum::extract::Extension(transport)| transport);
    let client = match authenticate_form_client_with_certificate(
        &state,
        &realm,
        &body_params,
        basic_present,
        tls_info,
        transport,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match IntrospectionRequest::parse(&body_params) {
        Ok(req) => {
            let inactive = || issuerd_core::IntrospectionResponse {
                active: false,
                scope: None,
                client_id: None,
                username: None,
                token_type: None,
                cnf: None,
                authorization_details: None,
                exp: None,
                iat: None,
                nbf: None,
                sub: None,
                aud: None,
                iss: None,
                jti: None,
            };

            // An unavailable revocation store must never make a token active.
            let revoked = match state.cache.get(&format!("revoked:{}", req.token)).await {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(e) => {
                    warn!(error = %e, "introspection revocation lookup failed; returning inactive");
                    true
                }
            };

            let response = if revoked {
                inactive()
            } else {
                match state.token_service.validate_access_token(&req.token) {
                    Ok(validated) => {
                        let claims = validated.claims;
                        // RFC 7662 §2.2: disclose token details only to the
                        // client the token was issued to, within this realm.
                        // Realm not_before: tokens issued before the realm's
                        // cutoff report inactive (0 = no cutoff).
                        let token_client =
                            claims.azp.clone().unwrap_or_else(|| claims.aud.as_str().to_string());
                        // The token's issuer segment is a realm NAME;
                        // compare it against the introspecting realm's name.
                        if !issuer_matches_realm(claims.iss.as_str(), realm.name.as_str())
                            || token_client != client.client_id.as_str()
                            || (realm.not_before > 0 && claims.iat < realm.not_before)
                            || session_invalidated(&state, &claims).await
                        {
                            inactive()
                        } else {
                            issuerd_core::IntrospectionResponse {
                                active: true,
                                scope: Some(claims.scope.clone()),
                                client_id: ClientIdentifier::new(claims.aud.as_str().to_string())
                                    .ok(),
                                username: None,
                                // RFC 9449 §6.1: DPoP-bound tokens introspect
                                // as `DPoP` and disclose their `cnf`.
                                token_type: Some(
                                    if claims.cnf.as_ref().is_some_and(
                                        issuerd_core::ConfirmationClaim::has_dpop_binding,
                                    ) {
                                        issuerd_core::TokenType::Dpop
                                    } else {
                                        issuerd_core::TokenType::Bearer
                                    },
                                ),
                                cnf: claims.cnf.clone(),
                                // RFC 9396 §9.2: reflect the
                                // granted authorization details.
                                authorization_details: claims.authorization_details.clone(),
                                exp: Some(claims.exp),
                                iat: Some(claims.iat),
                                nbf: Some(claims.iat),
                                sub: Some(claims.sub.0.clone()),
                                aud: Some(claims.aud.clone()),
                                iss: Some(claims.iss.clone()),
                                jti: Some(claims.jti),
                            }
                        }
                    }
                    Err(_) => inactive(),
                }
            };
            Json(response).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(error_response(&e))).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn error_response(error: &IssuerdError) -> serde_json::Value {
    serde_json::json!({"error": error.oauth_error_code()})
}

pub(crate) fn cache_failure_response(error: &IssuerdError) -> Response {
    error!(error = %error, "security-state cache operation failed");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(error_response(&IssuerdError::TemporarilyUnavailable)),
    )
        .into_response()
}

pub(crate) fn cache_operation_result(result: Result<(), IssuerdError>) -> Option<Response> {
    result.err().map(|error| cache_failure_response(&error))
}

/// Serve a pre-serialized JSON body with the same content type axum's
/// `Json` responder sets (rendered-response cache hits).
pub(crate) fn raw_json_response(bytes: Vec<u8>) -> Response {
    ([(axum::http::header::CONTENT_TYPE, "application/json")], bytes).into_response()
}

/// Persist a user session on a login-success path.
///
/// Failure must not be swallowed (P3-4): an untracked session would keep
/// issuing tokens while being invisible to logout and admin session views.
#[allow(clippy::result_large_err)]
pub(crate) async fn persist_session(
    state: &Arc<ServerState>,
    realm_id: &RealmId,
    session: &issuerd_core::UserSession,
    update_existing: bool,
) -> Result<(), Response> {
    let result = if update_existing {
        state.storage.update_user_session(realm_id, session).await
    } else {
        state.storage.create_user_session(realm_id, session).await
    };
    result.map_err(|e| {
        error!(realm = %realm_id, error = %e, "failed to persist user session");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(error_response(&IssuerdError::ServerError(e.to_string()))),
        )
            .into_response()
    })
}

/// Authenticate the calling client for RFC 7009/7662 endpoints: the client is
/// identified by the `client_id` parameter or — absent that, per RFC 7523
/// §2.2 — by its JWT client assertion's iss/sub, and confidential clients
/// authenticate per their configured
/// `client_authenticator_type` — shared secret (constant-time compared) or a
/// JWT client assertion (`private_key_jwt` / `client_secret_jwt`).
///
/// `basic_present` records whether the client attempted HTTP Basic
/// authentication: per RFC 6749 §5.2 those responses carry a
/// `WWW-Authenticate` challenge. The status stays 401 either way (Keycloak
/// parity; the conformance suite pins it).
#[allow(clippy::result_large_err)]
pub(crate) async fn authenticate_form_client_with_certificate(
    state: &Arc<ServerState>,
    realm: &Realm,
    params: &HashMap<String, String>,
    basic_present: bool,
    tls_info: Option<Arc<axum_server::tls::TlsInfo>>,
    transport: Option<crate::mtls::MtlsTransport>,
) -> Result<issuerd_core::Client, Response> {
    let invalid_client = || {
        let mut resp =
            (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "invalid_client"})))
                .into_response();
        if basic_present {
            resp.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Basic realm=\"issuerd\""),
            );
        }
        resp
    };
    if crate::spiffe_client::is_spiffe_request(params) {
        return crate::spiffe_client::authenticate_spiffe_client(state, realm, params)
            .await
            .map_err(|e| {
                if matches!(e, IssuerdError::TemporarilyUnavailable) {
                    (StatusCode::SERVICE_UNAVAILABLE, Json(error_response(&e))).into_response()
                } else {
                    invalid_client()
                }
            });
    }
    // RFC 7523 §2.2: without a `client_id` parameter, a JWT client assertion
    // identifies the client from its (unverified) iss/sub — the assertion is
    // verified against the resolved client's keys below, unchanged.
    let raw = crate::client_assertion::resolve_form_client_id(params).ok_or_else(invalid_client)?;
    let identifier = ClientIdentifier::new(&raw).map_err(|_| invalid_client())?;
    // The claims read-model cache answers warm lookups without a storage
    // round trip (client updates precise-delete the entry, so secret
    // rotation and disable take effect on the next request). On a miss —
    // unknown client, or a cache/storage degradation — fall back to the
    // direct storage read to preserve the 401-vs-500 distinction.
    let cached = crate::claims_cache::ClaimsReader::new(state, &realm.id)
        .client(&identifier)
        .await;
    let client = match cached {
        Some(c) if c.enabled => c,
        _ => match state.storage.get_client_by_client_id(&realm.id, &identifier).await {
            Ok(Some(c)) if c.enabled => c,
            Ok(_) => return Err(invalid_client()),
            Err(e) => {
                error!(realm = %realm.id, client_id = %crate::spiffe_client::pseudonymous_client_id(identifier.as_str()), error = %e, "client lookup failed");
                return Err(
                    (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&e))).into_response()
                );
            }
        },
    };
    if let Err(e) = crate::fapi::validate_client(realm, &client) {
        warn!(realm = %realm.id, client_id = %client.log_label(), error = %e, "client metadata is inconsistent");
        return Err(invalid_client());
    }
    if !client.public_client {
        let certificate_chain = tls_info
            .as_deref()
            .and_then(crate::mtls::peer_certificate_chain_from_tls_info)
            .map(|chain| chain.with_transport(transport));
        if let Err(e) = crate::client_assertion::verify_client_auth_with_certificate(
            state,
            &realm.id,
            realm.name.as_str(),
            &client,
            params,
            certificate_chain.as_ref(),
        )
        .await
        {
            warn!(realm = %realm.id, client_id = %client.log_label(), error = %e, "client authentication failed");
            return Err(invalid_client());
        }
    }
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::middleware::realm::ResolvedRealm;
    use argon2::PasswordHasher;
    use issuerd_core::{
        AuthMethod, ClientAuthenticatorType, ClientProtocol, Email, PkceCodeChallengeMethod,
        RedirectUri, Scope,
    };

    async fn extract_json(resp: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn cookie_headers(value: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::COOKIE, value.parse().unwrap());
        headers
    }

    #[test]
    fn find_realm_cookie_prefers_per_realm_name() {
        let realm_id = RealmId::new("master").unwrap();
        let headers =
            cookie_headers("issuerd_session=legacy-tok; issuerd_session_master=realm-tok");
        assert_eq!(
            find_realm_cookie(&headers, &realm_id, "issuerd_session").as_deref(),
            Some("realm-tok")
        );
    }

    #[test]
    fn find_realm_cookie_falls_back_to_legacy_name() {
        let realm_id = RealmId::new("master").unwrap();
        let headers = cookie_headers("issuerd_session=legacy-tok");
        assert_eq!(
            find_realm_cookie(&headers, &realm_id, "issuerd_session").as_deref(),
            Some("legacy-tok")
        );
    }

    #[test]
    fn find_realm_cookie_ignores_other_realms_cookies() {
        let realm_id = RealmId::new("master").unwrap();
        // Another realm's scoped cookie must be invisible here.
        let headers = cookie_headers("issuerd_session_other-realm-id=other-tok");
        assert_eq!(find_realm_cookie(&headers, &realm_id, "issuerd_session"), None);
        // Multiple Cookie headers are all inspected.
        let mut headers = cookie_headers("issuerd_remember=legacy-rem");
        headers.append(
            axum::http::header::COOKIE,
            "issuerd_remember_master=realm-rem".parse().unwrap(),
        );
        assert_eq!(
            find_realm_cookie(&headers, &realm_id, "issuerd_remember").as_deref(),
            Some("realm-rem")
        );
    }

    #[tokio::test]
    async fn refresh_token_grant_success() {
        let cfg = ServerConfig::with_test_admin();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());

        // Step 1: obtain refresh token via password grant
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Step 2: exchange refresh token
        let refresh_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id=admin-cli&scope=openid",
            refresh_token
        );
        let refresh_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::OK);
        let json = extract_json(refresh_resp).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
        assert!(json["refresh_token"].as_str().is_some());
    }

    #[tokio::test]
    async fn client_credentials_grant_success() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());

        // Create a confidential client with a secret
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("confidential-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("confidential-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Confidential").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "grant_type=client_credentials&client_id=confidential-client&client_secret=s3cr3t&scope=openid".to_string();
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
        assert!(json.get("refresh_token").is_none());
        assert!(json.get("id_token").is_none());
    }

    #[tokio::test]
    async fn client_credentials_public_client_rejected() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());

        // admin-cli is a public client bootstrapped by default
        let body =
            "grant_type=client_credentials&client_id=admin-cli&client_secret=anything&scope=openid"
                .to_string();
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "unauthorized_client");
    }

    async fn setup_state() -> Arc<ServerState> {
        Arc::new(ServerState::from_config(&ServerConfig::with_test_admin()).await.unwrap())
    }

    /// Seed a realm whose storage id is a UUID that differs from its
    /// human-readable name (`uuid-realm`), plus one user and one public
    /// client inside it. Returns the realm id. Exercises the name→id
    /// resolution every endpoint must perform.
    async fn seed_uuid_realm(state: &Arc<ServerState>) -> issuerd_core::RealmId {
        let realm_id = issuerd_core::RealmId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm = issuerd_core::Realm {
            id: realm_id.clone(),
            name: issuerd_core::RealmName::new("uuid-realm").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        let user = issuerd_core::User {
            id: issuerd_core::UserId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm_id.clone(),
            username: issuerd_core::Username::new("uuid-user").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm_id.clone(),
            client_id: ClientIdentifier::new("uuid-client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: true,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![RedirectUri::new("http://localhost/callback").unwrap()],
            web_origins: vec![],
            default_scopes: Scope::parse("openid profile"),
            optional_scopes: Scope::default(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        };
        state.storage.create_client(&realm_id, &client).await.unwrap();
        realm_id
    }

    /// Extract a query parameter from a relative or absolute URL.
    fn extract_query_param(url: &str, key: &str) -> Option<String> {
        let query = url.split_once('?')?.1;
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// Create an SSO session for `username` and return headers carrying a valid
    /// `issuerd_session` cookie for it.
    async fn session_cookie_headers(
        state: &Arc<ServerState>,
        username: &str,
    ) -> axum::http::HeaderMap {
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state.storage.get_user_by_username(&realm_id, username).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn discovery_returns_json() {
        let state = setup_state().await;
        let response = discovery_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn discovery_advertises_only_configured_mtls_capabilities() {
        let state = setup_state().await;
        let response = discovery_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["tls_client_certificate_bound_access_tokens"], false);
        assert!(json.get("mtls_endpoint_aliases").is_none());
        assert!(!json["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("tls_client_auth")));

        let mut config = crate::config::ServerConfig::default();
        config.issuer_url = "https://op.example.test:8443/iam".to_string();
        config.tls = Some(crate::config::TlsConfig {
            cert_path: "server.pem".to_string(),
            key_path: "server.key".to_string(),
            mtls: Some(crate::config::MtlsConfig {
                client_ca_path: "clients.pem".to_string(),
                mode: crate::config::MtlsMode::Optional,
                allow_self_signed: false,
            }),
            mtls_alias: Some(crate::config::MtlsAliasConfig {
                port: 8444,
                client_ca_path: "clients.pem".to_string(),
                mode: crate::config::MtlsMode::Required,
                allow_self_signed: true,
            }),
        });
        let state = Arc::new(ServerState::from_config(&config).await.unwrap());
        let response = discovery_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["tls_client_certificate_bound_access_tokens"], true);
        for endpoint in ["token", "revocation", "introspection"] {
            let methods =
                json[format!("{endpoint}_endpoint_auth_methods_supported")].as_array().unwrap();
            assert!(methods.contains(&serde_json::json!("tls_client_auth")));
            assert!(methods.contains(&serde_json::json!("self_signed_tls_client_auth")));
        }
        assert_eq!(
            json["mtls_endpoint_aliases"]["token_endpoint"],
            "https://op.example.test:8444/iam/realms/master/protocol/openid-connect/token"
        );
        assert!(json["mtls_endpoint_aliases"].get("authorization_endpoint").is_none());
    }

    #[tokio::test]
    async fn authorization_responses_disallow_redirect_caching() {
        let state = setup_state().await;
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            Query(HashMap::new()),
        )
        .await;
        assert_eq!(response.headers()[axum::http::header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[axum::http::header::PRAGMA], "no-cache");
    }

    #[tokio::test]
    async fn discovery_defaults_to_master() {
        let state = setup_state().await;
        let response =
            discovery_handler(State(state), axum::extract::Extension(ResolvedRealm(None))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn discovery_lists_active_signing_algorithms() {
        let state = setup_state().await;

        // Fresh boot key set: EdDSA (default) + the OIDC Core MTI RS256 key,
        // newest first. RS256 MUST be advertised (OIDC Core §3 + §15.1).
        let response = discovery_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let boot_algs = serde_json::json!(["EdDSA", "RS256"]);
        assert_eq!(json["id_token_signing_alg_values_supported"], boot_algs);
        assert_eq!(json["authorization_signing_alg_values_supported"], boot_algs);

        // Add an active ES256 key to the shared set (as a per-algorithm
        // rotation would) and reload this node's keystore.
        let es256 = issuerd_token::KeyStore::generate_key(issuerd_core::Algorithm::Es256, 2048)
            .unwrap()
            .to_stored(true);
        state.storage.create_signing_key(&es256).await.unwrap();
        (state.signing_key_reload)();

        // The reload hook is asynchronous; poll until the keystore converges.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let algs = loop {
            let response = discovery_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            )
            .await;
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let algs = json["id_token_signing_alg_values_supported"].clone();
            if algs != boot_algs {
                break algs;
            }
            assert!(std::time::Instant::now() < deadline, "keystore did not reload in time");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        // Exactly the active algorithms, newest first.
        assert_eq!(algs, serde_json::json!(["ES256", "EdDSA", "RS256"]));
    }

    #[tokio::test]
    async fn certs_returns_jwks() {
        let state = setup_state().await;
        let response = certs_handler(State(state)).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_missing_realm() {
        let state = setup_state().await;
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(std::collections::HashMap::new()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_invalid_request() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_missing_response_type_redirects() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "xyz".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("error=invalid_request"), "location: {}", location);
        assert!(location.contains("state=xyz"), "location: {}", location);
    }

    fn valid_code_auth_params() -> std::collections::HashMap<String, String> {
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert(
            "code_challenge".to_string(),
            "E9Melhoa2OwvFrEMTJguCHAoBKt5ubiT2xK87fCYVwI".to_string(),
        );
        params.insert("code_challenge_method".to_string(), "S256".to_string());
        params
    }

    async fn auth_location(
        state: Arc<ServerState>,
        params: std::collections::HashMap<String, String>,
    ) -> String {
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response.headers().get("location").unwrap().to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn auth_registration_hint_redirects_to_register_page() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.registration_enabled = true;
        state.storage.update_realm(&realm).await.unwrap();

        let mut params = valid_code_auth_params();
        params.insert("registration".to_string(), "true".to_string());
        let location = auth_location(state, params).await;
        assert!(
            location.starts_with("/realms/master/login/register?execution_id="),
            "location: {location}"
        );
    }

    #[tokio::test]
    async fn auth_registration_hint_ignored_when_registration_disabled() {
        let state = setup_state().await;
        // The default realm does not allow self-registration: the hint must
        // not divert the browser from the login page.
        let mut params = valid_code_auth_params();
        params.insert("registration".to_string(), "true".to_string());
        let location = auth_location(state, params).await;
        assert!(location.starts_with("/login.html"), "location: {location}");
    }

    #[tokio::test]
    async fn auth_without_registration_hint_goes_to_login_page() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.registration_enabled = true;
        state.storage.update_realm(&realm).await.unwrap();

        let location = auth_location(state, valid_code_auth_params()).await;
        assert!(location.starts_with("/login.html"), "location: {location}");
    }

    #[tokio::test]
    async fn auth_unsupported_response_type_redirects() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "unknown".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("error=invalid_request"), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_unregistered_redirect_uri_stays_400() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("redirect_uri".to_string(), "http://evil.com/cb".to_string());
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_validate_error_unregistered_redirect_uri_returns_400() {
        // Parseable request, but validation fails because the redirect_uri is not
        // registered: the error MUST NOT be sent via redirect (RFC 6749 §4.1.2.1) —
        // neither to the unregistered URI nor to a default registered one.
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("redirect_uri".to_string(), "http://evil.com/cb".to_string());
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "xyz".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("location").is_none());
    }

    #[tokio::test]
    async fn auth_unimplemented_response_type_redirects_unsupported_response_type() {
        // `token` parses and is allowed by the client's default response_types, but is
        // not implemented (OAuth2-only — never part of an OIDC flow); it must be
        // rejected with unsupported_response_type instead of silently falling through
        // to the code flow. The error rides the fragment: `token` is a token-bearing
        // response type, whose spec default delivery is the fragment (OAuth 2.0
        // Multiple Response Types §3).
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "token".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "xyz".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("http://localhost:8080/admin/console/callback#"),
            "location: {}",
            location
        );
        assert!(location.contains("error=unsupported_response_type"), "location: {}", location);
        assert!(location.contains("state=xyz"), "location: {}", location);
    }

    fn realm_named(name: &str) -> Realm {
        issuerd_core::Realm {
            id: RealmId::new("test-realm-id").unwrap(),
            name: issuerd_core::RealmName::new(name).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn session_state_cookie_shapes() {
        let realm = realm_named("master");
        assert_eq!(session_state_cookie_name(&realm), "issuerd_session_state_master");

        // Plain HTTP: SameSite=Lax, no Secure, never HttpOnly (the OP
        // iframe's JS must read it).
        let header = session_state_cookie_header(&realm, "sess-1", false);
        assert_eq!(
            header, "issuerd_session_state_master=sess-1; Path=/; SameSite=Lax",
            "got: {header}"
        );
        assert!(!header.contains("HttpOnly"), "the iframe JS reads this cookie");

        // TLS: SameSite=None; Secure (cross-site RP iframe contexts).
        let header = session_state_cookie_header(&realm, "sess-1", true);
        assert_eq!(
            header, "issuerd_session_state_master=sess-1; Path=/; SameSite=None; Secure",
            "got: {header}"
        );

        // The clear matches the write's SameSite/Secure posture.
        assert_eq!(
            session_state_cookie_clear(&realm, true),
            "issuerd_session_state_master=; Path=/; Max-Age=0; SameSite=None; Secure"
        );
        assert_eq!(
            session_state_cookie_clear(&realm, false),
            "issuerd_session_state_master=; Path=/; Max-Age=0; SameSite=Lax"
        );
    }

    #[test]
    fn session_state_cookie_name_falls_back_for_cookie_unsafe_realm_names() {
        // `we"ird` is a valid RealmName but not an RFC 6265 cookie-name
        // component — the name falls back to the (UUID-shaped) realm id.
        let realm = realm_named("we\"ird");
        assert_eq!(session_state_cookie_name(&realm), "issuerd_session_state_test-realm-id");
        // `;` and `,` are likewise out (RFC 6265 separators).
        let realm = realm_named("a;b");
        assert_eq!(session_state_cookie_name(&realm), "issuerd_session_state_test-realm-id");
        // Safe names keep the readable name-based cookie.
        let realm = realm_named("my-realm_1.x");
        assert_eq!(session_state_cookie_name(&realm), "issuerd_session_state_my-realm_1.x");
    }

    #[test]
    fn check_session_iframe_page_is_static_and_self_contained() {
        let page = check_session_iframe_page(&realm_named("master"));
        // The postMessage protocol of OIDC Session Management 1.0 §4.2.
        assert!(page.contains("addEventListener"), "{page}");
        assert!(page.contains("\"message\""), "{page}");
        assert!(page.contains("postMessage"), "{page}");
        assert!(page.contains("\"changed\""), "{page}");
        assert!(page.contains("\"unchanged\""), "{page}");
        assert!(page.contains("\"error\""), "{page}");
        // The companion cookie name is baked in (JSON-quoted).
        assert!(page.contains("\"issuerd_session_state_master\""), "{page}");
        // Self-contained: no external assets, no fetch, no modules.
        assert!(!page.contains("src="), "{page}");
        assert!(!page.contains("fetch("), "{page}");
        assert!(!page.contains("import("), "{page}");
        assert!(!page.contains("subtle"), "{page}");
    }

    #[test]
    fn check_session_iframe_page_uses_the_fallback_name_for_unsafe_realm_names() {
        // A realm name may contain a `"` (RealmName only forbids control
        // chars, whitespace, and URL-reserved characters). Such a name is not
        // cookie-safe, so the page embeds the id-based cookie name and the
        // raw name never reaches the JS at all.
        let page = check_session_iframe_page(&realm_named("we\"ird"));
        assert!(page.contains("\"issuerd_session_state_test-realm-id\""), "{page}");
        assert!(!page.contains("we\"ird"), "the raw name never reaches the JS: {page}");
    }

    #[tokio::test]
    async fn auth_realm_not_found() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("redirect_uri".to_string(), "http://localhost:8080/cb".to_string());
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("nonexistent".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn auth_invalid_client() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "no-such-client".to_string());
        params.insert("redirect_uri".to_string(), "http://localhost:8080/cb".to_string());
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_redirects_to_login_on_missing_credentials() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());
        let response = auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let headers = response.headers();
        let location = headers.get("location").unwrap().to_str().unwrap();
        let flow_id =
            extract_query_param(location, "execution_id").expect("execution_id in login redirect");
        // Browser-facing id must be a random per-flow value, not the stage id.
        assert_ne!(flow_id, "username-password");
        // Correlation cookie binds the flow to this browser.
        let set_cookie = headers
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            set_cookie.contains(&format!("issuerd_flow_{flow_id}=1")),
            "set-cookie: {set_cookie}"
        );
        // Pending entry is keyed by realm id + flow id.
        let entry = state
            .cache
            .get(&pending_auth_cache_key(&RealmId::new("master").unwrap(), &flow_id))
            .await
            .unwrap();
        assert!(entry.is_some(), "pending entry must exist for the flow");
    }

    #[test]
    fn flow_cookie_header_secure_flag() {
        let secure = flow_cookie_header("flow-1", true);
        assert!(secure.contains("issuerd_flow_flow-1=1"), "cookie: {secure}");
        assert!(secure.contains("HttpOnly"), "cookie: {secure}");
        // TLS rigs: cross-site form_post broker callbacks must carry the
        // cookie, so SameSite=None (which requires Secure).
        assert!(secure.contains("SameSite=None"), "cookie: {secure}");
        assert!(secure.contains("; Secure"), "cookie: {secure}");

        let plain = flow_cookie_header("flow-1", false);
        assert!(plain.contains("issuerd_flow_flow-1=1"), "cookie: {plain}");
        assert!(plain.contains("SameSite=Lax"), "cookie: {plain}");
        assert!(!plain.contains("Secure"), "http rigs must not get the flag: {plain}");
    }

    #[test]
    fn is_valid_flow_id_accepts_only_server_id_shape() {
        assert!(is_valid_flow_id(&issuerd_core::utils::generate_id()));
        assert!(is_valid_flow_id("exec-1"));
        assert!(is_valid_flow_id(&"a".repeat(64)));

        assert!(!is_valid_flow_id(""));
        assert!(!is_valid_flow_id(&"a".repeat(65)));
        for bad in [
            "x; Domain=example.com; y",
            "a=b",
            "a b",
            "a,b",
            "a\"b",
            "a\tb",
            "ä",
        ] {
            assert!(!is_valid_flow_id(bad), "must reject {bad:?}");
        }
    }

    /// Run the authorize endpoint against `state` and return the flow
    /// correlation `Set-Cookie` header value. `redirect_uri` must be one the
    /// bootstrapped `admin-cli` client registered — the master-realm
    /// bootstrap derives it from the configured `issuer_url`.
    async fn authorize_flow_set_cookie(state: Arc<ServerState>, redirect_uri: &str) -> String {
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert("redirect_uri".to_string(), redirect_uri.to_string());
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok().map(str::to_string))
            .expect("authorize redirect sets the flow correlation cookie")
    }

    #[tokio::test]
    async fn auth_flow_cookie_secure_flag_follows_issuer_scheme() {
        // HTTPS issuer: the flow correlation cookie carries `Secure`.
        let config = ServerConfig {
            issuer_url: "https://issuerd.test.internal".to_string(),
            ..Default::default()
        };
        let state = Arc::new(ServerState::from_config(&config).await.unwrap());
        let set_cookie = authorize_flow_set_cookie(
            state,
            "https://issuerd.test.internal/admin/console/callback",
        )
        .await;
        assert!(set_cookie.contains("issuerd_flow_"), "set-cookie: {set_cookie}");
        assert!(set_cookie.contains("; Secure"), "set-cookie: {set_cookie}");

        // Plain-HTTP issuer (development rigs): no `Secure`, so the browser
        // still stores the cookie.
        let state = setup_state().await;
        let set_cookie =
            authorize_flow_set_cookie(state, "http://localhost:8080/admin/console/callback").await;
        assert!(set_cookie.contains("issuerd_flow_"), "set-cookie: {set_cookie}");
        assert!(!set_cookie.contains("Secure"), "set-cookie: {set_cookie}");
    }

    #[tokio::test]
    async fn auth_handler_post_succeeds() {
        let state = setup_state().await;
        let body = "response_type=code&client_id=admin-cli&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fadmin%2Fconsole%2Fcallback&scope=openid&code_challenge=challenge&code_challenge_method=S256";
        let response = auth_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            axum::extract::Query(std::collections::HashMap::new()),
            body.to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let headers = response.headers();
        let location = headers.get("location").unwrap().to_str().unwrap();
        let flow_id =
            extract_query_param(location, "execution_id").expect("execution_id in login redirect");
        assert_ne!(flow_id, "username-password");
        let set_cookie = headers
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            set_cookie.contains(&format!("issuerd_flow_{flow_id}=1")),
            "set-cookie: {set_cookie}"
        );
    }

    #[tokio::test]
    async fn auth_handler_post_with_query_params_merge() {
        let state = setup_state().await;
        // Body overrides query params; query provides fallback for missing body keys
        let mut query = std::collections::HashMap::new();
        query.insert("client_id".to_string(), "admin-cli".to_string());
        query.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        query.insert("scope".to_string(), "openid".to_string());
        query.insert("state".to_string(), "from_query".to_string());

        let body =
            "response_type=code&client_id=admin-cli&state=from_body&code_challenge=challenge&code_challenge_method=S256";
        let response = auth_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            axum::extract::Query(query),
            body.to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let headers = response.headers();
        let location = headers.get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="));
        assert!(!location.contains("execution_id=username-password"));
        // state from body should take precedence
        assert!(location.contains("state=from_body"), "location: {}", location);
    }

    #[tokio::test]
    async fn token_missing_realm() {
        let state = setup_state().await;
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "grant_type=password&username=admin&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_invalid_form_data() {
        let state = setup_state().await;
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "not_valid_form".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_invalid_grant_type() {
        let state = setup_state().await;
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "grant_type=invalid&client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_device_code_expired() {
        let state = setup_state().await;
        let body = "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code=xyz".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "expired_token");
    }

    #[tokio::test]
    async fn token_password_grant_success() {
        let state = setup_state().await;
        let body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
        assert!(json["refresh_token"].is_string());
        assert!(json["id_token"].is_string());
    }

    #[tokio::test]
    async fn token_password_grant_user_not_found() {
        let state = setup_state().await;
        let body =
            "grant_type=password&username=nobody&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let before = crate::routes::login_api::dummy_verify_count();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
        // Unknown usernames pay one Argon2 verify, like a wrong password.
        assert_eq!(crate::routes::login_api::dummy_verify_count() - before, 1);
    }

    #[tokio::test]
    async fn token_password_grant_wrong_password() {
        let state = setup_state().await;
        let body =
            "grant_type=password&username=admin&password=wrong&client_id=admin-cli&scope=openid"
                .to_string();
        let before = crate::routes::login_api::dummy_verify_count();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
        // The real hash was verified: no extra dummy verify.
        assert_eq!(crate::routes::login_api::dummy_verify_count(), before);
    }

    #[tokio::test]
    async fn token_password_grant_locked_account_runs_dummy_verify() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.brute_force_protected = true;
        realm.max_login_failures = 2;
        state.storage.update_realm(&realm).await.unwrap();
        let grant = |password: &str| {
            token_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                axum::http::HeaderMap::new(),
                format!(
                    "grant_type=password&username=admin&password={password}&client_id=admin-cli&scope=openid"
                ),
            )
        };
        for _ in 0..2 {
            assert_eq!(grant("wrong").await.status(), StatusCode::UNAUTHORIZED);
        }

        // Locked: rejected without checking the password, but the rejection
        // still costs one Argon2 verify so it is not faster than a miss.
        let before = crate::routes::login_api::dummy_verify_count();
        let response = grant("admin").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(response).await["error"], "invalid_grant");
        assert_eq!(crate::routes::login_api::dummy_verify_count() - before, 1);
    }

    // -----------------------------------------------------------------------
    // ROPC federation validation (parity with the browser flow)
    // -----------------------------------------------------------------------

    /// Stub provider with a programmable validation outcome.
    struct RopcStubProvider {
        id: String,
        validate_result: std::sync::Mutex<Result<bool, issuerd_core::FederationError>>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::FederationProvider for RopcStubProvider {
        fn id(&self) -> &str {
            &self.id
        }

        fn provider_type(&self) -> issuerd_core::FederationProviderType {
            issuerd_core::FederationProviderType::Ldap
        }

        async fn find_user(
            &self,
            _username: &str,
        ) -> Result<Option<issuerd_core::FederatedUser>, issuerd_core::FederationError> {
            Ok(None)
        }

        async fn find_user_by_email(
            &self,
            _email: &str,
        ) -> Result<Option<issuerd_core::FederatedUser>, issuerd_core::FederationError> {
            Ok(None)
        }

        async fn validate_password(
            &self,
            _username: &str,
            _password: &str,
        ) -> Result<bool, issuerd_core::FederationError> {
            let guard = self.validate_result.lock().unwrap();
            match &*guard {
                Ok(v) => Ok(*v),
                Err(issuerd_core::FederationError::NotSupported) => {
                    Err(issuerd_core::FederationError::NotSupported)
                }
                Err(_) => Err(issuerd_core::FederationError::NetworkError("stub".into())),
            }
        }
    }

    struct RopcStubManager {
        providers: Vec<Arc<dyn issuerd_core::FederationProvider>>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::FederationManager for RopcStubManager {
        async fn providers_for_realm(
            &self,
            _realm_id: &issuerd_core::RealmId,
        ) -> Result<Vec<Arc<dyn issuerd_core::FederationProvider>>, IssuerdError> {
            Ok(self.providers.clone())
        }

        async fn find_user(
            &self,
            _realm_id: &issuerd_core::RealmId,
            _username: &str,
        ) -> Result<
            Option<(Arc<dyn issuerd_core::FederationProvider>, issuerd_core::FederatedUser)>,
            IssuerdError,
        > {
            Ok(None)
        }

        async fn find_user_by_email(
            &self,
            _realm_id: &issuerd_core::RealmId,
            _email: &str,
        ) -> Result<
            Option<(Arc<dyn issuerd_core::FederationProvider>, issuerd_core::FederatedUser)>,
            IssuerdError,
        > {
            Ok(None)
        }
    }

    /// Seed a federated user (link `ldap-1`) in master with a local password
    /// credential, and swap in the stub manager.
    async fn setup_federated_ropc_state(
        validate_result: Result<bool, issuerd_core::FederationError>,
    ) -> Arc<ServerState> {
        let mut state = ServerState::from_config(&ServerConfig::default()).await.unwrap();
        state.federation_manager = Arc::new(RopcStubManager {
            providers: vec![Arc::new(RopcStubProvider {
                id: "ldap-1".to_string(),
                validate_result: std::sync::Mutex::new(validate_result),
            })],
        });
        let state = Arc::new(state);

        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm_id.clone(),
            username: issuerd_core::Username::new("feduser").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: Some("ldap-1".to_string()),
            attributes: HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();
        // A local credential must only ever be consulted when the provider
        // errors (or is gone) — never when it actively rejects.
        use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let hash = Argon2::default().hash_password(b"localpass123", &salt).unwrap().to_string();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: None,
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();
        state
    }

    async fn ropc_grant(state: &Arc<ServerState>, password: &str) -> StatusCode {
        token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=password&username=feduser&password={password}&client_id=admin-cli&scope=openid"
            ),
        )
        .await
        .status()
    }

    #[tokio::test]
    async fn token_password_grant_federated_directory_accepts() {
        let state = setup_federated_ropc_state(Ok(true)).await;
        assert_eq!(ropc_grant(&state, "directorypass").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn token_password_grant_federated_rejection_has_no_local_fallback() {
        // The directory actively rejects: even a matching local credential
        // must not authenticate (browser-flow parity).
        let state = setup_federated_ropc_state(Ok(false)).await;
        assert_eq!(ropc_grant(&state, "localpass123").await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn token_password_grant_federated_error_falls_back_to_local() {
        let state = setup_federated_ropc_state(Err(issuerd_core::FederationError::NetworkError(
            "down".into(),
        )))
        .await;
        assert_eq!(ropc_grant(&state, "localpass123").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn token_password_grant_dead_federation_link_falls_back_to_local() {
        // No provider matches the link: local credentials decide.
        let state = setup_federated_ropc_state(Ok(false)).await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut user =
            state.storage.get_user_by_username(&realm_id, "feduser").await.unwrap().unwrap();
        user.federation_link = Some("no-such-provider".to_string());
        state.storage.update_user(&realm_id, &user).await.unwrap();
        assert_eq!(ropc_grant(&state, "localpass123").await, StatusCode::OK);
    }

    /// Enroll a TOTP credential for `username` in the master realm. The test
    /// secret is the RFC 4648 pair "JBSWY3DPEHPK3PXP" = b"Hello!\xDE\xAD\xBE\xEF".
    async fn add_master_totp_credential(state: &Arc<ServerState>, username: &str) {
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state.storage.get_user_by_username(&realm_id, username).await.unwrap().unwrap();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Totp,
            user_label: None,
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"JBSWY3DPEHPK3PXP".to_vec(),
            credential_data: serde_json::json!({}),
            priority: 10,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();
    }

    /// The TOTP code for the test secret at the current time step (realm
    /// default policy: HmacSHA1, 6 digits, 30 s period, look-ahead 1).
    fn current_test_totp() -> String {
        issuerd_auth_flow::totp::totp_at(
            b"Hello!\xDE\xAD\xBE\xEF",
            issuerd_core::utils::now_secs() / 30,
            6,
            &issuerd_core::OtpHashAlgorithm::HmacSha1,
        )
    }

    /// A code guaranteed to differ from the currently valid one.
    fn wrong_test_totp() -> String {
        if current_test_totp() == "000000" {
            "000001".to_string()
        } else {
            "000000".to_string()
        }
    }

    async fn password_grant_with(state: &Arc<ServerState>, extra: &str) -> Response {
        token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid{extra}"
            ),
        )
        .await
    }

    #[tokio::test]
    async fn token_password_grant_otp_user_without_totp_rejected() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let resp = password_grant_with(&state, "").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_password_grant_otp_wrong_code_rejected() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let resp = password_grant_with(&state, &format!("&totp={}", wrong_test_totp())).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_password_grant_otp_valid_code_accepted() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let resp = password_grant_with(&state, &format!("&totp={}", current_test_totp())).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(extract_json(resp).await["access_token"].as_str().unwrap().len() > 10);
    }

    #[tokio::test]
    async fn token_password_grant_otp_code_cannot_be_replayed() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let code = current_test_totp();
        assert_eq!(
            password_grant_with(&state, &format!("&totp={code}")).await.status(),
            StatusCode::OK
        );
        // The watermark persisted by the first grant retires the code.
        assert_eq!(
            password_grant_with(&state, &format!("&totp={code}")).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn concurrent_password_grant_same_otp_has_single_winner() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let code = current_test_totp();
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let state = state.clone();
            let code = code.clone();
            attempts.spawn(async move {
                password_grant_with(&state, &format!("&totp={code}")).await.status()
            });
        }
        let mut successes = 0;
        while let Some(status) = attempts.join_next().await {
            if status.unwrap() == StatusCode::OK {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
    }

    #[tokio::test]
    async fn token_password_grant_webauthn_only_user_rejected() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state.storage.get_user_by_username(&realm_id, "admin").await.unwrap().unwrap();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::WebAuthn,
            user_label: None,
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"not-a-real-credential".to_vec(),
            credential_data: serde_json::json!({}),
            priority: 10,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();
        // A WebAuthn ceremony cannot run inside the token endpoint: the grant
        // is rejected even though the password is correct.
        let resp = password_grant_with(&state, "").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_auth_code_invalid_code() {
        let state = setup_state().await;
        let body = "grant_type=authorization_code&code=bogus&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_auth_code_success() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
    }

    async fn seed_matching_realm_identities(state: &Arc<ServerState>) -> issuerd_core::Realm {
        let master_id = RealmId::new("master").unwrap();
        let realm = issuerd_core::Realm {
            id: RealmId::new("other-realm-id").unwrap(),
            name: issuerd_core::RealmName::new("other").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        let mut user = state
            .storage
            .get_user(&master_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        user.realm_id = realm.id.clone();
        state.storage.create_user(&realm.id, &user).await.unwrap();

        let mut client = state
            .storage
            .get_client_by_client_id(&master_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        client.id = issuerd_core::ClientId::new(issuerd_core::utils::generate_id()).unwrap();
        client.realm_id = realm.id.clone();
        state.storage.create_client(&realm.id, &client).await.unwrap();
        realm
    }

    #[tokio::test]
    async fn token_auth_code_is_bound_to_issuing_realm() {
        let state = setup_state().await;
        let other = seed_matching_realm_identities(&state).await;
        let code = issuerd_core::utils::generate_id();
        let mut code_data = sample_auth_code_data();
        code_data.user_id = "admin".to_string();
        code_data.client_id = "admin-cli".to_string();
        store_auth_code(&state.cache, &code, &code_data, std::time::Duration::from_secs(600))
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli"
        );
        let response = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some(other.name.to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(response).await["error"], "invalid_grant");

        let embedded_mismatch = issuerd_core::utils::generate_id();
        state
            .cache
            .set(
                &auth_code_cache_key(&other.id.0, &embedded_mismatch),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        let body = format!(
            "grant_type=authorization_code&code={embedded_mismatch}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some(other.name.to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(response).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_auth_code_without_realm_binding_is_rejected() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let mut code_data = sample_auth_code_data();
        code_data.user_id = "admin".to_string();
        code_data.client_id = "admin-cli".to_string();
        let mut legacy = serde_json::to_value(code_data).unwrap();
        legacy.as_object_mut().unwrap().remove("realm_id");
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&legacy).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(response).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn resource_auth_code_without_pkce_is_rejected_even_without_redirect_uri() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let mut code_data = sample_auth_code_data();
        code_data.user_id = "admin".to_string();
        code_data.client_id = "admin-cli".to_string();
        code_data.resource = Some("http://localhost:8080/realms/master/mcp".to_string());
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("grant_type=authorization_code&code={code}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(response).await["error"], "invalid_grant");
    }

    /// Redeem an authorization code carrying the given scope list and return
    /// the token-endpoint response.
    async fn redeem_auth_code_with_scope(state: &Arc<ServerState>, scope: &[&str]) -> Response {
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: scope.iter().map(|s| (*s).to_string()).collect(),
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
            ),
        )
        .await
    }

    /// All persisted sessions of the master-realm admin user.
    async fn admin_sessions(state: &Arc<ServerState>) -> Vec<issuerd_core::UserSession> {
        state
            .storage
            .list_sessions(
                &RealmId::new("master").unwrap(),
                Some(issuerd_core::UserId::new("admin").unwrap()),
                &issuerd_core::Pagination::default(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn token_auth_code_offline_access_scope_mints_offline_session() {
        let state = setup_state().await;
        let resp = redeem_auth_code_with_scope(&state, &["openid", "offline_access"]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let sessions = admin_sessions(&state).await;
        assert!(
            sessions.iter().any(|s| s.offline),
            "an offline_access grant must mint a separate offline session"
        );
    }

    #[tokio::test]
    async fn token_auth_code_without_offline_scope_mints_no_offline_session() {
        let state = setup_state().await;
        let resp = redeem_auth_code_with_scope(&state, &["openid"]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let sessions = admin_sessions(&state).await;
        assert!(!sessions.is_empty(), "the online session must exist");
        assert!(
            sessions.iter().all(|s| !s.offline),
            "no offline session may be minted without the offline_access scope"
        );
    }

    #[tokio::test]
    async fn token_auth_code_reuse_revokes_access_token() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
        );
        let first_response = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body.clone(),
        )
        .await;
        assert_eq!(first_response.status(), StatusCode::OK);
        let first_json = extract_json(first_response).await;
        let access_token = first_json["access_token"].as_str().unwrap().to_string();

        // Reuse the same code — should return invalid_grant and revoke the access token
        let second_response = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(second_response.status(), StatusCode::BAD_REQUEST);
        let second_json = extract_json(second_response).await;
        assert_eq!(second_json["error"], "invalid_grant");

        // The previously issued access token should now be revoked
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {access_token}").parse().unwrap(),
        );
        let userinfo_response = userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
        let userinfo_json = extract_json(userinfo_response).await;
        assert_eq!(userinfo_json["error"], "invalid_token");
    }

    #[tokio::test]
    async fn token_auth_code_redirect_uri_mismatch() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://evil.com/cb&client_id=admin-cli&code_verifier=xyz"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_auth_code_pkce_failure() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: Some(issuerd_core::Base64Url::new("challenge").unwrap()),
            code_challenge_method: Some(PkceCodeChallengeMethod::S256),
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=wrong"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_token_revoked() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        state
            .cache
            .set(
                &format!("revoked_refresh:{refresh_token}"),
                vec![1],
                Some(std::time::Duration::from_secs(86400)),
            )
            .await
            .unwrap();

        let refresh_body =
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli");
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_token_invalid() {
        let state = setup_state().await;
        let body = "grant_type=refresh_token&refresh_token=invalid.token.here&client_id=admin-cli"
            .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_token_wrong_client_binding() {
        let state = setup_state().await;

        // Create two confidential clients
        let client_a = issuerd_core::Client {
            id: issuerd_core::ClientId::new("client-a").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("client-a").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Client A").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("secret-a".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        let client_b = issuerd_core::Client {
            id: issuerd_core::ClientId::new("client-b").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("client-b").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Client B").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("secret-b".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client_a.realm_id, &client_a).await.unwrap();
        state.storage.create_client(&client_b.realm_id, &client_b).await.unwrap();

        // Obtain refresh token using client A
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=client-a&client_secret=secret-a&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Attempt to exchange refresh token using client B's credentials
        let refresh_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id=client-b&client_secret=secret-b&scope=openid",
            refresh_token
        );
        let refresh_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(refresh_resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_client_credentials_wrong_secret() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("conf-client-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("confidential-test").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Test").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "grant_type=client_credentials&client_id=confidential-test&client_secret=wrong&scope=openid".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn userinfo_success() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {}", access_token).parse().unwrap());

        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["sub"], "admin");
    }

    #[tokio::test]
    async fn userinfo_deleted_session() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        // Extract session id from the token and delete it (simulates admin action)
        let validated = state.token_service.validate_access_token(access_token).unwrap();
        let sid = validated.claims.sid.unwrap();
        state
            .storage
            .delete_user_session(&RealmId::new("master").unwrap(), &sid)
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {}", access_token).parse().unwrap());

        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_token");
    }

    /// Password grant against the default master realm; returns
    /// `(access_token, refresh_token)`.
    async fn password_grant_pair(state: &Arc<ServerState>) -> (String, String) {
        let json = password_grant_tokens(state).await;
        (
            json["access_token"].as_str().unwrap().to_string(),
            json["refresh_token"].as_str().unwrap().to_string(),
        )
    }

    async fn userinfo_with_token(state: &Arc<ServerState>, access_token: &str) -> Response {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await
    }

    #[tokio::test]
    async fn userinfo_cached_session_revoked_immediately_by_logout() {
        let state = setup_state().await;
        let (access_token, refresh_token) = password_grant_pair(&state).await;

        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::OK);

        // The validity check populated the session cache.
        let validated = state.token_service.validate_access_token(&access_token).unwrap();
        let sid = validated.claims.sid.unwrap();
        let key = issuerd_cluster::cache_keys::session("master", sid.as_ref());
        assert!(
            state.cache.get(&key).await.unwrap().is_some(),
            "userinfo cached the session snapshot"
        );

        // Logout deletes the session AND invalidates the cache synchronously.
        let logout_resp = logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("refresh_token={refresh_token}"),
        )
        .await;
        // No post-logout redirect target: a 200 sign-out confirmation page.
        assert_eq!(logout_resp.status(), StatusCode::OK);
        assert!(
            state.cache.get(&key).await.unwrap().is_none(),
            "logout invalidated the cached snapshot"
        );

        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn userinfo_negative_cache_absorbs_deleted_session_replay() {
        let state = setup_state().await;
        let (access_token, _) = password_grant_pair(&state).await;
        let validated = state.token_service.validate_access_token(&access_token).unwrap();
        let sid = validated.claims.sid.unwrap();
        let realm_id = RealmId::new("master").unwrap();
        let session =
            state.storage.get_user_session(&realm_id, &sid).await.unwrap().expect("session");
        let key = issuerd_cluster::cache_keys::session("master", sid.as_ref());

        // Direct storage delete (simulates a path that bypasses invalidation).
        state.storage.delete_user_session(&realm_id, &sid).await.unwrap();
        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            state.cache.get(&key).await.unwrap().is_some(),
            "first miss cached the negative marker"
        );

        // A session resurrected under the same sid within the negative window
        // is still rejected (replay absorption).
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Once the marker is gone, the live session resolves again.
        state.cache.delete(&key).await.unwrap();
        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn userinfo_session_cache_disabled_falls_back_to_db() {
        let mut cfg = ServerConfig::with_test_admin();
        cfg.cache.read_cache_ttl_secs = 0;
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());
        let (access_token, _) = password_grant_pair(&state).await;
        let validated = state.token_service.validate_access_token(&access_token).unwrap();
        let sid = validated.claims.sid.unwrap();
        let key = issuerd_cluster::cache_keys::session("master", sid.as_ref());

        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.cache.get(&key).await.unwrap().is_none(), "disabled cache stores nothing");

        // Direct delete is seen immediately (no TTL window).
        state
            .storage
            .delete_user_session(&RealmId::new("master").unwrap(), &sid)
            .await
            .unwrap();
        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// Password grant with an explicit scope list; returns the access token.
    async fn password_grant_scoped(state: &Arc<ServerState>, scope: &str) -> String {
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope={scope}"
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        extract_json(resp).await["access_token"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn userinfo_user_update_reflected_after_precise_invalidation() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let access_token = password_grant_scoped(&state, "openid+profile").await;

        let response = userinfo_with_token(&state, &access_token).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["given_name"], "Admin");
        let key = issuerd_cluster::cache_keys::user_claims("master", "admin");
        assert!(
            state.cache.get(&key).await.unwrap().is_some(),
            "userinfo cached the claims bundle"
        );

        // Direct storage mutation is hidden by the cache (bounded staleness).
        let mut user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        user.first_name = Some(issuerd_core::DisplayName::new("Grace").unwrap());
        state.storage.update_user(&realm_id, &user).await.unwrap();
        let response = userinfo_with_token(&state, &access_token).await;
        let json = extract_json(response).await;
        assert_eq!(json["given_name"], "Admin", "stale bundle still served");

        // The admin write path deletes the user's claims key synchronously;
        // the next userinfo reflects the change immediately.
        issuerd_cluster::invalidate::invalidate_user_claims(
            state.cache.as_ref(),
            &realm_id,
            &user_id,
        )
        .await;
        let response = userinfo_with_token(&state, &access_token).await;
        let json = extract_json(response).await;
        assert_eq!(json["given_name"], "Grace");
    }

    #[tokio::test]
    async fn claims_overlay_role_change_hidden_until_epoch_bump() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();

        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: issuerd_core::RoleName::new("epoch-role").unwrap(),
            description: None,
            realm_id: realm_id.clone(),
            client_role: false,
            client_id: None,
            composite: false,
            composites: vec![],
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_role(&realm_id, &role).await.unwrap();
        state.storage.add_user_realm_role(&realm_id, &user_id, &role.id).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let scope_names = vec!["openid".to_string()];
        let build = || {
            crate::claims::build_claims_overlay(
                &state,
                &realm_id,
                Some(&client),
                &user,
                &scope_names,
                issuerd_core::ClaimTarget::AccessToken,
            )
        };
        let role_names = |overlay: &serde_json::Map<String, serde_json::Value>| {
            overlay["realm_access"]["roles"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|r| r.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        };
        let names = role_names(&build().await.unwrap());
        assert!(names.iter().any(|r| r == "epoch-role"));
        let catalog_key = issuerd_cluster::cache_keys::realm_catalog("master");
        assert!(
            state.cache.get(&catalog_key).await.unwrap().is_some(),
            "assembly cached the realm catalog"
        );

        // Rename the role definition directly in storage: the cached catalog
        // keeps serving the old definition.
        let mut renamed = role.clone();
        renamed.name = issuerd_core::RoleName::new("epoch-role-v2").unwrap();
        state.storage.update_role(&realm_id, &renamed).await.unwrap();
        let names = role_names(&build().await.unwrap());
        assert!(names.iter().any(|r| r == "epoch-role"), "stale catalog still served");
        assert!(!names.iter().any(|r| r == "epoch-role-v2"));

        // Role-definition CRUD bumps the realm claims epoch; every cached
        // entry misses on its next read and reloads.
        issuerd_cluster::invalidate::bump_claims_epoch(state.cache.as_ref(), &realm_id).await;
        let names = role_names(&build().await.unwrap());
        assert!(names.iter().any(|r| r == "epoch-role-v2"));
        assert!(!names.iter().any(|r| r == "epoch-role"));
    }

    #[tokio::test]
    async fn userinfo_scope_mapper_change_hidden_until_epoch_bump() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();

        // The attribute exists on the user before the cache warms; only the
        // mapper that would surface it is added later.
        let mut user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        user.attributes
            .insert("department".to_string(), vec!["engineering".to_string()]);
        state.storage.update_user(&realm_id, &user).await.unwrap();

        let access_token = password_grant_scoped(&state, "openid+profile").await;
        let response = userinfo_with_token(&state, &access_token).await;
        let json = extract_json(response).await;
        assert!(json.get("dept").is_none());
        let catalog_key = issuerd_cluster::cache_keys::realm_catalog("master");
        assert!(state.cache.get(&catalog_key).await.unwrap().is_some());

        // Add a UserAttribute mapper to the profile scope directly in storage.
        let mut profile = state
            .storage
            .list_client_scopes(&realm_id, &issuerd_core::Pagination { first: 0, max: 100 })
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.name == "profile")
            .expect("profile scope seeded");
        profile.protocol_mappers.push(issuerd_core::ProtocolMapper {
            id: issuerd_core::MapperId::new("m-dept").unwrap(),
            name: "dept".to_string(),
            mapper_type: issuerd_core::MapperType::UserAttribute,
            config: std::collections::HashMap::from([
                ("user.attribute".to_string(), "department".to_string()),
                ("claim.name".to_string(), "dept".to_string()),
            ]),
        });
        state.storage.update_client_scope(&realm_id, &profile).await.unwrap();

        // The cached catalog predates the mapper: still no claim.
        let response = userinfo_with_token(&state, &access_token).await;
        let json = extract_json(response).await;
        assert!(json.get("dept").is_none(), "stale catalog still served");

        // Scope/mapper CRUD bumps the epoch; the next userinfo evaluates the
        // new mapper.
        issuerd_cluster::invalidate::bump_claims_epoch(state.cache.as_ref(), &realm_id).await;
        let response = userinfo_with_token(&state, &access_token).await;
        let json = extract_json(response).await;
        assert_eq!(json["dept"], "engineering");
    }

    #[tokio::test]
    async fn userinfo_missing_auth() {
        let state = setup_state().await;
        let headers = axum::http::HeaderMap::new();
        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn userinfo_invalid_token() {
        let state = setup_state().await;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", "Bearer invalid.token".parse().unwrap());
        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn logout_success() {
        let state = setup_state().await;
        let response = logout_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "refresh_token=some_token".to_string(),
        )
        .await;
        // No post_logout_redirect_uri target: the browser lands on the
        // sign-out confirmation page (200), not an empty 204.
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("You have been signed out"), "confirmation page: {body}");
    }

    #[tokio::test]
    async fn logout_missing_realm() {
        let state = setup_state().await;
        let response = logout_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn revoke_success() {
        let state = setup_state().await;
        let response = revoke_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "token=some_token&client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn revoke_requires_client_auth() {
        let state = setup_state().await;
        // No client_id at all.
        let response = revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "token=some_token".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Unknown client.
        let response = revoke_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "token=some_token&client_id=nosuch".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoke_refresh_token_blocks_subsequent_refresh() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        let revoke_resp = revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("token={refresh_token}&token_type_hint=refresh_token&client_id=admin-cli"),
        )
        .await;
        assert_eq!(revoke_resp.status(), StatusCode::OK);

        // The revoked refresh token must no longer be redeemable.
        let refresh_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(refresh_resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn revoke_invalid_form() {
        let state = setup_state().await;
        // Valid client auth but missing the `token` parameter.
        let response = revoke_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn introspect_active_token() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], true);
    }

    #[tokio::test]
    async fn introspect_deleted_session() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        // Extract session id from the token and delete it (simulates admin action)
        let validated = state.token_service.validate_access_token(access_token).unwrap();
        let sid = validated.claims.sid.unwrap();
        state
            .storage
            .delete_user_session(&RealmId::new("master").unwrap(), &sid)
            .await
            .unwrap();

        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], false);
    }

    #[tokio::test]
    async fn introspect_client_credentials_active() {
        let cfg = ServerConfig::default();
        let state = Arc::new(ServerState::from_config(&cfg).await.unwrap());

        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("confidential-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("confidential-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Confidential").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "grant_type=client_credentials&client_id=confidential-client&client_secret=s3cr3t&scope=openid".to_string();
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        // Client credentials tokens have no persisted session, but introspection
        // should still report active because the `sub` does not resolve to a user.
        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=confidential-client&client_secret=s3cr3t"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], true);
    }

    #[tokio::test]
    async fn introspect_revoked_token() {
        let state = setup_state().await;
        let token = "my_test_token";
        state
            .cache
            .set(
                &format!("revoked:{token}"),
                vec![1],
                Some(std::time::Duration::from_secs(86400)),
            )
            .await
            .unwrap();

        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], false);
    }

    #[tokio::test]
    async fn introspect_invalid_form() {
        let state = setup_state().await;
        // Valid client auth but no `token` parameter.
        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            "client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_auth_code_user_not_found() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "nonexistent-user".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
        );
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_user_not_found() {
        let state = setup_state().await;
        // Create a temporary user
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("tempuser").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            username: Username::new("tempuser").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&user.realm_id, &user).await.unwrap();

        // Hash password with argon2
        use argon2::password_hash::rand_core::OsRng;
        use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let hash = argon2.hash_password("temppass".as_bytes(), &salt).unwrap().to_string();

        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&user.realm_id, &user.id, &cred).await.unwrap();

        // Obtain refresh token
        let password_body = "grant_type=password&username=tempuser&password=temppass&client_id=admin-cli&scope=openid".to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Delete the user
        state.storage.delete_user(&user.realm_id, &user.id).await.unwrap();

        let refresh_body =
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli");
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_client_not_found() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        // Create a temporary client for token issuance
        let temp_client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("temp-client-1").unwrap(),
            realm_id: realm_id.clone(),
            client_id: ClientIdentifier::new("temp-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Temp").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("secret".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&realm_id, &temp_client).await.unwrap();

        // Obtain refresh token using temp-client
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=temp-client&client_secret=secret&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Delete temp-client so the aud claim in the refresh token no longer resolves
        state.storage.delete_client(&realm_id, &temp_client.id).await.unwrap();

        // Use admin-cli (which still exists) as the request client_id so early lookup passes
        let refresh_body =
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli");
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_refresh_session_not_found() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Get session id from refresh token and delete it
        let validated = state.token_service.validate_refresh_token(refresh_token).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        state
            .storage
            .delete_user_session(&realm_id, &validated.claims.sid)
            .await
            .unwrap();

        let refresh_body =
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli");
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_auth_handler_success() {
        let state = setup_state().await;
        let body = "client_id=admin-cli&scope=openid".to_string();
        let response = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["device_code"].as_str().unwrap().len() > 10);
        assert!(json["user_code"].as_str().unwrap().len() > 4);
        assert!(json["verification_uri"].as_str().unwrap().contains("auth/device-verify"));
        assert_eq!(json["expires_in"], 600);
        assert_eq!(json["interval"], 5);
    }

    #[tokio::test]
    async fn device_auth_handler_invalid_client() {
        let state = setup_state().await;
        let body = "client_id=no-such-client&scope=openid".to_string();
        let response = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn device_verify_handler_wrong_password() {
        let state = setup_state().await;

        // Seed a device code entry
        let user_code = "ABCD-EFGH".to_string();
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: user_code.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code(&user_code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = "user_code=ABCD-EFGH&username=admin&password=wrong".to_string();
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    /// Disable the master-realm user `username` in storage (simulates an
    /// admin disabling the account mid-flow).
    async fn disable_master_user(state: &Arc<ServerState>, username: &str) {
        let realm_id = RealmId::new("master").unwrap();
        let mut user =
            state.storage.get_user_by_username(&realm_id, username).await.unwrap().unwrap();
        user.enabled = false;
        state.storage.update_user(&realm_id, &user).await.unwrap();
    }

    #[tokio::test]
    async fn device_verify_handler_disabled_user_rejected() {
        let state = setup_state().await;
        disable_master_user(&state, "admin").await;
        let user_code = seed_pending_device_code(&state).await;
        // Correct credentials, but the account is disabled: the flow must
        // fail closed before any password check.
        let resp = device_verify_with(&state, &user_code, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// Seed a pending device-code entry for master/admin-cli and return its
    /// `user_code`.
    async fn seed_pending_device_code(state: &Arc<ServerState>) -> String {
        let user_code = "ABCD-EFGH".to_string();
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: user_code.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code(&user_code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        user_code
    }

    async fn device_verify_with(
        state: &Arc<ServerState>,
        user_code: &str,
        extra: &str,
    ) -> Response {
        device_verify_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            format!("user_code={user_code}&username=admin&password=admin{extra}"),
        )
        .await
    }

    #[tokio::test]
    async fn device_verify_handler_otp_user_without_totp_rejected() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let user_code = seed_pending_device_code(&state).await;
        let resp = device_verify_with(&state, &user_code, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_verify_handler_otp_valid_code_accepted() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        let user_code = seed_pending_device_code(&state).await;
        let resp =
            device_verify_with(&state, &user_code, &format!("&totp={}", current_test_totp())).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oob_otp_wrong_codes_lock_the_shared_budget() {
        let state = setup_state().await;
        add_master_totp_credential(&state, "admin").await;
        // The default threshold applies: the master realm leaves brute-force
        // protection off, the second factor is throttled regardless.
        let wrong = format!("&totp={}", wrong_test_totp());
        for _ in 0..5 {
            let resp = password_grant_with(&state, &wrong).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // Locked: the correct code gets the same invalid_grant as a wrong one.
        let correct = format!("&totp={}", current_test_totp());
        let resp = password_grant_with(&state, &correct).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");

        // Device verification draws on the same per-user budget.
        let user_code = seed_pending_device_code(&state).await;
        let resp = device_verify_with(&state, &user_code, &correct).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_verify_handler_required_actions_rejected() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut user =
            state.storage.get_user_by_username(&realm_id, "admin").await.unwrap().unwrap();
        user.required_actions = vec!["UPDATE_PASSWORD".to_string()];
        state.storage.update_user(&realm_id, &user).await.unwrap();

        let user_code = seed_pending_device_code(&state).await;
        let resp = device_verify_with(&state, &user_code, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_verify_handler_federated_directory_accepts() {
        let state = setup_federated_ropc_state(Ok(true)).await;
        let user_code = seed_pending_device_code(&state).await;
        // The federated user has no usable local password for this grant:
        // the directory's verdict authenticates them.
        let resp = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            format!("user_code={user_code}&username=feduser&password=directorypass"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn device_verify_handler_federated_rejection_has_no_local_fallback() {
        let state = setup_federated_ropc_state(Ok(false)).await;
        let user_code = seed_pending_device_code(&state).await;
        // The directory actively rejects; the matching local credential must
        // not authenticate (password-grant parity).
        let resp = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            format!("user_code={user_code}&username=feduser&password=localpass123"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_verify_handler_brute_force_lockout() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.brute_force_protected = true;
        realm.max_login_failures = 2;
        state.storage.update_realm(&realm).await.unwrap();

        // Seed a device code entry
        let user_code = "ABCD-EFGH".to_string();
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: user_code.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code(&user_code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        // Wrong-password attempts are counted by the login-failure tracker.
        for _ in 0..2 {
            let response = device_verify_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                "user_code=ABCD-EFGH&username=admin&password=wrong".to_string(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        // Locked out: even the correct password is now rejected — after the
        // same Argon2 cost as a wrong password.
        let before = crate::routes::login_api::dummy_verify_count();
        let response = device_verify_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=admin&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
        assert_eq!(crate::routes::login_api::dummy_verify_count() - before, 1);

        // The device code must not have been authorized while locked.
        let cached: DeviceCodeData = serde_json::from_slice(
            &state
                .cache
                .get(&issuerd_cluster::cache_keys::user_code(&user_code))
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(!cached.authorized);
    }

    #[tokio::test]
    async fn device_token_flow_pending_then_success() {
        let state = setup_state().await;

        // Step 1: Initiate device authorization
        let auth_body = "client_id=admin-cli&scope=openid".to_string();
        let auth_resp = device_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            auth_body,
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = extract_json(auth_resp).await;
        let device_code = auth_json["device_code"].as_str().unwrap();
        let user_code = auth_json["user_code"].as_str().unwrap();

        // Step 2: Poll token endpoint — should be authorization_pending
        let token_body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code={}",
            device_code
        );
        let pending_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body.clone(),
        )
        .await;
        assert_eq!(pending_resp.status(), StatusCode::BAD_REQUEST);
        let pending_json = extract_json(pending_resp).await;
        assert_eq!(pending_json["error"], "authorization_pending");

        // Step 3: User verifies with user_code
        let verify_body = format!("user_code={}&username=admin&password=admin", user_code);
        let verify_resp = device_verify_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            verify_body,
        )
        .await;
        assert_eq!(verify_resp.status(), StatusCode::OK);

        // Step 4: Poll token endpoint again — should succeed
        let success_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body,
        )
        .await;
        let success_json = extract_json(success_resp).await;
        assert!(
            success_json["access_token"].is_string(),
            "expected access_token but got error: {}",
            success_json["error"]
        );

        // Step 5: Poll token endpoint a third time — code should be consumed
        let consumed_body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code={}",
            device_code
        );
        let consumed_resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            consumed_body,
        )
        .await;
        assert_eq!(consumed_resp.status(), StatusCode::BAD_REQUEST);
        let consumed_json = extract_json(consumed_resp).await;
        assert_eq!(consumed_json["error"], "expired_token");
    }

    #[tokio::test]
    async fn device_token_grant_rejects_different_client() {
        let state = setup_state().await;

        // A second public client that did NOT initiate the device flow.
        let realm_id = RealmId::new("master").unwrap();
        let other = issuerd_core::Client {
            id: issuerd_core::ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm_id.clone(),
            client_id: ClientIdentifier::new("other-client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: true,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::default(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        };
        state.storage.create_client(&realm_id, &other).await.unwrap();

        // A pending device code issued to admin-cli.
        let device_code = "device-xyz".to_string();
        let code_data = DeviceCodeData {
            device_code: device_code.clone(),
            user_code: "WXYZ-1234".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::device_code(&device_code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        // RFC 8628 §3.4: redemption by any other client is invalid_grant.
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=other-client&device_code={device_code}"
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_token_grant_disabled_user_rejected() {
        let state = setup_state().await;

        // Full device flow up to user authorization.
        let auth_resp = device_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            "client_id=admin-cli&scope=openid".to_string(),
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = extract_json(auth_resp).await;
        let device_code = auth_json["device_code"].as_str().unwrap().to_string();
        let user_code = auth_json["user_code"].as_str().unwrap().to_string();

        let verify_resp = device_verify_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            format!("user_code={user_code}&username=admin&password=admin"),
        )
        .await;
        assert_eq!(verify_resp.status(), StatusCode::OK);

        // The account is disabled between authorization and redemption.
        disable_master_user(&state, "admin").await;

        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code={device_code}"
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_token_flow_slow_down() {
        let state = setup_state().await;

        // Initiate device authorization
        let auth_body = "client_id=admin-cli&scope=openid".to_string();
        let auth_resp = device_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            auth_body,
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = extract_json(auth_resp).await;
        let device_code = auth_json["device_code"].as_str().unwrap();

        // First poll — sets last_polled_at
        let token_body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code={}",
            device_code
        );
        let first_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body.clone(),
        )
        .await;
        assert_eq!(first_resp.status(), StatusCode::BAD_REQUEST);
        let first_json = extract_json(first_resp).await;
        assert_eq!(first_json["error"], "authorization_pending");

        // Immediate second poll — should trigger slow_down
        let second_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body,
        )
        .await;
        assert_eq!(second_resp.status(), StatusCode::BAD_REQUEST);
        let second_json = extract_json(second_resp).await;
        assert_eq!(second_json["error"], "slow_down");
    }

    #[tokio::test]
    async fn ciba_auth_handler_public_client_rejected() {
        let state = setup_state().await;
        let body = "client_id=admin-cli&login_hint=admin&scope=openid".to_string();
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "unauthorized_client");
    }

    #[tokio::test]
    async fn ciba_auth_handler_invalid_client_secret() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("ciba-conf-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("ciba-conf-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CIBA Conf").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "client_id=ciba-conf-client&client_secret=wrong&login_hint=admin&scope=openid"
            .to_string();
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn ciba_auth_handler_success() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("ciba-conf-2").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("ciba-conf-client-2").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CIBA Conf").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "client_id=ciba-conf-client-2&client_secret=s3cr3t&login_hint=admin&scope=openid&binding_message=Login%20now".to_string();
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["auth_req_id"].as_str().unwrap().len() > 10);
        assert!(json["expires_in"].is_number());
    }

    #[tokio::test]
    async fn ciba_auth_requested_expiry_is_bounded_without_panicking() {
        let state = setup_state().await;
        let client = confidential_client("ciba-expiry-uuid", "ciba-expiry-client", "s3cr3t");
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        for requested in ["9223372036854776", "18446744073709551615"] {
            let body = format!(
                "client_id=ciba-expiry-client&client_secret=s3cr3t&login_hint=admin&scope=openid&requested_expiry={requested}"
            );
            let response = ciba_auth(&state, &body).await;
            assert_eq!(response.status(), StatusCode::OK, "requested_expiry={requested}");
            assert_eq!(extract_json(response).await["expires_in"], 600);
        }
    }

    #[tokio::test]
    async fn ciba_token_flow_pending_approve_success() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("ciba-conf-3").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("ciba-conf-client-3").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CIBA Conf").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        // Step 1: Initiate CIBA auth request
        let auth_body =
            "client_id=ciba-conf-client-3&client_secret=s3cr3t&login_hint=admin&scope=openid"
                .to_string();
        let auth_resp = ciba_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            auth_body,
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = extract_json(auth_resp).await;
        let auth_req_id = auth_json["auth_req_id"].as_str().unwrap();

        // Step 2: Poll token endpoint — should be authorization_pending
        let token_body = format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-conf-client-3&client_secret=s3cr3t&auth_req_id={}",
            auth_req_id
        );
        let pending_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body.clone(),
        )
        .await;
        assert_eq!(pending_resp.status(), StatusCode::BAD_REQUEST);
        let pending_json = extract_json(pending_resp).await;
        assert_eq!(pending_json["error"], "authorization_pending");

        // Step 3: Approve via approval endpoint (authenticated as the bound user)
        let approve_headers = session_cookie_headers(&state, "admin").await;
        let approve_body = format!("auth_req_id={}&action=approve", auth_req_id);
        let approve_resp = ciba_approve_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            approve_headers,
            approve_body,
        )
        .await;
        assert_eq!(approve_resp.status(), StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;

        // Step 4: Poll token endpoint again — should succeed
        let success_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body.clone(),
        )
        .await;
        assert_eq!(success_resp.status(), StatusCode::OK);
        let success_json = extract_json(success_resp).await;
        assert!(success_json["access_token"].is_string());
        assert!(success_json["refresh_token"].is_string());
        assert!(success_json["id_token"].is_string());

        // Step 5: Poll token endpoint a third time — auth_req_id should be consumed
        let consumed_resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body,
        )
        .await;
        assert_eq!(consumed_resp.status(), StatusCode::BAD_REQUEST);
        let consumed_json = extract_json(consumed_resp).await;
        assert_eq!(consumed_json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn ciba_token_flow_denied() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("ciba-conf-4").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("ciba-conf-client-4").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CIBA Conf").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        // Initiate CIBA auth request
        let auth_body =
            "client_id=ciba-conf-client-4&client_secret=s3cr3t&login_hint=admin&scope=openid"
                .to_string();
        let auth_resp = ciba_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            auth_body,
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = extract_json(auth_resp).await;
        let auth_req_id = auth_json["auth_req_id"].as_str().unwrap();

        // Deny via approval endpoint (authenticated as the bound user)
        let deny_headers = session_cookie_headers(&state, "admin").await;
        let deny_body = format!("auth_req_id={}&action=deny", auth_req_id);
        let deny_resp = ciba_approve_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            deny_headers,
            deny_body,
        )
        .await;
        assert_eq!(deny_resp.status(), StatusCode::OK);

        // Poll token endpoint — should get access_denied
        let token_body = format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-conf-client-4&client_secret=s3cr3t&auth_req_id={}",
            auth_req_id
        );
        let token_resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            token_body,
        )
        .await;
        assert_eq!(token_resp.status(), StatusCode::BAD_REQUEST);
        let token_json = extract_json(token_resp).await;
        assert_eq!(token_json["error"], "access_denied");
    }

    #[tokio::test]
    async fn auth_handler_valid_cookie_success_code() {
        let state = setup_state().await;
        // Issue an SSO session cookie token for the admin user
        let user = state
            .storage
            .get_user(
                &issuerd_core::RealmId::new("master").unwrap(),
                &issuerd_core::UserId::new("admin").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(
                &issuerd_core::RealmId::new("master").unwrap(),
                &ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let realm = state
            .storage
            .get_realm(&issuerd_core::RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "my_state".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("code="), "location: {}", location);
        assert!(location.contains("state=my_state"), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_deleted_session_cookie_no_sso() {
        let state = setup_state().await;
        // Issue an SSO session cookie token for the admin user
        let user = state
            .storage
            .get_user(
                &issuerd_core::RealmId::new("master").unwrap(),
                &issuerd_core::UserId::new("admin").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(
                &issuerd_core::RealmId::new("master").unwrap(),
                &ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let realm = state
            .storage
            .get_realm(&issuerd_core::RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        // The session is deleted (e.g. logout or admin action) — the cookie
        // still cryptographically validates but must NOT trigger SSO.
        state.storage.delete_user_session(&realm_id, &session_id).await.unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="), "location: {}", location);
        assert!(!location.contains("code="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_valid_cookie_success_id_token() {
        let state = setup_state().await;
        let user = state
            .storage
            .get_user(
                &issuerd_core::RealmId::new("master").unwrap(),
                &issuerd_core::UserId::new("admin").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(
                &issuerd_core::RealmId::new("master").unwrap(),
                &ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let realm = state
            .storage
            .get_realm(&issuerd_core::RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "id_token".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("nonce".to_string(), "abc".to_string());
        params.insert("state".to_string(), "xyz".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("id_token="), "location: {}", location);
        assert!(location.contains("state="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_prompt_none_no_session() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("prompt".to_string(), "none".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("error=login_required"), "location: {}", location);
    }

    /// Cache double that fails only authorization-code persistence — every
    /// other operation delegates to an in-memory cache, so a login flow runs
    /// normally until the code write.
    struct FailAuthCodeSet {
        inner: issuerd_cluster::InMemoryCache,
    }

    #[async_trait::async_trait]
    impl issuerd_core::DistributedCache for FailAuthCodeSet {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            self.inner.get(key).await
        }
        async fn set(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl: Option<std::time::Duration>,
        ) -> Result<(), IssuerdError> {
            if key.starts_with("auth_code:") {
                return Err(IssuerdError::ServerError("cache down".to_string()));
            }
            self.inner.set(key, value, ttl).await
        }
        async fn delete(&self, key: &str) -> Result<(), IssuerdError> {
            self.inner.delete(key).await
        }
        async fn get_and_delete(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            self.inner.get_and_delete(key).await
        }
        async fn compare_and_swap(
            &self,
            key: &str,
            expected: Option<Vec<u8>>,
            new: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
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

    fn sample_auth_code_data() -> AuthCodeData {
        AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "user-1".to_string(),
            client_id: "client-1".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        }
    }

    #[tokio::test]
    async fn store_auth_code_surfaces_cache_errors() {
        let data = sample_auth_code_data();

        // A failed write propagates — the caller must not emit the code.
        let failing: Arc<dyn issuerd_core::DistributedCache> = Arc::new(FailAuthCodeSet {
            inner: issuerd_cluster::InMemoryCache::new(),
        });
        let ttl = std::time::Duration::from_secs(crate::config::AUTH_CODE_TTL_DEFAULT_SECS);
        let result = store_auth_code(&failing, "code-1", &data, ttl).await;
        assert!(result.is_err(), "cache failure must propagate");

        // A confirmed write returns Ok and the entry is readable back.
        let cache = Arc::new(issuerd_cluster::InMemoryCache::new());
        let as_dyn: Arc<dyn issuerd_core::DistributedCache> = cache.clone();
        store_auth_code(&as_dyn, "code-2", &data, ttl).await.unwrap();
        let stored = issuerd_core::DistributedCache::get(cache.as_ref(), "auth_code:master:code-2")
            .await
            .unwrap();
        assert!(stored.is_some(), "persisted code must be readable");
    }

    #[tokio::test]
    async fn auth_handler_code_persistence_failure_redirects_temporarily_unavailable() {
        let cache: Arc<dyn issuerd_core::DistributedCache> = Arc::new(FailAuthCodeSet {
            inner: issuerd_cluster::InMemoryCache::new(),
        });
        let config = ServerConfig::default();
        let storage: Arc<dyn issuerd_core::Storage> =
            Arc::new(issuerd_storage::InMemoryStorage::new());
        let state = Arc::new(ServerState::from_components(&config, storage, cache).await.unwrap());

        // Establish an SSO session for admin (same rig as the prompt=login test).
        let user = state
            .storage
            .get_user(
                &issuerd_core::RealmId::new("master").unwrap(),
                &issuerd_core::UserId::new("admin").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(
                &issuerd_core::RealmId::new("master").unwrap(),
                &ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let realm = state
            .storage
            .get_realm(&issuerd_core::RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "xyz".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        // Fail-closed: the client is told to retry later; no code is emitted.
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("error=temporarily_unavailable"), "location: {}", location);
        assert!(location.contains("state=xyz"), "location: {}", location);
        assert!(
            !location.contains("?code=") && !location.contains("&code="),
            "no authorization code may leak: {}",
            location
        );
    }

    #[tokio::test]
    async fn auth_handler_prompt_login() {
        let state = setup_state().await;
        let user = state
            .storage
            .get_user(
                &issuerd_core::RealmId::new("master").unwrap(),
                &issuerd_core::UserId::new("admin").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(
                &issuerd_core::RealmId::new("master").unwrap(),
                &ClientIdentifier::new("admin-cli").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let realm = state
            .storage
            .get_realm(&issuerd_core::RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("prompt".to_string(), "login".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        // prompt=login forces re-auth, so cookie is ignored and user is redirected to login
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_with_state_nonce_ccm() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "my_state".to_string());
        params.insert("nonce".to_string(), "my_nonce".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_pkce_plain_method_rejected() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("state".to_string(), "xyz".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "plain".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        // S256-only policy: the error redirects to the registered redirect_uri
        // (RFC 6749 §4.1.2.1) instead of starting a login flow.
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("http://localhost:8080/admin/console/callback?"),
            "location: {}",
            location
        );
        assert!(location.contains("error=invalid_request"), "location: {}", location);
        assert!(location.contains("S256"), "location: {}", location);
        assert!(location.contains("state=xyz"), "location: {}", location);
        assert!(!location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_pkce_missing_method_rejected() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        // No code_challenge_method: RFC 7636 §4.3 defaults it to plain, so it
        // is rejected exactly like an explicit plain method.
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("http://localhost:8080/admin/console/callback?"),
            "location: {}",
            location
        );
        assert!(location.contains("error=invalid_request"), "location: {}", location);
        assert!(!location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_error_redirect_missing_client() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("client_id".to_string(), "no-such-client".to_string());
        params.insert("redirect_uri".to_string(), "http://localhost:8080/cb".to_string());
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_handler_basic_auth() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("basic-auth-client").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("basic-auth-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Basic Auth").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let mut headers = axum::http::HeaderMap::new();
        let creds = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "basic-auth-client:s3cr3t",
        );
        headers.insert("authorization", format!("Basic {}", creds).parse().unwrap());

        let body = "grant_type=client_credentials&scope=openid".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
    }

    #[tokio::test]
    async fn token_handler_client_secret_post() {
        let state = setup_state().await;
        // Create a confidential client
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("post-auth-client").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("post-auth-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("Client Secret Post").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let headers = axum::http::HeaderMap::new();
        let body = "grant_type=client_credentials&client_id=post-auth-client&client_secret=s3cr3t&scope=openid".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
    }

    #[tokio::test]
    async fn userinfo_post_success() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let response = super::userinfo_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("access_token={}", access_token),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["sub"], "admin");
    }

    #[tokio::test]
    async fn device_auth_handler_invalid_form() {
        let state = setup_state().await;
        let response = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            "not_valid_form".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ciba_auth_handler_invalid_form() {
        let state = setup_state().await;
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "not_valid_form".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ciba_auth_handler_forward_fields_and_duplicates_rejected() {
        let state = setup_state().await;
        for (body, status, expected) in [
            ("login_hint=admin&operation_id=op-1", StatusCode::BAD_REQUEST, "invalid_scope"),
            (
                "login_hint=admin&resource=https://issuer.example.com/realms/master/mcp",
                StatusCode::UNAUTHORIZED,
                "invalid_client",
            ),
            (
                "login_hint=admin&operation_id=op-1&operation_id=op-2",
                StatusCode::BAD_REQUEST,
                "invalid_request",
            ),
            (
                "login_hint=admin&resource=https://a.example&resource=https://b.example",
                StatusCode::BAD_REQUEST,
                "invalid_request",
            ),
            (
                "login_hint=admin&return_to=https%3A%2F%2Fa.example&return_to=https%3A%2F%2Fb.example",
                StatusCode::BAD_REQUEST,
                "invalid_request",
            ),
        ] {
            let response = ciba_auth_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                body.to_string(),
            )
            .await;
            assert_eq!(response.status(), status, "body: {body}");
            assert_eq!(extract_json(response).await["error"], expected, "body: {body}");
        }
    }

    #[tokio::test]
    async fn ciba_auth_handler_unknown_user() {
        let state = setup_state().await;
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("ciba-unknown").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("ciba-unknown-client").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CIBA").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body =
            "client_id=ciba-unknown-client&client_secret=s3cr3t&login_hint=nobody&scope=openid"
                .to_string();
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "unknown_user_id");
    }

    #[tokio::test]
    async fn claims_overlay_includes_realm_access_with_roles() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();

        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: issuerd_core::RoleName::new("test-role-unique").unwrap(),
            description: None,
            realm_id: realm_id.clone(),
            client_role: false,
            client_id: None,
            composite: false,
            composites: vec![],
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_role(&realm_id, &role).await.unwrap();
        state.storage.add_user_realm_role(&realm_id, &user_id, &role.id).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let overlay = crate::claims::build_claims_overlay(
            &state,
            &realm_id,
            Some(&client),
            &user,
            &["openid".to_string()],
            issuerd_core::ClaimTarget::AccessToken,
        )
        .await
        .unwrap();
        let roles = overlay
            .get("realm_access")
            .and_then(|v| v.get("roles"))
            .and_then(|v| v.as_array())
            .expect("realm_access.roles must be present");
        assert!(roles.iter().any(|r| r.as_str() == Some("test-role-unique")));
    }

    #[tokio::test]
    async fn auth_handler_valid_cookie_success_hybrid() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();

        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user_id.clone(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code id_token".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("nonce".to_string(), "abc123".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("code="), "location: {}", location);
        assert!(location.contains("id_token="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_invalid_cookie_token() {
        let state = setup_state().await;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            "issuerd_session=invalid.token.value".parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_prompt_none_max_age_exceeded() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();

        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user_id.clone(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now() - time::Duration::seconds(2),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("prompt".to_string(), "none".to_string());
        params.insert("max_age".to_string(), "1".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("error=login_required"), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_max_age_exceeded_force_reauth() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();

        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user_id.clone(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now() - time::Duration::seconds(2),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("max_age".to_string(), "1".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("execution_id="), "location: {}", location);
    }

    #[tokio::test]
    async fn auth_handler_code_redirect_uri_with_query() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        let mut client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        client.redirect_uris.push(
            RedirectUri::new("http://localhost:8080/admin/console/callback?foo=bar").unwrap(),
        );
        state.storage.update_client(&realm_id, &client).await.unwrap();

        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user_id.clone(),
            ip_address: "127.0.0.1".parse().unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();

        let user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", sso_token.token).parse().unwrap(),
        );

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback?foo=bar".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        params.insert("code_challenge".to_string(), "challenge".to_string());
        params.insert("code_challenge_method".to_string(), "S256".to_string());

        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.contains("code="), "location: {}", location);
        assert!(location.contains("foo=bar"), "location: {}", location);
    }

    #[tokio::test]
    async fn device_auth_handler_missing_realm() {
        let state = setup_state().await;
        let response = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            "client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ciba_auth_handler_missing_realm() {
        let state = setup_state().await;
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn certs_handler_crypto_error() {
        use crate::config::ServerConfig;
        use crate::state::ServerState;
        use issuerd_token::token_manager::TokenManager;

        let mut mock_crypto = issuerd_core::MockCryptoProvider::new();
        mock_crypto
            .expect_get_public_keys()
            .returning(|| Err(issuerd_core::IssuerdError::ServerError("crypto fail".to_string())));

        let real_crypto = Arc::new(
            issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default()).unwrap(),
        );
        let token_manager = Arc::new(TokenManager::new(
            real_crypto.clone(),
            "http://localhost:8080".to_string(),
            std::time::Duration::from_secs(60),
            issuerd_core::JwkSet { keys: vec![] },
        ));
        let token_service: Arc<dyn issuerd_core::TokenService> = token_manager.clone();

        let state = Arc::new(ServerState {
            config: ServerConfig::default(),
            storage: Arc::new(issuerd_storage::InMemoryStorage::new()),
            cache: Arc::new(issuerd_cluster::InMemoryCache::new()),
            crypto: Arc::new(mock_crypto),
            token_service,
            token_manager,
            plugin_registry: Arc::new(crate::state::SimplePluginRegistry::new()),
            federation_manager: Arc::new(issuerd_federation::NoOpFederationManager),
            login_failure_tracker: Arc::new(
                issuerd_auth_flow::login_failures::LoginFailureTracker::new(),
            ),
            email_sender: Arc::new(crate::email::NoOpEmailSender),
            broker_client: Arc::new(issuerd_core::MockBrokerClient::new()),
            logout_notifier: Arc::new(issuerd_core::NoOpSessionLogoutNotifier),
            signing_key_reload: Arc::new(|| {}),
            keyset_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            event_listeners: std::collections::HashMap::new(),
        });

        let response = certs_handler(State(state)).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn userinfo_profile_scope_admin_user() {
        let state = setup_state().await;
        let body = "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid%20profile".to_string();
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let userinfo = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(userinfo.status(), StatusCode::OK);
        let info = extract_json(userinfo).await;
        assert_eq!(info["name"], "Admin User");
        assert_eq!(info["given_name"], "Admin");
        assert_eq!(info["family_name"], "User");
    }

    #[tokio::test]
    async fn userinfo_profile_scope_all_branches() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        // Create users to cover all name branches
        for (fname, lname, uname, expected_name) in [
            (Some("John"), None, "john_no_last", "John"),
            (None, Some("Doe"), "doe_no_first", "Doe"),
            (None, None::<&str>, "noname", "noname"),
        ] {
            let user = issuerd_core::User {
                id: issuerd_core::UserId::new(uname).unwrap(),
                realm_id: realm_id.clone(),
                username: Username::new(uname).unwrap(),
                email: None,
                email_verified: false,
                first_name: fname.map(|s| issuerd_core::DisplayName::new(s).unwrap()),
                last_name: lname.map(|s| issuerd_core::DisplayName::new(s).unwrap()),
                enabled: true,
                federation_link: None,
                attributes: [
                    ("middle_name", vec!["Mid"]),
                    ("nickname", vec!["Nick"]),
                    ("profile", vec!["https://example.com/profile"]),
                    ("picture", vec!["https://example.com/pic"]),
                    ("website", vec!["https://example.com"]),
                    ("gender", vec!["male"]),
                    ("birthdate", vec!["1990-01-01"]),
                    ("zoneinfo", vec!["UTC"]),
                    ("locale", vec!["en-US"]),
                ]
                .iter()
                .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
                .collect(),
                required_actions: Vec::new(),
                created_at: issuerd_core::Timestamp::now(),
                updated_at: issuerd_core::Timestamp::now(),
            };
            state.storage.create_user(&realm_id, &user).await.unwrap();

            let salt = argon2::password_hash::SaltString::generate(
                &mut argon2::password_hash::rand_core::OsRng,
            );
            let hash = argon2::Argon2::default()
                .hash_password("pass".as_bytes(), &salt)
                .unwrap()
                .to_string();
            let cred = issuerd_core::Credential {
                id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
                credential_type: issuerd_core::CredentialType::Password,
                user_label: Some("Password".to_string()),
                created_date: issuerd_core::Timestamp::now(),
                secret_data: hash.into_bytes(),
                credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
                priority: 1,
            };
            state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();

            let body = format!(
                "grant_type=password&username={uname}&password=pass&client_id=admin-cli&scope=openid%20profile"
            );
            let resp = token_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                axum::http::HeaderMap::new(),
                body,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "failed for user {uname}");
            let json = extract_json(resp).await;
            let access_token = json["access_token"].as_str().unwrap();

            let mut headers = axum::http::HeaderMap::new();
            headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
            let userinfo = userinfo_handler_get(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                headers,
            )
            .await;
            assert_eq!(userinfo.status(), StatusCode::OK);
            let info = extract_json(userinfo).await;
            assert_eq!(info["name"], expected_name, "name mismatch for {uname}");
            assert_eq!(info["preferred_username"], uname);
            // Memory storage sets updated_at = created_at on user creation.
            assert_eq!(info["updated_at"], user.created_at.timestamp());
            assert_eq!(info["middle_name"], "Mid");
            assert_eq!(info["nickname"], "Nick");
            assert_eq!(info["profile"], "https://example.com/profile");
            assert_eq!(info["picture"], "https://example.com/pic");
            assert_eq!(info["website"], "https://example.com");
            assert_eq!(info["gender"], "male");
            assert_eq!(info["birthdate"], "1990-01-01");
            assert_eq!(info["zoneinfo"], "UTC");
            assert_eq!(info["locale"], "en-US");
        }
    }

    #[tokio::test]
    async fn userinfo_email_address_phone_scopes() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("contactuser").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("contactuser").unwrap(),
            email: Some(Email::new("user@example.com").unwrap()),
            email_verified: true,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: [
                ("address_formatted", vec!["123 Main St"]),
                ("address_street", vec!["Main St"]),
                ("address_locality", vec!["Springfield"]),
                ("address_region", vec!["IL"]),
                ("address_postal_code", vec!["62701"]),
                ("address_country", vec!["US"]),
                ("phone_number", vec!["+1-555-1234"]),
                ("phone_number_verified", vec!["true"]),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let salt = argon2::password_hash::SaltString::generate(
            &mut argon2::password_hash::rand_core::OsRng,
        );
        let hash = argon2::Argon2::default()
            .hash_password("pass".as_bytes(), &salt)
            .unwrap()
            .to_string();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();

        // Client with the contact scopes registered (token endpoint validates
        // requested scopes against the client's scopes now).
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("contact-cli").unwrap(),
            realm_id: realm_id.clone(),
            client_id: ClientIdentifier::new("contact-cli").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: issuerd_core::ClientProtocol::OpenIdConnect,
            public_client: true,
            bearer_only: false,
            client_authenticator_type: issuerd_core::ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid email address phone"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body = "grant_type=password&username=contactuser&password=pass&client_id=contact-cli&scope=openid%20email%20address%20phone".to_string();
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let userinfo = userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(userinfo.status(), StatusCode::OK);
        let info = extract_json(userinfo).await;

        assert_eq!(info["email"], "user@example.com");
        assert_eq!(info["email_verified"], true);
        assert_eq!(info["address"]["formatted"], "123 Main St");
        assert_eq!(info["address"]["street_address"], "Main St");
        assert_eq!(info["address"]["locality"], "Springfield");
        assert_eq!(info["address"]["region"], "IL");
        assert_eq!(info["address"]["postal_code"], "62701");
        assert_eq!(info["address"]["country"], "US");
        assert_eq!(info["phone_number"], "+1-555-1234");
        assert_eq!(info["phone_number_verified"], true);
    }

    #[tokio::test]
    async fn userinfo_claims_parameter() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("claimsuser").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("claimsuser").unwrap(),
            email: Some(Email::new("claims@example.com").unwrap()),
            email_verified: false,
            first_name: Some(issuerd_core::DisplayName::new("First").unwrap()),
            last_name: Some(issuerd_core::DisplayName::new("Last").unwrap()),
            enabled: true,
            federation_link: None,
            attributes: [
                ("middle_name", vec!["Middle"]),
                ("nickname", vec!["Nick"]),
                ("profile", vec!["prof"]),
                ("picture", vec!["pic"]),
                ("website", vec!["web"]),
                ("gender", vec!["other"]),
                ("birthdate", vec!["2000-01-01"]),
                ("zoneinfo", vec!["EST"]),
                ("locale", vec!["en"]),
                ("address_formatted", vec!["123 Main St"]),
                ("address_street", vec!["Main St"]),
                ("address_locality", vec!["Springfield"]),
                ("address_region", vec!["IL"]),
                ("address_postal_code", vec!["62701"]),
                ("address_country", vec!["US"]),
                ("phone_number", vec!["+123"]),
                ("phone_number_verified", vec!["false"]),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let salt = argon2::password_hash::SaltString::generate(
            &mut argon2::password_hash::rand_core::OsRng,
        );
        let hash = argon2::Argon2::default()
            .hash_password("pass".as_bytes(), &salt)
            .unwrap()
            .to_string();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();

        // Create an auth code with claims data so the token carries the claims request
        let code = issuerd_core::utils::generate_id();
        let claims_json = serde_json::json!({"userinfo": {
            "name": null, "given_name": null, "family_name": null,
            "middle_name": null, "nickname": null, "preferred_username": null,
            "profile": null, "picture": null, "website": null,
            "gender": null, "birthdate": null, "zoneinfo": null, "locale": null,
            "updated_at": null, "email": null, "email_verified": null,
            "phone_number": null, "phone_number_verified": null, "address": null
        }});
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "claimsuser".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: Some(claims_json),
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=dummy"
        );
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let userinfo = userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(userinfo.status(), StatusCode::OK);
        let info = extract_json(userinfo).await;

        assert_eq!(info["name"], "First Last");
        assert_eq!(info["given_name"], "First");
        assert_eq!(info["family_name"], "Last");
        assert_eq!(info["middle_name"], "Middle");
        assert_eq!(info["nickname"], "Nick");
        assert_eq!(info["preferred_username"], "claimsuser");
        assert_eq!(info["profile"], "prof");
        assert_eq!(info["picture"], "pic");
        assert_eq!(info["website"], "web");
        assert_eq!(info["gender"], "other");
        assert_eq!(info["birthdate"], "2000-01-01");
        assert_eq!(info["zoneinfo"], "EST");
        assert_eq!(info["locale"], "en");
        // Memory storage sets updated_at = created_at on user creation.
        assert_eq!(info["updated_at"], user.created_at.timestamp());
        assert_eq!(info["email"], "claims@example.com");
        assert_eq!(info["email_verified"], false);
        // admin-cli is assigned profile + email only, and only `openid` was
        // granted: the `claims` parameter must not release phone/address.
        for key in ["phone_number", "phone_number_verified", "address"] {
            assert!(info.get(key).is_none(), "{key} released without its scope: {info}");
        }
    }

    #[tokio::test]
    async fn userinfo_claims_parameter_name_partial() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();

        // User with only first_name
        let user1 = issuerd_core::User {
            id: issuerd_core::UserId::new("firstonly").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("firstonly").unwrap(),
            email: None,
            email_verified: false,
            first_name: Some(issuerd_core::DisplayName::new("Alice").unwrap()),
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: Default::default(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user1).await.unwrap();
        let salt = argon2::password_hash::SaltString::generate(
            &mut argon2::password_hash::rand_core::OsRng,
        );
        let hash = argon2::Argon2::default()
            .hash_password("pass".as_bytes(), &salt)
            .unwrap()
            .to_string();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user1.id, &cred).await.unwrap();

        // User with only last_name
        let user2 = issuerd_core::User {
            id: issuerd_core::UserId::new("lastonly").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("lastonly").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: Some(issuerd_core::DisplayName::new("Bob").unwrap()),
            enabled: true,
            federation_link: None,
            attributes: Default::default(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user2).await.unwrap();
        let salt = argon2::password_hash::SaltString::generate(
            &mut argon2::password_hash::rand_core::OsRng,
        );
        let hash = argon2::Argon2::default()
            .hash_password("pass".as_bytes(), &salt)
            .unwrap()
            .to_string();
        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user2.id, &cred).await.unwrap();

        for (user_id, expected_name) in [("firstonly", "Alice"), ("lastonly", "Bob")] {
            let code = issuerd_core::utils::generate_id();
            let claims_json = serde_json::json!({"userinfo": {"name": null}});
            let code_data = AuthCodeData {
                realm_id: "master".to_string(),
                user_id: user_id.to_string(),
                client_id: "admin-cli".to_string(),
                redirect_uri: "http://localhost:8080/cb".to_string(),
                scope: vec!["openid".to_string()],
                state: None,
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                session_id: None,
                auth_time: None,
                acr_values: vec![],
                claims: Some(claims_json),
                authorization_details: None,
                resource: None,
                dpop_jkt: None,
            };
            state
                .cache
                .set(
                    &auth_code_cache_key("master", &code),
                    serde_json::to_vec(&code_data).unwrap(),
                    Some(std::time::Duration::from_secs(600)),
                )
                .await
                .unwrap();

            let body = format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=dummy"
            );
            let resp = token_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                axum::http::HeaderMap::new(),
                body,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json = extract_json(resp).await;
            let access_token = json["access_token"].as_str().unwrap();

            let mut headers = axum::http::HeaderMap::new();
            headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
            let userinfo = userinfo_handler_get(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                headers,
            )
            .await;
            assert_eq!(userinfo.status(), StatusCode::OK);
            let info = extract_json(userinfo).await;
            assert_eq!(info["name"], expected_name, "mismatch for user {user_id}");
        }
    }

    #[tokio::test]
    async fn userinfo_invalid_auth_header_utf8() {
        let state = setup_state().await;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            axum::http::HeaderValue::from_bytes(&[0x80, 0x81, 0x82]).unwrap(),
        );
        let resp = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn userinfo_post_empty_token() {
        let state = setup_state().await;
        let resp = userinfo_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            "".to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_handler_disabled_client() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let mut client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        client.enabled = false;
        state.storage.update_client(&realm_id, &client).await.unwrap();

        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());

        // Browser requests (Accept: text/html) get the login-page error
        // redirect, exactly like an unknown client.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::ACCEPT, "text/html".parse().unwrap());
        let resp = auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params.clone()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("error=invalid_client"), "location: {loc}");

        // Non-HTML callers get a plain 400.
        let resp = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_password_grant_missing_username() {
        let state = setup_state().await;
        let body =
            "grant_type=password&password=admin&client_id=admin-cli&scope=openid".to_string();
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_password_grant_public_client_no_secret() {
        let state = setup_state().await;
        // admin-cli is public; password grant should work without client_secret
        let body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        assert!(json["access_token"].as_str().unwrap().len() > 10);
    }

    #[tokio::test]
    async fn device_auth_missing_client_id() {
        let state = setup_state().await;
        let body = "scope=openid".to_string();
        let resp = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn ciba_approve_invalid_action() {
        let state = setup_state().await;
        let _realm_id = issuerd_core::RealmId::new("master").unwrap();

        // Seed a valid CIBA auth req in cache
        let auth_req_id = "test-ciba-req-1".to_string();
        let req_data = CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: auth_req_id.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            user_id: Some("admin".to_string()),
            scope: vec!["openid".to_string()],
            binding_message: None,
            client_notification_token: None,
            authorized: false,
            denied: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req(&auth_req_id),
                serde_json::to_vec(&req_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let headers = session_cookie_headers(&state, "admin").await;
        let body = format!("auth_req_id={auth_req_id}&action=unknown");
        let resp = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn auth_code_pkce_plain_rejected() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let verifier = "a".repeat(43);
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: Some(issuerd_core::Base64Url::new(&verifier).unwrap()),
            code_challenge_method: Some(PkceCodeChallengeMethod::Plain),
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier={verifier}"
        );
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        // S256-only policy: a plain-method code cannot be redeemed even when
        // verifier and challenge match exactly.
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn auth_code_pkce_missing_method_rejected() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let verifier = "a".repeat(43);
        // A challenge with NO method: RFC 7636 §4.3 defaults it to plain, so
        // it is rejected exactly like an explicit plain method.
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: Some(issuerd_core::Base64Url::new(&verifier).unwrap()),
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier={verifier}"
        );
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_auth_code_missing_verifier() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: Some(issuerd_core::Base64Url::new("challenge").unwrap()),
            code_challenge_method: Some(PkceCodeChallengeMethod::S256),
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli"
        );
        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn auth_handler_post_invalid_form() {
        let state = setup_state().await;
        let response = auth_handler_post(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            axum::http::HeaderMap::new(),
            axum::extract::Query(std::collections::HashMap::new()),
            "foo=%ZZ".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn device_verify_handler_missing_realm() {
        let state = setup_state().await;
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(None)),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=admin&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn device_verify_handler_invalid_form() {
        let state = setup_state().await;
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "foo=%ZZ".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn device_verify_handler_empty_fields() {
        let state = setup_state().await;
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=&username=&password=".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn device_verify_handler_expired_token() {
        let state = setup_state().await;
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=NOEXIST&username=admin&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "expired_token");
    }

    #[tokio::test]
    async fn device_verify_handler_realm_mismatch() {
        let state = setup_state().await;
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "other-realm".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code("ABCD-EFGH"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=admin&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "expired_token");
    }

    #[tokio::test]
    async fn device_verify_handler_user_not_found() {
        let state = setup_state().await;
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code("ABCD-EFGH"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let before = crate::routes::login_api::dummy_verify_count();
        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=nobody&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
        assert_eq!(crate::routes::login_api::dummy_verify_count() - before, 1);
    }

    #[tokio::test]
    async fn device_verify_handler_no_credentials() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("nocreds").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("nocreds").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code("ABCD-EFGH"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=nocreds&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_verify_handler_malformed_hash() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("badhash").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("badhash").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"not_valid_utf8_\xff".to_vec(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();

        let cred2 = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password2".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"not_a_valid_hash".to_vec(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 2,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred2).await.unwrap();

        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: None,
            authorized: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::user_code("ABCD-EFGH"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = device_verify_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            "user_code=ABCD-EFGH&username=badhash&password=admin".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn ciba_auth_handler_client_not_found() {
        let state = setup_state().await;
        let body = "client_id=no-such-client&login_hint=admin&scope=openid".to_string();
        let response = ciba_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn ciba_approve_handler_invalid_form() {
        let state = setup_state().await;
        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "foo=%ZZ".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn ciba_approve_handler_empty_fields() {
        let state = setup_state().await;
        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "auth_req_id=&action=".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn ciba_approve_handler_expired() {
        let state = setup_state().await;
        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "auth_req_id=nonexistent&action=approve".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "expired_token");
    }

    #[tokio::test]
    async fn ciba_approve_handler_realm_mismatch() {
        let state = setup_state().await;
        let auth_req_id = "test-req-mismatch".to_string();
        let req_data = CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: auth_req_id.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "other-realm".to_string(),
            user_id: Some("admin".to_string()),
            scope: vec!["openid".to_string()],
            binding_message: None,
            client_notification_token: None,
            authorized: false,
            denied: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req(&auth_req_id),
                serde_json::to_vec(&req_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("auth_req_id={auth_req_id}&action=approve"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "expired_token");
    }

    #[tokio::test]
    async fn ciba_approve_without_session_returns_401() {
        let state = setup_state().await;
        let auth_req_id = "test-ciba-no-session".to_string();
        let req_data = CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: auth_req_id.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            user_id: Some("admin".to_string()),
            scope: vec!["openid".to_string()],
            binding_message: None,
            client_notification_token: None,
            authorized: false,
            denied: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req(&auth_req_id),
                serde_json::to_vec(&req_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("auth_req_id={auth_req_id}&action=approve"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn ciba_approve_other_user_session_returns_401() {
        let state = setup_state().await;
        // A second user whose session must not authorize approval of admin's request.
        let mallory = issuerd_core::User {
            id: issuerd_core::UserId::new("mallory").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            username: issuerd_core::Username::new("mallory").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&mallory.realm_id, &mallory).await.unwrap();

        let auth_req_id = "test-ciba-wrong-user".to_string();
        let req_data = CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: auth_req_id.clone(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            user_id: Some("admin".to_string()),
            scope: vec!["openid".to_string()],
            binding_message: None,
            client_notification_token: None,
            authorized: false,
            denied: false,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req(&auth_req_id),
                serde_json::to_vec(&req_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let headers = session_cookie_headers(&state, "mallory").await;
        let response = ciba_approve_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            format!("auth_req_id={auth_req_id}&action=approve"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn token_handler_realm_not_found() {
        let state = setup_state().await;
        let body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("nonexistent".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "realm not found");
    }

    #[tokio::test]
    async fn token_handler_client_not_found() {
        let state = setup_state().await;
        let body = "grant_type=password&username=admin&password=admin&client_id=no-such-client"
            .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn token_auth_code_reuse_revokes_refresh_token() {
        let state = setup_state().await;
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: None,
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
        );
        let first_response = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body.clone(),
        )
        .await;
        assert_eq!(first_response.status(), StatusCode::OK);
        let first_json = extract_json(first_response).await;
        let refresh_token = first_json["refresh_token"].as_str().unwrap().to_string();

        // Reuse the same code
        let second_response = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(second_response.status(), StatusCode::BAD_REQUEST);

        // The previously issued refresh token should now be revoked
        let refresh_body =
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli");
        let refresh_resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(refresh_resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn token_password_grant_no_credentials() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("nocreduser").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("nocreduser").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let body = "grant_type=password&username=nocreduser&password=admin&client_id=admin-cli&scope=openid".to_string();
        let before = crate::routes::login_api::dummy_verify_count();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
        // No local hash to verify: a dummy verify keeps the timing level.
        assert_eq!(crate::routes::login_api::dummy_verify_count() - before, 1);
    }

    #[tokio::test]
    async fn token_password_grant_malformed_hash() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("badhashuser").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new("badhashuser").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &user).await.unwrap();

        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"not_a_valid_hash_string".to_vec(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &user.id, &cred).await.unwrap();

        let body = "grant_type=password&username=badhashuser&password=admin&client_id=admin-cli&scope=openid".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn unsupported_grant_type() {
        let state = setup_state().await;
        let body = "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=admin-cli&assertion=dummy&assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // RFC 6749 §5.1: error responses carry the cache directives too.
        let headers = response.headers();
        assert_eq!(headers.get(axum::http::header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(headers.get(axum::http::header::PRAGMA).unwrap(), "no-cache");
        let json = extract_json(response).await;
        assert_eq!(json["error"], "unsupported_grant_type");
    }

    #[tokio::test]
    async fn userinfo_revoked_token() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        state
            .cache
            .set(
                &format!("revoked:{access_token}"),
                vec![1],
                Some(std::time::Duration::from_secs(86400)),
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());

        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_token");
    }

    #[tokio::test]
    async fn introspect_invalid_token() {
        let state = setup_state().await;
        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            "token=invalid.token.value&client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], false);
    }

    #[tokio::test]
    async fn introspect_requires_client_auth() {
        let state = setup_state().await;
        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            "token=anything".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn introspect_foreign_client_token_reports_inactive() {
        let state = setup_state().await;
        // A second client in the same realm.
        let other = issuerd_core::Client {
            id: issuerd_core::ClientId::new("other-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("other-client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: true,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&other.realm_id, &other).await.unwrap();

        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        let json = extract_json(password_resp).await;
        let access_token = json["access_token"].as_str().unwrap();

        // The token was issued to admin-cli; introspecting as other-client
        // must not disclose anything beyond active:false.
        let response = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=other-client"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["active"], false);
    }

    #[tokio::test]
    async fn logout_without_refresh_token() {
        let state = setup_state().await;
        let response = logout_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "".to_string(),
        )
        .await;
        // No params at all: the confirmation page is still the answer.
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn logout_deletes_session_and_blacklists_refresh_token() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let refresh = state
            .token_manager
            .issue_refresh_token_with_resource(
                &user,
                &client,
                &realm,
                &session_id,
                &["openid".to_string()],
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let response = logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("refresh_token={}", refresh.token),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // The SSO session must be gone, not just the token blacklisted.
        assert!(state.storage.get_user_session(&realm_id, &session_id).await.unwrap().is_none());
        let blacklisted =
            state.cache.get(&format!("revoked_refresh:{}", refresh.token)).await.unwrap();
        assert!(blacklisted.is_some());
    }

    /// Offline-session logout semantics: an `id_token_hint` that points at the
    /// OFFLINE session must not destroy it (the offline refresh token
    /// survives browser logout), while the ONLINE SSO session referenced by
    /// the `issuerd_session` cookie — the session the user is actually logging
    /// out of — must be deleted.
    #[tokio::test]
    async fn logout_id_token_hint_preserves_offline_session_but_ends_cookie_sso_session() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let now = issuerd_core::Timestamp::now();
        let mk_session = |offline: bool| issuerd_core::UserSession {
            id: issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        // In the offline_access flow the issued tokens point at the offline
        // session; the browser cookie keeps pointing at the online session.
        let offline_session = mk_session(true);
        let online_session = mk_session(false);
        let offline_id = offline_session.id.clone();
        let online_id = online_session.id.clone();
        state.storage.create_user_session(&realm_id, &offline_session).await.unwrap();
        state.storage.create_user_session(&realm_id, &online_session).await.unwrap();

        let id_hint = state
            .token_manager
            .issue_access_token_with_roles(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &offline_id,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let cookie_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &online_id,
                None,
                None,
            )
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("issuerd_session={}", cookie_token.token).parse().unwrap(),
        );
        let mut params = std::collections::HashMap::new();
        params.insert("id_token_hint".to_string(), id_hint.token);

        let response = logout_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // The offline session (and thus the offline refresh token) survives…
        assert!(state.storage.get_user_session(&realm_id, &offline_id).await.unwrap().is_some());
        // …while the online SSO session is gone.
        assert!(state.storage.get_user_session(&realm_id, &online_id).await.unwrap().is_none());
    }

    /// An explicitly presented refresh token terminates its own grant — even
    /// when that grant is an offline session (RFC 7009-style revocation via
    /// the logout endpoint).
    #[tokio::test]
    async fn logout_with_refresh_token_destroys_offline_session() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let now = issuerd_core::Timestamp::now();
        let offline_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let session = issuerd_core::UserSession {
            id: offline_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: true,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let refresh = state
            .token_manager
            .issue_refresh_token_with_resource(
                &user,
                &client,
                &realm,
                &offline_id,
                &["openid".to_string(), "offline_access".to_string()],
                true,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let response = logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("refresh_token={}", refresh.token),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.storage.get_user_session(&realm_id, &offline_id).await.unwrap().is_none());
    }

    #[test]
    fn fold_basic_auth_absent_header_is_noop() {
        let headers = axum::http::HeaderMap::new();
        let mut params = HashMap::from([("client_id".to_string(), "app".to_string())]);
        assert!(fold_basic_auth(&headers, &mut params).is_ok());
        assert!(!params.contains_key("client_secret"));
        assert_eq!(params.get("client_id").unwrap(), "app");
    }

    #[test]
    fn fold_basic_auth_fills_params_from_header() {
        let mut headers = axum::http::HeaderMap::new();
        let creds =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "app:s3cret");
        headers.insert("authorization", format!("Basic {creds}").parse().unwrap());
        let mut params = HashMap::new();
        assert!(fold_basic_auth(&headers, &mut params).is_ok());
        assert_eq!(params.get("client_id").unwrap(), "app");
        assert_eq!(params.get("client_secret").unwrap(), "s3cret");
    }

    #[test]
    fn fold_basic_auth_accepts_matching_body_client_id() {
        // RFC 9126 §1.1's own example shape: Basic header AND body client_id.
        let mut headers = axum::http::HeaderMap::new();
        let creds =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "app:s3cret");
        headers.insert("authorization", format!("Basic {creds}").parse().unwrap());
        let mut params = HashMap::from([("client_id".to_string(), "app".to_string())]);
        assert!(fold_basic_auth(&headers, &mut params).is_ok());
        assert_eq!(params.get("client_secret").unwrap(), "s3cret");
    }

    #[test]
    fn fold_basic_auth_rejects_mismatched_client_id_with_challenge() {
        let mut headers = axum::http::HeaderMap::new();
        let creds =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "app:s3cret");
        headers.insert("authorization", format!("Basic {creds}").parse().unwrap());
        let mut params = HashMap::from([("client_id".to_string(), "other".to_string())]);
        let resp = fold_basic_auth(&headers, &mut params).unwrap_err();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key(axum::http::header::WWW_AUTHENTICATE));
        assert!(!params.contains_key("client_secret"));
    }

    #[test]
    fn fold_basic_auth_rejects_contradicting_client_secret() {
        let mut headers = axum::http::HeaderMap::new();
        let creds =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "app:s3cret");
        headers.insert("authorization", format!("Basic {creds}").parse().unwrap());
        let mut params = HashMap::from([
            ("client_id".to_string(), "app".to_string()),
            ("client_secret".to_string(), "different".to_string()),
        ]);
        let resp = fold_basic_auth(&headers, &mut params).unwrap_err();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    fn access_claims(
        sub: &str,
        sid: Option<issuerd_core::SessionId>,
        azp: &str,
    ) -> AccessTokenClaims {
        AccessTokenClaims {
            jti: issuerd_core::JwtId::new("jti").unwrap(),
            iss: issuerd_core::Issuer::new("http://localhost:8080/realms/master").unwrap(),
            sub: issuerd_core::UserId::new(sub).unwrap(),
            aud: issuerd_core::Audience::new(azp).unwrap(),
            exp: issuerd_core::Timestamp::now().timestamp() + 300,
            iat: issuerd_core::Timestamp::now().timestamp(),
            nbf: issuerd_core::Timestamp::now().timestamp(),
            scope: Scope::parse("openid"),
            typ: issuerd_core::JwtType::Bearer,
            azp: Some(azp.to_string()),
            session_state: None,
            realm_access: None,
            resource_access: None,
            sid,
            claims: None,
            cnf: None,
            authorization_details: None,
            resource: None,
        }
    }

    fn mcp_test_realm() -> Realm {
        Realm {
            id: RealmId::new("master").unwrap(),
            name: issuerd_core::RealmName::new("master").unwrap(),
            ..Default::default()
        }
    }

    fn mcp_test_session(sid: &issuerd_core::SessionId) -> issuerd_core::UserSession {
        let now = issuerd_core::Timestamp::now();
        issuerd_core::UserSession {
            id: sid.clone(),
            realm_id: RealmId::new("master").unwrap(),
            user_id: issuerd_core::UserId::new("admin").unwrap(),
            login_username: issuerd_core::Username::new("admin").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        }
    }

    async fn seed_mcp_test_session(state: &Arc<ServerState>, sid: &issuerd_core::SessionId) {
        state
            .storage
            .create_user_session(&RealmId::new("master").unwrap(), &mcp_test_session(sid))
            .await
            .unwrap();
    }

    async fn state_with_mock_storage(storage: issuerd_core::MockStorage) -> Arc<ServerState> {
        let mut state = setup_state().await;
        let state_mut = Arc::get_mut(&mut state).expect("fresh test state has one Arc owner");
        state_mut.storage = Arc::new(storage);
        state_mut.config.cache.read_cache_ttl_secs = 0;
        state
    }

    async fn mcp_validity_with_session(
        state: &Arc<ServerState>,
        claims: &AccessTokenClaims,
    ) -> McpTokenValidity {
        seed_mcp_test_session(state, claims.sid.as_ref().unwrap()).await;
        enforce_mcp_token_validity(state, "token", claims).await.unwrap()
    }

    fn expect_mcp_error<T>(
        result: Result<T, McpTokenError>,
        expected: McpTokenError,
        status: StatusCode,
    ) {
        let error = result.err().expect("expected MCP authentication failure");
        assert_eq!(error, expected);
        assert_eq!(error.http_status(), status);
    }

    #[tokio::test]
    async fn mcp_validity_rejects_revoked_token() {
        let state = setup_state().await;
        state.cache.set("revoked:token", vec![1], None).await.unwrap();
        let claims = access_claims("admin", None, "admin-cli");
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &claims).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );
    }

    #[tokio::test]
    async fn mcp_validity_maps_revocation_cache_failure_to_503() {
        let cache = Arc::new(RecordingCache {
            fail_get: true,
            ..Default::default()
        });
        let state = state_with_recording_cache(cache).await;
        let claims = access_claims("admin", None, "admin-cli");
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &claims).await,
            McpTokenError::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn mcp_validity_requires_a_real_interactive_session() {
        let state = setup_state().await;
        let sessionless = access_claims("admin-cli", None, "admin-cli");
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &sessionless).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );

        let synthetic = access_claims(
            "admin-cli",
            Some(issuerd_core::SessionId::new("synthetic-client-session").unwrap()),
            "admin-cli",
        );
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &synthetic).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );
    }

    #[tokio::test]
    async fn mcp_validity_maps_issuer_storage_failure_to_503() {
        let mut storage = issuerd_core::MockStorage::new();
        storage
            .expect_get_realm_by_name()
            .returning(|_| Err(IssuerdError::ServerError("issuer storage down".to_string())));
        let state = state_with_mock_storage(storage).await;
        let claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-issuer-failure").unwrap()),
            "admin-cli",
        );
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &claims).await,
            McpTokenError::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn mcp_validity_maps_session_storage_failure_to_503() {
        let mut storage = issuerd_core::MockStorage::new();
        storage.expect_get_realm_by_name().returning(|_| Ok(Some(mcp_test_realm())));
        storage
            .expect_get_user_session()
            .returning(|_, _| Err(IssuerdError::ServerError("session storage down".to_string())));
        let state = state_with_mock_storage(storage).await;
        let claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-storage-failure").unwrap()),
            "admin-cli",
        );
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &claims).await,
            McpTokenError::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn mcp_validity_enforces_realm_not_before() {
        let state = setup_state().await;
        let claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-not-before").unwrap()),
            "admin-cli",
        );
        seed_mcp_test_session(&state, claims.sid.as_ref().unwrap()).await;
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.not_before = claims.iat + 1;
        state.storage.update_realm(&realm).await.unwrap();
        expect_mcp_error(
            enforce_mcp_token_validity(&state, "token", &claims).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );
    }

    #[tokio::test]
    async fn mcp_pairwise_user_resolution_uses_session_and_allows_step_up_scope() {
        let state = setup_state().await;
        let mut claims = access_claims(
            "pairwise-hmac-sub",
            Some(issuerd_core::SessionId::new("sid-pairwise").unwrap()),
            "admin-cli",
        );
        claims.scope = Scope::parse("openid mcp:step_up");
        let validity = mcp_validity_with_session(&state, &claims).await;
        let user = resolve_mcp_token_user(&state, &validity).await.unwrap();
        assert_eq!(user.id.as_ref(), "admin");
        let client = resolve_mcp_azp_client(&state, &validity, &claims).await.unwrap();
        assert_eq!(client.client_id.as_ref(), "admin-cli");
    }

    #[tokio::test]
    async fn mcp_user_resolution_rejects_missing_and_disabled_users() {
        let state = setup_state().await;
        let claims = access_claims(
            "pairwise-hmac-sub",
            Some(issuerd_core::SessionId::new("sid-disabled-user").unwrap()),
            "admin-cli",
        );
        let validity = mcp_validity_with_session(&state, &claims).await;
        let realm_id = RealmId::new("master").unwrap();
        let user_id = issuerd_core::UserId::new("admin").unwrap();
        let mut user = state.storage.get_user(&realm_id, &user_id).await.unwrap().unwrap();
        user.enabled = false;
        state.storage.update_user(&realm_id, &user).await.unwrap();
        expect_mcp_error(
            resolve_mcp_token_user(&state, &validity).await,
            McpTokenError::DisabledUser,
            StatusCode::FORBIDDEN,
        );
        state.storage.delete_user(&realm_id, &user_id).await.unwrap();
        expect_mcp_error(
            resolve_mcp_token_user(&state, &validity).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );
    }

    #[tokio::test]
    async fn mcp_user_resolution_maps_storage_failure_to_503() {
        let sid = issuerd_core::SessionId::new("sid-user-failure").unwrap();
        let mut storage = issuerd_core::MockStorage::new();
        storage.expect_get_realm_by_name().returning(|_| Ok(Some(mcp_test_realm())));
        let session = mcp_test_session(&sid);
        storage
            .expect_get_user_session()
            .returning(move |_, _| Ok(Some(session.clone())));
        storage
            .expect_get_user()
            .returning(|_, _| Err(IssuerdError::ServerError("user storage down".to_string())));
        let state = state_with_mock_storage(storage).await;
        let claims = access_claims("pairwise-hmac-sub", Some(sid), "admin-cli");
        let validity = enforce_mcp_token_validity(&state, "token", &claims).await.unwrap();
        expect_mcp_error(
            resolve_mcp_token_user(&state, &validity).await,
            McpTokenError::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn mcp_azp_is_required_and_never_falls_back_to_audience() {
        let state = setup_state().await;
        let mut claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-missing-azp").unwrap()),
            "admin-cli",
        );
        claims.azp = None;
        let validity = mcp_validity_with_session(&state, &claims).await;
        expect_mcp_error(
            resolve_mcp_azp_client(&state, &validity, &claims).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );
    }

    #[tokio::test]
    async fn mcp_azp_client_must_exist_and_be_enabled() {
        let state = setup_state().await;
        let claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-missing-client").unwrap()),
            "no-such-client",
        );
        let validity = mcp_validity_with_session(&state, &claims).await;
        expect_mcp_error(
            resolve_mcp_azp_client(&state, &validity, &claims).await,
            McpTokenError::InvalidToken,
            StatusCode::UNAUTHORIZED,
        );

        let state = setup_state().await;
        let claims = access_claims(
            "admin",
            Some(issuerd_core::SessionId::new("sid-disabled-client").unwrap()),
            "admin-cli",
        );
        let validity = mcp_validity_with_session(&state, &claims).await;
        let realm_id = RealmId::new("master").unwrap();
        let identifier = ClientIdentifier::new("admin-cli").unwrap();
        let mut client = state
            .storage
            .get_client_by_client_id(&realm_id, &identifier)
            .await
            .unwrap()
            .unwrap();
        client.enabled = false;
        state.storage.update_client(&realm_id, &client).await.unwrap();
        expect_mcp_error(
            resolve_mcp_azp_client(&state, &validity, &claims).await,
            McpTokenError::DisabledClient,
            StatusCode::FORBIDDEN,
        );
    }

    #[tokio::test]
    async fn mcp_azp_resolution_maps_storage_failure_to_503() {
        let sid = issuerd_core::SessionId::new("sid-client-failure").unwrap();
        let mut storage = issuerd_core::MockStorage::new();
        storage.expect_get_realm_by_name().returning(|_| Ok(Some(mcp_test_realm())));
        let session = mcp_test_session(&sid);
        storage
            .expect_get_user_session()
            .returning(move |_, _| Ok(Some(session.clone())));
        storage
            .expect_get_client_by_client_id()
            .returning(|_, _| Err(IssuerdError::ServerError("client storage down".to_string())));
        let state = state_with_mock_storage(storage).await;
        let claims = access_claims("admin", Some(sid), "admin-cli");
        let validity = enforce_mcp_token_validity(&state, "token", &claims).await.unwrap();
        expect_mcp_error(
            resolve_mcp_azp_client(&state, &validity, &claims).await,
            McpTokenError::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn shared_token_validity_rejects_only_reserved_step_up_scope() {
        let state = setup_state().await;
        let mut claims = access_claims("admin", None, "admin-cli");
        claims.scope = Scope::parse("openid mcp:step_up");
        let Err(response) = enforce_token_validity(&state, "token", &claims).await else {
            panic!("step-up token must not pass shared non-MCP validity");
        };
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(response).await["error"], "invalid_token");

        claims.scope = Scope::parse("openid profile");
        assert!(enforce_token_validity(&state, "token", &claims).await.is_ok());
    }

    /// Regression test: a pairwise subject can never resolve to a
    /// stored user, so the destroyed-session check must not key on user
    /// resolution — a pairwise token whose session is gone is invalidated.
    #[tokio::test]
    async fn session_invalidated_pairwise_sub_with_destroyed_session_is_invalidated() {
        let state = setup_state().await;
        let sid = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let claims = access_claims("pairwise-hmac-sub", Some(sid), "admin-cli");
        assert!(session_invalidated(&state, &claims).await);
    }

    /// Session-less client-credentials tokens (synthetic sid, `sub` =
    /// `client_id`) must keep working — they never had a stored session.
    #[tokio::test]
    async fn session_invalidated_synthetic_client_credentials_token_is_not_invalidated() {
        let state = setup_state().await;
        let sid = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let claims = access_claims("admin-cli", Some(sid), "admin-cli");
        assert!(!session_invalidated(&state, &claims).await);
    }

    #[tokio::test]
    async fn session_invalidated_user_client_id_collision_is_not_sessionless() {
        let state = setup_state().await;
        let sid = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let claims = access_claims("admin", Some(sid), "admin");
        assert!(session_invalidated(&state, &claims).await);
    }

    #[tokio::test]
    async fn logout_get_with_id_token_hint_redirects_and_deletes_session() {
        let state = setup_state().await;
        let realm_id = issuerd_core::RealmId::new("master").unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let id_token_hint = state
            .token_manager
            .issue_access_token_with_roles(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let mut params = std::collections::HashMap::new();
        params.insert("id_token_hint".to_string(), id_token_hint.token);
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "post_logout_redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("state".to_string(), "xyz".to_string());

        let response = logout_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(location, "http://localhost:8080/admin/console/callback?state=xyz");
        assert!(state.storage.get_user_session(&realm_id, &session_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn logout_post_logout_redirect_uri_unregistered_returns_400() {
        let state = setup_state().await;
        let mut params = std::collections::HashMap::new();
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "post_logout_redirect_uri".to_string(),
            "https://evil.example/steal".to_string(),
        );

        let response = logout_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(
            json,
            serde_json::json!({
                "error": "invalid_request",
                "error_description": "invalid post_logout_redirect_uri"
            })
        );
    }

    #[tokio::test]
    async fn discovery_advertises_realm_name_issuer_and_404s_unknown_realm() {
        let state = setup_state().await;
        seed_uuid_realm(&state).await;

        let response = discovery_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("uuid-realm".to_string()))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        // Tokens carry `iss = {issuer_url}/realms/{realm.name}`; discovery must
        // advertise the same issuer or conforming clients reject every token.
        // The seeded realm's storage id is a UUID — the advertised issuer must
        // carry the NAME, not the id.
        let expected = format!("{}/realms/uuid-realm", state.config.issuer_url);
        assert_eq!(json["issuer"], expected);

        let response = discovery_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("no-such-realm".to_string()))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn name_issuer_token_roundtrips_through_userinfo() {
        let state = setup_state().await;
        let realm_id = seed_uuid_realm(&state).await;
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let user = state
            .storage
            .get_user_by_username(&realm_id, "uuid-user")
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("uuid-client").unwrap())
            .await
            .unwrap()
            .unwrap();

        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();

        let access = state
            .token_manager
            .issue_access_token(&user, &client, &realm, &["openid".to_string()], &session_id)
            .await
            .unwrap();

        // The issuer embeds the realm NAME, never the UUID storage id.
        let validated = state.token_service.validate_access_token(&access.token).unwrap();
        let expected_iss = format!("{}/realms/uuid-realm", state.config.issuer_url);
        assert_eq!(validated.claims.iss.as_str(), expected_iss);

        // userinfo resolves the issuer name back to the realm: the session
        // check and the user lookup both key off the resolved realm id.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {}", access.token).parse().unwrap());
        let response = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("uuid-realm".to_string()))),
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert_eq!(json["sub"], user.id.as_ref());
    }

    #[tokio::test]
    async fn logout_resolves_realm_name_to_id() {
        let state = setup_state().await;
        let realm_id = seed_uuid_realm(&state).await;
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let user = state
            .storage
            .get_user_by_username(&realm_id, "uuid-user")
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("uuid-client").unwrap())
            .await
            .unwrap()
            .unwrap();

        let session_id = issuerd_core::SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: issuerd_core::AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let refresh = state
            .token_manager
            .issue_refresh_token_with_resource(
                &user,
                &client,
                &realm,
                &session_id,
                &["openid".to_string()],
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Logout addressed by realm *name* must still delete the session
        // stored under the realm *id*, and a registered
        // post_logout_redirect_uri must be accepted for UUID-id realms.
        let body = format!(
            "refresh_token={}&client_id=uuid-client&post_logout_redirect_uri=http%3A%2F%2Flocalhost%2Fcallback",
            refresh.token
        );
        let response = logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("uuid-realm".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        assert!(state.storage.get_user_session(&realm_id, &session_id).await.unwrap().is_none());
        let blacklisted =
            state.cache.get(&format!("revoked_refresh:{}", refresh.token)).await.unwrap();
        assert!(blacklisted.is_some());
    }

    #[tokio::test]
    async fn device_token_flow_user_not_found() {
        let state = setup_state().await;
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: Some("nonexistent-user".to_string()),
            authorized: true,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::device_code("device-123"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code=device-123".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn device_token_flow_client_not_found() {
        let state = setup_state().await;
        let code_data = DeviceCodeData {
            device_code: "device-123".to_string(),
            user_code: "ABCD-EFGH".to_string(),
            client_id: "no-such-client".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: Some("admin".to_string()),
            authorized: true,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::device_code("device-123"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        // Use a valid request client_id so early lookup passes; code_data client_id is invalid
        let body = "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code=device-123".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn auth_handler_realm_lookup_error() {
        let mut mock_storage = issuerd_core::MockStorage::new();
        mock_storage
            .expect_get_realm_by_name()
            .returning(|_| Err(issuerd_core::IssuerdError::ServerError("db fail".to_string())));
        let state = Arc::new(ServerState {
            config: ServerConfig::default(),
            storage: Arc::new(mock_storage),
            cache: Arc::new(issuerd_cluster::InMemoryCache::new()),
            crypto: Arc::new(
                issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                    .unwrap(),
            ),
            token_service: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            token_manager: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            plugin_registry: Arc::new(crate::state::SimplePluginRegistry::new()),
            federation_manager: Arc::new(issuerd_federation::NoOpFederationManager),
            login_failure_tracker: Arc::new(
                issuerd_auth_flow::login_failures::LoginFailureTracker::new(),
            ),
            email_sender: Arc::new(crate::email::NoOpEmailSender),
            broker_client: Arc::new(issuerd_core::MockBrokerClient::new()),
            logout_notifier: Arc::new(issuerd_core::NoOpSessionLogoutNotifier),
            signing_key_reload: Arc::new(|| {}),
            keyset_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            event_listeners: std::collections::HashMap::new(),
        });
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_handler_client_lookup_error() {
        let mut mock_storage = issuerd_core::MockStorage::new();
        mock_storage.expect_get_realm_by_name().returning(|_| {
            Ok(Some(issuerd_core::Realm {
                id: issuerd_core::RealmId::new("master").unwrap(),
                name: issuerd_core::RealmName::new("master").unwrap(),
                display_name: None,
                enabled: true,
                ..Default::default()
            }))
        });
        mock_storage
            .expect_get_client_by_client_id()
            .returning(|_, _| Err(issuerd_core::IssuerdError::ServerError("db fail".to_string())));
        let state = Arc::new(ServerState {
            config: ServerConfig::default(),
            storage: Arc::new(mock_storage),
            cache: Arc::new(issuerd_cluster::InMemoryCache::new()),
            crypto: Arc::new(
                issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                    .unwrap(),
            ),
            token_service: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            token_manager: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            plugin_registry: Arc::new(crate::state::SimplePluginRegistry::new()),
            federation_manager: Arc::new(issuerd_federation::NoOpFederationManager),
            login_failure_tracker: Arc::new(
                issuerd_auth_flow::login_failures::LoginFailureTracker::new(),
            ),
            email_sender: Arc::new(crate::email::NoOpEmailSender),
            broker_client: Arc::new(issuerd_core::MockBrokerClient::new()),
            logout_notifier: Arc::new(issuerd_core::NoOpSessionLogoutNotifier),
            signing_key_reload: Arc::new(|| {}),
            keyset_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            event_listeners: std::collections::HashMap::new(),
        });
        let mut params = std::collections::HashMap::new();
        params.insert("response_type".to_string(), "code".to_string());
        params.insert("client_id".to_string(), "admin-cli".to_string());
        params.insert(
            "redirect_uri".to_string(),
            "http://localhost:8080/admin/console/callback".to_string(),
        );
        params.insert("scope".to_string(), "openid".to_string());
        let response = auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_handler_invalid_grant_type() {
        let state = setup_state().await;
        let body = "grant_type=unknown_grant&client_id=admin-cli".to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn password_grant_token_issuance_error() {
        let state = crate::routes::login_api::tests::state_for_mock_token(false, false).await;
        let body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn password_grant_without_openid_scope() {
        let state = setup_state().await;
        let body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=profile"
                .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        assert!(json["access_token"].as_str().is_some());
        assert!(json["id_token"].is_null());
    }

    #[tokio::test]
    async fn refresh_token_grant_without_openid_scope() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid%20profile"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // Narrowing to a granted subset scope is allowed (RFC 6749 §6).
        let refresh_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id=admin-cli&scope=profile",
            refresh_token
        );
        let refresh_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::OK);
        let json = extract_json(refresh_resp).await;
        assert!(json["access_token"].as_str().is_some());
        assert!(json["id_token"].is_null());
    }

    #[tokio::test]
    async fn refresh_token_grant_scope_escalation_rejected() {
        let state = setup_state().await;
        let password_body =
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string();
        let password_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            password_body,
        )
        .await;
        assert_eq!(password_resp.status(), StatusCode::OK);
        let json = extract_json(password_resp).await;
        let refresh_token = json["refresh_token"].as_str().unwrap();

        // "profile" was not granted with this refresh token: must be rejected.
        let refresh_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id=admin-cli&scope=openid%20profile",
            refresh_token
        );
        let refresh_resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            refresh_body,
        )
        .await;
        assert_eq!(refresh_resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(refresh_resp).await;
        assert_eq!(json["error"], "invalid_scope");
    }

    #[tokio::test]
    async fn client_credentials_token_issuance_error() {
        let mut state = ServerState::from_config(&ServerConfig::default()).await.unwrap();
        state.token_manager = crate::routes::login_api::tests::mock_token_manager(false, false);
        let state = Arc::new(state);

        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new("conf-cc").unwrap(),
            realm_id: issuerd_core::RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new("conf-cc").unwrap(),
            name: Some(issuerd_core::DisplayName::new("CC").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cr3t".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        };
        state.storage.create_client(&client.realm_id, &client).await.unwrap();

        let body =
            "grant_type=client_credentials&client_id=conf-cc&client_secret=s3cr3t&scope=openid"
                .to_string();
        let response = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn build_redirect_url_encodes_special_chars() {
        let url = build_redirect_url(
            "https://client.example/cb",
            &[("code", "abc"), ("state", "a&b=c#d e")],
            false,
        );
        assert_eq!(url, "https://client.example/cb?code=abc&state=a%26b%3Dc%23d+e");
    }

    #[test]
    fn build_redirect_url_appends_to_existing_query() {
        let url =
            build_redirect_url("https://client.example/cb?foo=bar", &[("code", "abc")], false);
        assert_eq!(url, "https://client.example/cb?foo=bar&code=abc");
    }

    #[test]
    fn build_redirect_url_fragment_mode() {
        let url = build_redirect_url("https://client.example/cb", &[("id_token", "t.ok.en")], true);
        assert_eq!(url, "https://client.example/cb#id_token=t.ok.en");
    }

    // -- Realm not_before ----------------------------------------------------

    /// Password grant against the bootstrap master realm; fails on non-200.
    async fn password_grant_tokens(state: &Arc<ServerState>) -> serde_json::Value {
        let resp = token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid"
                .to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        extract_json(resp).await
    }

    /// Move the master realm's not_before cutoff one hour into the future so
    /// every token issued so far predates it.
    async fn bump_master_not_before(state: &Arc<ServerState>) {
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.not_before = issuerd_core::Timestamp::now().timestamp() + 3600;
        state.storage.update_realm(&realm).await.unwrap();
        // Mirrors the admin route's synchronous invalidation of the
        // realm-by-name cache (`resolve_issuer_realm`); a direct storage
        // write would otherwise stay hidden for the cache TTL.
        state
            .cache
            .delete(&issuerd_cluster::cache_keys::realm_by_name("master"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn not_before_rejects_userinfo_and_introspection() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap().to_string();

        // Sanity: the token is usable before the cutoff moves.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let resp = userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        bump_master_not_before(&state).await;

        let resp = userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_token");

        let resp = introspect_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        assert_eq!(json["active"], false);
    }

    #[tokio::test]
    async fn not_before_rejects_refresh_grant() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        bump_master_not_before(&state).await;

        let resp = token_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = extract_json(resp).await;
        assert_eq!(json["error"], "invalid_grant");
    }

    // -- User-event gating + listener dispatch --------------------------------

    /// Test listener recording every dispatched user event.
    #[derive(Default)]
    struct RecordingListener {
        events: std::sync::Mutex<Vec<issuerd_core::EventType>>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::EventListener for RecordingListener {
        async fn on_event(
            &self,
            event: &issuerd_core::Event,
        ) -> Result<(), issuerd_core::IssuerdError> {
            self.events.lock().unwrap().push(event.event_type.clone());
            Ok(())
        }

        async fn on_admin_event(
            &self,
            _event: &issuerd_core::AdminEvent,
        ) -> Result<(), issuerd_core::IssuerdError> {
            Ok(())
        }
    }

    async fn query_all_events(state: &Arc<ServerState>, realm: &str) -> Vec<issuerd_core::Event> {
        state
            .storage
            .query_events(
                &RealmId::new(realm).unwrap(),
                &issuerd_core::EventQuery {
                    event_type: None,
                    client_id: None,
                    user_id: None,
                    date_from: None,
                    date_to: None,
                    pagination: issuerd_core::Pagination::default(),
                },
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn emit_oidc_event_skipped_when_realm_events_disabled() {
        let state = setup_state().await;
        // Issuerd defaults to events_enabled=true; disable explicitly to
        // exercise the gate.
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.events_enabled = false;
        state.storage.update_realm(&realm).await.unwrap();
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        emit_oidc_event(
            &state,
            &realm_id,
            issuerd_core::EventType::Login,
            &ip,
            None,
            None,
            None,
            None,
            HashMap::new(),
        )
        .await;
        assert!(
            query_all_events(&state, "master").await.is_empty(),
            "events_enabled=false — nothing may be stored"
        );
    }

    #[tokio::test]
    async fn webhook_outbox_runs_when_local_events_disabled() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.events_enabled = false;
        state.storage.update_realm(&realm).await.unwrap();
        let subscription = issuerd_core::WebhookSubscription {
            id: issuerd_core::WebhookSubscriptionId::new("webhook-1").unwrap(),
            realm_id: realm_id.clone(),
            url: "https://receiver.example/events".to_string(),
            secret: issuerd_core::WebhookSecret::new("secret").unwrap(),
            enabled: true,
            event_types: vec!["USER.LOGIN".to_string()],
            include_representation: false,
            created_by: None,
            created_at: issuerd_core::Timestamp::now(),
        };
        state
            .storage
            .create_webhook_subscription(&realm_id, &subscription)
            .await
            .unwrap();

        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        emit_oidc_event(
            &state,
            &realm_id,
            issuerd_core::EventType::Login,
            &ip,
            None,
            None,
            None,
            None,
            HashMap::new(),
        )
        .await;

        assert!(query_all_events(&state, "master").await.is_empty());
        let deliveries = state
            .storage
            .list_webhook_deliveries(&realm_id, None, &issuerd_core::Pagination::default())
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&deliveries[0].payload).unwrap();
        assert_eq!(payload["schemaVersion"], 1);
        assert_eq!(payload["type"], "LOGIN");
    }

    #[tokio::test]
    async fn emit_oidc_event_recorded_and_dispatched_when_enabled() {
        let mut state = ServerState::from_config(&ServerConfig::default()).await.unwrap();
        let recorder = Arc::new(RecordingListener::default());
        state.event_listeners.insert("recording".to_string(), recorder.clone());
        let state = Arc::new(state);

        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.events_enabled = true;
        // One real listener plus an unknown name (ignored, debug-logged).
        realm.events_listeners = vec!["recording".to_string(), "no-such-listener".to_string()];
        state.storage.update_realm(&realm).await.unwrap();

        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        emit_oidc_event(
            &state,
            &realm_id,
            issuerd_core::EventType::Login,
            &ip,
            None,
            None,
            None,
            None,
            HashMap::new(),
        )
        .await;

        let events = query_all_events(&state, "master").await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, issuerd_core::EventType::Login);
        let recorded = recorder.events.lock().unwrap().clone();
        assert_eq!(recorded, vec![issuerd_core::EventType::Login]);
    }

    #[tokio::test]
    async fn emit_oidc_event_unknown_realm_still_recorded() {
        // Fail-open: a realm row that cannot be loaded must not blind the
        // audit trail (listener dispatch is skipped — the list is unknown).
        let state = setup_state().await;
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        emit_oidc_event(
            &state,
            &RealmId::new("ghost").unwrap(),
            issuerd_core::EventType::Custom("test".to_string()),
            &ip,
            None,
            None,
            None,
            Some("boom".to_string()),
            HashMap::new(),
        )
        .await;
        let events = query_all_events(&state, "ghost").await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].error.as_deref(), Some("boom"));
    }

    #[tokio::test]
    async fn emit_oidc_event_fails_open_on_realm_fetch_error() {
        let mut mock_storage = issuerd_core::MockStorage::new();
        mock_storage
            .expect_get_realm()
            .returning(|_| Err(issuerd_core::IssuerdError::ServerError("db fail".to_string())));
        mock_storage.expect_save_event().times(1).returning(|_, _| Ok(()));
        mock_storage
            .expect_list_webhook_subscriptions()
            .times(1)
            .returning(|_| Ok(Vec::new()));
        let state = Arc::new(ServerState {
            config: ServerConfig::default(),
            storage: Arc::new(mock_storage),
            cache: Arc::new(issuerd_cluster::InMemoryCache::new()),
            crypto: Arc::new(
                issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                    .unwrap(),
            ),
            token_service: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            token_manager: Arc::new(issuerd_token::token_manager::TokenManager::new(
                Arc::new(
                    issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default())
                        .unwrap(),
                ),
                "http://localhost:8080".to_string(),
                std::time::Duration::from_secs(60),
                issuerd_core::JwkSet { keys: vec![] },
            )),
            plugin_registry: Arc::new(crate::state::SimplePluginRegistry::new()),
            federation_manager: Arc::new(issuerd_federation::NoOpFederationManager),
            login_failure_tracker: Arc::new(
                issuerd_auth_flow::login_failures::LoginFailureTracker::new(),
            ),
            email_sender: Arc::new(crate::email::NoOpEmailSender),
            broker_client: Arc::new(issuerd_core::MockBrokerClient::new()),
            logout_notifier: Arc::new(issuerd_core::NoOpSessionLogoutNotifier),
            signing_key_reload: Arc::new(|| {}),
            keyset_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            event_listeners: std::collections::HashMap::new(),
        });

        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        emit_oidc_event(
            &state,
            &RealmId::new("master").unwrap(),
            issuerd_core::EventType::Login,
            &ip,
            None,
            None,
            None,
            None,
            HashMap::new(),
        )
        .await;
        // The `.times(1)` save_event expectation is verified when the mock
        // drops at the end of the test.
    }

    // ------------------------------------------------------------------
    // Mutation-coverage tests.
    // ------------------------------------------------------------------

    /// Authorize GET against the master realm with explicit headers.
    async fn auth_get_with_headers(
        state: &Arc<ServerState>,
        headers: axum::http::HeaderMap,
        params: std::collections::HashMap<String, String>,
    ) -> Response {
        auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                "127.0.0.1".parse().unwrap(),
            )),
            headers,
            Query(params),
        )
        .await
    }

    /// Read back the pending entry created by an authorize redirect and
    /// return the stored resume stage id.
    async fn pending_execution_id(state: &Arc<ServerState>, location: &str) -> FlowStageId {
        let flow_id =
            extract_query_param(location, "execution_id").expect("execution_id in redirect");
        let bytes = state
            .cache
            .get(&pending_auth_cache_key(&RealmId::new("master").unwrap(), &flow_id))
            .await
            .unwrap()
            .expect("pending entry must exist for the flow");
        serde_json::from_slice::<PendingAuthData>(&bytes).unwrap().execution_id
    }

    /// Mutate the master realm in storage and drop the realm-by-name cache
    /// entry so subsequent `resolve_realm` calls see the change (mirrors the
    /// admin route's synchronous invalidation).
    async fn update_master_realm(state: &Arc<ServerState>, f: impl FnOnce(&mut Realm)) {
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        f(&mut realm);
        state.storage.update_realm(&realm).await.unwrap();
        state
            .cache
            .delete(&issuerd_cluster::cache_keys::realm_by_name("master"))
            .await
            .unwrap();
    }

    /// Create an SSO session for admin with explicit timestamps and return
    /// the session id plus headers carrying its `issuerd_session` cookie.
    async fn sso_cookie_with_times(
        state: &Arc<ServerState>,
        auth_time: issuerd_core::Timestamp,
        last_refresh: issuerd_core::Timestamp,
    ) -> (SessionId, axum::http::HeaderMap) {
        let realm_id = RealmId::new("master").unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let session = issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: auth_time,
            last_session_refresh: last_refresh,
            auth_time,
            impersonator: None,
            clients: vec![],
        };
        state.storage.create_user_session(&realm_id, &session).await.unwrap();
        let sso_token = state
            .token_manager
            .issue_sso_session_token(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &session_id,
                None,
                None,
            )
            .await
            .unwrap();
        (session_id, cookie_headers(&format!("issuerd_session={}", sso_token.token)))
    }

    #[tokio::test]
    async fn session_cookie_rejects_disabled_user_with_live_session() {
        let state = setup_state().await;
        let now = issuerd_core::Timestamp::now();
        let (_sid, headers) = sso_cookie_with_times(&state, now, now).await;
        let realm_id = RealmId::new("master").unwrap();
        let mut user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        user.enabled = false;
        state.storage.update_user(&realm_id, &user).await.unwrap();
        issuerd_cluster::invalidate::invalidate_user_claims(
            state.cache.as_ref(),
            &realm_id,
            &user.id,
        )
        .await;
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();

        assert!(resolve_session_from_cookie(&state, &headers, &realm).await.is_none());
    }

    /// Mint a remember-me cookie value for admin bound to the master realm.
    async fn remember_me_cookie(state: &Arc<ServerState>) -> String {
        let realm_id = RealmId::new("master").unwrap();
        let claims = issuerd_token::action_tokens::action_token_claims(
            &issuerd_core::UserId::new("admin").unwrap(),
            &realm_id,
            issuerd_core::ACTION_TOKEN_PURPOSE_REMEMBER_ME,
            3600,
        );
        issuerd_token::action_tokens::issue_action_token(state.crypto.as_ref(), &claims)
            .await
            .unwrap()
    }

    // -- Literal cache-key / cookie-name builders ------------------------

    #[test]
    fn default_anonymous_tag_is_the_anonymous_literal() {
        assert_eq!(default_anonymous_tag(), "anonymous");
        // ... and it is what a stored pending entry deserializes to when the
        // tag field is absent (pre-tag cache entries).
        let value = serde_json::json!({
            "realm_id": "master",
            "client_id": "admin-cli",
            "redirect_uri": "http://localhost:8080/cb",
            "scope": ["openid"],
            "response_type": "code",
            "execution_id": "consent",
            "acr_values": [],
        });
        let pending: PendingAuthData = serde_json::from_value(value).unwrap();
        assert_eq!(pending._typestate_tag, "anonymous");
    }

    #[test]
    fn pending_auth_cache_key_is_realm_and_flow_scoped() {
        let realm = RealmId::new("realm-a").unwrap();
        assert_eq!(pending_auth_cache_key(&realm, "flow-1"), "pending_auth:realm-a:flow-1");
        // Distinct realms or flows must never share a cache slot.
        let other_realm = RealmId::new("realm-b").unwrap();
        assert_ne!(
            pending_auth_cache_key(&realm, "flow-1"),
            pending_auth_cache_key(&other_realm, "flow-1")
        );
        assert_ne!(
            pending_auth_cache_key(&realm, "flow-1"),
            pending_auth_cache_key(&realm, "flow-2")
        );
    }

    #[test]
    fn remember_cookie_name_is_realm_scoped() {
        let realm = RealmId::new("realm-a").unwrap();
        assert_eq!(remember_cookie_name(&realm), "issuerd_remember_realm-a");
        assert_eq!(session_cookie_name(&realm), "issuerd_session_realm-a");
        let other = RealmId::new("realm-b").unwrap();
        assert_ne!(remember_cookie_name(&realm), remember_cookie_name(&other));
    }

    // -- Discovery --------------------------------------------------------

    /// When the crypto provider reports NO active signing keys the guard must
    /// keep the discovery document's built-in defaults instead of overwriting
    /// them with an empty list.
    #[tokio::test]
    async fn discovery_keeps_default_algs_when_provider_lists_none() {
        let mut mock_crypto = issuerd_core::MockCryptoProvider::new();
        mock_crypto.expect_active_signing_algorithms().returning(|| Ok(Vec::new()));

        let real_crypto = Arc::new(
            issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig::default()).unwrap(),
        );
        let token_manager = Arc::new(issuerd_token::token_manager::TokenManager::new(
            real_crypto,
            "http://localhost:8080".to_string(),
            std::time::Duration::from_secs(60),
            issuerd_core::JwkSet { keys: vec![] },
        ));
        let token_service: Arc<dyn issuerd_core::TokenService> = token_manager.clone();
        let storage: Arc<dyn issuerd_core::Storage> =
            Arc::new(issuerd_storage::InMemoryStorage::new());
        storage
            .create_realm(&Realm {
                id: RealmId::new("master").unwrap(),
                name: issuerd_core::RealmName::new("master").unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        let state = Arc::new(ServerState {
            config: ServerConfig::default(),
            storage,
            cache: Arc::new(issuerd_cluster::InMemoryCache::new()),
            crypto: Arc::new(mock_crypto),
            token_service,
            token_manager,
            plugin_registry: Arc::new(crate::state::SimplePluginRegistry::new()),
            federation_manager: Arc::new(issuerd_federation::NoOpFederationManager),
            login_failure_tracker: Arc::new(
                issuerd_auth_flow::login_failures::LoginFailureTracker::new(),
            ),
            email_sender: Arc::new(crate::email::NoOpEmailSender),
            broker_client: Arc::new(issuerd_core::MockBrokerClient::new()),
            logout_notifier: Arc::new(issuerd_core::NoOpSessionLogoutNotifier),
            signing_key_reload: Arc::new(|| {}),
            keyset_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            event_listeners: std::collections::HashMap::new(),
        });

        let response = discovery_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = extract_json(response).await;
        let rs256_only = serde_json::json!(["RS256"]);
        assert_eq!(json["id_token_signing_alg_values_supported"], rs256_only);
        assert_eq!(json["authorization_signing_alg_values_supported"], rs256_only);
    }

    // -- SSO session cookie resolution (idle timeout) ---------------------

    #[tokio::test]
    async fn session_cookie_resolution_enforces_idle_timeout() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let idle = realm.sso_session_idle_timeout.get();

        // Session idle for longer than the realm's SSO idle window: the
        // cookie must not resolve and the session must be reaped.
        let stale_refresh =
            issuerd_core::Timestamp::now() - time::Duration::seconds(idle as i64 + 60);
        let (stale_sid, stale_headers) =
            sso_cookie_with_times(&state, stale_refresh, stale_refresh).await;
        let resolved = resolve_session_from_cookie(&state, &stale_headers, &realm).await;
        assert!(resolved.is_none(), "idle-expired session must not resolve from the cookie");
        assert!(
            state.storage.get_user_session(&realm_id, &stale_sid).await.unwrap().is_none(),
            "idle-expired session must be deleted"
        );

        // Control: a freshly refreshed session resolves fine.
        let now = issuerd_core::Timestamp::now();
        let (_fresh_sid, fresh_headers) = sso_cookie_with_times(&state, now, now).await;
        assert!(resolve_session_from_cookie(&state, &fresh_headers, &realm).await.is_some());
    }

    /// Every client and resource server holds access tokens carrying the
    /// live SSO `sid`. Planted as the SSO cookie (per-realm or legacy name),
    /// one must neither resolve the session nor SSO-log the holder in.
    #[tokio::test]
    async fn session_cookie_rejects_access_token_for_live_session() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let now = issuerd_core::Timestamp::now();
        let (sid, sso_headers) = sso_cookie_with_times(&state, now, now).await;
        assert!(resolve_session_from_cookie(&state, &sso_headers, &realm).await.is_some());

        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let access_token = state
            .token_manager
            .issue_access_token(&user, &client, &realm, &["openid".to_string()], &sid)
            .await
            .unwrap();

        for name in [
            session_cookie_name(&realm_id),
            "issuerd_session".to_string(),
        ] {
            let headers = cookie_headers(&format!("{name}={}", access_token.token));
            assert!(
                resolve_session_from_cookie(&state, &headers, &realm).await.is_none(),
                "access token under {name} must not resolve the SSO session"
            );

            let mut params = std::collections::HashMap::new();
            params.insert("response_type".to_string(), "code".to_string());
            params.insert("client_id".to_string(), "admin-cli".to_string());
            params.insert(
                "redirect_uri".to_string(),
                "http://localhost:8080/admin/console/callback".to_string(),
            );
            params.insert("scope".to_string(), "openid".to_string());
            params.insert("code_challenge".to_string(), "challenge".to_string());
            params.insert("code_challenge_method".to_string(), "S256".to_string());
            let response = auth_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(crate::middleware::proxy_ip::ClientIp(
                    "127.0.0.1".parse().unwrap(),
                )),
                headers,
                Query(params),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            let location = response.headers().get("location").unwrap().to_str().unwrap();
            assert!(location.contains("execution_id="), "location: {location}");
            assert!(!location.contains("code="), "location: {location}");
        }
        assert!(state.storage.get_user_session(&realm_id, &sid).await.unwrap().is_some());
    }

    // -- Authorization endpoint gates --------------------------------------

    /// RFC 9126 §6: a client pinned to PAR must not start a plain
    /// authorization request — the error redirects to the (validated)
    /// redirect_uri instead of falling through to the login flow.
    #[tokio::test]
    async fn auth_par_pinned_client_plain_request_rejected() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let mut client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        client.attributes.insert(
            crate::routes::par::CLIENT_REQUIRE_PAR_ATTRIBUTE.to_string(),
            "true".to_string(),
        );
        state.storage.update_client(&realm_id, &client).await.unwrap();

        let response =
            auth_get_with_headers(&state, axum::http::HeaderMap::new(), valid_code_auth_params())
                .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("http://localhost:8080/admin/console/callback?"),
            "PAR violation must redirect to the client, got: {location}"
        );
        assert!(location.contains("error=invalid_request"), "location: {location}");
    }

    /// prompt=none with max_age exactly equal to the elapsed authentication
    /// age (seconds-truncated) is NOT exceeded — SSO must proceed.
    #[tokio::test]
    async fn auth_prompt_none_max_age_boundary_allows_sso() {
        let state = setup_state().await;
        let one_second_ago = issuerd_core::Timestamp::now() - time::Duration::seconds(1);
        let (_sid, headers) =
            sso_cookie_with_times(&state, one_second_ago, issuerd_core::Timestamp::now()).await;

        let mut params = valid_code_auth_params();
        params.insert("prompt".to_string(), "none".to_string());
        params.insert("max_age".to_string(), "1".to_string());
        let response = auth_get_with_headers(&state, headers, params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("code="),
            "max_age == elapsed must not force re-auth, location: {location}"
        );
    }

    /// max_age exactly equal to the elapsed authentication age must not force
    /// re-authentication on the plain SSO path either.
    #[tokio::test]
    async fn auth_max_age_boundary_does_not_force_reauth() {
        let state = setup_state().await;
        let one_second_ago = issuerd_core::Timestamp::now() - time::Duration::seconds(1);
        let (_sid, headers) =
            sso_cookie_with_times(&state, one_second_ago, issuerd_core::Timestamp::now()).await;

        let mut params = valid_code_auth_params();
        params.insert("max_age".to_string(), "1".to_string());
        let response = auth_get_with_headers(&state, headers, params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("code="),
            "max_age == elapsed must not force re-auth, location: {location}"
        );
    }

    /// A valid remember-me cookie must NOT re-authenticate when the realm has
    /// remember-me disabled — the flow falls through to the login page.
    #[tokio::test]
    async fn auth_remember_me_cookie_ignored_when_realm_disables_it() {
        let state = setup_state().await;
        update_master_realm(&state, |realm| realm.remember_me_enabled = false).await;
        let cookie = remember_me_cookie(&state).await;
        let headers = cookie_headers(&format!("issuerd_remember={cookie}"));

        let response = auth_get_with_headers(&state, headers, valid_code_auth_params()).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("execution_id="),
            "remember-me disabled realm must show the login page, location: {location}"
        );
        assert!(!location.contains("code="), "location: {location}");
    }

    /// prompt=login forces re-authentication: the remember-me cookie must not
    /// be consulted even when the realm allows remember-me.
    #[tokio::test]
    async fn auth_remember_me_cookie_not_consulted_under_prompt_login() {
        let state = setup_state().await;
        update_master_realm(&state, |realm| realm.remember_me_enabled = true).await;
        let cookie = remember_me_cookie(&state).await;
        let headers = cookie_headers(&format!("issuerd_remember={cookie}"));

        let mut params = valid_code_auth_params();
        params.insert("prompt".to_string(), "login".to_string());
        let response = auth_get_with_headers(&state, headers, params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("execution_id="),
            "prompt=login must force the login page, location: {location}"
        );
        assert!(!location.contains("code="), "location: {location}");
    }

    /// A valid remember-me cookie silently re-authenticates when the realm
    /// allows it (control for the two rejection tests above).
    #[tokio::test]
    async fn auth_remember_me_cookie_reauthenticates_when_enabled() {
        let state = setup_state().await;
        update_master_realm(&state, |realm| realm.remember_me_enabled = true).await;
        let cookie = remember_me_cookie(&state).await;
        let headers = cookie_headers(&format!("issuerd_remember={cookie}"));

        let response = auth_get_with_headers(&state, headers, valid_code_auth_params()).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("code="),
            "remember-me cookie should silently re-authenticate, location: {location}"
        );
    }

    #[tokio::test]
    async fn rp_logout_revokes_copied_remember_me_cookies() {
        let state = setup_state().await;
        update_master_realm(&state, |realm| realm.remember_me_enabled = true).await;
        let scoped = remember_me_cookie(&state).await;
        let legacy = remember_me_cookie(&state).await;
        let headers =
            cookie_headers(&format!("issuerd_remember_master={scoped}; issuerd_remember={legacy}"));

        let response = logout_inner(
            state.clone(),
            Some("master".to_string()),
            "127.0.0.1".parse().unwrap(),
            headers,
            HashMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        for cookie in [scoped, legacy] {
            let headers = cookie_headers(&format!("issuerd_remember={cookie}"));
            let response = auth_get_with_headers(&state, headers, valid_code_auth_params()).await;
            let location = response.headers().get("location").unwrap().to_str().unwrap();
            assert!(location.contains("execution_id="), "location: {location}");
            assert!(!location.contains("code="), "revoked cookie re-authenticated: {location}");
        }
    }

    #[tokio::test]
    async fn auth_missing_explicit_browser_flow_does_not_fall_back_to_default() {
        let state = setup_state().await;
        update_master_realm(&state, |realm| {
            realm.browser_flow = Some("missing-strict-mfa".to_string());
        })
        .await;

        let response =
            auth_get_with_headers(&state, axum::http::HeaderMap::new(), valid_code_auth_params())
                .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(axum::http::header::LOCATION).is_none());
        assert_eq!(extract_json(response).await["error"], "server_error");
    }

    // -- Challenge-arm registration gate -----------------------------------

    /// Bind the master realm's browser flow to a single-stage
    /// `auth-email-code` flow: the authenticator challenges with a login form
    /// on the initial GET, exercising the Challenge arm (the default flow's
    /// missing-credentials path goes through the Failure arm instead).
    async fn bind_email_code_browser_flow(state: &Arc<ServerState>) {
        let realm_id = RealmId::new("master").unwrap();
        let flow = issuerd_core::FlowConfig {
            alias: issuerd_core::Alias::new("email-login").unwrap(),
            realm_id: realm_id.clone(),
            provider_id: "basic-flow".to_string(),
            top_level: true,
            built_in: false,
            stages: vec![issuerd_core::FlowStage {
                id: FlowStageId::new("email-code").unwrap(),
                requirement: issuerd_core::Requirement::Required,
                authenticator: issuerd_core::Alias::new("auth-email-code").unwrap(),
                priority: 1,
                sub_flow_alias: None,
                authenticator_config: None,
            }],
        };
        state.storage.create_flow_config(&realm_id, &flow).await.unwrap();
        update_master_realm(state, |realm| {
            realm.browser_flow = Some("email-login".to_string());
        })
        .await;
    }

    #[tokio::test]
    async fn auth_challenge_arm_registration_hint_redirects_to_register_page() {
        let state = setup_state().await;
        bind_email_code_browser_flow(&state).await;
        update_master_realm(&state, |realm| realm.registration_enabled = true).await;

        let mut params = valid_code_auth_params();
        params.insert("registration".to_string(), "true".to_string());
        let response = auth_get_with_headers(&state, axum::http::HeaderMap::new(), params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("/realms/master/login/register?execution_id="),
            "registration hint must divert the challenge to the register page, location: {location}"
        );
    }

    #[tokio::test]
    async fn auth_challenge_arm_registration_hint_ignored_when_disabled() {
        let state = setup_state().await;
        bind_email_code_browser_flow(&state).await;
        update_master_realm(&state, |realm| realm.registration_enabled = false).await;

        let mut params = valid_code_auth_params();
        params.insert("registration".to_string(), "true".to_string());
        let response = auth_get_with_headers(&state, axum::http::HeaderMap::new(), params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("/login.html"),
            "registration-disabled realm must keep the login page, location: {location}"
        );
    }

    #[tokio::test]
    async fn auth_challenge_arm_without_hint_goes_to_login_page() {
        let state = setup_state().await;
        bind_email_code_browser_flow(&state).await;
        update_master_realm(&state, |realm| realm.registration_enabled = true).await;

        let response =
            auth_get_with_headers(&state, axum::http::HeaderMap::new(), valid_code_auth_params())
                .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("/login.html"),
            "no hint must keep the login page, location: {location}"
        );
    }

    // -- Challenge-arm broker redirect --------------------------------------

    /// Seed an enabled OIDC identity provider with the given alias.
    async fn seed_identity_provider(state: &Arc<ServerState>, alias: &str) {
        let realm_id = RealmId::new("master").unwrap();
        let idp = issuerd_core::IdentityProviderConfig {
            id: issuerd_core::IdentityProviderId::new(issuerd_core::utils::generate_id()).unwrap(),
            alias: issuerd_core::Alias::new(alias).unwrap(),
            provider_id: issuerd_core::ProviderId::Oidc,
            enabled: true,
            config: std::collections::HashMap::from([
                ("clientId".to_string(), "broker-client".to_string()),
                ("clientSecret".to_string(), "broker-secret".to_string()),
                ("authorizationUrl".to_string(), "https://idp.example.com/authorize".to_string()),
                ("tokenUrl".to_string(), "https://idp.example.com/token".to_string()),
            ]),
        };
        state.storage.create_identity_provider(&realm_id, &idp).await.unwrap();
    }

    /// A `kc_idp_hint` redirect challenge anchors the realm-relative
    /// `/broker/{alias}/login` URL under `/realms/{realm}` and attaches the
    /// pending flow id — it must NOT fall through to the login page.
    #[tokio::test]
    async fn auth_broker_hint_redirects_to_broker_login() {
        let state = setup_state().await;
        seed_identity_provider(&state, "test-idp").await;

        let mut params = valid_code_auth_params();
        params.insert("kc_idp_hint".to_string(), "test-idp".to_string());
        let response = auth_get_with_headers(&state, axum::http::HeaderMap::new(), params).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("/realms/master/broker/test-idp/login?flow="),
            "broker challenge must anchor under the realm, location: {location}"
        );
    }

    /// Test authenticator pausing the flow with a non-broker redirect
    /// challenge.
    struct RedirectElsewhereAuthenticator;

    #[async_trait::async_trait]
    impl issuerd_core::Authenticator for RedirectElsewhereAuthenticator {
        fn id(&self) -> &str {
            "test-redirect-elsewhere"
        }
        fn display_name(&self) -> &str {
            "Test Redirect Elsewhere"
        }
        fn requires_user(&self) -> bool {
            false
        }
        fn configured_for(&self, _context: &issuerd_core::AuthContext) -> bool {
            true
        }
        async fn authenticate(
            &self,
            _context: &mut issuerd_core::AuthContext,
        ) -> issuerd_core::AuthStepResult {
            issuerd_core::AuthStepResult::Challenge(Challenge::Redirect {
                url: "/somewhere-else".to_string(),
            })
        }
    }

    /// A redirect challenge whose URL is not broker-relative must fall
    /// through to the plain login page — only `/broker/…` URLs get the
    /// realm-anchored broker treatment.
    #[tokio::test]
    async fn auth_non_broker_redirect_challenge_goes_to_login_page() {
        let mut state = ServerState::from_config(&ServerConfig::default()).await.unwrap();
        let mut registry = crate::state::SimplePluginRegistry::new();
        registry.register_authenticator(Arc::new(RedirectElsewhereAuthenticator));
        state.plugin_registry = Arc::new(registry);
        let state = Arc::new(state);

        let realm_id = RealmId::new("master").unwrap();
        let flow = issuerd_core::FlowConfig {
            alias: issuerd_core::Alias::new("redirect-flow").unwrap(),
            realm_id: realm_id.clone(),
            provider_id: "basic-flow".to_string(),
            top_level: true,
            built_in: false,
            stages: vec![issuerd_core::FlowStage {
                id: FlowStageId::new("redirect-stage").unwrap(),
                requirement: issuerd_core::Requirement::Required,
                authenticator: issuerd_core::Alias::new("test-redirect-elsewhere").unwrap(),
                priority: 1,
                sub_flow_alias: None,
                authenticator_config: None,
            }],
        };
        state.storage.create_flow_config(&realm_id, &flow).await.unwrap();
        update_master_realm(&state, |realm| {
            realm.browser_flow = Some("redirect-flow".to_string());
        })
        .await;

        let response =
            auth_get_with_headers(&state, axum::http::HeaderMap::new(), valid_code_auth_params())
                .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("/login.html"),
            "non-broker redirect challenge must land on the login page, location: {location}"
        );
    }

    // -- Failure(InvalidGrant) arm: resume-stage selection -----------------

    /// Bind a custom top-level browser flow with the given stages (plus any
    /// sub-flows they reference) so the InvalidGrant resume-position finder
    /// can be exercised with controlled stage layouts.
    async fn bind_custom_browser_flow(
        state: &Arc<ServerState>,
        alias: &str,
        stages: Vec<issuerd_core::FlowStage>,
        sub_flows: Vec<issuerd_core::FlowConfig>,
    ) {
        let realm_id = RealmId::new("master").unwrap();
        let flow = issuerd_core::FlowConfig {
            alias: issuerd_core::Alias::new(alias).unwrap(),
            realm_id: realm_id.clone(),
            provider_id: "basic-flow".to_string(),
            top_level: true,
            built_in: false,
            stages,
        };
        state.storage.create_flow_config(&realm_id, &flow).await.unwrap();
        for sub in sub_flows {
            state.storage.create_flow_config(&realm_id, &sub).await.unwrap();
        }
        update_master_realm(state, |realm| {
            realm.browser_flow = Some(alias.to_string());
        })
        .await;
    }

    fn flow_stage(
        id: &str,
        requirement: issuerd_core::Requirement,
        authenticator: &str,
        priority: i32,
    ) -> issuerd_core::FlowStage {
        issuerd_core::FlowStage {
            id: FlowStageId::new(id).unwrap(),
            requirement,
            authenticator: issuerd_core::Alias::new(authenticator).unwrap(),
            priority,
            sub_flow_alias: None,
            authenticator_config: None,
        }
    }

    /// Missing credentials fail the default-shape flow with InvalidGrant; the
    /// resume position must be the flow's password stage, not another stage
    /// that happens to come first.
    #[tokio::test]
    async fn auth_invalid_grant_resume_points_at_password_stage() {
        let state = setup_state().await;
        bind_custom_browser_flow(
            &state,
            "finder-flow",
            vec![
                flow_stage(
                    "cookie-first",
                    issuerd_core::Requirement::Alternative,
                    "auth-cookie",
                    1,
                ),
                flow_stage(
                    "pwd-stage",
                    issuerd_core::Requirement::Alternative,
                    "auth-username-password",
                    2,
                ),
            ],
            vec![],
        )
        .await;

        let location = auth_location(state.clone(), valid_code_auth_params()).await;
        assert_eq!(
            pending_execution_id(&state, &location).await,
            FlowStageId::new("pwd-stage").unwrap(),
            "resume position must be the username-password stage"
        );
    }

    /// A disabled password stage is not a valid resume position: the finder
    /// must skip it and pick the enabled one.
    #[tokio::test]
    async fn auth_invalid_grant_resume_skips_disabled_password_stage() {
        let state = setup_state().await;
        bind_custom_browser_flow(
            &state,
            "finder-flow-disabled",
            vec![
                flow_stage(
                    "pwd-disabled",
                    issuerd_core::Requirement::Disabled,
                    "auth-username-password",
                    1,
                ),
                flow_stage(
                    "pwd-enabled",
                    issuerd_core::Requirement::Alternative,
                    "auth-username-password",
                    2,
                ),
            ],
            vec![],
        )
        .await;

        let location = auth_location(state.clone(), valid_code_auth_params()).await;
        assert_eq!(
            pending_execution_id(&state, &location).await,
            FlowStageId::new("pwd-enabled").unwrap(),
            "disabled stages must not be selected as resume position"
        );
    }

    /// A sub-flow stage is a container, not an executable resume position —
    /// the finder must skip it even when its `authenticator` field names the
    /// password authenticator.
    #[tokio::test]
    async fn auth_invalid_grant_resume_skips_sub_flow_stages() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let sub_flow = issuerd_core::FlowConfig {
            alias: issuerd_core::Alias::new("finder-sub").unwrap(),
            realm_id: realm_id.clone(),
            provider_id: "basic-flow".to_string(),
            top_level: false,
            built_in: false,
            stages: vec![flow_stage(
                "sub-inner-pwd",
                issuerd_core::Requirement::Required,
                "auth-username-password",
                1,
            )],
        };
        let mut sub_stage = flow_stage(
            "sub-pwd",
            issuerd_core::Requirement::Alternative,
            "auth-username-password",
            1,
        );
        sub_stage.sub_flow_alias = Some(issuerd_core::Alias::new("finder-sub").unwrap());
        bind_custom_browser_flow(
            &state,
            "finder-flow-sub",
            vec![
                sub_stage,
                flow_stage(
                    "pwd-main",
                    issuerd_core::Requirement::Alternative,
                    "auth-username-password",
                    2,
                ),
            ],
            vec![sub_flow],
        )
        .await;

        let location = auth_location(state.clone(), valid_code_auth_params()).await;
        assert_eq!(
            pending_execution_id(&state, &location).await,
            FlowStageId::new("pwd-main").unwrap(),
            "sub-flow stages must not be selected as resume position"
        );
    }

    // -- finish_sso_login session merge semantics -------------------------

    /// Master realm + admin-cli client + admin user, fetched for direct
    /// `finish_sso_login` calls.
    async fn sso_login_fixtures(
        state: &Arc<ServerState>,
    ) -> (Realm, issuerd_core::Client, issuerd_core::User) {
        let realm_id = RealmId::new("master").unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm_id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let user = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("admin").unwrap())
            .await
            .unwrap()
            .unwrap();
        (realm, client, user)
    }

    fn pending_code_flow() -> PendingAuthData {
        PendingAuthData {
            realm_id: "master".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            response_type: "code".to_string(),
            code_challenge: None,
            code_challenge_method: None,
            ip_address: Some("127.0.0.1".parse().unwrap()),
            execution_id: FlowStageId::new("consent").unwrap(),
            acr_values: vec![],
            claims: None,
            _typestate_tag: "challenged".to_string(),
            attempt_count: 0,
            remember_me: false,
            user_id: None,
            prompt_consent: false,
            locale: None,
            response_mode: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
            par_request_id: None,
        }
    }

    #[test]
    fn auth_code_from_pending_preserves_dpop_binding() {
        let mut pending = pending_code_flow();
        pending.dpop_jkt = Some("proof-thumbprint".to_string());
        let code = AuthCodeData::from_pending(
            &pending,
            &UserId::new("admin").unwrap(),
            &SessionId::new("session-1").unwrap(),
            issuerd_core::Timestamp::now(),
        );
        assert_eq!(code.dpop_jkt.as_deref(), Some("proof-thumbprint"));
    }

    #[tokio::test]
    async fn par_reference_is_consumed_when_the_authorization_code_is_stored() {
        let state = setup_state().await;
        let (realm, client, user) = sso_login_fixtures(&state).await;
        let request_id = "par-pending-code";
        let data = crate::routes::par::ParData {
            client_id: client.client_id.to_string(),
            params: HashMap::new(),
        };
        state
            .cache
            .set(
                &crate::routes::par::par_cache_key(&realm.id, request_id),
                serde_json::to_vec(&data).unwrap(),
                Some(std::time::Duration::from_secs(90)),
            )
            .await
            .unwrap();
        let mut pending = pending_code_flow();
        pending.par_request_id = Some(request_id.to_string());
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let artifacts = mint_authorization_artifacts(
            &state,
            &realm,
            &client,
            &user,
            &pending,
            &session_id,
            issuerd_core::Timestamp::now(),
        )
        .await
        .unwrap();
        assert!(artifacts.code.is_some());
        assert!(state
            .cache
            .get(&crate::routes::par::par_cache_key(&realm.id, request_id))
            .await
            .unwrap()
            .is_none());
    }

    fn make_session(
        realm_id: &RealmId,
        session_id: &SessionId,
        user: &issuerd_core::User,
        remember_me: bool,
        clients: Vec<issuerd_core::ClientSession>,
    ) -> issuerd_core::UserSession {
        let now = issuerd_core::Timestamp::now();
        issuerd_core::UserSession {
            id: session_id.clone(),
            realm_id: realm_id.clone(),
            user_id: user.id.clone(),
            login_username: user.username.clone(),
            auth_method: AuthMethod::Password,
            remember_me,
            offline: false,
            ip_address: "127.0.0.1".parse().unwrap(),
            started: now,
            last_session_refresh: now,
            auth_time: now,
            impersonator: None,
            clients,
        }
    }

    fn client_session_entry(
        id: &str,
        client_uuid: &str,
        session_id: &SessionId,
    ) -> issuerd_core::ClientSession {
        issuerd_core::ClientSession {
            id: issuerd_core::ClientSessionId::new(id).unwrap(),
            client_id: issuerd_core::ClientId::new(client_uuid).unwrap(),
            session_id: session_id.clone(),
            redirect_uri: None,
            state: None,
            auth_method: AuthMethod::Password,
            timestamp: issuerd_core::Timestamp::now(),
        }
    }

    /// SSO login over the session the browser actually holds must MERGE into
    /// it (keeping its remember-me flag and previously registered clients),
    /// never replace it with a fresh session.
    #[tokio::test]
    async fn finish_sso_login_merges_into_matching_existing_session() {
        let state = setup_state().await;
        let (realm, client, user) = sso_login_fixtures(&state).await;
        let realm_id = realm.id.clone();
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let existing = make_session(
            &realm_id,
            &session_id,
            &user,
            true,
            vec![client_session_entry(
                "other-cs",
                "other-client-uuid",
                &session_id,
            )],
        );
        state.storage.create_user_session(&realm_id, &existing).await.unwrap();

        let pending = pending_code_flow();
        let now = issuerd_core::Timestamp::now();
        let response = finish_sso_login(
            &state,
            &realm,
            &client,
            &user,
            &pending,
            Some(existing),
            &session_id,
            now,
            now,
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let stored = state.storage.get_user_session(&realm_id, &session_id).await.unwrap().unwrap();
        assert!(stored.remember_me, "the merge must keep the existing session's flags");
        assert_eq!(
            stored.clients.len(),
            2,
            "the merge keeps prior client sessions and adds the new one"
        );
        assert!(stored
            .clients
            .iter()
            .any(|cs| cs.client_id == issuerd_core::ClientId::new("other-client-uuid").unwrap()));
        assert!(stored.clients.iter().any(|cs| cs.client_id == client.id));
    }

    /// An `existing_session` whose id does not match the flow's session id is
    /// NOT the session being logged into: it must be left untouched and a
    /// fresh session created under the flow's id.
    #[tokio::test]
    async fn finish_sso_login_ignores_mismatched_existing_session() {
        let state = setup_state().await;
        let (realm, client, user) = sso_login_fixtures(&state).await;
        let realm_id = realm.id.clone();
        let new_session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let stale_session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let existing = make_session(&realm_id, &stale_session_id, &user, true, vec![]);
        state.storage.create_user_session(&realm_id, &existing).await.unwrap();

        let pending = pending_code_flow();
        let now = issuerd_core::Timestamp::now();
        let response = finish_sso_login(
            &state,
            &realm,
            &client,
            &user,
            &pending,
            Some(existing),
            &new_session_id,
            now,
            now,
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        assert!(
            state
                .storage
                .get_user_session(&realm_id, &new_session_id)
                .await
                .unwrap()
                .is_some(),
            "a fresh session must be created under the flow's session id"
        );
        let stale = state
            .storage
            .get_user_session(&realm_id, &stale_session_id)
            .await
            .unwrap()
            .unwrap();
        assert!(stale.clients.is_empty(), "the unrelated session must not gain client entries");
        assert!(stale.remember_me, "the unrelated session must not be rewritten");
    }

    /// When the merged session already has an entry for the logging-in
    /// client, exactly that entry is replaced — other clients' entries on the
    /// same SSO session survive.
    #[tokio::test]
    async fn finish_sso_login_replaces_only_the_matching_client_entry() {
        let state = setup_state().await;
        let (realm, client, user) = sso_login_fixtures(&state).await;
        let realm_id = realm.id.clone();
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let existing = make_session(
            &realm_id,
            &session_id,
            &user,
            false,
            vec![
                client_session_entry("own-old-cs", client.id.as_ref(), &session_id),
                client_session_entry("other-cs", "other-client-uuid", &session_id),
            ],
        );
        state.storage.create_user_session(&realm_id, &existing).await.unwrap();

        let pending = pending_code_flow();
        let now = issuerd_core::Timestamp::now();
        let response = finish_sso_login(
            &state,
            &realm,
            &client,
            &user,
            &pending,
            Some(existing),
            &session_id,
            now,
            now,
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let stored = state.storage.get_user_session(&realm_id, &session_id).await.unwrap().unwrap();
        assert_eq!(stored.clients.len(), 2, "one entry per client");
        let own: Vec<_> = stored.clients.iter().filter(|cs| cs.client_id == client.id).collect();
        assert_eq!(own.len(), 1, "the client's entry must be replaced, not duplicated");
        assert_ne!(
            own[0].id,
            issuerd_core::ClientSessionId::new("own-old-cs").unwrap(),
            "the replacement gets a fresh client-session id"
        );
        assert!(
            stored
                .clients
                .iter()
                .any(|cs| cs.client_id == issuerd_core::ClientId::new("other-client-uuid").unwrap()),
            "the other client's entry survives the merge"
        );
    }

    // -- Device verification endpoint --------------------------------------

    /// The empty-field guard is a disjunction: every single empty field must
    /// trigger `invalid_request` (not the downstream expired_token /
    /// invalid_grant failures).
    #[tokio::test]
    async fn device_verify_handler_single_empty_field_rejected() {
        let state = setup_state().await;
        let user_code = seed_pending_device_code(&state).await;

        for body in [
            "user_code=&username=admin&password=admin".to_string(),
            format!("user_code={user_code}&username=&password=admin"),
            format!("user_code={user_code}&username=admin&password="),
        ] {
            let resp = device_verify_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                body.clone(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body: {body}");
            assert_eq!(extract_json(resp).await["error"], "invalid_request", "body: {body}");
        }
    }

    // -- CIBA endpoints -----------------------------------------------------

    fn confidential_client(id: &str, identifier: &str, secret: &str) -> issuerd_core::Client {
        issuerd_core::Client {
            id: issuerd_core::ClientId::new(id).unwrap(),
            realm_id: RealmId::new("master").unwrap(),
            client_id: ClientIdentifier::new(identifier).unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some(secret.to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::parse("openid"),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: std::collections::HashMap::new(),
        }
    }

    async fn ciba_auth(state: &Arc<ServerState>, body: &str) -> Response {
        ciba_auth_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            body.to_string(),
        )
        .await
    }

    async fn token_request(state: &Arc<ServerState>, body: &str) -> Response {
        token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body.to_string(),
        )
        .await
    }

    /// A disabled client must not start backchannel authentication, even with
    /// the correct secret.
    #[tokio::test]
    async fn ciba_auth_handler_disabled_client_rejected() {
        let state = setup_state().await;
        let mut client = confidential_client("ciba-dis-uuid", "ciba-disabled", "s3cr3t");
        client.enabled = false;
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();

        let resp = ciba_auth(
            &state,
            "client_id=ciba-disabled&client_secret=s3cr3t&login_hint=admin&scope=openid",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
    }

    /// A disabled user named by `login_hint` must not start a CIBA request.
    #[tokio::test]
    async fn ciba_auth_handler_disabled_user_rejected() {
        let state = setup_state().await;
        let client = confidential_client("ciba-disu-uuid", "ciba-disu-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        disable_master_user(&state, "admin").await;

        let resp = ciba_auth(
            &state,
            "client_id=ciba-disu-client&client_secret=s3cr3t&login_hint=admin&scope=openid",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "unknown_user_id");
    }

    /// The approve endpoint's empty-field guard is a disjunction: exactly one
    /// empty field must still produce `invalid_request`.
    #[tokio::test]
    async fn ciba_approve_handler_single_empty_field_rejected() {
        let state = setup_state().await;
        let req_data = CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: "ciba-req-1".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            user_id: Some("admin".to_string()),
            scope: vec!["openid".to_string()],
            authorized: false,
            denied: false,
            binding_message: None,
            client_notification_token: None,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        };
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-req-1"),
                serde_json::to_vec(&req_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        for body in [
            "auth_req_id=&action=approve",
            "auth_req_id=ciba-req-1&action=",
        ] {
            let resp = ciba_approve_handler(
                State(state.clone()),
                axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
                axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
                axum::http::HeaderMap::new(),
                body.to_string(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body: {body}");
            assert_eq!(extract_json(resp).await["error"], "invalid_request", "body: {body}");
        }
    }

    /// The CIBA approval audit event records the client's internal UUID
    /// (resolved from the identifier stored on the pending request).
    #[tokio::test]
    async fn ciba_approve_records_internal_client_id_on_event() {
        let state = setup_state().await;
        let client = confidential_client("ciba-ev-uuid", "ciba-ev-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();

        let auth_resp = ciba_auth(
            &state,
            "client_id=ciba-ev-client&client_secret=s3cr3t&login_hint=admin&scope=openid",
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_req_id =
            extract_json(auth_resp).await["auth_req_id"].as_str().unwrap().to_string();

        let headers = session_cookie_headers(&state, "admin").await;
        let approve_resp = ciba_approve_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            format!("auth_req_id={auth_req_id}&action=approve"),
        )
        .await;
        assert_eq!(approve_resp.status(), StatusCode::OK);

        let events = query_all_events(&state, "master").await;
        let approve_event = events
            .iter()
            .find(|e| e.event_type == EventType::CibaApprove)
            .expect("the approval must be audited");
        assert_eq!(
            approve_event.client_id,
            Some(issuerd_core::ClientId::new("ciba-ev-uuid").unwrap()),
            "the event records the internal client UUID, not the public identifier"
        );
    }

    /// A failed CIBA poll (unknown/expired auth_req_id) records a
    /// `login_error` event carrying the polling client's UUID.
    #[tokio::test]
    async fn ciba_poll_unknown_request_records_login_error_event() {
        let state = setup_state().await;
        let client = confidential_client("ciba-poll-uuid", "ciba-poll-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-poll-client&client_secret=s3cr3t&auth_req_id=no-such-req",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");

        let events = query_all_events(&state, "master").await;
        let poll_error = events
            .iter()
            .find(|e| {
                e.event_type == EventType::LoginError && e.error.as_deref() == Some("invalid_grant")
            })
            .expect("failed CIBA polls must be audited as login_error");
        assert_eq!(
            poll_error.client_id,
            Some(issuerd_core::ClientId::new("ciba-poll-uuid").unwrap())
        );
        assert_eq!(poll_error.details.get("method").map(|s| s.as_str()), Some("ciba"));
    }

    // -- Token endpoint guards ---------------------------------------------

    /// A disabled client must not redeem anything at the token endpoint —
    /// disabling is the administrative containment action.
    #[tokio::test]
    async fn token_handler_disabled_client_rejected() {
        let state = setup_state().await;
        let mut client = confidential_client("disabled-tok-uuid", "disabled-tok-client", "s3cr3t");
        client.enabled = false;
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=password&username=admin&password=admin&client_id=disabled-tok-client&client_secret=s3cr3t&scope=openid",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
    }

    /// RFC 9396 §6: `authorization_details` narrows an underlying grant — a
    /// grant that carries no RAR entitlement (password) refuses the
    /// parameter instead of silently ignoring it.
    #[tokio::test]
    async fn token_password_grant_rejects_authorization_details() {
        let state = setup_state().await;
        // authorization_details=[{"type":"payment"}]
        let resp = token_request(
            &state,
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid&authorization_details=%5B%7B%22type%22%3A%22payment%22%7D%5D",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_authorization_details");
    }

    /// A disabled user must not redeem an authorization code.
    #[tokio::test]
    async fn token_auth_code_grant_disabled_user_rejected() {
        let state = setup_state().await;
        disable_master_user(&state, "admin").await;
        let resp = redeem_auth_code_with_scope(&state, &["openid"]).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// A disabled user must not redeem a password grant.
    #[tokio::test]
    async fn token_password_grant_disabled_user_rejected() {
        let state = setup_state().await;
        disable_master_user(&state, "admin").await;
        let resp = token_request(
            &state,
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// A disabled user must not redeem a refresh token.
    #[tokio::test]
    async fn token_refresh_grant_disabled_user_rejected() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();
        disable_master_user(&state, "admin").await;

        let resp = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// The refresh grant enforces the session idle timeout: an idle-expired
    /// session is reaped and the refresh fails.
    #[tokio::test]
    async fn token_refresh_grant_idle_expired_session_rejected() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        let realm_id = RealmId::new("master").unwrap();
        let realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        let idle = realm.sso_session_idle_timeout.get();
        let mut session = admin_sessions(&state)
            .await
            .into_iter()
            .find(|s| !s.offline)
            .expect("the password grant created an online session");
        session.last_session_refresh =
            issuerd_core::Timestamp::now() - time::Duration::seconds(idle as i64 + 60);
        let session_id = session.id.clone();
        state.storage.update_user_session(&realm_id, &session).await.unwrap();

        let resp = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
        assert!(
            state.storage.get_user_session(&realm_id, &session_id).await.unwrap().is_none(),
            "an idle-expired session is reaped on refresh"
        );
    }

    // -- Auth-code redemption session attach --------------------------------

    /// Seed an auth code bound to `session_id` and redeem it.
    async fn redeem_code_for_session(state: &Arc<ServerState>, session_id: &SessionId) -> Response {
        let code = issuerd_core::utils::generate_id();
        let code_data = AuthCodeData {
            realm_id: "master".to_string(),
            user_id: "admin".to_string(),
            client_id: "admin-cli".to_string(),
            redirect_uri: "http://localhost:8080/cb".to_string(),
            scope: vec!["openid".to_string()],
            state: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            session_id: Some(session_id.0.clone()),
            auth_time: None,
            acr_values: vec![],
            claims: None,
            authorization_details: None,
            dpop_jkt: None,
            resource: None,
        };
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        token_request(
            state,
            &format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz"
            ),
        )
        .await
    }

    /// Redeeming a code whose session the login ceremony already persisted
    /// must ATTACH to that session — preserving its fields (remember-me) and
    /// previously registered client sessions — never blindly re-create it.
    #[tokio::test]
    async fn token_auth_code_redeem_merges_into_ceremony_session() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let (_realm, client, user) = sso_login_fixtures(&state).await;
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let existing = make_session(
            &realm_id,
            &session_id,
            &user,
            true,
            vec![client_session_entry(
                "other-cs",
                "other-client-uuid",
                &session_id,
            )],
        );
        state.storage.create_user_session(&realm_id, &existing).await.unwrap();

        let resp = redeem_code_for_session(&state, &session_id).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let stored = state.storage.get_user_session(&realm_id, &session_id).await.unwrap().unwrap();
        assert!(stored.remember_me, "redemption must not clobber the ceremony session's flags");
        assert_eq!(
            stored.clients.len(),
            2,
            "redemption attaches the redeeming client without dropping prior ones"
        );
        assert!(stored
            .clients
            .iter()
            .any(|cs| cs.client_id == issuerd_core::ClientId::new("other-client-uuid").unwrap()));
        assert!(stored.clients.iter().any(|cs| cs.client_id == client.id));
    }

    /// Redeeming a code for a client that is ALREADY attached to the session
    /// must not push a duplicate client entry.
    #[tokio::test]
    async fn token_auth_code_redeem_does_not_duplicate_client_entry() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let (_realm, client, user) = sso_login_fixtures(&state).await;
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let existing = make_session(
            &realm_id,
            &session_id,
            &user,
            false,
            vec![client_session_entry(
                "existing-cs",
                client.id.as_ref(),
                &session_id,
            )],
        );
        state.storage.create_user_session(&realm_id, &existing).await.unwrap();

        let resp = redeem_code_for_session(&state, &session_id).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let stored = state.storage.get_user_session(&realm_id, &session_id).await.unwrap().unwrap();
        let own: Vec<_> = stored.clients.iter().filter(|cs| cs.client_id == client.id).collect();
        assert_eq!(own.len(), 1, "the client entry must not be duplicated on redemption");
    }

    /// The offline session's client entries are re-keyed copies: fresh
    /// client-session ids, and pointing at the OFFLINE session — not the
    /// online one they were copied from.
    #[tokio::test]
    async fn token_auth_code_offline_session_client_entries_are_rekeyed() {
        let state = setup_state().await;
        let resp = redeem_auth_code_with_scope(&state, &["openid", "offline_access"]).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let sessions = admin_sessions(&state).await;
        let online = sessions.iter().find(|s| !s.offline).expect("online session");
        let offline = sessions.iter().find(|s| s.offline).expect("offline session");
        assert!(!offline.clients.is_empty(), "the offline session carries the client entries");
        for cs in &offline.clients {
            assert_eq!(
                cs.session_id, offline.id,
                "offline client entries point at the offline session"
            );
            assert!(
                !online.clients.iter().any(|ocs| ocs.id == cs.id),
                "offline client entries get fresh ids, not copies of the online entries"
            );
        }
    }

    // -- Auth-code reuse revocation markers ---------------------------------

    /// DistributedCache wrapper recording every `set` call's key + TTL so
    /// tests can assert the exact lifetimes handed to the cache.
    #[derive(Default)]
    struct RecordingCache {
        inner: issuerd_cluster::InMemoryCache,
        writes: std::sync::Mutex<Vec<(String, Option<std::time::Duration>)>>,
        fail_get: bool,
        fail_set: bool,
    }

    fn is_security_state_key(key: &str) -> bool {
        key.starts_with("revoked:")
            || key.starts_with("revoked_refresh:")
            || key.starts_with("used_auth_code:")
    }

    impl RecordingCache {
        /// TTLs of all `set` calls for keys with the given prefix, in order.
        fn set_ttls(&self, key_prefix: &str) -> Vec<Option<std::time::Duration>> {
            self.writes
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.starts_with(key_prefix))
                .map(|(_, ttl)| *ttl)
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl issuerd_core::DistributedCache for RecordingCache {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            if self.fail_get && is_security_state_key(key) {
                return Err(IssuerdError::ServerError("cache down".to_string()));
            }
            self.inner.get(key).await
        }
        async fn set(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl: Option<std::time::Duration>,
        ) -> Result<(), IssuerdError> {
            if self.fail_set && is_security_state_key(key) {
                return Err(IssuerdError::ServerError("cache down".to_string()));
            }
            self.writes.lock().unwrap().push((key.to_string(), ttl));
            self.inner.set(key, value, ttl).await
        }
        async fn delete(&self, key: &str) -> Result<(), IssuerdError> {
            self.inner.delete(key).await
        }
        async fn get_and_delete(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            self.inner.get_and_delete(key).await
        }
        async fn compare_and_swap(
            &self,
            key: &str,
            expected: Option<Vec<u8>>,
            new: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
            self.inner.compare_and_swap(key, expected, new).await
        }
        async fn increment(
            &self,
            key: &str,
            ttl: Option<std::time::Duration>,
        ) -> Result<u64, IssuerdError> {
            if self.fail_set && is_security_state_key(key) {
                return Err(IssuerdError::ServerError("cache down".to_string()));
            }
            self.writes.lock().unwrap().push((key.to_string(), ttl));
            self.inner.increment(key, ttl).await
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

    async fn state_with_recording_cache(cache: Arc<RecordingCache>) -> Arc<ServerState> {
        let config = ServerConfig::with_test_admin();
        let storage: Arc<dyn issuerd_core::Storage> =
            Arc::new(issuerd_storage::InMemoryStorage::new());
        Arc::new(ServerState::from_components(&config, storage, cache).await.unwrap())
    }

    /// The `used_auth_code:` marker (code-reuse teardown) must outlive the
    /// issued tokens: its TTL is sized from the token expiries.
    #[tokio::test]
    async fn token_auth_code_used_marker_ttl_covers_token_lifetimes() {
        let cache = Arc::new(RecordingCache::default());
        let state = state_with_recording_cache(cache.clone()).await;

        let resp = redeem_auth_code_with_scope(&state, &["openid"]).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let realm = state
            .storage
            .get_realm(&RealmId::new("master").unwrap())
            .await
            .unwrap()
            .unwrap();
        let expected =
            std::cmp::max(realm.access_token_lifespan.get(), realm.refresh_token_lifespan.get());
        let ttls = cache.set_ttls("used_auth_code:");
        assert_eq!(ttls.len(), 1, "exactly one used-code marker write");
        assert_eq!(
            ttls[0],
            Some(std::time::Duration::from_secs(expected)),
            "the marker TTL must cover the longest-lived issued token"
        );
    }

    #[tokio::test]
    async fn refresh_revocation_lookup_failure_is_temporarily_unavailable() {
        let cache = Arc::new(RecordingCache {
            fail_get: true,
            ..Default::default()
        });
        let state = state_with_recording_cache(cache).await;
        let response = token_request(
            &state,
            "grant_type=refresh_token&refresh_token=irrelevant&client_id=admin-cli",
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(extract_json(response).await["error"], "temporarily_unavailable");
    }

    #[tokio::test]
    async fn refresh_rotation_marker_failure_is_temporarily_unavailable() {
        let cache = Arc::new(RecordingCache {
            fail_set: true,
            ..Default::default()
        });
        let state = state_with_recording_cache(cache).await;
        let (_, refresh_token) = password_grant_pair(&state).await;
        let response = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(extract_json(response).await["error"], "temporarily_unavailable");
    }

    #[tokio::test]
    async fn revocation_marker_write_failure_is_temporarily_unavailable() {
        let cache = Arc::new(RecordingCache {
            fail_set: true,
            ..Default::default()
        });
        let state = state_with_recording_cache(cache).await;
        let response = revoke_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            "token=some_token&client_id=admin-cli".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(extract_json(response).await["error"], "temporarily_unavailable");
    }

    #[tokio::test]
    async fn device_auth_payload_over_cache_limit_is_rejected() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let identifier = ClientIdentifier::new("admin-cli").unwrap();
        let mut client = state
            .storage
            .get_client_by_client_id(&realm_id, &identifier)
            .await
            .unwrap()
            .unwrap();
        let scopes: Vec<String> = (0..20_000).map(|n| format!("scope{n}")).collect();
        client.default_scopes = Scope::from(scopes.clone());
        state.storage.update_client(&realm_id, &client).await.unwrap();

        let response = device_auth_handler(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            format!("client_id=admin-cli&scope={}", scopes.join(" ")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(response).await["error"], "invalid_request");
    }

    /// Code-reuse teardown skips revocation markers for already-expired
    /// tokens: the remaining-lifetime gate is strict (`> 0`).
    #[tokio::test]
    async fn token_auth_code_reuse_skips_revocation_for_expired_tokens() {
        let cache = Arc::new(RecordingCache::default());
        let state = state_with_recording_cache(cache.clone()).await;

        let now_secs = issuerd_core::Timestamp::now().timestamp().max(0) as u64;
        let used = UsedAuthCode {
            access_token: "expired-access".to_string(),
            refresh_token: Some("expired-refresh".to_string()),
            access_exp: now_secs - 100,
            refresh_exp: Some(now_secs - 100),
        };
        state
            .cache
            .set(
                "used_auth_code:burned-code",
                serde_json::to_vec(&used).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=authorization_code&code=burned-code&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
        assert!(
            cache.set_ttls("revoked:expired-access").is_empty(),
            "an expired access token must not be revocation-marked"
        );
        assert!(
            cache.set_ttls("revoked_refresh:expired-refresh").is_empty(),
            "an expired refresh token must not be revocation-marked"
        );
    }

    // -- DPoP proof minting (hand-rolled compact JWS: the header carries the
    // raw `jwk`, which the server's CryptoProvider cannot produce) -----------

    struct TestDpopKey {
        pair: ring::signature::EcdsaKeyPair,
        jwk: serde_json::Value,
    }

    fn dpop_key() -> TestDpopKey {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            doc.as_ref(),
            &rng,
        )
        .unwrap();
        let public = pair.public_key().as_ref();
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": b64(&public[1..33]), "y": b64(&public[33..65]),
        });
        TestDpopKey { pair, jwk }
    }

    impl TestDpopKey {
        fn proof(&self, htm: &str, htu: &str, ath: Option<&str>) -> String {
            use base64::Engine as _;
            let header = serde_json::json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": self.jwk});
            let mut claims = serde_json::json!({
                "jti": issuerd_core::utils::generate_id(),
                "htm": htm,
                "htu": htu,
                "iat": issuerd_core::utils::now_secs() as i64,
            });
            if let Some(ath) = ath {
                claims["ath"] = serde_json::json!(issuerd_token::access_token_hash(ath));
            }
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            let input = format!(
                "{}.{}",
                b64(&serde_json::to_vec(&header).unwrap()),
                b64(&serde_json::to_vec(&claims).unwrap())
            );
            let rng = ring::rand::SystemRandom::new();
            let sig = self.pair.sign(&rng, input.as_bytes()).unwrap();
            format!("{input}.{}", b64(sig.as_ref()))
        }
    }

    fn dpop_htu(state: &Arc<ServerState>, endpoint: &str) -> String {
        format!(
            "{}/realms/master/protocol/openid-connect/{endpoint}",
            state.config.issuer_url.trim_end_matches('/')
        )
    }

    async fn token_request_with_headers(
        state: &Arc<ServerState>,
        headers: axum::http::HeaderMap,
        body: &str,
    ) -> Response {
        token_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            body.to_string(),
        )
        .await
    }

    /// Password grant with a DPoP proof header: the issued tokens are bound
    /// to the proof key (`cnf.jkt`).
    async fn dpop_password_grant(state: &Arc<ServerState>, key: &TestDpopKey) -> serde_json::Value {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("dpop", key.proof("POST", &dpop_htu(state, "token"), None).parse().unwrap());
        let resp = token_request_with_headers(
            state,
            headers,
            "grant_type=password&username=admin&password=admin&client_id=admin-cli&scope=openid",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        assert_eq!(json["token_type"], "DPoP", "the grant must bind the tokens to the proof key");
        json
    }

    async fn redeem_dpop_bound_code(
        state: &Arc<ServerState>,
        key: &TestDpopKey,
        request_jkt: Option<&str>,
    ) -> Response {
        let code = issuerd_core::utils::generate_id();
        let mut code_data = sample_auth_code_data();
        code_data.user_id = "admin".to_string();
        code_data.client_id = "admin-cli".to_string();
        code_data.dpop_jkt = Some(issuerd_token::jwk_thumbprint(&key.jwk).unwrap());
        state
            .cache
            .set(
                &auth_code_cache_key("master", &code),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("dpop", key.proof("POST", &dpop_htu(state, "token"), None).parse().unwrap());
        let request_jkt = request_jkt.map(|jkt| format!("&dpop_jkt={jkt}")).unwrap_or_default();
        token_request_with_headers(
            state,
            headers,
            &format!("grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/cb&client_id=admin-cli&code_verifier=xyz{request_jkt}"),
        )
        .await
    }

    #[tokio::test]
    async fn token_authorization_code_dpop_binding_requires_matching_proof() {
        let state = setup_state().await;
        let key = dpop_key();
        let thumbprint = issuerd_token::jwk_thumbprint(&key.jwk).unwrap();

        let mismatch = redeem_dpop_bound_code(&state, &key, Some("other-key")).await;
        assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(mismatch).await["error"], "invalid_request");

        let valid = redeem_dpop_bound_code(&state, &key, Some(&thumbprint)).await;
        assert_eq!(valid.status(), StatusCode::OK);
        assert_eq!(extract_json(valid).await["token_type"], "DPoP");

        let omitted = redeem_dpop_bound_code(&state, &key, None).await;
        assert_eq!(omitted.status(), StatusCode::OK);

        let duplicate = token_request_with_headers(
            &state,
            axum::http::HeaderMap::new(),
            "grant_type=authorization_code&code=not-consumed&client_id=admin-cli&dpop_jkt=one&dpop_jkt=two",
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(duplicate).await["error"], "invalid_request");
        assert!(state.cache.get("auth_code:master:not-consumed").await.unwrap().is_none());
    }

    async fn userinfo_get(state: &Arc<ServerState>, headers: axum::http::HeaderMap) -> Response {
        userinfo_handler_get(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await
    }

    /// RFC 9449 §5.1: a DPoP-bound refresh token redeems with a proof from
    /// the SAME key (the binding slides to the rotated tokens) and rejects a
    /// proof from any other key.
    #[tokio::test]
    async fn token_refresh_grant_dpop_binding_enforced() {
        let state = setup_state().await;
        let key = dpop_key();

        // Same-key proof: accepted.
        let tokens = dpop_password_grant(&state, &key).await;
        let bound_refresh = tokens["refresh_token"].as_str().unwrap().to_string();
        let mut headers = axum::http::HeaderMap::new();
        headers
            .insert("dpop", key.proof("POST", &dpop_htu(&state, "token"), None).parse().unwrap());
        let resp = token_request_with_headers(
            &state,
            headers,
            &format!("grant_type=refresh_token&refresh_token={bound_refresh}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a proof from the bound key redeems the bound refresh token"
        );
        let json = extract_json(resp).await;
        assert_eq!(json["token_type"], "DPoP", "the rotated tokens keep the binding");

        // Different-key proof: rejected.
        let tokens = dpop_password_grant(&state, &key).await;
        let bound_refresh = tokens["refresh_token"].as_str().unwrap().to_string();
        let other_key = dpop_key();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "dpop",
            other_key.proof("POST", &dpop_htu(&state, "token"), None).parse().unwrap(),
        );
        let resp = token_request_with_headers(
            &state,
            headers,
            &format!("grant_type=refresh_token&refresh_token={bound_refresh}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn userinfo_certificate_bound_token_requires_matching_tls_certificate() {
        let state = setup_state().await;
        let (_, refresh) = password_grant_pair(&state).await;
        let refresh = state.token_service.validate_refresh_token(&refresh).unwrap();
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let client = state
            .storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .unwrap();
        let user = state.storage.get_user_by_username(&realm.id, "admin").await.unwrap().unwrap();
        let certificate = b"certificate";
        let thumbprint = crate::mtls::certificate_thumbprint_sha256(
            &rustls_pki_types::CertificateDer::from(certificate.to_vec()),
        );
        let overlay = serde_json::Map::from_iter([(
            "cnf".to_string(),
            serde_json::json!({"x5t#S256": thumbprint}),
        )]);
        let token = state
            .token_manager
            .issue_access_token_with_roles(
                &user,
                &client,
                &realm,
                &["openid".to_string()],
                &refresh.claims.sid,
                None,
                None,
                Some(overlay),
            )
            .await
            .unwrap()
            .token;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let missing = userinfo_handler_get_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![b"different".to_vec()];
        let wrong = userinfo_handler_get_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers.clone(),
            Some(axum::extract::Extension(Arc::new(info))),
            None,
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![certificate.to_vec()];
        let accepted = userinfo_handler_get_with_certificate(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
            Some(axum::extract::Extension(Arc::new(info))),
            None,
        )
        .await;
        assert_eq!(accepted.status(), StatusCode::OK);
    }

    /// The `DPoP` authorization scheme on an UNBOUND token makes the proof
    /// mandatory: without a `DPoP` header the request is rejected as
    /// `invalid_dpop_proof` (not served as a Bearer request).
    #[tokio::test]
    async fn userinfo_dpop_scheme_without_proof_rejected() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("DPoP {access_token}").parse().unwrap());
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_dpop_proof");
    }

    /// Only the `Bearer` and `DPoP` scheme keywords split credentials off the
    /// Authorization header; an unrecognized scheme is treated as the bare
    /// token (and fails validation).
    #[tokio::test]
    async fn userinfo_unknown_scheme_is_not_treated_as_bearer() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Token {access_token}").parse().unwrap());
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_token");
    }

    /// A DPoP-BOUND token presented as plain Bearer is a downgrade attempt:
    /// rejected as `invalid_token` (the binding would be silently stripped).
    #[tokio::test]
    async fn userinfo_bound_token_presented_as_bearer_rejected() {
        let state = setup_state().await;
        let key = dpop_key();
        let json = dpop_password_grant(&state, &key).await;
        let access_token = json["access_token"].as_str().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_token");
    }

    /// The full DPoP userinfo path: bound token + `DPoP` scheme + a fresh
    /// proof from the bound key with a matching `ath`.
    #[tokio::test]
    async fn userinfo_dpop_bound_token_with_matching_proof_accepted() {
        let state = setup_state().await;
        let key = dpop_key();
        let json = dpop_password_grant(&state, &key).await;
        let access_token = json["access_token"].as_str().unwrap().to_string();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("DPoP {access_token}").parse().unwrap());
        headers.insert(
            "dpop",
            key.proof("GET", &dpop_htu(&state, "userinfo"), Some(&access_token))
                .parse()
                .unwrap(),
        );
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = extract_json(resp).await;
        assert_eq!(json["sub"], "admin");
    }

    fn certificate_client(
        id: &str,
        identifier: &str,
    ) -> (issuerd_core::Client, rcgen::Certificate) {
        use base64::Engine as _;

        let (_ca, issuer) = crate::tls::tests::certificate_authority();
        let (certificate, _certificate_key) = crate::tls::tests::client_certificate(&issuer, false);
        let mut client = confidential_client(id, identifier, "unused");
        client.client_authenticator_type = ClientAuthenticatorType::ClientX509;
        client.secret = None;
        client.service_accounts_enabled = true;
        let (_, parsed_certificate) =
            x509_parser::parse_x509_certificate(certificate.der().as_ref()).unwrap();
        let public_key = parsed_certificate.public_key().subject_public_key.data.as_ref();
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key[1..33]),
            "y": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key[33..65]),
            "x5c": [base64::engine::general_purpose::STANDARD.encode(certificate.der().as_ref())],
        });
        client.attributes = HashMap::from([
            (
                crate::client_metadata::ATTR_TOKEN_ENDPOINT_AUTH_METHOD.to_string(),
                "self_signed_tls_client_auth".to_string(),
            ),
            (
                crate::mtls::ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS.to_string(),
                "true".to_string(),
            ),
            ("use.jwks.string".to_string(), "true".to_string()),
            ("jwks.string".to_string(), serde_json::json!({"keys": [jwk]}).to_string()),
        ]);
        (client, certificate)
    }

    async fn token_request_with_certificate(
        state: &Arc<ServerState>,
        headers: axum::http::HeaderMap,
        info: Arc<axum_server::tls::TlsInfo>,
        body: &str,
    ) -> Response {
        token_handler_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            Some(axum::extract::Extension(info)),
            None,
            body.to_string(),
        )
        .await
    }

    #[tokio::test]
    async fn public_x509_client_cannot_bypass_certificate_authentication() {
        let state = setup_state().await;
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let mut client = confidential_client("public-x509-uuid", "public-x509", "unused");
        client.public_client = true;
        client.client_authenticator_type = ClientAuthenticatorType::ClientX509;
        state.storage.create_client(&realm.id, &client).await.unwrap();

        let params = HashMap::from([("client_id".to_string(), client.client_id.to_string())]);
        assert!(authenticate_form_client_with_certificate(
            &state, &realm, &params, false, None, None,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn fapi_id_token_signing_failure_fails_refresh_instead_of_omitting_id_token() {
        let state = setup_state().await;
        let mut realm = state.resolve_realm("master").await.unwrap().unwrap();
        let (mut client, certificate) =
            certificate_client("fapi-id-token-uuid", "fapi-id-token-client");
        state.storage.create_client(&realm.id, &client).await.unwrap();
        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![certificate.der().to_vec()];
        let info = Arc::new(info);
        let issued = token_request_with_certificate(
            &state,
            axum::http::HeaderMap::new(),
            info.clone(),
            "grant_type=password&username=admin&password=admin&client_id=fapi-id-token-client&scope=openid",
        )
        .await;
        assert_eq!(issued.status(), StatusCode::OK);
        let issued = extract_json(issued).await;
        let refresh_token = issued["refresh_token"].as_str().unwrap();

        client.attributes.insert(
            issuerd_core::Client::ID_TOKEN_SIGNED_RESPONSE_ALG_ATTRIBUTE.to_string(),
            "RS256".to_string(),
        );
        state.storage.update_client(&realm.id, &client).await.unwrap();
        realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        state.storage.update_realm(&realm).await.unwrap();
        state
            .cache
            .delete(&issuerd_cluster::cache_keys::realm_by_name("master"))
            .await
            .unwrap();

        let response = token_request_with_certificate(
            &state,
            axum::http::HeaderMap::new(),
            info,
            &format!(
                "grant_type=refresh_token&client_id=fapi-id-token-client&refresh_token={refresh_token}"
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let json = extract_json(response).await;
        assert_eq!(json["error"], "server_error");
        assert!(json.get("access_token").is_none());
        assert!(json.get("id_token").is_none());
    }

    #[tokio::test]
    async fn mtls_client_auth_and_dpop_can_bind_the_same_token() {
        let state = setup_state().await;
        let mut realm = state.resolve_realm("master").await.unwrap().unwrap();
        realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        state.storage.update_realm(&realm).await.unwrap();
        state.cache.delete("realm-by-name:master").await.unwrap();

        let (client, certificate) = certificate_client("mixed-client-uuid", "mixed-client");
        state.storage.create_client(&realm.id, &client).await.unwrap();

        let key = dpop_key();
        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![certificate.der().to_vec()];
        let info = Arc::new(info);
        let mut headers = axum::http::HeaderMap::new();
        headers
            .insert("dpop", key.proof("POST", &dpop_htu(&state, "token"), None).parse().unwrap());
        let response = token_handler_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            headers,
            Some(axum::extract::Extension(info.clone())),
            None,
            "grant_type=client_credentials&client_id=mixed-client&scope=openid".to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let tokens = extract_json(response).await;
        assert_eq!(tokens["token_type"], "DPoP");
        let access_token = tokens["access_token"].as_str().unwrap();
        let validated = state.token_service.validate_access_token(access_token).unwrap();
        let confirmation = validated.claims.cnf.as_ref().unwrap();
        assert_eq!(confirmation.jkt, issuerd_token::jwk_thumbprint(&key.jwk).unwrap());
        assert_eq!(
            confirmation.x5t_s256.as_deref(),
            Some(crate::mtls::certificate_thumbprint_sha256(certificate.der()).as_str())
        );

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("DPoP {access_token}").parse().unwrap());
        let missing_proof = userinfo_handler_get_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers.clone(),
            Some(axum::extract::Extension(info.clone())),
            None,
        )
        .await;
        assert_eq!(missing_proof.status(), StatusCode::UNAUTHORIZED);
        headers.insert(
            "dpop",
            key.proof("GET", &dpop_htu(&state, "userinfo"), Some(access_token))
                .parse()
                .unwrap(),
        );
        let missing_certificate = userinfo_handler_get_with_certificate(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(missing_certificate.status(), StatusCode::UNAUTHORIZED);
        headers.insert(
            "dpop",
            key.proof("GET", &dpop_htu(&state, "userinfo"), Some(access_token))
                .parse()
                .unwrap(),
        );
        let accepted = userinfo_handler_get_with_certificate(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
            Some(axum::extract::Extension(info)),
            None,
        )
        .await;
        assert_eq!(accepted.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn token_exchange_preserves_both_sender_constraints() {
        let state = setup_state().await;
        let realm = state.resolve_realm("master").await.unwrap().unwrap();
        let (mut client, certificate) =
            certificate_client("exchange-client-uuid", "exchange-client");
        client.attributes.insert(
            crate::routes::token_exchange::CLIENT_TOKEN_EXCHANGE_ATTRIBUTE.to_string(),
            "true".to_string(),
        );
        state.storage.create_client(&realm.id, &client).await.unwrap();

        let key = dpop_key();
        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![certificate.der().to_vec()];
        let info = Arc::new(info);
        let mut headers = axum::http::HeaderMap::new();
        headers
            .insert("dpop", key.proof("POST", &dpop_htu(&state, "token"), None).parse().unwrap());
        let issued = token_request_with_certificate(
            &state,
            headers,
            info,
            "grant_type=client_credentials&client_id=exchange-client&scope=openid",
        )
        .await;
        assert_eq!(issued.status(), StatusCode::OK);
        let issued = extract_json(issued).await;
        let subject_token = issued["access_token"].as_str().unwrap();
        let thumbprint = crate::mtls::certificate_thumbprint_sha256(certificate.der());
        let jkt = issuerd_token::jwk_thumbprint(&key.jwk).unwrap();
        let request = TokenRequest::parse(&HashMap::from([
            ("grant_type".to_string(), GrantType::TokenExchange.as_str().to_string()),
            ("subject_token".to_string(), subject_token.to_string()),
            (
                "subject_token_type".to_string(),
                issuerd_protocol::token::TOKEN_TYPE_ACCESS_TOKEN.to_string(),
            ),
        ]))
        .unwrap();

        let rejected = crate::routes::token_exchange::token_exchange_grant(
            &state,
            &realm,
            &client,
            &request,
            &"127.0.0.1".parse().unwrap(),
            Some(&jkt),
            Some("different-certificate"),
            None,
        )
        .await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(rejected).await["error"], "invalid_grant");

        let accepted = crate::routes::token_exchange::token_exchange_grant(
            &state,
            &realm,
            &client,
            &request,
            &"127.0.0.1".parse().unwrap(),
            Some(&jkt),
            Some(&thumbprint),
            None,
        )
        .await;
        assert_eq!(accepted.status(), StatusCode::OK);
        let accepted = extract_json(accepted).await;
        let exchanged = state
            .token_service
            .validate_access_token(accepted["access_token"].as_str().unwrap())
            .unwrap();
        let confirmation = exchanged.claims.cnf.unwrap();
        assert_eq!(confirmation.jkt, jkt);
        assert_eq!(confirmation.x5t_s256.as_deref(), Some(thumbprint.as_str()));
    }

    #[tokio::test]
    async fn mtls_only_refresh_does_not_require_a_dpop_proof() {
        let state = setup_state().await;
        let mut realm = state.resolve_realm("master").await.unwrap().unwrap();
        realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        state.storage.update_realm(&realm).await.unwrap();
        state.cache.delete("realm-by-name:master").await.unwrap();
        let (client, certificate) = certificate_client("mtls-refresh-uuid", "mtls-refresh-client");
        state.storage.create_client(&realm.id, &client).await.unwrap();
        let user = issuerd_core::service_account::ensure_service_account_user(
            state.storage.as_ref(),
            &realm.id,
            &client,
        )
        .await
        .unwrap();
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let session = make_session(&realm.id, &session_id, &user, false, Vec::new());
        state.storage.create_user_session(&realm.id, &session).await.unwrap();
        let thumbprint = crate::mtls::certificate_thumbprint_sha256(certificate.der());
        let confirmation = confirmation_for_refresh(&realm, None, Some(&thumbprint));
        let refresh = state
            .token_manager
            .issue_refresh_token_with_resource_and_confirmation(
                &user,
                &client,
                &realm,
                &session_id,
                &["openid".to_string()],
                false,
                confirmation,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(refresh.claims.cnf.as_ref().unwrap().jkt.is_empty());

        let mut info = axum_server::tls::TlsInfo::default();
        info.peer_certificates = vec![certificate.der().to_vec()];
        let response = token_request_with_certificate(
            &state,
            axum::http::HeaderMap::new(),
            Arc::new(info),
            &format!(
                "grant_type=refresh_token&refresh_token={}&client_id=mtls-refresh-client",
                refresh.token
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let tokens = extract_json(response).await;
        assert_eq!(tokens["token_type"], "Bearer");
        let validated = state
            .token_service
            .validate_access_token(tokens["access_token"].as_str().unwrap())
            .unwrap();
        let confirmation = validated.claims.cnf.unwrap();
        assert!(confirmation.jkt.is_empty());
        assert_eq!(confirmation.x5t_s256.as_deref(), Some(thumbprint.as_str()));
    }

    // -- Consumed-entry revalidation (read/consume race) --------------------

    /// Cache wrapper whose `get_and_delete` on `swap_key` returns
    /// `swap_value` instead of the stored entry (which is still consumed) —
    /// simulates a concurrent write landing between a handler's read and its
    /// atomic consume.
    struct SwapOnConsumeCache {
        inner: issuerd_cluster::InMemoryCache,
        swap_key: String,
        swap_value: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::DistributedCache for SwapOnConsumeCache {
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
        async fn get_and_delete(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
            if key == self.swap_key {
                let _ = self.inner.get_and_delete(key).await;
                return Ok(Some(self.swap_value.clone()));
            }
            self.inner.get_and_delete(key).await
        }
        async fn compare_and_swap(
            &self,
            key: &str,
            expected: Option<Vec<u8>>,
            new: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
            self.inner.compare_and_swap(key, expected, new).await
        }
        async fn compare_and_delete(
            &self,
            key: &str,
            expected: Vec<u8>,
        ) -> Result<bool, IssuerdError> {
            if key == self.swap_key {
                self.inner.set(key, self.swap_value.clone(), None).await?;
            }
            self.inner.compare_and_delete(key, expected).await
        }
        async fn create_if_absent(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl: Option<std::time::Duration>,
        ) -> Result<bool, IssuerdError> {
            self.inner.create_if_absent(key, value, ttl).await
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

    async fn state_with_swap_cache(swap_key: String, swap_value: Vec<u8>) -> Arc<ServerState> {
        let config = ServerConfig::default();
        let storage: Arc<dyn issuerd_core::Storage> =
            Arc::new(issuerd_storage::InMemoryStorage::new());
        let cache: Arc<dyn issuerd_core::DistributedCache> = Arc::new(SwapOnConsumeCache {
            inner: issuerd_cluster::InMemoryCache::new(),
            swap_key,
            swap_value,
        });
        Arc::new(ServerState::from_components(&config, storage, cache).await.unwrap())
    }

    fn approved_device_code(device_code: &str) -> DeviceCodeData {
        DeviceCodeData {
            device_code: device_code.to_string(),
            user_code: "WXYZ-1234".to_string(),
            client_id: "admin-cli".to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: Some("admin".to_string()),
            authorized: true,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        }
    }

    /// The entry read by the poller authorizes admin; the entry actually
    /// consumed names a different user — the post-consume revalidation must
    /// reject instead of issuing tokens.
    #[tokio::test]
    async fn token_device_grant_rejects_entry_swapped_before_consume() {
        let legit = approved_device_code("device-race");
        let mut swapped = legit.clone();
        swapped.user_id = Some("other-user".to_string());
        let state = state_with_swap_cache(
            issuerd_cluster::cache_keys::device_code("device-race"),
            serde_json::to_vec(&swapped).unwrap(),
        )
        .await;
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::device_code("device-race"),
                serde_json::to_vec(&legit).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code=device-race",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    fn approved_ciba_entry(auth_req_id: &str, client_identifier: &str) -> CibaAuthReqData {
        CibaAuthReqData {
            resource: None,
            operation: None,
            requested_acr_values: None,
            approval_id: None,
            approval_auth_time: None,
            approval_acr: None,
            approval_amr: None,
            return_to: None,
            poll_interval_secs: 5,
            auth_req_id: auth_req_id.to_string(),
            client_id: client_identifier.to_string(),
            realm_id: "master".to_string(),
            scope: vec!["openid".to_string()],
            user_id: Some("admin".to_string()),
            authorized: true,
            denied: false,
            binding_message: None,
            client_notification_token: None,
            last_polled_at: None,
            expires_at: issuerd_core::Timestamp::now() + time::Duration::seconds(600),
        }
    }

    /// CIBA poll where the entry consumed names a different user than the
    /// entry read: revalidation must reject.
    #[tokio::test]
    async fn token_ciba_grant_rejects_entry_with_swapped_user() {
        let legit = approved_ciba_entry("ciba-race-1", "ciba-race-client");
        let mut swapped = legit.clone();
        swapped.user_id = Some("other-user".to_string());
        let state = state_with_swap_cache(
            issuerd_cluster::cache_keys::ciba_auth_req("ciba-race-1"),
            serde_json::to_vec(&swapped).unwrap(),
        )
        .await;
        let client = confidential_client("ciba-race-uuid", "ciba-race-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-race-1"),
                serde_json::to_vec(&legit).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-race-client&client_secret=s3cr3t&auth_req_id=ciba-race-1",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// CIBA poll where the entry consumed is no longer authorized (a
    /// concurrent state change landed between read and consume):
    /// revalidation must reject.
    #[tokio::test]
    async fn token_ciba_grant_rejects_entry_unauthorized_before_consume() {
        let legit = approved_ciba_entry("ciba-race-2", "ciba-race-client-2");
        let mut swapped = legit.clone();
        swapped.authorized = false;
        let state = state_with_swap_cache(
            issuerd_cluster::cache_keys::ciba_auth_req("ciba-race-2"),
            serde_json::to_vec(&swapped).unwrap(),
        )
        .await;
        let client = confidential_client("ciba-race-uuid-2", "ciba-race-client-2", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-race-2"),
                serde_json::to_vec(&legit).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-race-client-2&client_secret=s3cr3t&auth_req_id=ciba-race-2",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// The device grant's offline detection is an exact scope match: without
    /// `offline_access` the minted session is an online one.
    #[tokio::test]
    async fn token_device_grant_without_offline_scope_creates_online_session() {
        let state = setup_state().await;
        let code_data = approved_device_code("device-online");
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::device_code("device-online"),
                serde_json::to_vec(&code_data).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=admin-cli&device_code=device-online",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let sessions = admin_sessions(&state).await;
        assert!(!sessions.is_empty());
        assert!(
            sessions.iter().all(|s| !s.offline),
            "no offline session without the offline_access scope"
        );
    }

    /// Same for the CIBA grant: no `offline_access` scope, no offline
    /// session.
    #[tokio::test]
    async fn token_ciba_grant_without_offline_scope_creates_online_session() {
        let state = setup_state().await;
        let client = confidential_client("ciba-online-uuid", "ciba-online-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        let entry = approved_ciba_entry("ciba-online-1", "ciba-online-client");
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-online-1"),
                serde_json::to_vec(&entry).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let resp = token_request(
            &state,
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-online-client&client_secret=s3cr3t&auth_req_id=ciba-online-1",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let sessions = admin_sessions(&state).await;
        assert!(!sessions.is_empty());
        assert!(
            sessions.iter().all(|s| !s.offline),
            "no offline session without the offline_access scope"
        );
    }

    /// A user disabled after approving a CIBA request must not redeem it.
    #[tokio::test]
    async fn token_ciba_grant_disabled_user_rejected() {
        let state = setup_state().await;
        let client = confidential_client("ciba-du-uuid", "ciba-du-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        let entry = approved_ciba_entry("ciba-du-1", "ciba-du-client");
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-du-1"),
                serde_json::to_vec(&entry).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();
        disable_master_user(&state, "admin").await;

        let resp = token_request(
            &state,
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-du-client&client_secret=s3cr3t&auth_req_id=ciba-du-1",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_grant");
    }

    /// CIBA poll pacing: a poll within the 5s interval gets `slow_down`; a
    /// poll past it proceeds to the authorization state.
    #[tokio::test]
    async fn token_ciba_grant_poll_pacing() {
        let state = setup_state().await;
        let client = confidential_client("ciba-pace-uuid", "ciba-pace-client", "s3cr3t");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();
        let mut entry = approved_ciba_entry("ciba-pace-1", "ciba-pace-client");
        entry.authorized = false;
        // Last polled well beyond the 5s interval.
        entry.last_polled_at = Some(issuerd_core::Timestamp::now() - time::Duration::seconds(10));
        state
            .cache
            .set(
                &issuerd_cluster::cache_keys::ciba_auth_req("ciba-pace-1"),
                serde_json::to_vec(&entry).unwrap(),
                Some(std::time::Duration::from_secs(600)),
            )
            .await
            .unwrap();

        let body = "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-pace-client&client_secret=s3cr3t&auth_req_id=ciba-pace-1";
        let resp = token_request(&state, body).await;
        assert_eq!(
            extract_json(resp).await["error"],
            "authorization_pending",
            "a poll past the interval proceeds to the authorization state"
        );
        let resp = token_request(&state, body).await;
        assert_eq!(
            extract_json(resp).await["error"],
            "slow_down",
            "an immediate re-poll hits the slow-down gate"
        );
    }

    // -- Realm not_before cutoff semantics ----------------------------------

    async fn set_master_not_before(state: &Arc<ServerState>, not_before: i64) {
        update_master_realm(state, |realm| realm.not_before = not_before).await;
    }

    /// A not_before cutoff in the PAST must not disturb tokens issued after
    /// it: userinfo, introspection and the refresh grant all keep working.
    #[tokio::test]
    async fn not_before_in_the_past_keeps_fresh_tokens_valid() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap().to_string();
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        set_master_not_before(&state, issuerd_core::Timestamp::now().timestamp() - 3600).await;

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "userinfo must serve tokens issued after the cutoff"
        );

        let resp = introspect_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(
            extract_json(resp).await["active"],
            true,
            "introspection must report tokens issued after the cutoff active"
        );

        let resp = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the refresh grant must accept tokens issued after the cutoff"
        );
    }

    /// Tokens issued exactly AT the not_before cutoff are outside the
    /// revocation window (the comparison is strict).
    #[tokio::test]
    async fn not_before_equal_to_token_iat_keeps_tokens_valid() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap().to_string();
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        let access_iat =
            state.token_service.validate_access_token(&access_token).unwrap().claims.iat;
        set_master_not_before(&state, access_iat).await;

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let resp = userinfo_get(&state, headers).await;
        assert_eq!(resp.status(), StatusCode::OK, "iat == not_before is not revoked (userinfo)");

        let resp = introspect_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::http::HeaderMap::new(),
            format!("token={access_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(
            extract_json(resp).await["active"],
            true,
            "iat == not_before is not revoked (introspection)"
        );

        let refresh_iat =
            state.token_service.validate_refresh_token(&refresh_token).unwrap().claims.iat;
        set_master_not_before(&state, refresh_iat).await;
        let resp = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "iat == not_before is not revoked (refresh)");
    }

    // -- Session-less client-credentials token shape -------------------------

    /// Seed a client + its `service-account-{client_id}` user pair; returns
    /// the client and the service-account user.
    async fn seed_service_account_pair(
        state: &Arc<ServerState>,
        identifier: &str,
        service_accounts_enabled: bool,
    ) -> (issuerd_core::Client, issuerd_core::User) {
        let realm_id = RealmId::new("master").unwrap();
        let mut client = confidential_client(&format!("{identifier}-uuid"), identifier, "s3cr3t");
        client.service_accounts_enabled = service_accounts_enabled;
        state.storage.create_client(&realm_id, &client).await.unwrap();
        let user = issuerd_core::service_account::ensure_service_account_user(
            state.storage.as_ref(),
            &realm_id,
            &client,
        )
        .await
        .unwrap();
        (client, user)
    }

    #[tokio::test]
    async fn disabled_service_account_cannot_mint_or_use_client_tokens() {
        let state = setup_state().await;
        let (_client, mut user) = seed_service_account_pair(&state, "disabled-sa", true).await;
        let issued = token_request(
            &state,
            "grant_type=client_credentials&client_id=disabled-sa&client_secret=s3cr3t&scope=openid",
        )
        .await;
        assert_eq!(issued.status(), StatusCode::OK);
        let access_token = extract_json(issued).await["access_token"].as_str().unwrap().to_string();

        user.enabled = false;
        let realm_id = RealmId::new("master").unwrap();
        state.storage.update_user(&realm_id, &user).await.unwrap();
        issuerd_cluster::invalidate::invalidate_user_claims(
            state.cache.as_ref(),
            &realm_id,
            &user.id,
        )
        .await;

        let rejected = token_request(
            &state,
            "grant_type=client_credentials&client_id=disabled-sa&client_secret=s3cr3t&scope=openid",
        )
        .await;
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {access_token}").parse().unwrap());
        let userinfo = userinfo_get(&state, headers).await;
        assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn client_credentials_never_uses_a_squatted_service_account_name() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let mut client = confidential_client("squat-uuid", "squat-client", "s3cr3t");
        client.service_accounts_enabled = true;
        state.storage.create_client(&realm_id, &client).await.unwrap();
        let now = issuerd_core::Timestamp::now();
        let squatter = issuerd_core::User {
            id: issuerd_core::UserId::new("attacker").unwrap(),
            realm_id: realm_id.clone(),
            username: Username::new(client.service_account_username()).unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: std::collections::HashMap::new(),
            required_actions: vec![],
            created_at: now,
            updated_at: now,
        };
        state.storage.create_user(&realm_id, &squatter).await.unwrap();

        let response = token_request(
            &state,
            "grant_type=client_credentials&client_id=squat-client&client_secret=s3cr3t&scope=openid",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = extract_json(response).await;
        let validated = state
            .token_service
            .validate_access_token(body["access_token"].as_str().unwrap())
            .unwrap();
        assert_eq!(validated.claims.sub, client.service_account_user_id());
        assert_ne!(validated.claims.sub, squatter.id);
        let contained = state.storage.get_user(&realm_id, &squatter.id).await.unwrap().unwrap();
        assert!(!contained.enabled);
    }

    /// A service-account client-credentials token (sub = the service-account
    /// user, synthetic never-persisted sid) is session-less by design: the
    /// missing session must NOT invalidate it.
    #[tokio::test]
    async fn session_invalidated_service_account_token_is_not_invalidated() {
        let state = setup_state().await;
        let (_client, sa_user) = seed_service_account_pair(&state, "sa-client", true).await;
        let sid = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let claims = access_claims(sa_user.id.as_ref(), Some(sid), "sa-client");
        assert!(
            !session_invalidated(&state, &claims).await,
            "a service-account token has no stored session by design"
        );
    }

    /// A token shaped like a service-account token but naming a client
    /// WITHOUT service accounts enabled is not a recognized session-less
    /// shape: the missing session invalidates it.
    #[tokio::test]
    async fn session_invalidated_sa_shaped_token_without_sa_client_is_invalidated() {
        let state = setup_state().await;
        let (_client, sa_user) = seed_service_account_pair(&state, "nosa-client", false).await;
        let sid = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let claims = access_claims(sa_user.id.as_ref(), Some(sid), "nosa-client");
        assert!(
            session_invalidated(&state, &claims).await,
            "service_accounts_enabled=false — the shape must not be honored"
        );
    }

    // -- Logout revocation TTL ----------------------------------------------

    /// TokenService stub whose refresh-token validation accepts any token and
    /// reports `exp = now + exp_offset_secs` at validation time —
    /// deterministic remaining-lifetime values for the logout revocation-TTL
    /// gate.
    struct StubTokenService {
        exp_offset_secs: i64,
    }

    impl issuerd_core::TokenService for StubTokenService {
        fn validate_access_token(
            &self,
            _token: &str,
        ) -> Result<issuerd_core::ValidatedAccessToken, IssuerdError> {
            Err(IssuerdError::InvalidToken)
        }
        fn validate_id_token(
            &self,
            _token: &str,
            _client: &issuerd_core::Client,
            _nonce: Option<&str>,
        ) -> Result<issuerd_core::IdTokenClaims, IssuerdError> {
            Err(IssuerdError::InvalidToken)
        }
        fn validate_refresh_token(
            &self,
            _token: &str,
        ) -> Result<issuerd_core::ValidatedRefreshToken, IssuerdError> {
            let now = issuerd_core::Timestamp::now().timestamp();
            Ok(issuerd_core::ValidatedRefreshToken {
                claims: issuerd_core::RefreshTokenClaims {
                    jti: issuerd_core::JwtId::new("stub-jti").unwrap(),
                    iss: issuerd_core::Issuer::new("http://localhost:8080/realms/master").unwrap(),
                    sub: issuerd_core::UserId::new("admin").unwrap(),
                    aud: issuerd_core::Audience::new("admin-cli").unwrap(),
                    exp: now + self.exp_offset_secs,
                    iat: now,
                    typ: issuerd_core::JwtType::Refresh,
                    sid: SessionId::new("stub-sid").unwrap(),
                    scope: Scope::parse("openid"),
                    cnf: None,
                    authorization_details: None,
                    resource: None,
                },
                header: issuerd_core::JwsHeader {
                    alg: issuerd_core::Algorithm::EdDsa,
                    typ: Some(issuerd_core::JwsType::Jwt),
                    kid: issuerd_core::KeyId::new("stub-kid").unwrap(),
                },
            })
        }
        fn validate_id_token_hint(
            &self,
            _token: &str,
        ) -> Result<issuerd_core::IdTokenClaims, IssuerdError> {
            Err(IssuerdError::InvalidToken)
        }
    }

    async fn logout_state_with_stub_tokens(
        cache: Arc<RecordingCache>,
        exp_offset_secs: i64,
    ) -> Arc<ServerState> {
        let config = ServerConfig::default();
        let storage: Arc<dyn issuerd_core::Storage> =
            Arc::new(issuerd_storage::InMemoryStorage::new());
        let mut state = ServerState::from_components(&config, storage, cache).await.unwrap();
        state.token_service = Arc::new(StubTokenService { exp_offset_secs });
        Arc::new(state)
    }

    async fn logout_with_body(state: &Arc<ServerState>, body: String) -> Response {
        logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            body,
        )
        .await
    }

    /// The logout blacklist entry for a presented refresh token is sized from
    /// the token's REMAINING lifetime (exp - now) — no shorter, no longer.
    #[tokio::test]
    async fn logout_blacklists_refresh_token_for_its_remaining_lifetime() {
        let cache = Arc::new(RecordingCache::default());
        let state = logout_state_with_stub_tokens(cache.clone(), 1000).await;

        let resp = logout_with_body(&state, "refresh_token=stub-token".to_string()).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let ttls = cache.set_ttls("revoked_refresh:");
        assert_eq!(ttls.len(), 1, "exactly one blacklist write");
        let ttl = ttls[0].expect("the blacklist write carries a TTL");
        assert!(
            (998..=1000).contains(&ttl.as_secs()),
            "the blacklist TTL must be the token's remaining lifetime (~1000s), got {ttl:?}"
        );
    }

    /// A refresh token with zero remaining lifetime is NOT blacklist-written:
    /// the gate is strict (`> 0`) — the token is already dead.
    #[tokio::test]
    async fn logout_skips_blacklist_for_zero_remaining_lifetime() {
        let cache = Arc::new(RecordingCache::default());
        let state = logout_state_with_stub_tokens(cache.clone(), 0).await;

        let resp = logout_with_body(&state, "refresh_token=stub-token".to_string()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            cache.set_ttls("revoked_refresh:").is_empty(),
            "an already-expired refresh token needs no blacklist entry"
        );
    }

    /// Browser logout with an explicit refresh token (session A) AND an SSO
    /// cookie (session B) destroys BOTH sessions; the cookie session's
    /// destruction is skipped only when it was already destroyed (same id).
    #[tokio::test]
    async fn logout_destroys_both_token_and_cookie_sessions() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let now = issuerd_core::Timestamp::now();

        let (sid_a, _) = sso_cookie_with_times(&state, now, now).await;
        let (sid_b, cookie) = sso_cookie_with_times(&state, now, now).await;
        assert_ne!(sid_a, sid_b);

        let (realm, client, user) = sso_login_fixtures(&state).await;
        let refresh = state
            .token_manager
            .issue_refresh_token_with_resource(
                &user,
                &client,
                &realm,
                &sid_a,
                &["openid".to_string()],
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let resp = logout_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            cookie,
            format!("refresh_token={}", refresh.token),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            state.storage.get_user_session(&realm_id, &sid_a).await.unwrap().is_none(),
            "the refresh token's session is destroyed"
        );
        assert!(
            state.storage.get_user_session(&realm_id, &sid_b).await.unwrap().is_none(),
            "the cookie session is destroyed too"
        );
    }

    // -- Revocation endpoint -------------------------------------------------

    #[tokio::test]
    async fn revoke_with_access_token_hint_still_revokes_refresh_token() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        let resp = revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("token={refresh_token}&token_type_hint=access_token&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.cache.get(&format!("revoked:{refresh_token}")).await.unwrap().is_none());
        assert!(state
            .cache
            .get(&format!("revoked_refresh:{refresh_token}"))
            .await
            .unwrap()
            .is_some());

        let response = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn revoke_rejects_token_owned_by_another_client() {
        let state = setup_state().await;
        let other = confidential_client("rev-other-uuid", "rev-other", "other-secret");
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &other)
            .await
            .unwrap();
        let json = password_grant_tokens(&state).await;
        let access_token = json["access_token"].as_str().unwrap().to_string();

        let resp = revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!(
                "token={access_token}&token_type_hint=access_token&client_id=rev-other&client_secret=other-secret"
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
        assert!(state.cache.get(&format!("revoked:{access_token}")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn revoke_rejects_token_owned_by_another_realm() {
        let state = setup_state().await;
        let other = seed_matching_realm_identities(&state).await;
        let json = password_grant_tokens(&state).await;
        let refresh_token = json["refresh_token"].as_str().unwrap().to_string();

        let resp = revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some(other.name.to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("token={refresh_token}&token_type_hint=refresh_token&client_id=admin-cli"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
        assert!(state
            .cache
            .get(&format!("revoked_refresh:{refresh_token}"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn refresh_replay_revokes_successor_and_session_family() {
        let state = setup_state().await;
        let json = password_grant_tokens(&state).await;
        let original = json["refresh_token"].as_str().unwrap().to_string();
        let session_id = state.token_service.validate_refresh_token(&original).unwrap().claims.sid;

        let rotated = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={original}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::OK);
        let rotated = extract_json(rotated).await;
        let successor = rotated["refresh_token"].as_str().unwrap().to_string();
        let successor_access = rotated["access_token"].as_str().unwrap().to_string();

        let replay = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={original}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        assert!(state
            .storage
            .get_user_session(&RealmId::new("master").unwrap(), &session_id)
            .await
            .unwrap()
            .is_none());

        let descendant = token_request(
            &state,
            &format!("grant_type=refresh_token&refresh_token={successor}&client_id=admin-cli"),
        )
        .await;
        assert_eq!(descendant.status(), StatusCode::BAD_REQUEST);

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {successor_access}").parse().unwrap(),
        );
        let userinfo = userinfo_handler_get(
            State(state),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            headers,
        )
        .await;
        assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn refresh_confirmation_keeps_legacy_dpop_and_certificate_bindings_distinct() {
        let legacy = confirmation_for_refresh(&Realm::default(), Some("dpop-key"), None).unwrap();
        assert_eq!(legacy.jkt, "dpop-key");
        assert_eq!(legacy.x5t_s256, None);
        let mtls = confirmation_for_refresh(&Realm::default(), None, Some("certificate")).unwrap();
        assert!(mtls.jkt.is_empty());
        assert_eq!(mtls.x5t_s256.as_deref(), Some("certificate"));
        let both =
            confirmation_for_refresh(&Realm::default(), Some("dpop-key"), Some("certificate"))
                .unwrap();
        assert_eq!(both.jkt, "dpop-key");
        assert_eq!(both.x5t_s256.as_deref(), Some("certificate"));
        let mut fapi_realm = Realm::default();
        fapi_realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        assert!(confirmation_for_refresh(&fapi_realm, Some("old-dpop-key"), None).is_none());
        assert!(confirmation_for_refresh(&fapi_realm, None, Some("certificate")).is_some());
    }

    #[tokio::test]
    async fn fapi_refresh_retains_sender_constrained_token_without_family_revocation() {
        use issuerd_core::CryptoProvider as _;

        let state = setup_state().await;
        let (mut realm, mut client, user) = sso_login_fixtures(&state).await;
        realm.attributes.insert(
            crate::fapi::REALM_PROFILE_ATTRIBUTE.to_string(),
            "security-profile".to_string(),
        );
        state.storage.update_realm(&realm).await.unwrap();
        state
            .cache
            .delete(&issuerd_cluster::cache_keys::realm_by_name("master"))
            .await
            .unwrap();
        client.public_client = false;
        client.client_authenticator_type = ClientAuthenticatorType::ClientJwt;
        let signer = issuerd_token::RingCryptoProvider::new(issuerd_token::CryptoConfig {
            default_alg: issuerd_core::Algorithm::EdDsa,
            rsa_key_size: 2048,
        })
        .unwrap();
        let jwks = serde_json::to_value(signer.get_public_keys().await.unwrap()).unwrap();
        let kid = jwks["keys"][0]["kid"].as_str().unwrap().to_string();
        client.attributes.insert("use.jwks.string".to_string(), "true".to_string());
        client
            .attributes
            .insert("jwks.string".to_string(), serde_json::to_string(&jwks).unwrap());
        state.storage.update_client(&realm.id, &client).await.unwrap();

        let mut dpop = dpop_key();
        let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
        let now = issuerd_core::Timestamp::now();
        state
            .storage
            .create_user_session(
                &realm.id,
                &issuerd_core::UserSession {
                    id: session_id.clone(),
                    realm_id: realm.id.clone(),
                    user_id: user.id.clone(),
                    login_username: user.username.clone(),
                    auth_method: AuthMethod::Password,
                    remember_me: false,
                    offline: false,
                    ip_address: "127.0.0.1".parse().unwrap(),
                    started: now,
                    last_session_refresh: now,
                    auth_time: now,
                    impersonator: None,
                    clients: vec![],
                },
            )
            .await
            .unwrap();
        let original = state
            .token_manager
            .issue_refresh_token_with_resource_and_confirmation(
                &user,
                &client,
                &realm,
                &session_id,
                &["openid".to_string()],
                false,
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .token;

        for refresh_index in 0..2 {
            if refresh_index > 0 {
                dpop = dpop_key();
            }
            let assertion = signer
                .sign(
                    &serde_json::json!({
                        "iss": client.client_id.as_str(),
                        "sub": client.client_id.as_str(),
                        "aud": "http://localhost:8080/realms/master",
                        "exp": issuerd_core::utils::now_secs() + 240,
                        "iat": issuerd_core::utils::now_secs(),
                        "jti": issuerd_core::utils::generate_id(),
                    })
                    .to_string(),
                    issuerd_core::Algorithm::EdDsa,
                    &issuerd_core::KeyId::new(kid.clone()).unwrap(),
                )
                .await
                .unwrap();
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                "dpop",
                dpop.proof("POST", &dpop_htu(&state, "token"), None).parse().unwrap(),
            );
            let response = token_request_with_headers(
                &state,
                headers,
                &format!(
                    "grant_type=refresh_token&refresh_token={original}&client_id=admin-cli&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = extract_json(response).await;
            assert_eq!(json["refresh_token"], original);
            let access = state
                .token_service
                .validate_access_token(json["access_token"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                access.claims.cnf.unwrap().jkt,
                issuerd_token::jwk_thumbprint(&dpop.jwk).unwrap()
            );
            assert!(state
                .cache
                .get(&format!("revoked_refresh:{original}"))
                .await
                .unwrap()
                .is_none());
            assert!(state
                .storage
                .get_user_session(&realm.id, &session_id)
                .await
                .unwrap()
                .is_some());
        }
    }

    // -- Client authentication for RFC 7009/7662 endpoints -------------------

    async fn revoke_with_client(
        state: &Arc<ServerState>,
        identifier: &str,
        secret: &str,
    ) -> Response {
        revoke_handler(
            State(state.clone()),
            axum::extract::Extension(ResolvedRealm(Some("master".to_string()))),
            axum::extract::Extension(ClientIp("127.0.0.1".parse().unwrap())),
            axum::http::HeaderMap::new(),
            format!("token=some-token&client_id={identifier}&client_secret={secret}"),
        )
        .await
    }

    /// A disabled client must not authenticate — on a cold cache (storage
    /// fallback) nor on a warm one.
    #[tokio::test]
    async fn revoke_disabled_client_rejected_cold_and_warm() {
        let state = setup_state().await;
        let mut client = confidential_client("rev-dis-uuid", "rev-disabled", "s3cr3t");
        client.enabled = false;
        state
            .storage
            .create_client(&RealmId::new("master").unwrap(), &client)
            .await
            .unwrap();

        // Cold cache: the first read loads (and caches) the disabled row.
        let resp = revoke_with_client(&state, "rev-disabled", "s3cr3t").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
        // Warm cache: the cached disabled row must still not authenticate.
        let resp = revoke_with_client(&state, "rev-disabled", "s3cr3t").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(extract_json(resp).await["error"], "invalid_client");
    }

    /// The claims read-model cache answers client authentication on a hit —
    /// the direct storage fallback only runs on a miss. A client row deleted
    /// behind the cache's back (admin deletes precise-delete the entry;
    /// direct storage writes are bounded by the TTL) keeps authenticating.
    #[tokio::test]
    async fn revoke_warm_cache_hit_serves_without_storage() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let client = confidential_client("rev-warm-uuid", "rev-warm", "s3cr3t");
        state.storage.create_client(&realm_id, &client).await.unwrap();

        let resp = revoke_with_client(&state, "rev-warm", "s3cr3t").await;
        assert_eq!(resp.status(), StatusCode::OK, "the first call primes the cache");

        state.storage.delete_client(&realm_id, &client.id).await.unwrap();
        let resp = revoke_with_client(&state, "rev-warm", "s3cr3t").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a warm cache hit must serve without a storage round trip"
        );
    }

    /// The storage fallback re-reads the client when the cached copy does not
    /// authenticate: a client re-enabled behind the cache's back (stale
    /// disabled entry) authenticates via the fallback.
    #[tokio::test]
    async fn revoke_stale_disabled_cache_entry_falls_back_to_storage() {
        let state = setup_state().await;
        let realm_id = RealmId::new("master").unwrap();
        let mut client = confidential_client("rev-stale-uuid", "rev-stale", "s3cr3t");
        client.enabled = false;
        state.storage.create_client(&realm_id, &client).await.unwrap();

        // Prime the cache with the disabled row.
        let resp = revoke_with_client(&state, "rev-stale", "s3cr3t").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Re-enable behind the cache's back (no invalidation).
        client.enabled = true;
        state.storage.update_client(&realm_id, &client).await.unwrap();
        let resp = revoke_with_client(&state, "rev-stale", "s3cr3t").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the storage fallback re-reads the now-enabled client"
        );
    }
}
