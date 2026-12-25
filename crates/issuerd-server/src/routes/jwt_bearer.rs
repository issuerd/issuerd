// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use issuerd_core::{
    AuthMethod, Client, ClientSession, ClientSessionId, EventType, IssuerdError, Realm, SessionId,
    UserId, UserSession,
};
use issuerd_protocol::token::TokenRequest;
use issuerd_token::id_jag::{IdJagRequirements, IdJagValidationError, VerifiedIdJag};
use sha2::Digest;

use crate::{
    routes::oidc::{
        emit_oidc_event, error_response, persist_session, token_response, TokenResponse,
    },
    state::ServerState,
};

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

#[derive(Default)]
struct Audit {
    provider_alias: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    user_id: Option<UserId>,
    session_id: Option<SessionId>,
    reason: Option<&'static str>,
    error: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct AuditError(&'static str);

fn fail(audit: &mut Audit, reason: &'static str, response: Response) -> Response {
    audit.reason = Some(reason);
    audit.error = response.extensions().get::<AuditError>().map(|error| error.0).or_else(|| {
        match response.status() {
            StatusCode::BAD_REQUEST => Some("invalid_grant"),
            StatusCode::SERVICE_UNAVAILABLE => Some("temporarily_unavailable"),
            StatusCode::INTERNAL_SERVER_ERROR => Some("server_error"),
            _ => None,
        }
    });
    response
}

fn oauth_error(status: StatusCode, error: &'static str) -> Response {
    let mut response = (status, Json(serde_json::json!({"error": error}))).into_response();
    response.extensions_mut().insert(AuditError(error));
    response
}

fn server_error(error: issuerd_core::IssuerdError) -> Response {
    let mut response =
        (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response(&error))).into_response();
    response.extensions_mut().insert(AuditError("server_error"));
    response
}

fn temporary_error() -> Response {
    oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
}

pub(crate) async fn jwt_bearer_grant(
    state: &Arc<ServerState>,
    realm: &Realm,
    client: &Client,
    token_req: &TokenRequest,
    ip: &IpAddr,
    dpop_jkt: Option<&str>,
    bind_certificate_thumbprint: Option<&str>,
) -> Response {
    let mut audit = Audit::default();
    let response = jwt_bearer_inner(
        state,
        realm,
        client,
        token_req,
        ip,
        dpop_jkt,
        bind_certificate_thumbprint,
        &mut audit,
    )
    .await;
    let succeeded = response.status() == StatusCode::OK;
    let mut details = HashMap::new();
    details.insert("grant_type".into(), GRANT_TYPE.into());
    details.insert("grant_profile".into(), issuerd_core::id_jag::GRANT_PROFILE.into());
    details.insert("method".into(), "id-jag".into());
    if let Some(alias) = audit.provider_alias {
        details.insert("idp_alias".into(), alias);
    }
    if let Some(resource) = audit.resource {
        details.insert("resource".into(), resource);
    }
    if let Some(scope) = audit.scope {
        details.insert("scope".into(), scope);
    }
    if let Some(reason) = audit.reason {
        details.insert("reason".into(), reason.into());
    }
    emit_oidc_event(
        state,
        &realm.id,
        if succeeded {
            EventType::TokenExchange
        } else {
            EventType::TokenExchangeError
        },
        ip,
        Some(client.id.clone()),
        audit.user_id,
        audit.session_id,
        if succeeded {
            None
        } else {
            audit.error.map(str::to_string)
        },
        details,
    )
    .await;
    response
}

#[allow(clippy::too_many_arguments)]
async fn jwt_bearer_inner(
    state: &Arc<ServerState>,
    realm: &Realm,
    client: &Client,
    token_req: &TokenRequest,
    ip: &IpAddr,
    dpop_jkt: Option<&str>,
    bind_certificate_thumbprint: Option<&str>,
    audit: &mut Audit,
) -> Response {
    let Some(assertion) = token_req.assertion.as_ref().map(|value| value.as_str()) else {
        return fail(
            audit,
            "missing_assertion",
            oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        );
    };
    if token_req.actor_token.is_some() {
        return fail(
            audit,
            "delegation_unsupported",
            oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        );
    }
    let alias = match issuerd_core::id_jag::client_provider_alias(client) {
        Ok(Some(alias)) => alias,
        _ => {
            return fail(
                audit,
                "client_policy",
                oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client"),
            )
        }
    };
    audit.provider_alias = Some(alias.as_str().to_string());
    let provider =
        match state.storage.get_identity_provider_by_alias(&realm.id, alias.as_str()).await {
            Ok(Some(provider)) if provider.enabled => provider,
            Ok(_) => {
                return fail(
                    audit,
                    "provider_policy",
                    oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client"),
                )
            }
            Err(error) => return fail(audit, "provider_lookup", server_error(error)),
        };
    let provider_policy = match issuerd_core::id_jag::provider_policy(&provider) {
        Ok(Some(policy)) => policy,
        _ => {
            return fail(
                audit,
                "provider_policy",
                oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client"),
            )
        }
    };
    let (_algorithm, _kid, issuer) = match issuerd_token::id_jag::provider_hint(assertion) {
        Ok(hint) => hint,
        Err(_) => {
            return fail(audit, "jose", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"))
        }
    };
    if issuer != provider_policy.issuer {
        return fail(audit, "issuer", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    let jwks_url = match crate::broker::resolve_id_jag_jwks_url(state, &realm.id, &provider).await {
        Ok(url) => url,
        Err(_) => return fail(audit, "provider_unavailable", temporary_error()),
    };
    let expected_resource = if state.config.mcp.enabled {
        Some(crate::routes::protected_resource::realm_mcp_resource(
            &state.config.issuer_url,
            realm.name.as_str(),
        ))
    } else {
        None
    };
    let expected_audience =
        issuerd_core::urls::RealmUrlBuilder::new(&state.config.issuer_url, realm.name.as_str())
            .expect("stored realm names form canonical issuers")
            .issuer()
            .to_string();
    let requirements = IdJagRequirements {
        expected_issuer: &provider_policy.issuer,
        expected_audience: &expected_audience,
        expected_client_id: client.client_id.as_ref(),
        expected_resource: expected_resource.as_deref(),
        now_unix: issuerd_core::Timestamp::now().timestamp(),
        leeway_secs: 60,
        max_lifetime_secs: provider_policy.max_assertion_lifetime_secs,
    };
    let jwks =
        match crate::broker::fetch_id_jag_jwks(state, &realm.id, alias.as_str(), &jwks_url, false)
            .await
        {
            Ok(jwks) => jwks,
            Err(_) => return fail(audit, "jwks_unavailable", temporary_error()),
        };
    let verified = match issuerd_token::id_jag::validate_id_jag(assertion, &jwks, &requirements) {
        Ok(verified) => verified,
        Err(IdJagValidationError::UnknownKey) => {
            let fresh = match crate::broker::fetch_id_jag_jwks(
                state,
                &realm.id,
                alias.as_str(),
                &jwks_url,
                true,
            )
            .await
            {
                Ok(jwks) => jwks,
                Err(IssuerdError::InvalidGrant) => {
                    return fail(
                        audit,
                        "unknown_key",
                        oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
                    )
                }
                Err(_) => return fail(audit, "jwks_unavailable", temporary_error()),
            };
            match issuerd_token::id_jag::validate_id_jag(assertion, &fresh, &requirements) {
                Ok(verified) => verified,
                Err(error) => return fail(audit, "validation", validation_error(error)),
            }
        }
        Err(error) => return fail(audit, "validation", validation_error(error)),
    };
    if token_req.resource.is_some() && token_req.resource != verified.resource {
        return fail(
            audit,
            "resource_mismatch",
            oauth_error(StatusCode::BAD_REQUEST, "invalid_target"),
        );
    }
    if verified.dpop_jkt.is_some() && verified.dpop_jkt.as_deref() != dpop_jkt {
        return fail(audit, "cnf_mismatch", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    if verified.resource.is_some() && state.config.mcp.require_dpop && dpop_jkt.is_none() {
        return fail(audit, "dpop_required", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    if !realm.enabled || (realm.not_before > 0 && realm.not_before > requirements.now_unix) {
        return fail(
            audit,
            "realm_disabled",
            oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        );
    }
    let link = match state
        .storage
        .get_identity_provider_link(&realm.id, alias.as_str(), &verified.subject)
        .await
    {
        Ok(Some(link)) => link,
        Ok(None) => {
            return fail(
                audit,
                "unlinked_subject",
                oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
            )
        }
        Err(error) => return fail(audit, "subject_lookup", server_error(error)),
    };
    let user = match state.storage.get_user(&realm.id, &link.user_id).await {
        Ok(Some(user)) if user.enabled && user.required_actions.is_empty() => user,
        Ok(_) => {
            return fail(
                audit,
                "user_disabled",
                oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
            )
        }
        Err(error) => return fail(audit, "user_lookup", server_error(error)),
    };
    audit.user_id = Some(user.id.clone());
    let scope = match resolve_scope(client, token_req, &verified, state.config.mcp.enabled) {
        Ok(scope) => scope,
        Err(response) => return fail(audit, "scope", response),
    };
    audit.scope = Some(scope.join(" "));
    audit.resource = verified.resource.clone();
    let overlay = match crate::claims::build_claims_overlay(
        state,
        &realm.id,
        Some(client),
        &user,
        scope.as_slice(),
        issuerd_core::ClaimTarget::AccessToken,
    )
    .await
    {
        Ok(overlay) => overlay,
        Err(error) => return fail(audit, "claims", server_error(error)),
    };
    let overlay = crate::claims::bind_resource_aud_overlay(
        Some(overlay),
        client.client_id.as_str(),
        verified.resource.as_deref(),
    );
    let overlay = crate::dpop::bind_cnf_overlay(overlay, dpop_jkt);
    let overlay = crate::mtls::bind_certificate_overlay(overlay, bind_certificate_thumbprint);
    let replay_key =
        replay_key(&realm.id, alias.as_str(), &client.id, &verified.issuer, &verified.jti);
    let replay_ttl = verified.exp.saturating_add(60).saturating_sub(requirements.now_unix);
    if replay_ttl <= 0 {
        return fail(audit, "expired", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    match state
        .cache
        .increment(&replay_key, Some(std::time::Duration::from_secs(replay_ttl as u64)))
        .await
    {
        Ok(1) => {}
        Ok(_) => {
            return fail(audit, "replay", oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"))
        }
        Err(_) => return fail(audit, "replay_state", temporary_error()),
    }
    let now = issuerd_core::Timestamp::now();
    let session_id = SessionId::new(issuerd_core::utils::generate_id()).unwrap();
    let session = UserSession {
        id: session_id.clone(),
        realm_id: realm.id.clone(),
        user_id: user.id.clone(),
        login_username: user.username.clone(),
        ip_address: *ip,
        auth_method: AuthMethod::IdentityProvider,
        remember_me: false,
        offline: false,
        started: now,
        last_session_refresh: now,
        auth_time: now,
        impersonator: None,
        clients: vec![ClientSession {
            id: ClientSessionId::new(issuerd_core::utils::generate_id()).unwrap(),
            client_id: client.id.clone(),
            session_id: session_id.clone(),
            redirect_uri: None,
            state: None,
            auth_method: AuthMethod::IdentityProvider,
            timestamp: now,
        }],
    };
    if let Err(response) = persist_session(state, &realm.id, &session, false).await {
        return fail(audit, "session_persistence", response);
    }
    audit.session_id = Some(session_id.clone());
    let access_token = match state
        .token_manager
        .issue_access_token_with_roles_and_deadline(
            &user,
            client,
            realm,
            scope.as_slice(),
            &session_id,
            None,
            None,
            overlay,
            verified.exp,
        )
        .await
    {
        Ok(token) => token,
        Err(error) => {
            let _ = state.storage.delete_user_session(&realm.id, &session_id).await;
            crate::session_cache::invalidate_session(state, &realm.id, &session_id).await;
            return fail(audit, "issuance", server_error(error));
        }
    };
    let expires_in = access_token.expires_in();
    token_response(TokenResponse {
        access_token: access_token.token,
        token_type: crate::dpop::token_type(dpop_jkt.is_some()),
        expires_in,
        refresh_token: None,
        id_token: None,
        scope: if scope.is_empty() {
            None
        } else {
            Some(scope.join(" "))
        },
        issued_token_type: None,
        authorization_details: None,
        resource: verified.resource,
    })
}

fn validation_error(error: IdJagValidationError) -> Response {
    match error {
        IdJagValidationError::UnknownKey | IdJagValidationError::InvalidGrant => {
            oauth_error(StatusCode::BAD_REQUEST, "invalid_grant")
        }
        IdJagValidationError::InvalidTarget => {
            oauth_error(StatusCode::BAD_REQUEST, "invalid_target")
        }
    }
}

fn resolve_scope(
    client: &Client,
    token_req: &TokenRequest,
    verified: &VerifiedIdJag,
    mcp_enabled: bool,
) -> Result<Vec<String>, Response> {
    let base = verified
        .scope
        .as_deref()
        .map(scope_in_first_occurrence_order)
        .unwrap_or_else(|| client.default_scopes.to_vec());
    if base.iter().chain(token_req.scope.iter()).any(|scope| {
        scope == issuerd_core::MCP_SCOPE_STEP_UP || scope == issuerd_core::OFFLINE_ACCESS_SCOPE
    }) {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_scope"));
    }
    if token_req.scope.iter().any(|scope| !base.contains(scope)) {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_scope"));
    }
    if token_req.scope.iter().any(|scope| {
        !issuerd_core::client_scope_request_permitted_with_mcp(client, scope, mcp_enabled)
    }) {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_scope"));
    }
    let candidate = if token_req.scope.is_empty() {
        base
    } else {
        token_req.scope.to_vec()
    };
    Ok(candidate
        .into_iter()
        .filter(|scope| {
            issuerd_core::client_scope_request_permitted_with_mcp(client, scope, mcp_enabled)
        })
        .collect())
}

fn scope_in_first_occurrence_order(raw: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    raw.split_whitespace()
        .filter(|scope| seen.insert((*scope).to_string()))
        .map(str::to_string)
        .collect()
}

fn replay_key(
    realm: &issuerd_core::RealmId,
    alias: &str,
    client_id: &issuerd_core::ClientId,
    issuer: &str,
    jti: &str,
) -> String {
    let mut input = Vec::with_capacity(issuer.len() + jti.len() + 16);
    input.extend_from_slice(&(issuer.len() as u64).to_be_bytes());
    input.extend_from_slice(issuer.as_bytes());
    input.extend_from_slice(&(jti.len() as u64).to_be_bytes());
    input.extend_from_slice(jti.as_bytes());
    let digest = sha2::Sha256::digest(input);
    let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("id-jag:replay:{}:{}:{}:{digest}", realm.0, alias, client_id.0)
}
