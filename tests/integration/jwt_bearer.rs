// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use issuerd_core::{Algorithm, RoleId, RoleName};
use issuerd_token::crypto_provider::{KeyStore, SigningKey};
use tower::ServiceExt;

use crate::harness::{body_json, jwt_claims, token_path, TestHarness};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ISSUER: &str = "https://idp.example";
const ALIAS: &str = "enterprise";

struct TestIdp {
    key: SigningKey,
}

impl TestIdp {
    fn new() -> Self {
        Self {
            key: KeyStore::generate_key(Algorithm::Rs256, 2048).unwrap(),
        }
    }

    fn jwks(&self) -> serde_json::Value {
        serde_json::json!({"keys": [self.key.public_jwk]})
    }

    fn sign(&self, claims: serde_json::Value) -> String {
        self.sign_with_kid(claims, true)
    }

    fn sign_without_kid(&self, claims: serde_json::Value) -> String {
        self.sign_with_kid(claims, false)
    }

    fn sign_with_kid(&self, claims: serde_json::Value, include_kid: bool) -> String {
        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::RS256,
            typ: Some("oauth-id-jag+jwt".into()),
            kid: include_kid.then(|| self.key.public_jwk.kid.to_string()),
            ..Default::default()
        };
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_der(&self.key.private_der),
        )
        .unwrap()
    }
}

struct Rig {
    state: std::sync::Arc<issuerd_server::state::ServerState>,
    realm: issuerd_core::Realm,
    harness: TestHarness,
    client: issuerd_core::Client,
    user: issuerd_core::User,
    _idp: TestIdp,
    assertion: String,
    assertion_exp: i64,
}

type InjectedBackend = (
    std::sync::Arc<dyn issuerd_core::Storage>,
    std::sync::Arc<dyn issuerd_core::DistributedCache>,
);

async fn rig() -> Rig {
    rig_with_options(false, false, false, None, false).await
}

async fn rig_with_replay_failure(fail_replay: bool) -> Rig {
    rig_with_options(fail_replay, false, false, None, false).await
}

async fn strict_rig() -> Rig {
    rig_with_options(false, true, false, None, false).await
}

async fn rig_with_signing_failure() -> Rig {
    rig_with_options(false, false, true, None, false).await
}

async fn rig_with_backend(storage: InjectedBackend) -> Rig {
    rig_with_options(false, false, false, Some(storage), false).await
}

async fn rig_with_jwks_rotation() -> Rig {
    rig_with_options(false, false, false, None, true).await
}

async fn rig_with_options(
    fail_replay: bool,
    require_dpop: bool,
    signing_failure: bool,
    backend: Option<InjectedBackend>,
    rotate_jwks: bool,
) -> Rig {
    let idp = TestIdp::new();
    let mut broker = issuerd_core::MockBrokerClient::new();
    let jwks = idp.jwks();
    if rotate_jwks {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        broker.expect_get_json().times(2).returning(move |_| {
            let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                Ok(serde_json::json!({"keys": []}))
            } else {
                Ok(jwks.clone())
            }
        });
    } else {
        broker.expect_get_json().times(1).returning(move |_| Ok(jwks.clone()));
    }
    let mut config = crate::harness::test_config();
    config.mcp.enabled = true;
    config.mcp.require_dpop = require_dpop;
    let mut state = match backend {
        Some((storage, cache)) => {
            issuerd_server::state::ServerState::from_components(&config, storage, cache)
                .await
                .unwrap()
        }
        None => issuerd_server::state::ServerState::from_config(&config).await.unwrap(),
    };
    state.broker_client = std::sync::Arc::new(broker);
    if fail_replay {
        state.cache = std::sync::Arc::new(FailReplayCache {
            inner: std::sync::Arc::clone(&state.cache),
        });
    }
    if signing_failure {
        let jwks = state.crypto.get_public_keys().await.unwrap();
        let mut crypto = issuerd_core::MockCryptoProvider::new();
        crypto.expect_sign().times(1).returning(|_, _, _| {
            Err(issuerd_core::IssuerdError::ServerError("injected signing failure".into()))
        });
        state.token_manager = std::sync::Arc::new(issuerd_token::token_manager::TokenManager::new(
            std::sync::Arc::new(crypto),
            config.issuer_url.clone(),
            std::time::Duration::from_secs(60),
            jwks,
        ));
    }
    let state = std::sync::Arc::new(state);
    let harness = TestHarness::with_state(std::sync::Arc::clone(&state));
    let realm = issuerd_core::Realm {
        id: issuerd_core::RealmId::new(issuerd_core::utils::generate_id()).unwrap(),
        name: issuerd_core::RealmName::new("demo").unwrap(),
        display_name: Some(issuerd_core::DisplayName::new("demo").unwrap()),
        enabled: true,
        ..Default::default()
    };
    harness.storage.create_realm(&realm).await.unwrap();
    let now = issuerd_core::Timestamp::now();
    let user = issuerd_core::User {
        id: issuerd_core::UserId::new(issuerd_core::utils::generate_id()).unwrap(),
        realm_id: realm.id.clone(),
        username: issuerd_core::Username::new("alice").unwrap(),
        email: Some(issuerd_core::Email::new("alice@example.com").unwrap()),
        email_verified: true,
        first_name: Some(issuerd_core::DisplayName::new("Test").unwrap()),
        last_name: Some(issuerd_core::DisplayName::new("User").unwrap()),
        enabled: true,
        federation_link: None,
        attributes: Default::default(),
        required_actions: vec![],
        created_at: now,
        updated_at: now,
    };
    harness.storage.create_user(&realm.id, &user).await.unwrap();
    let role = issuerd_core::Role {
        id: RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
        name: RoleName::new("view-realm").unwrap(),
        description: None,
        realm_id: realm.id.clone(),
        client_role: false,
        client_id: None,
        composite: false,
        composites: vec![],
        attributes: Default::default(),
    };
    harness.storage.create_role(&role.realm_id, &role).await.unwrap();
    harness
        .storage
        .add_user_realm_role(&role.realm_id, &user.id, &role.id)
        .await
        .unwrap();

    let realm_id = realm.id.clone();
    harness
        .storage
        .create_identity_provider(
            &realm_id,
            &issuerd_core::IdentityProviderConfig {
                id: issuerd_core::IdentityProviderId::new(issuerd_core::utils::generate_id())
                    .unwrap(),
                alias: issuerd_core::Alias::new(ALIAS).unwrap(),
                provider_id: issuerd_core::ProviderId::Oidc,
                enabled: true,
                config: std::collections::HashMap::from([
                    ("issuer".into(), ISSUER.into()),
                    ("useDiscovery".into(), "false".into()),
                    ("jwksUrl".into(), "https://idp.example/jwks".into()),
                    (issuerd_core::id_jag::IDP_GRANT_ENABLED_CONFIG.into(), "true".into()),
                ]),
            },
        )
        .await
        .unwrap();
    harness
        .storage
        .create_identity_provider_link(
            &realm_id,
            &issuerd_core::IdentityProviderLink {
                user_id: user.id.clone(),
                provider_alias: ALIAS.into(),
                external_subject: "external-subject".into(),
                external_username: Some("alice".into()),
                stored_refresh_token: None,
                created_at: issuerd_core::Timestamp::now(),
            },
        )
        .await
        .unwrap();

    let mut client = issuerd_core::Client {
        id: issuerd_core::ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
        realm_id: realm.id.clone(),
        client_id: issuerd_core::ClientIdentifier::new(format!(
            "client-{}",
            issuerd_core::utils::generate_id()
        ))
        .unwrap(),
        name: Some(issuerd_core::DisplayName::new("Test Client").unwrap()),
        description: None,
        enabled: true,
        protocol: issuerd_core::ClientProtocol::OpenIdConnect,
        public_client: false,
        bearer_only: false,
        client_authenticator_type: issuerd_core::ClientAuthenticatorType::ClientSecret,
        secret: Some(issuerd_core::utils::generate_id()),
        redirect_uris: vec![issuerd_core::RedirectUri::new("http://localhost:8080/cb").unwrap()],
        web_origins: vec![issuerd_core::WebOrigin::new("http://localhost:8080").unwrap()],
        default_scopes: issuerd_core::Scope::parse("openid profile"),
        optional_scopes: issuerd_core::Scope::parse("mcp:read"),
        consent_required: false,
        full_scope_allowed: true,
        service_accounts_enabled: false,
        protocol_mappers: vec![],
        scope_mappings: Default::default(),
        attributes: Default::default(),
    };
    harness.storage.create_client(&realm.id, &client).await.unwrap();
    client
        .attributes
        .insert(issuerd_core::id_jag::CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "true".into());
    client
        .attributes
        .insert(issuerd_core::id_jag::CLIENT_GRANT_IDP_ATTRIBUTE.into(), ALIAS.into());
    harness.storage.update_client(&realm_id, &client).await.unwrap();

    let now = issuerd_core::Timestamp::now().timestamp();
    let assertion_exp = now + 120;
    let assertion = idp.sign(serde_json::json!({
        "iss": ISSUER,
        "sub": "external-subject",
        "aud": "http://localhost:8080/realms/demo",
        "client_id": client.client_id.as_str(),
        "jti": "unique-assertion-id",
        "exp": assertion_exp,
        "iat": now - 10,
        "scope": "mcp:read",
        "resource": "http://localhost:8080/realms/demo/mcp"
    }));
    Rig {
        state,
        realm,
        harness,
        client,
        user,
        _idp: idp,
        assertion,
        assertion_exp,
    }
}

#[tokio::test]
async fn id_jag_token_binds_resource_and_authorizes_real_mcp_read() {
    let rig = rig().await;
    let secret = rig.client.secret.clone().unwrap();
    let client_id = rig.client.client_id.to_string();
    let resp = rig
        .harness
        .post_form(
            &token_path("demo"),
            &[
                ("grant_type", GRANT),
                ("assertion", &rig.assertion),
                ("client_id", &client_id),
                ("client_secret", &secret),
                ("scope", "mcp:read"),
            ],
        )
        .await;
    let status = resp.status();
    assert!(resp.headers().get("set-cookie").is_none());
    let json = body_json(resp).await;
    let events = rig
        .harness
        .storage
        .query_events(
            &rig.realm.id,
            &issuerd_core::EventQuery {
                event_type: Some(issuerd_core::EventType::TokenExchangeError),
                client_id: None,
                user_id: None,
                date_from: None,
                date_to: None,
                pagination: issuerd_core::Pagination::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{} {events:?}", diagnostic_body(json.clone()));
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(json["resource"], "http://localhost:8080/realms/demo/mcp");
    assert!(json["refresh_token"].is_null());
    assert!(json["id_token"].is_null());

    let access_token = json["access_token"].as_str().unwrap().to_string();
    let claims = jwt_claims(&access_token);
    assert_eq!(claims["sub"], rig.user.id.0);
    assert_eq!(claims["azp"], rig.client.client_id.as_str());
    assert_eq!(
        claims["aud"],
        serde_json::json!([
            rig.client.client_id.as_str(),
            "http://localhost:8080/realms/demo/mcp"
        ])
    );
    assert_eq!(claims["resource"], "http://localhost:8080/realms/demo/mcp");
    assert!(claims["exp"].as_i64().unwrap() <= rig.assertion_exp);
    assert_eq!(
        json["expires_in"].as_u64().unwrap() as i64,
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap()
    );

    let response = rig
        .harness
        .app
        .clone()
        .oneshot(rig.harness.add_connect_info(
            Request::builder()
                .method("POST")
                .uri("/realms/demo/mcp")
                .header("host", "localhost:8080")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "tools/call")
                .header("mcp-name", "realm_get")
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(Body::from(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"realm_get","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"integration","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let mcp: serde_json::Value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    assert_eq!(status, StatusCode::OK, "{mcp}");
    assert!(mcp["error"].is_null(), "MCP call failed: {mcp}");

    let resp = rig
        .harness
        .post_form(
            &token_path("demo"),
            &[
                ("grant_type", GRANT),
                ("assertion", &rig.assertion),
                ("client_id", &client_id),
                ("client_secret", &secret),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_grant");
}

async fn resume_rig_with_backend(
    backend: InjectedBackend,
    client: issuerd_core::Client,
    user: issuerd_core::User,
) -> Rig {
    let mut config = crate::harness::test_config();
    config.mcp.enabled = true;
    config.mcp.require_dpop = false;
    let state = std::sync::Arc::new(
        issuerd_server::state::ServerState::from_components(&config, backend.0, backend.1)
            .await
            .unwrap(),
    );
    let realm = state.storage.get_realm(&client.realm_id).await.unwrap().unwrap();
    let harness = TestHarness::with_state(std::sync::Arc::clone(&state));
    Rig {
        state,
        realm,
        harness,
        client,
        user,
        _idp: TestIdp::new(),
        assertion: String::new(),
        assertion_exp: issuerd_core::Timestamp::now().timestamp() + 120,
    }
}

impl Rig {
    fn claims(&self) -> serde_json::Value {
        let now = issuerd_core::Timestamp::now().timestamp();
        serde_json::json!({
            "iss": ISSUER,
            "sub": "external-subject",
            "aud": "http://localhost:8080/realms/demo",
            "client_id": self.client.client_id.as_str(),
            "jti": issuerd_core::utils::generate_id(),
            "exp": now + 120,
            "iat": now - 10,
            "scope": "mcp:read",
            "resource": "http://localhost:8080/realms/demo/mcp"
        })
    }

    async fn redeem(
        &self,
        assertion: &str,
        additional: &[(&str, &str)],
    ) -> axum::response::Response {
        self.redeem_with_proof(assertion, additional, None).await
    }

    async fn redeem_with_proof(
        &self,
        assertion: &str,
        additional: &[(&str, &str)],
        proof: Option<&str>,
    ) -> axum::response::Response {
        let client_id = self.client.client_id.to_string();
        let secret = self.client.secret.clone().unwrap();
        let mut form = vec![
            ("grant_type", GRANT),
            ("assertion", assertion),
            ("client_id", client_id.as_str()),
            ("client_secret", secret.as_str()),
        ];
        form.extend_from_slice(additional);
        let body = serde_urlencoded::to_string(form).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(token_path("demo"))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(proof) = proof {
            request = request.header("dpop", proof);
        }
        self.harness
            .app
            .clone()
            .oneshot(self.harness.add_connect_info(request.body(Body::from(body)).unwrap()))
            .await
            .unwrap()
    }

    async fn successful_token(
        &self,
        claims: serde_json::Value,
        additional: &[(&str, &str)],
    ) -> serde_json::Value {
        let assertion = self._idp.sign(claims);
        let response = self.redeem(&assertion, additional).await;
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(body.clone()));
        body
    }
}

fn diagnostic_body(mut body: serde_json::Value) -> serde_json::Value {
    if let Some(object) = body.as_object_mut() {
        for name in [
            "access_token",
            "refresh_token",
            "id_token",
            "assertion",
            "client_secret",
        ] {
            if object.contains_key(name) {
                object.insert(name.into(), serde_json::json!("<redacted>"));
            }
        }
    }
    body
}

async fn assert_oauth_error(
    response: axum::response::Response,
    status: StatusCode,
    expected: &str,
) {
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(response.headers().get("pragma").unwrap(), "no-cache");
    let actual = response.status();
    let body = body_json(response).await;
    let diagnostic = diagnostic_body(body.clone());
    assert_eq!(actual, status, "{diagnostic}");
    assert_eq!(body["error"], expected, "{diagnostic}");
}

#[tokio::test]
async fn generic_lane_uses_pairwise_local_subject_without_resource() {
    let mut rig = rig().await;
    rig.client.attributes.insert("subject_type".into(), "pairwise".into());
    rig.client
        .attributes
        .insert("sector_identifier_uri".into(), "https://app.example/cb".into());
    let realm_id = rig.realm.id.clone();
    rig.harness.storage.update_client(&realm_id, &rig.client).await.unwrap();
    let realm = rig.harness.storage.get_realm(&realm_id).await.unwrap().unwrap();
    let expected_subject =
        issuerd_token::pairwise::effective_subject(&rig.user, &rig.client, &realm).unwrap();

    let mut claims = rig.claims();
    claims.as_object_mut().unwrap().remove("resource");
    let token = rig.successful_token(claims, &[]).await;
    assert_eq!(token["resource"], serde_json::Value::Null);
    let claims = jwt_claims(token["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], expected_subject.0);
    assert_eq!(claims["aud"], rig.client.client_id.as_str());
    assert_eq!(claims["resource"], serde_json::Value::Null);
    assert_ne!(claims["sub"], "external-subject");
}

#[tokio::test]
async fn scope_and_resource_policy_reject_widening_and_mismatch() {
    let rig = rig().await;
    let response = rig
        .redeem(&rig._idp.sign(rig.claims()), &[("actor_token", "delegation-input")])
        .await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    for (outer, expected) in [
        ("mcp:write", "invalid_scope"),
        ("mcp:step_up", "invalid_scope"),
        ("offline_access", "invalid_scope"),
    ] {
        let response = rig.redeem(&rig._idp.sign(rig.claims()), &[("scope", outer)]).await;
        assert_oauth_error(response, StatusCode::BAD_REQUEST, expected).await;
    }

    let mut unassigned = rig.claims();
    unassigned["scope"] = serde_json::json!("mcp:read email");
    let response = rig.redeem(&rig._idp.sign(unassigned), &[("scope", "email")]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_scope").await;

    let mut reserved = rig.claims();
    reserved["scope"] = serde_json::json!("mcp:read offline_access");
    let response = rig.redeem(&rig._idp.sign(reserved), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_scope").await;

    let mut generic = rig.claims();
    generic.as_object_mut().unwrap().remove("resource");
    let response = rig
        .redeem(
            &rig._idp.sign(generic),
            &[("resource", "http://localhost:8080/realms/demo/mcp")],
        )
        .await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_target").await;

    let mut wrong_resource = rig.claims();
    wrong_resource["resource"] = serde_json::json!("http://localhost:8080/realms/other/mcp");
    let response = rig.redeem(&rig._idp.sign(wrong_resource), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_target").await;
}

#[tokio::test]
async fn omitted_signed_scope_uses_only_assigned_defaults() {
    let rig = rig().await;
    let mut generic = rig.claims();
    generic.as_object_mut().unwrap().remove("resource");
    generic.as_object_mut().unwrap().remove("scope");
    let token = rig.successful_token(generic, &[]).await;
    assert_eq!(token["scope"], "openid profile");

    let response = rig.redeem(&rig._idp.sign(rig.claims()), &[("scope", "email")]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_scope").await;
}

#[tokio::test]
async fn signed_scope_preserves_first_occurrence_order_and_deduplicates() {
    let rig = rig().await;
    let mut claims = rig.claims();
    claims["scope"] = serde_json::json!("mcp:read openid mcp:read profile openid");
    let token = rig.successful_token(claims, &[]).await;
    assert_eq!(token["scope"], "mcp:read openid profile");
    assert_eq!(
        jwt_claims(token["access_token"].as_str().unwrap())["scope"],
        "mcp:read openid profile"
    );
}

#[tokio::test]
async fn unlinked_disabled_and_action_pending_subjects_are_rejected() {
    let rig = rig().await;
    let mut unlinked = rig.claims();
    unlinked["sub"] = serde_json::json!("someone-without-a-link");
    let response = rig.redeem(&rig._idp.sign(unlinked), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    let realm_id = rig.realm.id.clone();
    let mut user = rig.user.clone();
    user.enabled = false;
    rig.harness.storage.update_user(&realm_id, &user).await.unwrap();
    let response = rig.redeem(&rig._idp.sign(rig.claims()), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    user.enabled = true;
    user.required_actions = vec!["VERIFY_EMAIL".to_string()];
    rig.harness.storage.update_user(&realm_id, &user).await.unwrap();
    let response = rig.redeem(&rig._idp.sign(rig.claims()), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;
    assert_eq!(
        rig.harness
            .storage
            .count_sessions(&realm_id, Some(rig.user.id.clone()))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn concurrent_redemption_has_one_winner_and_one_session() {
    let rig = rig().await;
    let assertion = rig._idp.sign(rig.claims());
    let (first, second) = tokio::join!(rig.redeem(&assertion, &[]), rig.redeem(&assertion, &[]));
    let first_status = first.status();
    let second_status = second.status();
    let first_body = body_json(first).await;
    let second_body = body_json(second).await;
    let successes =
        usize::from(first_status == StatusCode::OK) + usize::from(second_status == StatusCode::OK);
    assert_eq!(
        successes,
        1,
        "{} {}",
        diagnostic_body(first_body.clone()),
        diagnostic_body(second_body.clone())
    );
    for (status, body) in [(first_status, first_body), (second_status, second_body)] {
        if status != StatusCode::OK {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["error"], "invalid_grant");
        }
    }
    let realm_id = rig.realm.id.clone();
    assert_eq!(
        rig.harness
            .storage
            .count_sessions(&realm_id, Some(rig.user.id.clone()))
            .await
            .unwrap(),
        1
    );
}

struct FailReplayCache {
    inner: std::sync::Arc<dyn issuerd_core::DistributedCache>,
}

#[async_trait::async_trait]
impl issuerd_core::DistributedCache for FailReplayCache {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, issuerd_core::IssuerdError> {
        self.inner.get(key).await
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<std::time::Duration>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.inner.set(key, value, ttl).await
    }

    async fn delete(&self, key: &str) -> Result<(), issuerd_core::IssuerdError> {
        self.inner.delete(key).await
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<Vec<u8>>,
        new: Vec<u8>,
    ) -> Result<bool, issuerd_core::IssuerdError> {
        self.inner.compare_and_swap(key, expected, new).await
    }

    async fn increment(
        &self,
        key: &str,
        ttl: Option<std::time::Duration>,
    ) -> Result<u64, issuerd_core::IssuerdError> {
        if key.starts_with("id-jag:replay:") {
            return Err(issuerd_core::IssuerdError::TemporarilyUnavailable);
        }
        self.inner.increment(key, ttl).await
    }

    async fn publish(
        &self,
        channel: &str,
        message: Vec<u8>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.inner.publish(channel, message).await
    }

    async fn subscribe(
        &self,
        channel: &str,
        handler: Box<dyn Fn(Vec<u8>) + Send + Sync>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.inner.subscribe(channel, handler).await
    }

    async fn scan_keys(&self, pattern: &str) -> Result<Vec<String>, issuerd_core::IssuerdError> {
        self.inner.scan_keys(pattern).await
    }
}

#[tokio::test]
async fn replay_cache_failure_is_fail_closed_without_a_session() {
    let rig = rig_with_replay_failure(true).await;
    let response = rig.redeem(&rig._idp.sign(rig.claims()), &[]).await;
    assert_oauth_error(response, StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable").await;
    let realm_id = rig.realm.id.clone();
    assert_eq!(
        rig.harness
            .storage
            .count_sessions(&realm_id, Some(rig.user.id.clone()))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn audit_contains_safe_attribution_but_no_assertion_or_subject_material() {
    let rig = rig().await;
    let assertion = rig._idp.sign(rig.claims());
    let response = rig.redeem(&assertion, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = rig
        .harness
        .storage
        .query_events(
            &rig.realm.id,
            &issuerd_core::EventQuery {
                event_type: Some(issuerd_core::EventType::TokenExchange),
                client_id: None,
                user_id: None,
                date_from: None,
                date_to: None,
                pagination: issuerd_core::Pagination::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.user_id, Some(rig.user.id.clone()));
    assert_eq!(event.details.get("idp_alias").map(String::as_str), Some(ALIAS));
    assert_eq!(
        event.details.get("resource").map(String::as_str),
        Some("http://localhost:8080/realms/demo/mcp")
    );
    let serialized = serde_json::to_string(&events).unwrap();
    for forbidden in [
        assertion.as_str(),
        "external-subject",
        rig.client.secret.as_deref().unwrap(),
        "id-jag:replay:",
    ] {
        assert!(!serialized.contains(forbidden), "audit leaked forbidden material");
    }
}

async fn mcp_call(
    rig: &Rig,
    access_token: &str,
    scheme: &str,
    proof_key: Option<&crate::harness::dpop::DpopKey>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method("POST")
        .uri("/realms/demo/mcp")
        .header("host", "localhost:8080")
        .header("mcp-protocol-version", "2025-11-25")
        .header("authorization", format!("{scheme} {access_token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(key) = proof_key {
        let mut options = crate::harness::dpop::ProofOpts::new(
            "POST",
            format!("{}/realms/demo/mcp", rig.harness.base_url),
        );
        options.ath = Some(access_token.to_string());
        request = request.header("dpop", key.proof(&options));
    }
    rig.harness
        .app
        .clone()
        .oneshot(rig.harness.add_connect_info(
            request
                .body(Body::from(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"realm_get","arguments":{}}}).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn signed_dpop_binding_follows_the_four_way_matrix() {
    let rig = rig().await;
    let key = crate::harness::dpop::DpopKey::new();
    let other = crate::harness::dpop::DpopKey::new();
    let proof = crate::harness::dpop::token_proof(&key, &rig.harness, "demo");
    let other_proof = crate::harness::dpop::token_proof(&other, &rig.harness, "demo");

    let mut claims = rig.claims();
    claims["cnf"] = serde_json::json!({"jkt": key.jkt()});
    let response = rig.redeem_with_proof(&rig._idp.sign(claims.clone()), &[], Some(&proof)).await;
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    assert_eq!(token["token_type"], "DPoP");
    let access_claims = jwt_claims(token["access_token"].as_str().unwrap());
    assert_eq!(access_claims["cnf"]["jkt"], key.jkt());

    claims["jti"] = serde_json::json!(issuerd_core::utils::generate_id());
    let response = rig.redeem_with_proof(&rig._idp.sign(claims.clone()), &[], None).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    claims["jti"] = serde_json::json!(issuerd_core::utils::generate_id());
    let response = rig.redeem_with_proof(&rig._idp.sign(claims), &[], Some(&other_proof)).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    let unsigned_binding_proof = crate::harness::dpop::token_proof(&key, &rig.harness, "demo");
    let response = rig
        .redeem_with_proof(&rig._idp.sign(rig.claims()), &[], Some(&unsigned_binding_proof))
        .await;
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    assert_eq!(token["token_type"], "DPoP");
    assert_eq!(jwt_claims(token["access_token"].as_str().unwrap())["cnf"]["jkt"], key.jkt());

    let response = rig.redeem_with_proof(&rig._idp.sign(rig.claims()), &[], None).await;
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    assert_eq!(token["token_type"], "Bearer");
    assert!(jwt_claims(token["access_token"].as_str().unwrap())["cnf"].is_null());
}

#[tokio::test]
async fn strict_dpop_profile_rejects_downgrades_and_enforces_the_bound_key() {
    let rig = strict_rig().await;
    let key = crate::harness::dpop::DpopKey::new();
    let other = crate::harness::dpop::DpopKey::new();
    let response = rig.redeem_with_proof(&rig._idp.sign(rig.claims()), &[], None).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    let proof = crate::harness::dpop::token_proof(&key, &rig.harness, "demo");
    let response = rig.redeem_with_proof(&rig._idp.sign(rig.claims()), &[], Some(&proof)).await;
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    let access_token = token["access_token"].as_str().unwrap();
    assert_eq!(
        mcp_call(&rig, access_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_call(&rig, access_token, "DPoP", Some(&other)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(mcp_call(&rig, access_token, "DPoP", Some(&key)).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn revocation_disable_and_realm_not_before_stop_real_mcp_use() {
    let rig = rig().await;
    let realm_id = rig.realm.id.clone();

    let revoked = rig.successful_token(rig.claims(), &[]).await;
    let revoked_token = revoked["access_token"].as_str().unwrap();
    let client_id = rig.client.client_id.to_string();
    let secret = rig.client.secret.clone().unwrap();
    let response = rig
        .harness
        .post_form(
            "/realms/demo/protocol/openid-connect/revoke",
            &[
                ("token", revoked_token),
                ("client_id", client_id.as_str()),
                ("client_secret", secret.as_str()),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        mcp_call(&rig, revoked_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let ended = rig.successful_token(rig.claims(), &[]).await;
    let ended_token = ended["access_token"].as_str().unwrap();
    let sid =
        issuerd_core::SessionId::new(jwt_claims(ended_token)["sid"].as_str().unwrap()).unwrap();
    rig.harness.storage.delete_user_session(&realm_id, &sid).await.unwrap();
    issuerd_server::session_cache::invalidate_session(&rig.state, &realm_id, &sid).await;
    assert_eq!(
        mcp_call(&rig, ended_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let disabled_user = rig.successful_token(rig.claims(), &[]).await;
    let disabled_user_token = disabled_user["access_token"].as_str().unwrap();
    let mut user = rig.user.clone();
    user.enabled = false;
    rig.harness.storage.update_user(&realm_id, &user).await.unwrap();
    issuerd_cluster::invalidate::invalidate_user_claims(
        rig.harness.cache.as_ref(),
        &realm_id,
        &user.id,
    )
    .await;
    assert_eq!(
        mcp_call(&rig, disabled_user_token, "Bearer", None).await.status(),
        StatusCode::FORBIDDEN
    );
    user.enabled = true;
    rig.harness.storage.update_user(&realm_id, &user).await.unwrap();
    issuerd_cluster::invalidate::invalidate_user_claims(
        rig.harness.cache.as_ref(),
        &realm_id,
        &user.id,
    )
    .await;

    let disabled_client = rig.successful_token(rig.claims(), &[]).await;
    let disabled_client_token = disabled_client["access_token"].as_str().unwrap();
    let mut client = rig.client.clone();
    client.enabled = false;
    rig.harness.storage.update_client(&realm_id, &client).await.unwrap();
    issuerd_cluster::invalidate::invalidate_client_claims(
        rig.harness.cache.as_ref(),
        &realm_id,
        &client.id,
        client.client_id.as_str(),
    )
    .await;
    assert_eq!(
        mcp_call(&rig, disabled_client_token, "Bearer", None).await.status(),
        StatusCode::FORBIDDEN
    );
    client.enabled = true;
    rig.harness.storage.update_client(&realm_id, &client).await.unwrap();
    issuerd_cluster::invalidate::invalidate_client_claims(
        rig.harness.cache.as_ref(),
        &realm_id,
        &client.id,
        client.client_id.as_str(),
    )
    .await;

    let future_realm = rig.successful_token(rig.claims(), &[]).await;
    let future_realm_token = future_realm["access_token"].as_str().unwrap();
    let mut realm = rig.harness.storage.get_realm(&realm_id).await.unwrap().unwrap();
    realm.not_before = issuerd_core::Timestamp::now().timestamp() + 60;
    rig.harness.storage.update_realm(&realm).await.unwrap();
    rig.harness
        .cache
        .delete(&issuerd_cluster::cache_keys::realm_by_name("demo"))
        .await
        .unwrap();
    assert_eq!(
        mcp_call(&rig, future_realm_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn signing_failure_after_session_persistence_cleans_up_and_burns_assertion() {
    let rig = rig_with_signing_failure().await;
    let assertion = rig._idp.sign(rig.claims());
    let response = rig.redeem(&assertion, &[]).await;
    assert_oauth_error(response, StatusCode::INTERNAL_SERVER_ERROR, "server_error").await;
    let realm_id = rig.realm.id.clone();
    assert_eq!(
        rig.harness
            .storage
            .count_sessions(&realm_id, Some(rig.user.id.clone()))
            .await
            .unwrap(),
        0
    );
    let events = rig
        .harness
        .storage
        .query_events(
            &realm_id,
            &issuerd_core::EventQuery {
                event_type: Some(issuerd_core::EventType::TokenExchangeError),
                client_id: None,
                user_id: None,
                date_from: None,
                date_to: None,
                pagination: issuerd_core::Pagination::default(),
            },
        )
        .await
        .unwrap();
    let session_id = events
        .iter()
        .find(|event| event.details.get("reason").map(String::as_str) == Some("issuance"))
        .and_then(|event| event.session_id.as_ref())
        .unwrap();
    assert!(rig
        .harness
        .cache
        .get(&issuerd_cluster::cache_keys::session(realm_id.as_ref(), session_id.as_ref()))
        .await
        .unwrap()
        .is_none());
    let response = rig.redeem(&assertion, &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;
}

#[tokio::test]
async fn mtls_client_authentication_binds_and_enforces_certificate_confirmation() {
    use base64::Engine as _;

    let rig = rig().await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["id-jag-client".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.der().as_ref()).unwrap();
    let public_key = parsed.public_key().subject_public_key.data.as_ref();
    let jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key[1..33]),
        "y": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key[33..65]),
        "x5c": [base64::engine::general_purpose::STANDARD.encode(certificate.der().as_ref())],
    });
    let mut client = rig.client.clone();
    client.client_authenticator_type = issuerd_core::ClientAuthenticatorType::ClientX509;
    client.secret = None;
    client.attributes.extend([
        (
            issuerd_server::client_metadata::ATTR_TOKEN_ENDPOINT_AUTH_METHOD.into(),
            "self_signed_tls_client_auth".into(),
        ),
        (
            issuerd_server::mtls::ATTR_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS.into(),
            "true".into(),
        ),
        ("use.jwks.string".into(), "true".into()),
        ("jwks.string".into(), serde_json::json!({"keys": [jwk]}).to_string()),
    ]);
    let realm_id = rig.realm.id.clone();
    rig.harness.storage.update_client(&realm_id, &client).await.unwrap();
    issuerd_cluster::invalidate::invalidate_client_claims(
        rig.harness.cache.as_ref(),
        &realm_id,
        &client.id,
        client.client_id.as_str(),
    )
    .await;

    let assertion = rig._idp.sign(rig.claims());
    let body = serde_urlencoded::to_string([
        ("grant_type", GRANT),
        ("assertion", assertion.as_str()),
        ("client_id", client.client_id.as_str()),
    ])
    .unwrap();
    let mut info = axum_server::tls::TlsInfo::default();
    info.peer_certificates = vec![certificate.der().to_vec()];
    let info = std::sync::Arc::new(info);
    let mut request = rig.harness.add_connect_info(
        Request::builder()
            .method("POST")
            .uri(token_path("demo"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
    );
    request.extensions_mut().insert(std::sync::Arc::clone(&info));
    request.extensions_mut().insert(issuerd_server::mtls::MtlsTransport {
        allow_self_signed: true,
        alias_port: None,
    });
    let response = rig.harness.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    assert_eq!(token["token_type"], "Bearer");
    let access_token = token["access_token"].as_str().unwrap();
    let expected = issuerd_server::mtls::certificate_thumbprint_sha256(certificate.der());
    assert_eq!(jwt_claims(access_token)["cnf"]["x5t#S256"], expected);
    assert_eq!(
        mcp_call(&rig, access_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let mut request = rig.harness.add_connect_info(
        Request::builder()
            .method("POST")
            .uri("/realms/demo/mcp")
            .header("host", "localhost:8080")
            .header("mcp-protocol-version", "2025-11-25")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"realm_get","arguments":{}}}).to_string(),
            ))
            .unwrap(),
    );
    request.extensions_mut().insert(info);
    request.extensions_mut().insert(issuerd_server::mtls::MtlsTransport {
        allow_self_signed: true,
        alias_port: None,
    });
    let response = rig.harness.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn json_file_prelinks_and_transient_sessions_survive_restart() {
    let path = std::env::temp_dir()
        .join(format!("issuerd-id-jag-{}.json", issuerd_core::utils::generate_id()));
    let _ = std::fs::remove_file(&path);
    let first = rig_with_backend((
        std::sync::Arc::new(issuerd_storage::JsonFileStorage::new(&path).unwrap()),
        std::sync::Arc::new(issuerd_cluster::InMemoryCache::new()),
    ))
    .await;
    let token = first.successful_token(first.claims(), &[]).await;
    let access_token = token["access_token"].as_str().unwrap().to_string();
    let sid =
        issuerd_core::SessionId::new(jwt_claims(&access_token)["sid"].as_str().unwrap()).unwrap();
    let realm_id = first.realm.id.clone();
    let user_id = first.user.id.clone();
    let session = first.harness.storage.get_user_session(&realm_id, &sid).await.unwrap().unwrap();
    assert_eq!(session.auth_method, issuerd_core::AuthMethod::IdentityProvider);
    assert!(!session.offline);
    let client = first.client.clone();
    let user = first.user.clone();
    first.state.storage.close().await;
    drop(first);

    let second = resume_rig_with_backend(
        (
            std::sync::Arc::new(issuerd_storage::JsonFileStorage::new(&path).unwrap()),
            std::sync::Arc::new(issuerd_cluster::InMemoryCache::new()),
        ),
        client,
        user,
    )
    .await;
    assert_eq!(second.user.id, user_id);
    assert!(second
        .harness
        .storage
        .get_identity_provider_link(&realm_id, ALIAS, "external-subject")
        .await
        .unwrap()
        .is_some());
    assert!(second
        .harness
        .storage
        .get_user_session(&realm_id, &sid)
        .await
        .unwrap()
        .is_some());
    assert_eq!(mcp_call(&second, &access_token, "Bearer", None).await.status(), StatusCode::OK);
    second.harness.storage.delete_user_session(&realm_id, &sid).await.unwrap();
    issuerd_server::session_cache::invalidate_session(&second.state, &realm_id, &sid).await;
    assert_eq!(
        mcp_call(&second, &access_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    second.state.storage.close().await;
    drop(second);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn sqlite_redemption_prelinks_sessions_and_revocation_survive_restart() {
    let path = std::env::temp_dir()
        .join(format!("issuerd-id-jag-{}.sqlite", issuerd_core::utils::generate_id()));
    let _ = std::fs::remove_file(&path);
    let storage =
        std::sync::Arc::new(issuerd_storage::SqliteStorage::connect(&path).await.unwrap());
    storage.run_migrations().await.unwrap();
    let first =
        rig_with_backend((storage, std::sync::Arc::new(issuerd_cluster::InMemoryCache::new())))
            .await;
    let token = first.successful_token(first.claims(), &[]).await;
    let access_token = token["access_token"].as_str().unwrap().to_string();
    assert_eq!(mcp_call(&first, &access_token, "Bearer", None).await.status(), StatusCode::OK);
    let sid =
        issuerd_core::SessionId::new(jwt_claims(&access_token)["sid"].as_str().unwrap()).unwrap();
    let realm_id = first.realm.id.clone();
    let client = first.client.clone();
    let user = first.user.clone();
    first.state.storage.close().await;
    drop(first);

    let second = resume_rig_with_backend(
        (
            std::sync::Arc::new(issuerd_storage::SqliteStorage::connect(&path).await.unwrap()),
            std::sync::Arc::new(issuerd_cluster::InMemoryCache::new()),
        ),
        client,
        user,
    )
    .await;
    assert!(second
        .harness
        .storage
        .get_identity_provider_link(&realm_id, ALIAS, "external-subject")
        .await
        .unwrap()
        .is_some());
    assert_eq!(mcp_call(&second, &access_token, "Bearer", None).await.status(), StatusCode::OK);
    second.harness.storage.delete_user_session(&realm_id, &sid).await.unwrap();
    issuerd_server::session_cache::invalidate_session(&second.state, &realm_id, &sid).await;
    assert_eq!(
        mcp_call(&second, &access_token, "Bearer", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    second.state.storage.close().await;
    drop(second);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[tokio::test]
async fn unknown_kid_refresh_is_one_shot_and_not_triggered_by_other_failures() {
    let rig = rig_with_jwks_rotation().await;
    let token = rig.successful_token(rig.claims(), &[]).await;
    assert_eq!(token["token_type"], "Bearer");

    let wrong_key = TestIdp::new();
    let response = rig.redeem(&wrong_key.sign(rig.claims()), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    let missing_kid = rig._idp.sign_without_kid(rig.claims());
    let response = rig.redeem(&missing_kid, &[]).await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(body));

    let unknown_key = TestIdp::new();
    let response = rig.redeem(&unknown_key.sign(rig.claims()), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;
}

#[derive(Clone, Default)]
struct LogBuffer {
    bytes: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

struct LogWriter {
    bytes: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter {
            bytes: std::sync::Arc::clone(&self.bytes),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn formatted_logs_do_not_contain_assertion_subject_replay_or_token_material() {
    let buffer = LogBuffer::default();
    let subscriber =
        tracing_subscriber::fmt().with_ansi(false).with_writer(buffer.clone()).finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let rig = rig().await;
    let mut claims = rig.claims();
    claims["jti"] = serde_json::json!("raw-jti-canary");
    let assertion = rig._idp.sign(claims);
    let response = rig.redeem(&assertion, &[]).await;
    let status = response.status();
    let token = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{}", diagnostic_body(token.clone()));
    let access_token = token["access_token"].as_str().unwrap();
    let events = rig
        .harness
        .storage
        .query_events(
            &rig.realm.id,
            &issuerd_core::EventQuery {
                event_type: Some(issuerd_core::EventType::TokenExchange),
                client_id: None,
                user_id: None,
                date_from: None,
                date_to: None,
                pagination: issuerd_core::Pagination::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    use issuerd_core::EventListener as _;
    issuerd_server::event_listeners::LoggingEventListener
        .on_event(&events[0])
        .await
        .unwrap();
    let output = String::from_utf8(buffer.bytes.lock().unwrap().clone()).unwrap();
    for forbidden in [
        assertion.as_str(),
        access_token,
        "external-subject",
        "raw-jti-canary",
        rig.client.secret.as_deref().unwrap(),
        "id-jag:replay:",
    ] {
        assert!(!output.contains(forbidden), "formatted logs leaked forbidden material");
    }
    assert!(output.contains("event_type=TokenExchange"), "{output}");
}

async fn audit_error(rig: &Rig, reason: &str) -> String {
    let events = rig
        .harness
        .storage
        .query_events(
            &rig.realm.id,
            &issuerd_core::EventQuery {
                event_type: Some(issuerd_core::EventType::TokenExchangeError),
                client_id: None,
                user_id: None,
                date_from: None,
                date_to: None,
                pagination: issuerd_core::Pagination::default(),
            },
        )
        .await
        .unwrap();
    events
        .iter()
        .find(|event| event.details.get("reason").map(String::as_str) == Some(reason))
        .and_then(|event| event.error.clone())
        .unwrap()
}

#[tokio::test]
async fn audit_error_codes_match_scope_target_cache_and_server_failures() {
    let rig = rig().await;
    let response = rig.redeem(&rig._idp.sign(rig.claims()), &[("scope", "openid")]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_scope").await;
    assert_eq!(audit_error(&rig, "scope").await, "invalid_scope");

    let mut claims = rig.claims();
    claims["resource"] = serde_json::json!("http://localhost:8080/realms/other/mcp");
    let response = rig.redeem(&rig._idp.sign(claims), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_target").await;
    assert_eq!(audit_error(&rig, "validation").await, "invalid_target");

    let cache_failure = rig_with_replay_failure(true).await;
    let response = cache_failure
        .redeem(&cache_failure._idp.sign(cache_failure.claims()), &[])
        .await;
    assert_oauth_error(response, StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable").await;
    assert_eq!(audit_error(&cache_failure, "replay_state").await, "temporarily_unavailable");

    let signing_failure = rig_with_signing_failure().await;
    let response = signing_failure
        .redeem(&signing_failure._idp.sign(signing_failure.claims()), &[])
        .await;
    assert_oauth_error(response, StatusCode::INTERNAL_SERVER_ERROR, "server_error").await;
    assert_eq!(audit_error(&signing_failure, "issuance").await, "server_error");
}
