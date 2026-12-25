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
        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::RS256,
            typ: Some("oauth-id-jag+jwt".into()),
            kid: Some(self.key.public_jwk.kid.to_string()),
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
    harness: TestHarness,
    client: issuerd_core::Client,
    user: issuerd_core::User,
    _idp: TestIdp,
    assertion: String,
    assertion_exp: i64,
}

async fn rig() -> Rig {
    rig_with_replay_failure(false).await
}

async fn rig_with_replay_failure(fail_replay: bool) -> Rig {
    let idp = TestIdp::new();
    let mut broker = issuerd_core::MockBrokerClient::new();
    let jwks = idp.jwks();
    broker.expect_get_json().times(1).returning(move |_| Ok(jwks.clone()));
    let mut config = crate::harness::test_config();
    config.mcp.enabled = true;
    config.mcp.require_dpop = false;
    let mut state = issuerd_server::state::ServerState::from_config(&config).await.unwrap();
    state.broker_client = std::sync::Arc::new(broker);
    if fail_replay {
        state.cache = std::sync::Arc::new(FailReplayCache {
            inner: std::sync::Arc::clone(&state.cache),
        });
    }
    let harness = TestHarness::with_state(std::sync::Arc::new(state));
    harness.create_realm("demo").await;
    let user = harness.create_user("demo", "alice", "Password123!").await;
    let role = issuerd_core::Role {
        id: RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
        name: RoleName::new("view-realm").unwrap(),
        description: None,
        realm_id: issuerd_core::RealmId::new("demo").unwrap(),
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

    let realm_id = issuerd_core::RealmId::new("demo").unwrap();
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

    let mut client = harness.create_client("demo", false).await;
    client.optional_scopes = issuerd_core::Scope::parse("mcp:read");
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
            &issuerd_core::RealmId::new("demo").unwrap(),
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
        let client_id = self.client.client_id.to_string();
        let secret = self.client.secret.clone().unwrap();
        let mut form = vec![
            ("grant_type", GRANT),
            ("assertion", assertion),
            ("client_id", client_id.as_str()),
            ("client_secret", secret.as_str()),
        ];
        form.extend_from_slice(additional);
        self.harness.post_form(&token_path("demo"), &form).await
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
    let realm_id = issuerd_core::RealmId::new("demo").unwrap();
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
async fn unlinked_disabled_and_action_pending_subjects_are_rejected() {
    let rig = rig().await;
    let mut unlinked = rig.claims();
    unlinked["sub"] = serde_json::json!("someone-without-a-link");
    let response = rig.redeem(&rig._idp.sign(unlinked), &[]).await;
    assert_oauth_error(response, StatusCode::BAD_REQUEST, "invalid_grant").await;

    let realm_id = issuerd_core::RealmId::new("demo").unwrap();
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
    let realm_id = issuerd_core::RealmId::new("demo").unwrap();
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
    let realm_id = issuerd_core::RealmId::new("demo").unwrap();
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
            &issuerd_core::RealmId::new("demo").unwrap(),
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
