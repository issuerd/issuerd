// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Dynamic client registration (RFC 7591/7592) integration tests.

//! Dynamic client registration (RFC 7591/7592) integration
//! tests (Issuerd-only).
//!
//! Covered: the realm toggle (404 + no discovery advertisement when off),
//! open registration (roundtrip, validation errors, rate limiting),
//! initial-access-token-gated registration (mint/list/revoke via the admin
//! API, count exhaustion), registration-access-token CRUD with rotation on
//! update, an end-to-end check that a registered client works at the
//! token endpoint, and the open-endpoint payload policy (stripped
//! attributes, forced service-account-off, redirect-URI scheme allowlist,
//! web-origin wildcard rejection — all still honored on the token-gated
//! and admin paths).

use axum::http::StatusCode;

use crate::harness::{body_json as json_body, TestHarness};

fn registrations_path(realm: &str, provider: &str) -> String {
    format!("/realms/{realm}/clients-registrations/{provider}")
}

fn registration_client_path(realm: &str, client_id: &str) -> String {
    format!("/realms/{realm}/clients-registrations/openid-connect/{client_id}")
}

fn initial_access_path(realm: &str) -> String {
    format!("/admin/realms/{realm}/clients-initial-access")
}

/// Enable dynamic client registration on the realm.
async fn enable_registration(harness: &TestHarness, realm: &issuerd_core::Realm) {
    let mut realm = realm.clone();
    realm.attributes.insert(
        issuerd_core::Realm::DYNAMIC_CLIENT_REGISTRATION_ATTRIBUTE.to_string(),
        "true".to_string(),
    );
    harness.storage.update_realm(&realm).await.unwrap();
}

/// PUT a JSON body with a bearer token, accepting body before token.
async fn put_json_auth(
    harness: &TestHarness,
    path: &str,
    body: serde_json::Value,
    token: &str,
) -> axum::response::Response {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("PUT")
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap()
}

/// Mint an initial access token via the admin API; returns the response JSON.
async fn mint_initial_access(
    harness: &TestHarness,
    realm: &str,
    expiration: u64,
    count: u32,
) -> serde_json::Value {
    let admin_token = harness.get_admin_token("master", "admin", "admin").await;
    let resp = harness
        .post_json_auth(
            &initial_access_path(realm),
            &admin_token,
            serde_json::json!({"expiration": expiration, "count": count}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    json_body(resp).await
}

/// Register a client at the open endpoint; asserts 201 and returns the body.
async fn register_open_ok(harness: &TestHarness, realm: &str) -> serde_json::Value {
    let resp = harness
        .post_json(
            &registrations_path(realm, "default"),
            serde_json::json!({
                "name": "Registered App",
                "redirect_uris": ["http://localhost:8080/cb"],
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    json_body(resp).await
}

// ---------------------------------------------------------------------------
// Toggle + discovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disabled_realm_returns_404_and_no_discovery_advertisement() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-off").await;

    // Every registration endpoint 404s while the toggle is off.
    for (method, path) in [
        ("POST", registrations_path(realm.name.as_ref(), "default")),
        ("POST", registrations_path(realm.name.as_ref(), "openid-connect")),
        ("GET", registration_client_path(realm.name.as_ref(), "whatever")),
        ("PUT", registration_client_path(realm.name.as_ref(), "whatever")),
        ("DELETE", registration_client_path(realm.name.as_ref(), "whatever")),
    ] {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(&path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp = harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }

    // Discovery does not advertise a registration endpoint.
    let resp = harness
        .get(&format!("/realms/{}/.well-known/openid-configuration", realm.name))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    assert!(json.get("registration_endpoint").is_none());
}

#[tokio::test]
async fn enabled_realm_advertises_registration_endpoint() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-on").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .get(&format!("/realms/{}/.well-known/openid-configuration", realm.name))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    assert_eq!(
        json["registration_endpoint"].as_str().unwrap(),
        format!("{}/realms/{}/clients-registrations/openid-connect", harness.base_url, realm.id)
    );
}

// ---------------------------------------------------------------------------
// Open registration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_registration_roundtrip() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-open").await;
    enable_registration(&harness, &realm).await;

    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().expect("client_id assigned");
    let secret = json["secret"].as_str().expect("confidential by default");
    assert!(!secret.is_empty());
    let registration_token = json["registrationAccessToken"]
        .as_str()
        .expect("registration access token present");

    // The client exists in storage with the realm's default scopes seeded
    // (create_realm seeds the built-in scope tables: profile/email/roles
    // default, the rest optional).
    let client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new(client_id).unwrap(),
        )
        .await
        .unwrap()
        .expect("registered client persisted");
    let default_scopes: Vec<String> = client.default_scopes.to_vec();
    for scope in ["profile", "email", "roles"] {
        assert!(default_scopes.contains(&scope.to_string()), "missing default scope {scope}");
    }

    // GET with the registration access token echoes the same token and
    // shows the secret.
    let resp = harness
        .get_auth(&registration_client_path(realm.name.as_ref(), client_id), registration_token)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    assert_eq!(json["registrationAccessToken"].as_str().unwrap(), registration_token);
    assert_eq!(json["secret"].as_str().unwrap(), secret);
    assert_eq!(json["name"].as_str().unwrap(), "Registered App");
}

#[tokio::test]
async fn open_registration_explicit_client_id_and_conflict() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-conflict").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"client_id": "my-app", "redirect_uris": ["http://localhost/cb"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Re-registering the same client_id is rejected.
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"client_id": "my-app", "redirect_uris": ["http://localhost/cb"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = json_body(resp).await;
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn open_registration_validation_errors() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-invalid").await;
    enable_registration(&harness, &realm).await;

    // Malformed redirect URI → invalid_redirect_uri.
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"redirect_uris": ["not a uri at all::"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = json_body(resp).await;
    assert_eq!(json["error"], "invalid_redirect_uri");

    // Body that is not a client representation → invalid_client_metadata.
    let resp = harness
        .post_json(&registrations_path(realm.name.as_ref(), "default"), serde_json::json!(["nope"]))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = json_body(resp).await;
    assert_eq!(json["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn open_registration_is_rate_limited() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-rate").await;
    enable_registration(&harness, &realm).await;

    // 50 registrations per hour per IP succeed; the 51st trips the limit.
    for _ in 0..50 {
        register_open_ok(&harness, realm.name.as_ref()).await;
    }
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"name": "One Too Many"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let json = json_body(resp).await;
    assert_eq!(json["error"], "rate_limited");
}

// ---------------------------------------------------------------------------
// Token-gated registration (initial access tokens)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_gated_registration_requires_initial_access_token() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-gated").await;
    enable_registration(&harness, &realm).await;

    // No token at all.
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            serde_json::json!({"name": "App"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(axum::http::header::WWW_AUTHENTICATE));

    // Garbage token.
    let resp = harness
        .post_json_auth(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            "not-a-real-token",
            serde_json::json!({"name": "App"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_gated_registration_roundtrip_and_count_exhaustion() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-token").await;
    enable_registration(&harness, &realm).await;

    // Mint a single-use initial access token via the admin API.
    let minted = mint_initial_access(&harness, realm.name.as_ref(), 3600, 1).await;
    let token_id = minted["id"].as_str().unwrap().to_string();
    let token = minted["token"].as_str().expect("raw token returned once").to_string();
    assert_eq!(minted["count"], 1);
    assert_eq!(minted["remaining_count"], 1);

    // First registration succeeds.
    let resp = harness
        .post_json_auth(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            &token,
            serde_json::json!({"name": "Token App", "redirect_uris": ["http://localhost/cb"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let json = json_body(resp).await;
    assert!(json["registrationAccessToken"].as_str().is_some());

    // Second use is rejected (count exhausted).
    let resp = harness
        .post_json_auth(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            &token,
            serde_json::json!({"name": "Second App"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // The admin list shows the token without raw material and with no uses
    // remaining.
    let admin_token = harness.get_admin_token("master", "admin", "admin").await;
    let resp = harness.get_auth(&initial_access_path(realm.name.as_ref()), &admin_token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let list = json_body(resp).await;
    let entry = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == token_id)
        .expect("minted token listed");
    assert!(entry.get("token").is_none());
    assert_eq!(entry["remaining_count"], 0);
}

#[tokio::test]
async fn revoked_initial_access_token_is_rejected() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-revoke").await;
    enable_registration(&harness, &realm).await;

    let minted = mint_initial_access(&harness, realm.name.as_ref(), 0, 0).await;
    let token_id = minted["id"].as_str().unwrap().to_string();
    let token = minted["token"].as_str().unwrap().to_string();

    let admin_token = harness.get_admin_token("master", "admin", "admin").await;
    let resp = harness
        .delete_auth(
            &format!("{}/{}", initial_access_path(realm.name.as_ref()), token_id),
            &admin_token,
        )
        .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = harness
        .post_json_auth(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            &token,
            serde_json::json!({"name": "App"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn initial_access_admin_endpoints_require_admin_auth() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-admin-auth").await;

    let resp = harness
        .post_json(&initial_access_path(realm.name.as_ref()), serde_json::json!({"count": 1}))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = harness.get(&initial_access_path(realm.name.as_ref())).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Registration access token CRUD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registration_access_token_crud_with_rotation() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-crud").await;
    enable_registration(&harness, &realm).await;

    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let secret = json["secret"].as_str().unwrap().to_string();
    let token = json["registrationAccessToken"].as_str().unwrap().to_string();

    // Wrong / absent registration access tokens are rejected uniformly.
    let resp = harness
        .get_auth(&registration_client_path(realm.name.as_ref(), &client_id), "wrong-token")
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = harness.get(&registration_client_path(realm.name.as_ref(), &client_id)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // PUT renames the client; the secret is preserved across the update
    // (the body omits it) and the registration access token rotates.
    let resp = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), &client_id),
        serde_json::json!({"name": "Renamed App", "redirect_uris": ["http://localhost:8080/cb"]}),
        &token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    assert_eq!(json["name"].as_str().unwrap(), "Renamed App");
    assert_eq!(json["secret"].as_str().unwrap(), secret);
    let new_token = json["registrationAccessToken"].as_str().unwrap().to_string();
    assert_ne!(new_token, token);

    // The old token is dead; the new one works.
    let resp = harness
        .get_auth(&registration_client_path(realm.name.as_ref(), &client_id), &token)
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = harness
        .get_auth(&registration_client_path(realm.name.as_ref(), &client_id), &new_token)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // DELETE burns the client and the token.
    let resp = harness
        .delete_auth(&registration_client_path(realm.name.as_ref(), &client_id), &new_token)
        .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let resp = harness
        .get_auth(&registration_client_path(realm.name.as_ref(), &client_id), &new_token)
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// End-to-end: a registered client works at the token endpoint
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registered_client_can_use_client_credentials_grant() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-e2e").await;
    enable_registration(&harness, &realm).await;

    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().unwrap();
    let secret = json["secret"].as_str().unwrap();

    let resp = harness
        .post_form(
            &format!("/realms/{}/protocol/openid-connect/token", realm.name),
            &[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", secret),
            ],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    assert!(json["access_token"].as_str().is_some());
}

// ---------------------------------------------------------------------------
// 2026-09 review hardening: mapper fencing, disable containment, audit trail
// ---------------------------------------------------------------------------

/// Registration must not let an anonymous caller attach protocol mappers —
/// an `oidc-audience-mapper` would mint tokens naming any resource server in
/// the realm (no client-registration policy engine exists). Mappers are
/// silently dropped on create AND update; the admin API still accepts them.
#[tokio::test]
async fn registration_strips_caller_supplied_protocol_mappers() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-mappers").await;
    enable_registration(&harness, &realm).await;

    let mapper = serde_json::json!([{
        "id": "mapper-1",
        "name": "borrowed-audience",
        "mapper_type": "oidc-audience-mapper",
        "config": {"included.client.audience": "some-resource-server"}
    }]);
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "mapper-client",
                "redirect_uris": ["http://localhost:8080/cb"],
                "protocol_mappers": mapper,
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let json = json_body(resp).await;
    let registration_token = json["registrationAccessToken"].as_str().unwrap().to_string();

    let client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new("mapper-client").unwrap(),
        )
        .await
        .unwrap()
        .expect("registered client persisted");
    assert!(
        client.protocol_mappers.is_empty(),
        "caller-supplied mappers must be dropped on create"
    );

    // The update path strips them too.
    let resp = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), "mapper-client"),
        serde_json::json!({
            "client_id": "mapper-client",
            "redirect_uris": ["http://localhost:8080/cb"],
            "protocol_mappers": [{
                "id": "mapper-2",
                "name": "borrowed-audience-2",
                "mapper_type": "oidc-audience-mapper",
                "config": {"included.client.audience": "some-resource-server"}
            }],
        }),
        &registration_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new("mapper-client").unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        client.protocol_mappers.is_empty(),
        "caller-supplied mappers must be dropped on update"
    );
}

/// An admin's `enabled = false` is containment the registrant cannot undo:
/// the registration access token stops authenticating (uniform 401), and no
/// PUT body can flip enablement back.
#[tokio::test]
async fn disabled_registered_client_loses_registration_access() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-disable").await;
    enable_registration(&harness, &realm).await;

    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let registration_token = json["registrationAccessToken"].as_str().unwrap().to_string();

    // Admin disables the client.
    let mut client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new(&client_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    client.enabled = false;
    harness.storage.update_client(&realm.id, &client).await.unwrap();

    // GET / PUT / DELETE with the registration token are all rejected, and a
    // PUT with `"enabled": true` does not re-enable the client.
    let path = registration_client_path(realm.name.as_ref(), &client_id);
    let resp = harness.get_auth(&path, &registration_token).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = put_json_auth(
        &harness,
        &path,
        serde_json::json!({
            "client_id": client_id,
            "enabled": true,
            "redirect_uris": ["http://localhost:8080/cb"],
        }),
        &registration_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let req = axum::http::Request::builder()
        .method("DELETE")
        .uri(&path)
        .header("authorization", format!("Bearer {registration_token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    use tower::ServiceExt;
    let resp = harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new(&client_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!client.enabled, "registration PUT must never flip enablement");
}

/// Enablement is preserved across legitimate registration updates too: a PUT
/// with `"enabled": false` must not let the registrant disable their own
/// client either (only the admin API manages enablement).
#[tokio::test]
async fn registration_update_cannot_flip_enablement_either_way() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-enabled").await;
    enable_registration(&harness, &realm).await;

    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let registration_token = json["registrationAccessToken"].as_str().unwrap().to_string();

    let resp = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), &client_id),
        serde_json::json!({
            "client_id": client_id,
            "enabled": false,
            "redirect_uris": ["http://localhost:8080/cb"],
        }),
        &registration_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let client = harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new(&client_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(client.enabled, "registration PUT must not disable a client");
}

/// The registration lifecycle is audited: create/update/delete through the
/// (unauthenticated) open endpoint must leave an AdminEvent trail.
#[tokio::test]
async fn registration_lifecycle_writes_admin_events() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-audit").await;
    enable_registration(&harness, &realm).await;
    let admin_token = harness.get_admin_token("master", "admin", "admin").await;

    // Create + update + delete via the open endpoint.
    let json = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let registration_token = json["registrationAccessToken"].as_str().unwrap().to_string();

    let resp = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), &client_id),
        serde_json::json!({
            "client_id": client_id,
            "name": "Renamed App",
            "redirect_uris": ["http://localhost:8080/cb"],
        }),
        &registration_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // The registration token rotates on update (RFC 7592 §3).
    let rotated = json_body(resp).await["registrationAccessToken"].as_str().unwrap().to_string();

    let req = axum::http::Request::builder()
        .method("DELETE")
        .uri(registration_client_path(realm.name.as_ref(), &client_id))
        .header("authorization", format!("Bearer {rotated}"))
        .body(axum::body::Body::empty())
        .unwrap();
    use tower::ServiceExt;
    let resp = harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // CREATE + UPDATE + DELETE client events are all in the admin-event log.
    let resp = harness
        .get_auth(&format!("/admin/realms/{}/admin-events", realm.name), &admin_token)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let events = json_body(resp).await;
    let events = events.as_array().unwrap();
    for op in ["CREATE", "UPDATE", "DELETE"] {
        assert!(
            events
                .iter()
                .any(|e| e["operation_type"] == op && e["resource_type"] == "CLIENT"),
            "missing {op} client admin event: {events:?}"
        );
    }
}

#[tokio::test]
async fn open_registration_disabled_allows_legacy_mcp_scope_names() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-mcp-disabled").await;
    enable_registration(&harness, &realm).await;
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "legacy-mcp-client",
                "redirect_uris": ["https://app.example.com/cb"],
                "scope": "openid mcp:write"
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let client = stored_client(&harness, &realm, "legacy-mcp-client").await.unwrap();
    assert!(client.default_scopes.contains("mcp:write"));
}

#[tokio::test]
async fn open_registration_rejects_mcp_scopes_on_create_and_update() {
    let mut config = crate::harness::test_config();
    config.mcp.enabled = true;
    let state = std::sync::Arc::new(
        issuerd_server::state::ServerState::from_config(&config).await.unwrap(),
    );
    let harness = TestHarness::with_state(state);
    let realm = harness.create_realm("dcr-mcp-policy").await;
    enable_registration(&harness, &realm).await;

    for (idx, body) in [
        serde_json::json!({
            "client_id": "mcp-rfc-scope",
            "redirect_uris": ["https://app.example.com/cb"],
            "scope": "openid mcp:write"
        }),
        serde_json::json!({
            "client_id": "mcp-default-list",
            "redirect_uris": ["https://app.example.com/cb"],
            "default_scopes": ["openid", "mcp:read"]
        }),
        serde_json::json!({
            "client_id": "mcp-optional-list",
            "redirect_uris": ["https://app.example.com/cb"],
            "optional_scopes": ["mcp:write"]
        }),
        serde_json::json!({
            "client_id": "mcp-step-up-reserved",
            "redirect_uris": ["https://app.example.com/cb"],
            "optional_scopes": ["mcp:step_up"]
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = harness
            .post_json(&registrations_path(realm.name.as_ref(), "default"), body.clone())
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "case {idx}: {body}");
        assert_eq!(json_body(resp).await["error"], "invalid_client_metadata");
        let client_id = body["client_id"].as_str().unwrap();
        assert!(stored_client(&harness, &realm, client_id).await.is_none());
    }

    let created = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = created["client_id"].as_str().unwrap();
    let registration_token = created["registration_access_token"].as_str().unwrap();
    let resp = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), client_id),
        serde_json::json!({
            "client_id": client_id,
            "redirect_uris": ["http://localhost:8080/cb"],
            "scope": "openid mcp:read"
        }),
        registration_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_client_metadata");
    let stored = stored_client(&harness, &realm, client_id).await.unwrap();
    assert!(!stored
        .default_scopes
        .iter()
        .chain(stored.optional_scopes.iter())
        .any(|scope| issuerd_core::is_mcp_scope_name(scope)));
}

// ---------------------------------------------------------------------------
// Open-endpoint payload policy (2026-10 security review)
// ---------------------------------------------------------------------------

/// The payload an anonymous registrant would use to grab the capabilities
/// the open-endpoint policy denies: caller-controlled JWKS attributes,
/// server-initiated logout URIs, and a service account.
fn policy_probe_body(client_id: &str) -> serde_json::Value {
    serde_json::json!({
        "client_id": client_id,
        "redirect_uris": ["https://app.example.com/cb"],
        "service_accounts_enabled": true,
        "web_origins": ["https://app.example.com"],
        "attributes": {
            "jwks.url": "http://169.254.169.254/latest/meta-data",
            "use.jwks.url": "true",
            "jwks.string": "{\"keys\":[]}",
            "use.jwks.string": "true",
            "backchannel_logout_uri": "https://attacker.example.com/hook",
            "frontchannel_logout_uri": "https://attacker.example.com/logout",
            "custom": "kept"
        }
    })
}

/// Fetch a client by its public client_id straight from storage.
async fn stored_client(
    harness: &TestHarness,
    realm: &issuerd_core::Realm,
    client_id: &str,
) -> Option<issuerd_core::Client> {
    harness
        .storage
        .get_client_by_client_id(
            &realm.id,
            &issuerd_core::ClientIdentifier::new(client_id).unwrap(),
        )
        .await
        .unwrap()
}

/// On the open endpoint the JWKS/logout attributes are stripped,
/// `service_accounts_enabled` is forced off, and benign attributes survive.
#[tokio::test]
async fn open_registration_strips_jwks_and_logout_attributes_and_forces_no_service_account() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-strip").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            policy_probe_body("policy-strip"),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let client = stored_client(&harness, &realm, "policy-strip")
        .await
        .expect("registered client persisted");
    assert!(!client.service_accounts_enabled, "service account must be forced off");
    for key in [
        "jwks.url",
        "use.jwks.url",
        "jwks.string",
        "use.jwks.string",
        "backchannel_logout_uri",
        "frontchannel_logout_uri",
    ] {
        assert!(!client.attributes.contains_key(key), "{key} must be stripped");
    }
    assert_eq!(
        client.attributes.get("custom").map(String::as_str),
        Some("kept"),
        "benign attributes are kept"
    );
}

/// Scriptable redirect-URI schemes and non-loopback plain http are rejected
/// on the open endpoint; the whole registration fails (no partial filtering)
/// and the error names the offending URI.
#[tokio::test]
async fn open_registration_rejects_dangerous_redirect_uri_schemes() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-scheme").await;
    enable_registration(&harness, &realm).await;

    for (idx, uri) in [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "vbscript:msgbox(1)",
        "http://app.example.com/cb",
    ]
    .iter()
    .enumerate()
    {
        let client_id = format!("policy-scheme-{idx}");
        let resp = harness
            .post_json(
                &registrations_path(realm.name.as_ref(), "default"),
                serde_json::json!({
                    "client_id": client_id,
                    "redirect_uris": ["https://app.example.com/cb", uri],
                }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        let json = json_body(resp).await;
        assert_eq!(json["error"], "invalid_redirect_uri", "{uri}");
        assert!(
            json["error_description"].as_str().unwrap().contains(uri),
            "the offending URI must be named: {json}"
        );
        // Rejection is all-or-nothing: the benign URI in the same request
        // must not leave a registered client behind.
        assert!(
            stored_client(&harness, &realm, &client_id).await.is_none(),
            "no partial registration for {uri}"
        );
    }
}

/// https, loopback plain http, and custom-scheme redirect URIs (OIDC
/// native-app practice) all register fine on the open endpoint.
#[tokio::test]
async fn open_registration_allows_https_loopback_http_and_custom_schemes() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-allow").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "policy-allow",
                "redirect_uris": [
                    "https://app.example.com/cb",
                    "http://localhost:8080/cb",
                    "http://127.0.0.1:3000/cb",
                    "http://[::1]:3000/cb",
                    "myapp://callback",
                    "com.example.app:/oauth2redirect"
                ],
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let client = stored_client(&harness, &realm, "policy-allow")
        .await
        .expect("registered client persisted");
    assert_eq!(
        client.redirect_uris.len(),
        6,
        "all allowed URIs are kept: {:?}",
        client.redirect_uris
    );
    assert!(client.redirect_uris.iter().any(|u| u.as_str() == "https://app.example.com/cb"));
    assert!(client.redirect_uris.iter().any(|u| u.as_str() == "http://localhost:8080/cb"));
    assert!(client.redirect_uris.iter().any(|u| u.as_str() == "http://127.0.0.1:3000/cb"));
    assert!(client.redirect_uris.iter().any(|u| u.as_str() == "http://[::1]:3000/cb"));
    assert!(client.redirect_uris.iter().any(|u| u.as_str() == "myapp://callback"));
}

/// The CORS wildcard web origin is rejected on the open endpoint; a concrete
/// origin list is honored.
#[tokio::test]
async fn open_registration_rejects_wildcard_web_origin() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-origin").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "policy-origin",
                "redirect_uris": ["https://app.example.com/cb"],
                "web_origins": ["https://app.example.com", "*"],
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json = json_body(resp).await;
    assert_eq!(json["error"], "invalid_client_metadata");
    assert!(stored_client(&harness, &realm, "policy-origin").await.is_none());

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "policy-origin-ok",
                "redirect_uris": ["https://app.example.com/cb"],
                "web_origins": ["https://app.example.com"],
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let client = stored_client(&harness, &realm, "policy-origin-ok")
        .await
        .expect("registered client persisted");
    assert!(client.web_origins.iter().any(|o| o.as_str() == "https://app.example.com"));
}

/// The token-gated (initial access token) registration path keeps honoring
/// fields outside the global SPIFFE prohibition that open registration strips.
#[tokio::test]
async fn token_gated_registration_honors_full_payload() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-trusted").await;
    enable_registration(&harness, &realm).await;

    let minted = mint_initial_access(&harness, realm.name.as_ref(), 3600, 1).await;
    let token = minted["token"].as_str().unwrap().to_string();

    let mut body = policy_probe_body("policy-trusted");
    body["web_origins"] = serde_json::json!(["*"]);
    body["redirect_uris"] = serde_json::json!(["http://dev.internal.example/cb"]);
    let resp = harness
        .post_json_auth(&registrations_path(realm.name.as_ref(), "openid-connect"), &token, body)
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let client = stored_client(&harness, &realm, "policy-trusted")
        .await
        .expect("registered client persisted");
    assert!(client.service_accounts_enabled, "token-gated path honors the flag");
    assert_eq!(
        client.attributes.get("jwks.url").map(String::as_str),
        Some("http://169.254.169.254/latest/meta-data")
    );
    assert_eq!(
        client.attributes.get("backchannel_logout_uri").map(String::as_str),
        Some("https://attacker.example.com/hook")
    );
    assert!(client.web_origins.iter().any(|o| o.as_str() == "*"));
    assert!(client
        .redirect_uris
        .iter()
        .any(|u| u.as_str() == "http://dev.internal.example/cb"));
}

#[tokio::test]
async fn dcr_rejects_spiffe_methods_and_strips_trust_attributes() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-spiffe").await;
    enable_registration(&harness, &realm).await;

    for (provider, client_id) in [
        ("default", "open-federated"),
        ("openid-connect", "trusted-federated"),
    ] {
        let initial = if provider == "default" {
            None
        } else {
            Some(mint_initial_access(&harness, realm.name.as_ref(), 3600, 10).await)
        };
        let body = serde_json::json!({
            "client_id": client_id,
            "client_authenticator_type": "federated-jwt",
            "public_client": false,
            "attributes": {
                "jwt.credential.issuer": "spire",
                "jwt.credential.sub": "spiffe://example.org/workload"
            }
        });
        let response = match initial {
            Some(token) => {
                harness
                    .post_json_auth(
                        &registrations_path(realm.name.as_ref(), provider),
                        token["token"].as_str().unwrap(),
                        body,
                    )
                    .await
            }
            None => {
                harness
                    .post_json(&registrations_path(realm.name.as_ref(), provider), body)
                    .await
            }
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{provider}");
        assert_eq!(json_body(response).await["error"], "invalid_client_metadata");
        assert!(stored_client(&harness, &realm, client_id).await.is_none());
    }

    let response = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "rfc-spiffe",
                "token_endpoint_auth_method": "spiffe_jwt"
            }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_client_metadata");
    assert!(stored_client(&harness, &realm, "rfc-spiffe").await.is_none());

    let response = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_id": "attribute-spiffe",
                "client_authenticator_type": "client-secret",
                "attributes": {"token_endpoint_auth_method": "spiffe_jwt"}
            }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(stored_client(&harness, &realm, "attribute-spiffe").await.is_none());

    for provider in ["default", "openid-connect"] {
        let client_id = format!("strip-{provider}");
        let body = serde_json::json!({
            "client_id": client_id,
            "attributes": {
                "jwt.credential.issuer": "spire",
                "jwt.credential.sub": "spiffe://example.org/workload",
                "jwt.credential.future": "also stripped",
                "custom": "kept"
            }
        });
        let response = if provider == "default" {
            harness
                .post_json(&registrations_path(realm.name.as_ref(), provider), body)
                .await
        } else {
            let initial = mint_initial_access(&harness, realm.name.as_ref(), 3600, 1).await;
            harness
                .post_json_auth(
                    &registrations_path(realm.name.as_ref(), provider),
                    initial["token"].as_str().unwrap(),
                    body,
                )
                .await
        };
        assert_eq!(response.status(), StatusCode::CREATED, "{provider}");
        let created = json_body(response).await;
        let stored = stored_client(&harness, &realm, &client_id).await.unwrap();
        assert!(!stored.attributes.keys().any(|key| key.starts_with("jwt.credential.")));
        assert_eq!(stored.attributes.get("custom").map(String::as_str), Some("kept"));

        if provider == "default" {
            let update = serde_json::json!({
                "client_id": client_id,
                "attributes": {
                    "jwt.credential.issuer": "attacker-controlled",
                    "jwt.credential.sub": "spiffe://example.org/other",
                    "custom": "updated"
                }
            });
            let response = put_json_auth(
                &harness,
                &registration_client_path(realm.name.as_ref(), &client_id),
                update,
                created["registrationAccessToken"].as_str().unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let updated_registration = json_body(response).await;
            let stored = stored_client(&harness, &realm, &client_id).await.unwrap();
            assert!(!stored.attributes.keys().any(|key| key.starts_with("jwt.credential.")));
            assert_eq!(stored.attributes.get("custom").map(String::as_str), Some("updated"));

            let response = put_json_auth(
                &harness,
                &registration_client_path(realm.name.as_ref(), &client_id),
                serde_json::json!({
                    "client_id": client_id,
                    "client_authenticator_type": "federated-jwt",
                    "attributes": {"jwt.credential.sub": "spiffe://example.org/workload"}
                }),
                updated_registration["registrationAccessToken"].as_str().unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(json_body(response).await["error"], "invalid_client_metadata");
            let stored = stored_client(&harness, &realm, &client_id).await.unwrap();
            assert_eq!(
                stored.client_authenticator_type,
                issuerd_core::ClientAuthenticatorType::ClientSecret
            );
        }
    }
}

#[tokio::test]
async fn dcr_update_and_delete_invalidate_federated_subject_misses() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-spiffe-cache").await;
    enable_registration(&harness, &realm).await;
    let created = register_open_ok(&harness, realm.name.as_ref()).await;
    let client_id = created["client_id"].as_str().unwrap();
    let registration_token = created["registration_access_token"].as_str().unwrap();
    let subject = "spiffe://example.org/dcr-cache";

    let mut federated = stored_client(&harness, &realm, client_id).await.unwrap();
    federated.client_authenticator_type = issuerd_core::ClientAuthenticatorType::FederatedJwt;
    federated.attributes.insert(
        issuerd_core::spiffe::CLIENT_PROVIDER_ALIAS_ATTRIBUTE.to_string(),
        "spire".to_string(),
    );
    federated
        .attributes
        .insert(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE.to_string(), subject.to_string());
    harness.storage.update_client(&realm.id, &federated).await.unwrap();
    let miss_key = issuerd_core::spiffe::spiffe_subject_client_miss_cache_key(&realm.id, subject);
    harness.cache.set(&miss_key, vec![1], None).await.unwrap();

    let response = put_json_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), client_id),
        serde_json::json!({"client_id": client_id, "attributes": {"custom": "updated"}}),
        registration_token,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(harness.cache.get(&miss_key).await.unwrap().is_none());

    let second = register_open_ok(&harness, realm.name.as_ref()).await;
    let second_id = second["client_id"].as_str().unwrap();
    let second_token = second["registration_access_token"].as_str().unwrap();
    let mut second_client = stored_client(&harness, &realm, second_id).await.unwrap();
    second_client.client_authenticator_type = issuerd_core::ClientAuthenticatorType::FederatedJwt;
    second_client.attributes.insert(
        issuerd_core::spiffe::CLIENT_PROVIDER_ALIAS_ATTRIBUTE.to_string(),
        "spire".to_string(),
    );
    second_client
        .attributes
        .insert(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE.to_string(), subject.to_string());
    harness.storage.update_client(&realm.id, &second_client).await.unwrap();
    harness.cache.set(&miss_key, vec![1], None).await.unwrap();
    let response = crate::harness::delete_auth(
        &harness,
        &registration_client_path(realm.name.as_ref(), second_id),
        second_token,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(harness.cache.get(&miss_key).await.unwrap().is_none());
}

/// The admin client-creation path is likewise unaffected by the
/// open-endpoint payload policy.
#[tokio::test]
async fn admin_client_creation_honors_full_payload() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-pol-admin").await;
    let admin_token = harness.get_admin_token("master", "admin", "admin").await;

    let mut body = policy_probe_body("policy-admin");
    body["web_origins"] = serde_json::json!(["*"]);
    let resp = harness
        .post_json_auth(&format!("/admin/realms/{}/clients", realm.name), &admin_token, body)
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let client = stored_client(&harness, &realm, "policy-admin")
        .await
        .expect("admin-created client persisted");
    assert!(client.service_accounts_enabled, "admin path honors the flag");
    assert_eq!(
        client.attributes.get("jwks.url").map(String::as_str),
        Some("http://169.254.169.254/latest/meta-data")
    );
    assert_eq!(
        client.attributes.get("backchannel_logout_uri").map(String::as_str),
        Some("https://attacker.example.com/hook")
    );
    assert!(client.web_origins.iter().any(|o| o.as_str() == "*"));
}

// ---------------------------------------------------------------------------
// RFC 7591/7592 request metadata and response shape
// ---------------------------------------------------------------------------

/// Full RFC 7591 lifecycle: register with RFC metadata → 201 with the RFC
/// response fields and the metadata echo → RFC 7592 read echoes everything
/// (incl. `initiate_login_uri`) → update keeps `client_id_issued_at` →
/// delete burns the client and the token.
#[tokio::test]
async fn rfc7591_registration_lifecycle_with_metadata_echo() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-rfc").await;
    enable_registration(&harness, &realm).await;

    let minted = mint_initial_access(&harness, realm.name.as_ref(), 3600, 5).await;
    let initial_token = minted["token"].as_str().unwrap().to_string();

    let resp = harness
        .post_json_auth(
            &registrations_path(realm.name.as_ref(), "openid-connect"),
            &initial_token,
            serde_json::json!({
                "client_name": "RFC 7591 Client",
                "redirect_uris": ["https://app.example.com/cb"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code", "code id_token"],
                "token_endpoint_auth_method": "private_key_jwt",
                "scope": "openid profile",
                "subject_type": "public",
                "jwks": {"keys": [{"kty": "RSA", "kid": "suite-key", "n": "0vx7agoe", "e": "AQAB"}]},
                "initiate_login_uri": "https://app.example.com/login",
                "post_logout_redirect_uris": ["https://app.example.com/logout-done"],
                "frontchannel_logout_uri": "https://app.example.com/fc-logout",
                "frontchannel_logout_session_required": true,
                "backchannel_logout_uri": "https://app.example.com/bc-logout",
                "backchannel_logout_session_required": false,
                "logo_uri": "https://app.example.com/logo.png",
                "policy_uri": "https://app.example.com/policy",
                "tos_uri": "https://app.example.com/tos",
                "id_token_signed_response_alg": "ES256",
                "userinfo_signed_response_alg": "RS256"
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let json = json_body(resp).await;

    // RFC 7591 §3.2.1 / RFC 7592 response fields.
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let registration_client_uri = json["registration_client_uri"].as_str().unwrap().to_string();
    assert_eq!(
        registration_client_uri,
        format!(
            "{}/realms/{}/clients-registrations/openid-connect/{client_id}",
            harness.base_url, realm.name
        )
    );
    let registration_access_token = json["registration_access_token"]
        .as_str()
        .expect("RFC token spelling")
        .to_string();
    assert_eq!(json["registrationAccessToken"].as_str().unwrap(), registration_access_token);
    let client_id_issued_at = json["client_id_issued_at"].clone();
    assert!(client_id_issued_at.as_i64().unwrap() > 0);
    assert_eq!(json["client_secret_expires_at"], 0);
    // A private_key_jwt client still gets a generated secret (Keycloak
    // parity), echoed under both spellings.
    assert!(json["client_secret"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(json["client_secret"], json["secret"]);

    // Metadata echo on the 201.
    assert_eq!(json["client_name"], "RFC 7591 Client");
    assert_eq!(json["grant_types"], serde_json::json!(["authorization_code", "refresh_token"]));
    assert_eq!(
        json["response_types"],
        serde_json::json!(["code", "code id_token"]),
        "multi-token response types echo intact"
    );
    assert_eq!(json["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(json["scope"], "openid profile");
    assert_eq!(json["subject_type"], "public");
    assert_eq!(json["initiate_login_uri"], "https://app.example.com/login");
    assert_eq!(
        json["post_logout_redirect_uris"],
        serde_json::json!(["https://app.example.com/logout-done"])
    );
    assert_eq!(json["frontchannel_logout_uri"], "https://app.example.com/fc-logout");
    assert_eq!(json["frontchannel_logout_session_required"], true);
    assert_eq!(json["backchannel_logout_uri"], "https://app.example.com/bc-logout");
    assert_eq!(json["backchannel_logout_session_required"], false);
    assert_eq!(json["logo_uri"], "https://app.example.com/logo.png");
    assert_eq!(json["policy_uri"], "https://app.example.com/policy");
    assert_eq!(json["tos_uri"], "https://app.example.com/tos");
    assert_eq!(json["id_token_signed_response_alg"], "ES256");
    assert_eq!(json["userinfo_signed_response_alg"], "RS256");
    assert_eq!(json["jwks"]["keys"][0]["kid"], "suite-key");

    // RFC 7592 read through the returned registration_client_uri: the token
    // is echoed (not rotated) and every registered field comes back.
    let read_path = registration_client_uri
        .strip_prefix(&harness.base_url)
        .expect("same-origin URI");
    let resp = harness.get_auth(read_path, &registration_access_token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let read = json_body(resp).await;
    assert_eq!(read["registration_access_token"], registration_access_token);
    assert_eq!(read["registration_client_uri"], registration_client_uri);
    assert_eq!(read["client_id_issued_at"], client_id_issued_at);
    assert_eq!(read["client_name"], "RFC 7591 Client");
    assert_eq!(read["initiate_login_uri"], "https://app.example.com/login");
    assert_eq!(read["grant_types"], serde_json::json!(["authorization_code", "refresh_token"]));
    assert_eq!(read["response_types"], serde_json::json!(["code", "code id_token"]));
    assert_eq!(read["jwks"]["keys"][0]["kid"], "suite-key");
    assert_eq!(read["backchannel_logout_session_required"], false);

    // RFC 7592 update: the token rotates, the creation stamp survives.
    let resp = put_json_auth(
        &harness,
        read_path,
        serde_json::json!({
            "client_name": "RFC 7591 Client (renamed)",
            "redirect_uris": ["https://app.example.com/cb"],
            "initiate_login_uri": "https://app.example.com/login",
            "tos_uri": "https://app.example.com/tos-v2"
        }),
        &registration_access_token,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let updated = json_body(resp).await;
    assert_eq!(updated["client_name"], "RFC 7591 Client (renamed)");
    assert_eq!(updated["tos_uri"], "https://app.example.com/tos-v2");
    assert_eq!(updated["client_id_issued_at"], client_id_issued_at);
    let rotated = updated["registration_access_token"].as_str().unwrap().to_string();
    assert_ne!(rotated, registration_access_token);

    // The old token is dead; the rotated one reads; DELETE burns both.
    let resp = harness.get_auth(read_path, &registration_access_token).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = harness.get_auth(read_path, &rotated).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = harness.delete_auth(read_path, &rotated).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let resp = harness.get_auth(read_path, &rotated).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// RFC 7591 §3.2.2 validation failures at the registration endpoint.
#[tokio::test]
async fn rfc7591_registration_rejects_invalid_metadata() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-rfc-400").await;
    enable_registration(&harness, &realm).await;

    // Non-https URL metadata → 400 invalid_client_metadata (this is the
    // oidcc-3rd_party-init-login-nohttps case for initiate_login_uri).
    for (field, value) in [
        ("initiate_login_uri", "http://app.example.com/login"),
        ("jwks_uri", "http://app.example.com/jwks.json"),
        ("frontchannel_logout_uri", "http://app.example.com/fc"),
        ("backchannel_logout_uri", "http://app.example.com/bc"),
        ("logo_uri", "http://app.example.com/logo.png"),
        ("policy_uri", "http://app.example.com/policy"),
        ("tos_uri", "http://app.example.com/tos"),
    ] {
        let resp = harness
            .post_json(
                &registrations_path(realm.name.as_ref(), "default"),
                serde_json::json!({
                    "redirect_uris": ["https://app.example.com/cb"],
                    field: value,
                }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{field}");
        assert_eq!(json_body(resp).await["error"], "invalid_client_metadata", "{field}");
    }

    // Unknown grant/response types, a bad subject type, and `none`/symmetric
    // signing algs are rejected with invalid_client_metadata.
    for body in [
        serde_json::json!({"grant_types": ["authorization_code", "made-up-grant"]}),
        serde_json::json!({"response_types": ["code", "code token token"]}),
        serde_json::json!({"subject_type": "weird"}),
        serde_json::json!({"id_token_signed_response_alg": "none"}),
        serde_json::json!({"userinfo_signed_response_alg": "HS256"}),
    ] {
        let resp = harness
            .post_json(&registrations_path(realm.name.as_ref(), "default"), body)
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_client_metadata");
    }

    // post_logout_redirect_uris: syntax errors are invalid_redirect_uri,
    // scheme violations invalid_client_metadata.
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"post_logout_redirect_uris": ["not a url at all"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_redirect_uri");
    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({"post_logout_redirect_uris": ["http://app.example.com/done"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_client_metadata");
}

/// RFC fields on the OPEN endpoint are translated first and then vetted by
/// the open-registration payload policy: caller-controlled JWKS and logout
/// URIs are stripped, the rest of the metadata is honored.
#[tokio::test]
async fn rfc7591_open_registration_applies_payload_policy_after_translation() {
    let harness = TestHarness::new().await;
    let realm = harness.create_realm("dcr-rfc-open").await;
    enable_registration(&harness, &realm).await;

    let resp = harness
        .post_json(
            &registrations_path(realm.name.as_ref(), "default"),
            serde_json::json!({
                "client_name": "Open RFC App",
                "redirect_uris": ["https://app.example.com/cb"],
                "response_types": ["code id_token"],
                "jwks": {"keys": [{"kty": "RSA", "kid": "attacker", "n": "0vx7agoe", "e": "AQAB"}]},
                "jwks_uri": "https://attacker.example.com/jwks",
                "frontchannel_logout_uri": "https://attacker.example.com/fc",
                "backchannel_logout_uri": "https://attacker.example.com/bc",
                "initiate_login_uri": "https://app.example.com/login"
            }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let json = json_body(resp).await;
    let client_id = json["client_id"].as_str().unwrap().to_string();

    // The echo shows the honored metadata and omits the stripped fields.
    assert_eq!(json["client_name"], "Open RFC App");
    assert_eq!(json["response_types"], serde_json::json!(["code id_token"]));
    assert_eq!(json["initiate_login_uri"], "https://app.example.com/login");
    assert!(json.get("jwks").is_none(), "stripped fields are not echoed");
    assert!(json.get("jwks_uri").is_none());
    assert!(json.get("frontchannel_logout_uri").is_none());
    assert!(json.get("backchannel_logout_uri").is_none());

    // Storage agrees: the stripped attributes never landed.
    let client = stored_client(&harness, &realm, &client_id)
        .await
        .expect("registered client persisted");
    for key in [
        "jwks.url",
        "use.jwks.url",
        "jwks.string",
        "use.jwks.string",
        "backchannel_logout_uri",
        "frontchannel_logout_uri",
    ] {
        assert!(!client.attributes.contains_key(key), "{key} must be stripped");
    }
    assert_eq!(
        client.attributes.get("initiate_login_uri").map(String::as_str),
        Some("https://app.example.com/login")
    );
}
