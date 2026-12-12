// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Shared test harness: target abstraction, legacy in-process harness, AD lab connection config.

pub mod dpop;
pub mod issuerd;
pub mod keycloak;
pub mod target;

// Re-export the trait and helpers for convenient use in tests.
#[allow(unused_imports)]
pub use target::{
    for_each_target, ClientInfo, OidcTestTarget, RealmInfo, TestResponse, TokenBundle, UserInfo,
};

/// Opt-in tracing initialization for tests. Call at the top of a test to see
/// `tracing` output interleaved with the test's own output; a no-op when a
/// subscriber is already installed.
#[allow(dead_code)]
pub fn init_test_tracing() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
}

/// Install `aws-lc-rs` as the process-level rustls `CryptoProvider`. The workspace
/// dependency graph enables both `ring` and `aws-lc-rs` rustls features
/// (the latter via `metrics-exporter-prometheus` → `hyper-rustls`), so
/// `rustls::ClientConfig::builder()` cannot auto-detect a provider and panics.
/// The daemon installs `aws-lc-rs` at startup; test binaries that open LDAPS
/// connections without booting a server must do it themselves. Idempotent.
pub fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Poll `done` until it holds, panicking after 5 s. For work that completes
/// after the response, such as the background reset-credentials email.
pub async fn wait_until(mut done: impl FnMut() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition not met within 5 s");
}

/// Exchange an authorization code for tokens and assert success.
pub async fn exchange_code(
    harness: &TestHarness,
    realm: &str,
    client: &issuerd_core::Client,
    code: &str,
) -> serde_json::Value {
    let client_id = client.client_id.to_string();
    let resp = harness
        .post_form(
            &format!("/realms/{realm}/protocol/openid-connect/token"),
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", "http://localhost:8080/cb"),
                ("client_id", &client_id),
                ("client_secret", client.secret.as_deref().unwrap_or("")),
            ],
        )
        .await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// POST arbitrary fields to the browser login endpoint with its flow cookie.
pub async fn submit_login_form(
    harness: &TestHarness,
    realm: &str,
    execution_id: &str,
    params: &[(&str, &str)],
) -> Response {
    let mut all = vec![("execution_id", execution_id)];
    all.extend_from_slice(params);
    harness
        .post_form_with_cookie(
            &format!("/api/v1/auth/login?realm={realm}"),
            &all,
            &TestHarness::flow_cookie(execution_id),
        )
        .await
}

/// POST username and password to the browser login endpoint.
pub async fn submit_username_password(
    harness: &TestHarness,
    realm: &str,
    execution_id: &str,
    username: &str,
    password: &str,
) -> Response {
    submit_login_form(
        harness,
        realm,
        execution_id,
        &[("username", username), ("password", password)],
    )
    .await
}

/// Consume a response body as parsed JSON.
pub async fn body_json(resp: Response) -> serde_json::Value {
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// Consume a response body as a UTF-8 string.
pub async fn body_string(resp: Response) -> String {
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

fn jwt_segment(token: &str, index: usize, description: &str) -> serde_json::Value {
    use base64::Engine as _;

    let segment = token.split('.').nth(index).expect(description);
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(segment).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Decode an arbitrary JWT segment without verifying the signature.
pub fn jwt_part(token: &str, index: usize) -> serde_json::Value {
    jwt_segment(token, index, "JWT segment")
}

/// Decode a JWT payload without verifying the signature.
pub fn jwt_claims(token: &str) -> serde_json::Value {
    jwt_segment(token, 1, "jwt payload segment")
}

/// Decode a JWT header without verifying the signature.
pub fn jwt_header(token: &str) -> serde_json::Value {
    jwt_segment(token, 0, "jwt header segment")
}

/// Sign test claims with HS256 and a client secret.
pub fn sign_hs256(claims: &serde_json::Value, secret: &str) -> String {
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// Run a refresh grant and return its raw status and JSON body.
pub async fn refresh(
    harness: &TestHarness,
    realm: &str,
    client: &issuerd_core::Client,
    refresh_token: &str,
    extra: &[(&str, &str)],
) -> (axum::http::StatusCode, serde_json::Value) {
    let mut params = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client.client_id.as_ref()),
        ("client_secret", client.secret.as_deref().unwrap_or("")),
    ];
    params.extend_from_slice(extra);
    let resp = harness.post_form(&token_path(realm), &params).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

/// GET a path with a raw Cookie header.
pub async fn get_with_cookie(harness: &TestHarness, path: &str, cookie: &str) -> Response {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    harness.app.clone().oneshot(harness.add_connect_info(request)).await.unwrap()
}

/// Return the `Location` header as an owned string.
pub fn location_header(resp: &Response) -> String {
    resp.headers().get("location").unwrap().to_str().unwrap().to_string()
}

/// Build an HTTP client that never follows redirects.
pub fn no_redirect_http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Extract a required query parameter or panic with its name and URL.
pub fn query_param(url: &str, key: &str) -> String {
    TestHarness::extract_query_param(url, key).unwrap_or_else(|| panic!("missing {key} in {url}"))
}

pub fn auth_path(realm: &str) -> String {
    format!("/realms/{realm}/protocol/openid-connect/auth")
}

pub fn token_path(realm: &str) -> String {
    format!("/realms/{realm}/protocol/openid-connect/token")
}

pub fn par_path(realm: &str) -> String {
    format!("/realms/{realm}/protocol/openid-connect/ext/par")
}

pub fn userinfo_path(realm: &str) -> String {
    format!("/realms/{realm}/protocol/openid-connect/userinfo")
}

pub fn introspect_path(realm: &str) -> String {
    format!("/realms/{realm}/protocol/openid-connect/token/introspect")
}

pub fn discovery_path(realm: &str) -> String {
    format!("/realms/{realm}/.well-known/openid-configuration")
}

/// Build the standard authorization query with an optional encoded suffix.
pub fn authz_query(client: &issuerd_core::Client, response_type: &str, extra: &str) -> String {
    format!(
        "response_type={}&client_id={}&redirect_uri=http://localhost:8080/cb&scope=openid&state=s-1{extra}",
        response_type.replace(' ', "%20"),
        client.client_id,
    )
}

/// Parse authorization response parameters from query and fragment channels.
pub fn params_of(location: &str) -> HashMap<String, String> {
    let url = url::Url::parse(location).expect("location is a URL");
    let encoded = [url.query(), url.fragment()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("&");
    url::form_urlencoded::parse(encoded.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Start the standard authorization-code flow and return its execution id.
pub async fn start_auth_flow(harness: &TestHarness, realm: &str, client_id: &str) -> String {
    let auth_path = format!(
        "/realms/{realm}/protocol/openid-connect/auth?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8080/cb&scope=openid&state=xyz"
    );
    let resp = harness.get(&auth_path).await;
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    TestHarness::extract_query_param(location, "execution_id").expect("missing execution_id")
}

/// GET the authorization endpoint with a raw query string.
pub async fn authorize(harness: &TestHarness, realm: &str, query: &str) -> Response {
    harness.get(&format!("{}?{query}", auth_path(realm))).await
}

/// Complete a pending flow through the JSON login API and return its code.
pub async fn browser_login(
    harness: &TestHarness,
    realm: &str,
    location: &str,
    username: &str,
) -> String {
    assert!(location.contains("/login.html"), "expected login redirect, got: {location}");
    let execution_id =
        TestHarness::extract_query_param(location, "execution_id").expect("missing execution_id");
    let login_resp = harness
        .post_json_with_cookie(
            &format!("/api/v1/auth/login?realm={realm}"),
            serde_json::json!({
                "execution_id": execution_id,
                "username": username,
                "password": "Password123!",
            }),
            &TestHarness::flow_cookie(&execution_id),
        )
        .await;
    assert_eq!(login_resp.status(), axum::http::StatusCode::OK);
    let login_json = body_json(login_resp).await;
    login_json["code"].as_str().expect("no code issued").to_string()
}

/// Extract an authorization code from the standard client redirect.
pub fn code_from_redirect(resp: &Response) -> String {
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    assert!(location.starts_with("http://localhost:8080/cb?"), "unexpected: {location}");
    TestHarness::extract_query_param(location, "code").expect("code in redirect")
}

/// Attempt the resource-owner password grant with the standard `openid` scope.
pub async fn password_grant(
    harness: &TestHarness,
    realm: &str,
    client: &issuerd_core::Client,
    username: &str,
    password: &str,
) -> Response {
    let client_id = client.client_id.to_string();
    harness
        .post_form(
            &format!("/realms/{realm}/protocol/openid-connect/token"),
            &[
                ("grant_type", "password"),
                ("client_id", &client_id),
                ("client_secret", client.secret.as_deref().unwrap_or("")),
                ("username", username),
                ("password", password),
                ("scope", "openid"),
            ],
        )
        .await
}

/// Run the password grant with an explicit scope and assert success.
pub async fn password_grant_ok(
    harness: &TestHarness,
    realm: &str,
    client: &issuerd_core::Client,
    username: &str,
    password: &str,
    scope: &str,
) -> serde_json::Value {
    let client_id = client.client_id.to_string();
    let resp = harness
        .post_form(
            &format!("/realms/{realm}/protocol/openid-connect/token"),
            &[
                ("grant_type", "password"),
                ("client_id", &client_id),
                ("client_secret", client.secret.as_deref().unwrap_or("")),
                ("username", username),
                ("password", password),
                ("scope", scope),
            ],
        )
        .await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    body_json(resp).await
}

/// Call UserInfo with a bearer token and assert a JSON success response.
pub async fn userinfo(harness: &TestHarness, realm: &str, access_token: &str) -> serde_json::Value {
    let resp = harness.get_auth(&userinfo_path(realm), access_token).await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    body_json(resp).await
}

/// Authorize through the login page and submit the standard test password.
pub async fn run_password_flow(
    harness: &TestHarness,
    realm: &str,
    query: &str,
    username: &str,
) -> Response {
    let auth_path = format!("/realms/{realm}/protocol/openid-connect/auth");
    let resp = harness.get(&format!("{auth_path}?{query}")).await;
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    let location = resp.headers()["location"].to_str().unwrap().to_string();
    assert!(location.contains("/login.html"), "expected the login page, got: {location}");
    let execution_id =
        TestHarness::extract_query_param(&location, "execution_id").expect("missing execution_id");
    submit_username_password(harness, realm, &execution_id, username, "Password123!").await
}

/// Build the standard `test` realm, confidential client, and Alice fixture.
pub async fn fresh_fixture() -> (TestHarness, issuerd_core::Client) {
    let harness = TestHarness::new().await;
    harness.create_realm("test").await;
    let client = harness.create_client("test", false).await;
    harness.create_user("test", "alice", "Password123!").await;
    (harness, client)
}

async fn json_auth_request(
    method: &str,
    harness: &TestHarness,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> Response {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap()
}

/// PUT a JSON body with a bearer token.
pub async fn put_json_auth(
    harness: &TestHarness,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> Response {
    json_auth_request("PUT", harness, path, token, body).await
}

/// DELETE a JSON body with a bearer token.
pub async fn delete_json_auth(
    harness: &TestHarness,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> Response {
    json_auth_request("DELETE", harness, path, token, body).await
}

/// DELETE with a bearer token and an empty body.
pub async fn delete_auth(harness: &TestHarness, path: &str, token: &str) -> Response {
    let req = Request::builder()
        .method("DELETE")
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    harness.app.clone().oneshot(harness.add_connect_info(req)).await.unwrap()
}

/// Email sender that records complete messages for integration assertions.
#[derive(Default)]
pub struct RecordingEmailSender {
    pub sent: std::sync::Mutex<Vec<(String, String, String, Option<String>)>>,
}

impl RecordingEmailSender {
    pub fn mails(&self) -> Vec<(String, String, String, Option<String>)> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl issuerd_core::EmailSender for RecordingEmailSender {
    async fn send(
        &self,
        _realm: &issuerd_core::Realm,
        to: &str,
        subject: &str,
        text_body: &str,
        html_body: Option<String>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.sent.lock().unwrap().push((
            to.to_string(),
            subject.to_string(),
            text_body.to_string(),
            html_body,
        ));
        Ok(())
    }
}

// Legacy TestHarness is kept for issuerd-only tests that require
// direct storage access or the internal auth-code flow helpers.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::{body::Body, extract::ConnectInfo, http::Request, response::Response, Router};
use issuerd_core::{ClientAuthenticatorType, ClientProtocol, RedirectUri, Scope};
use issuerd_server::{config::ServerConfig, routes::app_router, state::ServerState};
use tower::ServiceExt;

#[allow(dead_code)]
pub struct TokenBundleLegacy {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: u64,
    /// Value of the SSO session cookie the login response set (an access
    /// token is not accepted in its place).
    pub sso_token: String,
}

/// Connection details for a real Windows Server Active Directory lab, read
/// from the environment. `from_env` returns `None` when the lab is not
/// configured, and AD-dependent tests skip.
///
/// Required:
/// - `ISSUERD_TEST_AD_HOST` — AD DS host (LDAP on 389, LDAPS on 636)
/// - `ISSUERD_TEST_AD_BIND_CREDENTIAL` — password of the read-bind account
///
/// Optional (defaults mirror the `test.issuerd.local` fixture layout):
/// - `ISSUERD_TEST_AD_BASE_DN` (default `DC=test,DC=issuerd,DC=local`)
/// - `ISSUERD_TEST_AD_USERS_DN` (default `OU=IssuerdUsers,{base}`)
/// - `ISSUERD_TEST_AD_GROUPS_DN` (default `OU=IssuerdGroups,{base}`)
/// - `ISSUERD_TEST_AD_BIND_DN` (default `CN=ldapbind,{users}`)
/// - `ISSUERD_TEST_AD_ADMIN_DN` (default `CN=Administrator,CN=Users,{base}`)
/// - `ISSUERD_TEST_AD_ADMIN_PASSWORD` — required by the load test
/// - `ISSUERD_TEST_AD_VM_NAME` / `ISSUERD_TEST_AD_VM_SNAPSHOT` — Hyper-V
///   reset target for the load test
pub struct AdLab {
    pub host: String,
    pub bind_dn: String,
    pub bind_credential: String,
    pub admin_dn: String,
    pub admin_password: Option<String>,
    pub users_dn: String,
    pub groups_dn: String,
    pub base_dn: String,
    pub vm_name: Option<String>,
    pub vm_snapshot: Option<String>,
}

#[allow(dead_code)]
impl AdLab {
    pub fn from_env() -> Option<Self> {
        ensure_rustls_crypto_provider();
        let host = std::env::var("ISSUERD_TEST_AD_HOST").ok()?;
        let base_dn = std::env::var("ISSUERD_TEST_AD_BASE_DN")
            .unwrap_or_else(|_| "DC=test,DC=issuerd,DC=local".to_string());
        let users_dn = std::env::var("ISSUERD_TEST_AD_USERS_DN")
            .unwrap_or_else(|_| format!("OU=IssuerdUsers,{base_dn}"));
        let groups_dn = std::env::var("ISSUERD_TEST_AD_GROUPS_DN")
            .unwrap_or_else(|_| format!("OU=IssuerdGroups,{base_dn}"));
        let bind_dn = std::env::var("ISSUERD_TEST_AD_BIND_DN")
            .unwrap_or_else(|_| format!("CN=ldapbind,{users_dn}"));
        let admin_dn = std::env::var("ISSUERD_TEST_AD_ADMIN_DN")
            .unwrap_or_else(|_| format!("CN=Administrator,CN=Users,{base_dn}"));
        Some(Self {
            host,
            bind_dn,
            bind_credential: std::env::var("ISSUERD_TEST_AD_BIND_CREDENTIAL").ok()?,
            admin_dn,
            admin_password: std::env::var("ISSUERD_TEST_AD_ADMIN_PASSWORD").ok(),
            users_dn,
            groups_dn,
            base_dn,
            vm_name: std::env::var("ISSUERD_TEST_AD_VM_NAME").ok(),
            vm_snapshot: std::env::var("ISSUERD_TEST_AD_VM_SNAPSHOT").ok(),
        })
    }

    pub fn ldap_url(&self) -> String {
        format!("ldap://{}:389", self.host)
    }

    pub fn ldaps_url(&self) -> String {
        format!("ldaps://{}:636", self.host)
    }

    pub fn available(&self) -> bool {
        std::net::TcpStream::connect_timeout(
            &format!("{}:389", self.host).parse().unwrap(),
            std::time::Duration::from_secs(2),
        )
        .is_ok()
    }

    /// Build the LDAP identity-provider config map for this lab.
    pub fn provider_config(&self) -> HashMap<String, String> {
        let mut config = HashMap::new();
        config.insert("connectionUrl".to_string(), self.ldap_url());
        config.insert("bindDn".to_string(), self.bind_dn.clone());
        config.insert("bindCredential".to_string(), self.bind_credential.clone());
        config.insert("usersDn".to_string(), self.users_dn.clone());
        config.insert("baseDn".to_string(), self.base_dn.clone());
        config.insert("usernameLdapAttribute".to_string(), "sAMAccountName".to_string());
        config.insert("rdnLdapAttribute".to_string(), "cn".to_string());
        config.insert("uuidLdapAttribute".to_string(), "objectGUID".to_string());
        config.insert(
            "userObjectClasses".to_string(),
            "person,organizationalPerson,user".to_string(),
        );
        config.insert("vendor".to_string(), "ACTIVE_DIRECTORY".to_string());
        config.insert("searchScope".to_string(), "SUBTREE".to_string());
        config.insert("editMode".to_string(), "WRITABLE".to_string());
        config
    }
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct TestHarness {
    pub app: Router,
    pub storage: Arc<dyn issuerd_core::Storage>,
    pub cache: Arc<dyn issuerd_core::DistributedCache>,
    pub base_url: String,
}

/// Server defaults plus the well-known `admin`/`admin` master-realm bootstrap
/// admin the suites log in with (unconfigured, the bootstrap generates a
/// random password).
pub fn test_config() -> ServerConfig {
    ServerConfig {
        bootstrap_admin_password: Some("admin".to_string()),
        ..ServerConfig::default()
    }
}

impl TestHarness {
    pub async fn new() -> Self {
        let config = test_config();
        let state = Arc::new(ServerState::from_config(&config).await.unwrap());
        let storage = Arc::clone(&state.storage);
        let cache = Arc::clone(&state.cache);
        let base_url = config.issuer_url.clone();
        let app = app_router(state);
        Self {
            app,
            storage,
            cache,
            base_url,
        }
    }

    /// Build a harness around a pre-constructed state, so tests can customize
    /// `ServerState` (e.g. swap in a recording `EmailSender`) before the
    /// router captures it.
    pub fn with_state(state: Arc<ServerState>) -> Self {
        let storage = Arc::clone(&state.storage);
        let cache = Arc::clone(&state.cache);
        let base_url = state.config.issuer_url.clone();
        let app = app_router(state);
        Self {
            app,
            storage,
            cache,
            base_url,
        }
    }

    pub fn add_connect_info(&self, mut req: Request<Body>) -> Request<Body> {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8080))));
        req
    }

    pub async fn get(&self, path: &str) -> Response {
        let req = Request::builder().method("GET").uri(path).body(Body::empty()).unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn post_json(&self, path: &str, body: serde_json::Value) -> Response {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn post_form(&self, path: &str, params: &[(&str, &str)]) -> Response {
        let body = serde_urlencoded::to_string(params).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn post_form_with_cookie(
        &self,
        path: &str,
        params: &[(&str, &str)],
        cookie: &str,
    ) -> Response {
        let body = serde_urlencoded::to_string(params).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookie)
            .body(Body::from(body))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn post_json_with_cookie(
        &self,
        path: &str,
        body: serde_json::Value,
        cookie: &str,
    ) -> Response {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", cookie)
            .body(Body::from(body.to_string()))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    /// Correlation cookie a browser would present when submitting the login
    /// form for the given flow (`execution_id`) — mirrors the `Set-Cookie`
    /// issued by the authorize endpoint's redirect to `/login.html`.
    pub fn flow_cookie(execution_id: &str) -> String {
        format!("issuerd_flow_{execution_id}=1")
    }

    pub async fn create_realm(&self, name: &str) -> issuerd_core::Realm {
        let realm = issuerd_core::Realm {
            id: issuerd_core::RealmId::new(name).unwrap(),
            name: issuerd_core::RealmName::new(name).unwrap(),
            display_name: Some(issuerd_core::DisplayName::new(name).unwrap()),
            enabled: true,
            ..Default::default()
        };
        self.storage.create_realm(&realm).await.unwrap();
        realm
    }

    pub async fn create_client(&self, realm: &str, public: bool) -> issuerd_core::Client {
        let secret = if public {
            None
        } else {
            Some(issuerd_core::utils::generate_id())
        };
        let client = issuerd_core::Client {
            id: issuerd_core::ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: issuerd_core::RealmId::new(realm).unwrap(),
            client_id: issuerd_core::ClientIdentifier::new(format!(
                "client-{}",
                issuerd_core::utils::generate_id()
            ))
            .unwrap(),
            name: Some(issuerd_core::DisplayName::new("Test Client").unwrap()),
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: public,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: secret.clone(),
            redirect_uris: vec![RedirectUri::new("http://localhost:8080/cb").unwrap()],
            web_origins: vec![issuerd_core::WebOrigin::new("http://localhost:8080").unwrap()],
            default_scopes: Scope::parse("openid profile"),
            optional_scopes: Scope::parse("email"),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        };
        self.storage.create_client(&client.realm_id, &client).await.unwrap();
        client
    }

    pub async fn account_console_client(&self, realm: &str) -> issuerd_core::Client {
        let realm_id = issuerd_core::RealmId::new(realm).unwrap();
        let identifier = issuerd_core::ClientIdentifier::new("account-console").unwrap();
        if let Some(client) =
            self.storage.get_client_by_client_id(&realm_id, &identifier).await.unwrap()
        {
            return client;
        }
        let mut client = issuerd_admin_api::realms::build_account_console_client(
            &realm_id,
            realm,
            &self.base_url,
        )
        .unwrap();
        client.redirect_uris.push(RedirectUri::new("http://localhost:8080/cb").unwrap());
        self.storage.create_client(&realm_id, &client).await.unwrap();
        client
    }

    pub async fn authenticate_account_console_user(
        &self,
        realm: &str,
        username: &str,
        password: &str,
    ) -> TokenBundleLegacy {
        self.account_console_client(realm).await;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = issuerd_protocol::pkce::PkceVerifier::s256_challenge(verifier);
        self.authenticate_user_with_pkce(
            realm,
            "account-console",
            username,
            password,
            &challenge,
            "S256",
            verifier,
        )
        .await
    }

    pub async fn create_user(
        &self,
        realm: &str,
        username: &str,
        password: &str,
    ) -> issuerd_core::User {
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: issuerd_core::RealmId::new(realm).unwrap(),
            username: issuerd_core::Username::new(username).unwrap(),
            email: Some(issuerd_core::Email::new(format!("{}@example.com", username)).unwrap()),
            email_verified: true,
            first_name: Some(issuerd_core::DisplayName::new("Test").unwrap()),
            last_name: Some(issuerd_core::DisplayName::new("User").unwrap()),
            enabled: true,
            federation_link: None,
            attributes: HashMap::new(),
            required_actions: Vec::new(),
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        self.storage.create_user(&user.realm_id, &user).await.unwrap();

        // Hash password with argon2
        use argon2::password_hash::rand_core::OsRng;
        use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let hash = argon2.hash_password(password.as_bytes(), &salt).unwrap().to_string();

        let cred = issuerd_core::Credential {
            id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
            credential_type: issuerd_core::CredentialType::Password,
            user_label: Some("Password".to_string()),
            created_date: issuerd_core::Timestamp::now(),
            secret_data: hash.into_bytes(),
            credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
            priority: 1,
        };
        self.storage.create_credential(&user.realm_id, &user.id, &cred).await.unwrap();

        user
    }

    pub async fn authenticate_user(
        &self,
        realm: &str,
        client_id: &str,
        username: &str,
        password: &str,
    ) -> TokenBundleLegacy {
        // Step 1: Authorization request
        let auth_path = format!(
            "/realms/{realm}/protocol/openid-connect/auth?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8080/cb&scope=openid&state=xyz"
        );
        let auth_resp = self.get(&auth_path).await;
        assert_eq!(auth_resp.status(), axum::http::StatusCode::SEE_OTHER);

        // Step 2: Extract execution_id from Location header
        let location = auth_resp.headers().get("location").unwrap().to_str().unwrap();
        let execution_id = Self::extract_query_param(location, "execution_id")
            .expect("missing execution_id in redirect");

        // Step 3: POST login (with the flow correlation cookie a browser would send)
        let login_resp = self
            .post_json_with_cookie(
                &format!("/api/v1/auth/login?realm={realm}"),
                serde_json::json!({
                    "execution_id": execution_id,
                    "username": username,
                    "password": password,
                }),
                &Self::flow_cookie(&execution_id),
            )
            .await;
        assert_eq!(login_resp.status(), axum::http::StatusCode::OK);
        let sso_token = Self::sso_cookie_value(&login_resp);

        // Step 4: Extract code from JSON response
        let body = axum::body::to_bytes(login_resp.into_body(), usize::MAX).await.unwrap();
        let login_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let code = login_json["code"].as_str().unwrap();

        // Step 5: Get client secret for token request
        let realm_id = self
            .storage
            .get_realm_by_name(realm)
            .await
            .unwrap()
            .expect("token realm must exist")
            .id;
        let client = self
            .storage
            .get_client_by_client_id(
                &realm_id,
                &issuerd_core::ClientIdentifier::new(client_id).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let secret = client.secret.as_deref().unwrap_or("");

        // Step 6: Token exchange
        let token_resp = self
            .post_form(
                &format!("/realms/{realm}/protocol/openid-connect/token"),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", "http://localhost:8080/cb"),
                    ("client_id", client_id),
                    ("client_secret", secret),
                ],
            )
            .await;
        assert_eq!(token_resp.status(), axum::http::StatusCode::OK);

        let body = axum::body::to_bytes(token_resp.into_body(), usize::MAX).await.unwrap();
        let token_json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        TokenBundleLegacy {
            access_token: token_json["access_token"].as_str().unwrap().to_string(),
            refresh_token: token_json["refresh_token"].as_str().map(|s| s.to_string()),
            id_token: token_json["id_token"].as_str().map(|s| s.to_string()),
            expires_in: token_json["expires_in"].as_u64().unwrap(),
            sso_token,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn authenticate_user_with_pkce(
        &self,
        realm: &str,
        client_id: &str,
        username: &str,
        password: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        code_verifier: &str,
    ) -> TokenBundleLegacy {
        let auth_path = format!(
            "/realms/{realm}/protocol/openid-connect/auth?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8080/cb&scope=openid&state=xyz&code_challenge={code_challenge}&code_challenge_method={code_challenge_method}"
        );
        let auth_resp = self.get(&auth_path).await;
        assert_eq!(auth_resp.status(), axum::http::StatusCode::SEE_OTHER);

        let location = auth_resp.headers().get("location").unwrap().to_str().unwrap();
        let execution_id = Self::extract_query_param(location, "execution_id")
            .expect("missing execution_id in redirect");

        let login_resp = self
            .post_json_with_cookie(
                &format!("/api/v1/auth/login?realm={realm}"),
                serde_json::json!({
                    "execution_id": execution_id,
                    "username": username,
                    "password": password,
                }),
                &Self::flow_cookie(&execution_id),
            )
            .await;
        assert_eq!(login_resp.status(), axum::http::StatusCode::OK);
        let sso_token = Self::sso_cookie_value(&login_resp);

        let body = axum::body::to_bytes(login_resp.into_body(), usize::MAX).await.unwrap();
        let login_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let code = login_json["code"].as_str().unwrap();

        let realm_id = self
            .storage
            .get_realm_by_name(realm)
            .await
            .unwrap()
            .expect("token realm must exist")
            .id;
        let client = self
            .storage
            .get_client_by_client_id(
                &realm_id,
                &issuerd_core::ClientIdentifier::new(client_id).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let secret = client.secret.as_deref().unwrap_or("");

        let token_resp = self
            .post_form(
                &format!("/realms/{realm}/protocol/openid-connect/token"),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", "http://localhost:8080/cb"),
                    ("client_id", client_id),
                    ("client_secret", secret),
                    ("code_verifier", code_verifier),
                ],
            )
            .await;
        assert_eq!(token_resp.status(), axum::http::StatusCode::OK);

        let body = axum::body::to_bytes(token_resp.into_body(), usize::MAX).await.unwrap();
        let token_json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        TokenBundleLegacy {
            access_token: token_json["access_token"].as_str().unwrap().to_string(),
            refresh_token: token_json["refresh_token"].as_str().map(|s| s.to_string()),
            id_token: token_json["id_token"].as_str().map(|s| s.to_string()),
            expires_in: token_json["expires_in"].as_u64().unwrap(),
            sso_token,
        }
    }

    /// Value of the per-realm SSO session cookie a login response sets
    /// (the `issuerd_session_state_*` companion cookie excluded).
    fn sso_cookie_value(resp: &Response) -> String {
        resp.headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter(|c| !c.starts_with("issuerd_session_state_"))
            .find_map(|c| c.strip_prefix("issuerd_session_"))
            .and_then(|rest| rest.split(';').next()?.split_once('='))
            .map(|(_, value)| value.to_string())
            .expect("login response sets the SSO session cookie")
    }

    pub async fn get_admin_token(&self, realm: &str, username: &str, password: &str) -> String {
        let resp = self
            .post_json(
                "/api/v1/auth/admin-token",
                serde_json::json!({
                    "realm": realm,
                    "username": username,
                    "password": password,
                }),
            )
            .await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        json["access_token"].as_str().unwrap().to_string()
    }

    pub async fn get_auth(&self, path: &str, token: &str) -> Response {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn post_json_auth(
        &self,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> Response {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::from(body.to_string()))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn put_json_auth(
        &self,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> Response {
        let req = Request::builder()
            .method("PUT")
            .uri(path)
            .header("content-type", "application/json")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::from(body.to_string()))
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub async fn delete_auth(&self, path: &str, token: &str) -> Response {
        let req = Request::builder()
            .method("DELETE")
            .uri(path)
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        self.app.clone().oneshot(self.add_connect_info(req)).await.unwrap()
    }

    pub fn extract_query_param(url: &str, key: &str) -> Option<String> {
        let url_parsed = if url.starts_with('/') {
            url::Url::parse(&format!("http://localhost{}", url)).ok()?
        } else {
            url::Url::parse(url).ok()?
        };
        url_parsed.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.to_string())
    }

    /// Configure a Samba DC LDAP identity provider for the given realm.
    pub async fn configure_samba_ldap_provider(&self, realm: &str) {
        let mut config = HashMap::new();
        config.insert("connectionUrl".to_string(), "ldap://localhost:389".to_string());
        config.insert(
            "bindDn".to_string(),
            "CN=Administrator,CN=Users,DC=test,DC=issuerd,DC=local".to_string(),
        );
        config.insert("bindCredential".to_string(), "AdminPass123!".to_string());
        config.insert("usersDn".to_string(), "CN=Users,DC=test,DC=issuerd,DC=local".to_string());
        config.insert("baseDn".to_string(), "DC=test,DC=issuerd,DC=local".to_string());
        config.insert("usernameLdapAttribute".to_string(), "sAMAccountName".to_string());
        config.insert("rdnLdapAttribute".to_string(), "cn".to_string());
        config.insert("uuidLdapAttribute".to_string(), "objectGUID".to_string());
        config.insert(
            "userObjectClasses".to_string(),
            "person,organizationalPerson,user".to_string(),
        );
        config.insert("vendor".to_string(), "ACTIVE_DIRECTORY".to_string());
        config.insert("searchScope".to_string(), "SUBTREE".to_string());
        config.insert("editMode".to_string(), "WRITABLE".to_string());
        config.insert("priority".to_string(), "1".to_string());

        let idp = issuerd_core::IdentityProviderConfig {
            id: issuerd_core::IdentityProviderId::new("samba-ldap").unwrap(),
            alias: issuerd_core::Alias::new("samba-ldap").unwrap(),
            provider_id: issuerd_core::ProviderId::new("ldap"),
            enabled: true,
            config,
        };
        let realm_id = issuerd_core::RealmId::new(realm).unwrap();
        self.storage.create_identity_provider(&realm_id, &idp).await.unwrap();
    }

    /// Configure an OpenLDAP identity provider for the given realm.
    pub async fn configure_openldap_provider(&self, realm: &str) {
        let mut config = HashMap::new();
        config.insert("connectionUrl".to_string(), "ldap://localhost:1389".to_string());
        config.insert("bindDn".to_string(), "cn=admin,dc=test,dc=issuerd,dc=local".to_string());
        config.insert("bindCredential".to_string(), "admin".to_string());
        config.insert("usersDn".to_string(), "ou=users,dc=test,dc=issuerd,dc=local".to_string());
        config.insert("baseDn".to_string(), "dc=test,dc=issuerd,dc=local".to_string());
        config.insert("usernameLdapAttribute".to_string(), "uid".to_string());
        config.insert("rdnLdapAttribute".to_string(), "uid".to_string());
        config.insert("uuidLdapAttribute".to_string(), "entryUUID".to_string());
        config.insert(
            "userObjectClasses".to_string(),
            "inetOrgPerson,organizationalPerson".to_string(),
        );
        config.insert("vendor".to_string(), "GENERIC".to_string());
        config.insert("searchScope".to_string(), "SUBTREE".to_string());
        config.insert("editMode".to_string(), "WRITABLE".to_string());
        config.insert("priority".to_string(), "1".to_string());

        let idp = issuerd_core::IdentityProviderConfig {
            id: issuerd_core::IdentityProviderId::new("openldap").unwrap(),
            alias: issuerd_core::Alias::new("openldap").unwrap(),
            provider_id: issuerd_core::ProviderId::new("ldap"),
            enabled: true,
            config,
        };
        let realm_id = issuerd_core::RealmId::new(realm).unwrap();
        self.storage.create_identity_provider(&realm_id, &idp).await.unwrap();
    }

    /// Configure a real Windows AD LDAP identity provider for the given realm.
    pub async fn configure_ad_provider(&self, realm: &str, lab: &AdLab) {
        let mut config = lab.provider_config();
        config.insert("priority".to_string(), "1".to_string());

        let idp = issuerd_core::IdentityProviderConfig {
            id: issuerd_core::IdentityProviderId::new("ad-ldap").unwrap(),
            alias: issuerd_core::Alias::new("ad-ldap").unwrap(),
            provider_id: issuerd_core::ProviderId::new("ldap"),
            enabled: true,
            config,
        };
        let realm_id = issuerd_core::RealmId::new(realm).unwrap();
        self.storage.create_identity_provider(&realm_id, &idp).await.unwrap();
    }
}
