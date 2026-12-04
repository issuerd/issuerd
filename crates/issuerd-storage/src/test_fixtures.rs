// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

use issuerd_core::Timestamp;
use issuerd_core::*;
use std::collections::HashMap;

pub(crate) fn test_realm() -> Realm {
    Realm {
        id: RealmId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        name: RealmName::new("test-realm").unwrap(),
        display_name: Some(DisplayName::new("Test Realm").unwrap()),
        enabled: true,
        ssl_required: SslRequired::External,
        password_policy: PasswordPolicy::default(),
        login_theme: None,
        email_theme: None,
        admin_theme: None,
        default_role: None,
        access_token_lifespan: SecondsNonZero::new(300),
        refresh_token_lifespan: SecondsNonZero::new(1800),
        sso_session_idle_timeout: SecondsNonZero::new(1800),
        sso_session_max_lifespan: SecondsNonZero::new(36000),
        offline_session_idle_timeout: SecondsNonZero::new(2592000),
        brute_force_protected: false,
        max_login_failures: 5,
        wait_increment_secs: 60,
        max_failure_wait_secs: 900,
        lockout_duration_secs: 900,
        registration_enabled: false,
        reset_password_allowed: false,
        remember_me_enabled: false,
        verify_email_enabled: false,
        login_with_email_allowed: true,
        duplicate_emails_allowed: false,
        edit_username_allowed: true,
        remember_me_session_idle_secs: SecondsNonZero::new(604_800),
        otp_policy: OtpPolicy::default(),
        internationalization_enabled: false,
        supported_locales: Vec::new(),
        default_locale: None,
        events_enabled: false,
        events_expiration_secs: 0,
        admin_events_enabled: false,
        include_representations: false,
        events_listeners: vec!["logging".to_string()],
        not_before: 0,
        default_groups: Vec::new(),
        browser_flow: None,
        direct_grant_flow: None,
        reset_credentials_flow: None,
        first_broker_login_flow: None,
        registration_flow: None,
        attributes: HashMap::new(),
    }
}

pub(crate) fn test_user(realm_id: &RealmId) -> User {
    User {
        id: UserId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        realm_id: realm_id.clone(),
        username: Username::new("alice").unwrap(),
        email: Some(Email::new("alice@example.com").unwrap()),
        email_verified: true,
        first_name: Some(DisplayName::new("Alice").unwrap()),
        last_name: Some(DisplayName::new("Smith").unwrap()),
        enabled: true,
        federation_link: None,
        attributes: HashMap::new(),
        required_actions: Vec::new(),
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    }
}

pub(crate) fn test_client(realm_id: &RealmId) -> Client {
    Client {
        id: ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        realm_id: realm_id.clone(),
        client_id: ClientIdentifier::new("my-app").unwrap(),
        name: Some(issuerd_core::DisplayName::new("My App").unwrap()),
        description: None,
        enabled: true,
        protocol: ClientProtocol::OpenIdConnect,
        public_client: false,
        bearer_only: false,
        client_authenticator_type: ClientAuthenticatorType::ClientSecret,
        secret: Some("s3cr3t".to_string()),
        redirect_uris: vec![RedirectUri::new("https://app.example.com/callback").unwrap()],
        web_origins: vec![WebOrigin::new("https://app.example.com").unwrap()],
        default_scopes: Scope::parse("openid"),
        optional_scopes: Scope::parse("email"),
        consent_required: false,
        full_scope_allowed: true,
        service_accounts_enabled: false,
        protocol_mappers: Vec::new(),
        scope_mappings: Default::default(),
        attributes: HashMap::new(),
    }
}

pub(crate) fn test_credential() -> Credential {
    Credential {
        id: CredentialId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        credential_type: CredentialType::Password,
        user_label: Some("My password".to_string()),
        created_date: Timestamp::now(),
        secret_data: vec![1, 2, 3],
        credential_data: serde_json::json!({"hash": "abc123"}),
        priority: 1,
    }
}

pub(crate) fn test_session(realm_id: &RealmId, user_id: &UserId) -> UserSession {
    UserSession {
        id: SessionId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        realm_id: realm_id.clone(),
        user_id: user_id.clone(),
        login_username: issuerd_core::Username::new("alice").unwrap(),
        ip_address: "127.0.0.1".parse().unwrap(),
        auth_method: AuthMethod::Password,
        remember_me: false,
        offline: false,
        started: Timestamp::now(),
        last_session_refresh: Timestamp::now(),
        auth_time: Timestamp::now(),
        impersonator: None,
        clients: vec![],
    }
}

pub(crate) fn test_role(realm_id: &RealmId) -> Role {
    Role {
        id: RoleId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        name: RoleName::new("admin").unwrap(),
        description: Some("Admin role".to_string()),
        realm_id: realm_id.clone(),
        client_role: false,
        client_id: None,
        composite: false,
        composites: vec![],
        attributes: HashMap::new(),
    }
}

pub(crate) fn test_group(realm_id: &RealmId) -> Group {
    Group {
        id: GroupId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        name: GroupName::new("admins").unwrap(),
        path: GroupPath::new("/admins").unwrap(),
        realm_id: realm_id.clone(),
        parent_id: None,
        sub_groups: vec![],
        attributes: HashMap::new(),
        realm_roles: vec![issuerd_core::RoleName::new("admin").unwrap()],
        client_roles: HashMap::new(),
    }
}

pub(crate) fn test_consent() -> Consent {
    Consent {
        client_id: ClientId::new("client-1").unwrap(),
        user_id: UserId::new("user-1").unwrap(),
        granted_scopes: Scope::parse("openid"),
        granted_realm_roles: vec![],
        granted_client_roles: HashMap::new(),
        created_at: Timestamp::now(),
        last_updated_at: Timestamp::now(),
    }
}

pub(crate) fn test_idp() -> IdentityProviderConfig {
    IdentityProviderConfig {
        id: IdentityProviderId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        alias: Alias::new("google").unwrap(),
        provider_id: ProviderId::new("google"),
        enabled: true,
        config: {
            let mut m = HashMap::new();
            m.insert("clientId".to_string(), "123".to_string());
            m
        },
    }
}

pub(crate) fn test_flow_config(realm_id: &RealmId) -> FlowConfig {
    FlowConfig {
        alias: Alias::new("browser").unwrap(),
        realm_id: realm_id.clone(),
        provider_id: "basic-flow".to_string(),
        top_level: true,
        built_in: true,
        stages: vec![],
    }
}

pub(crate) fn test_event(realm_id: &RealmId, event_type: EventType) -> Event {
    Event {
        id: EventId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
        realm_id: realm_id.clone(),
        event_time: Timestamp::now(),
        event_type,
        ip_address: Some("127.0.0.1".parse().unwrap()),
        client_id: Some(ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap()),
        user_id: Some(UserId::new(uuid::Uuid::new_v4().to_string()).unwrap()),
        session_id: Some(SessionId::new(uuid::Uuid::new_v4().to_string()).unwrap()),
        error: None,
        details: {
            let mut m = HashMap::new();
            m.insert("method".to_string(), "password".to_string());
            m
        },
    }
}

pub(crate) fn test_signing_key(kid: &str, created_at: issuerd_core::Timestamp) -> StoredSigningKey {
    StoredSigningKey {
        kid: KeyId::new(kid).unwrap(),
        alg: Algorithm::Rs256,
        created_at,
        private_der: vec![1, 2, 3, 4],
        public_jwk: Jwk {
            kty: JwkKty::Rsa,
            kid: KeyId::new(kid).unwrap(),
            alg: Algorithm::Rs256,
            use_: JwkUse::Sig,
            n: Some(Base64Url::new("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2").unwrap()),
            e: Some(Base64Url::new("AQAB").unwrap()),
            x: None,
            y: None,
            crv: None,
            k: None,
        },
        active: true,
    }
}

async fn create_subject_client(
    storage: &dyn Storage,
    realm: &Realm,
    public_id: &str,
    subject: &str,
) -> Result<(), IssuerdError> {
    let mut client = test_client(&realm.id);
    client.client_id = ClientIdentifier::new(public_id).unwrap();
    client
        .attributes
        .insert(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE.into(), subject.into());
    storage.create_client(&realm.id, &client).await
}

pub(crate) async fn delete_subject_client(storage: &dyn Storage, realm: &Realm, public_id: &str) {
    let realm = storage.get_realm_by_name(realm.name.as_str()).await.unwrap().unwrap();
    let identifier = ClientIdentifier::new(public_id).unwrap();
    let client = storage.get_client_by_client_id(&realm.id, &identifier).await.unwrap().unwrap();
    storage.delete_client(&realm.id, &client.id).await.unwrap();
}

pub(crate) async fn assert_duplicate_federated_subject_rejected(storage: &dyn Storage) {
    const SUBJECT: &str = "spiffe://prod.example.org/ns/Workload";
    let realm = test_realm();
    let realm = storage.get_realm_by_name(realm.name.as_str()).await.unwrap().unwrap();
    let error = create_subject_client(storage, &realm, "exact-2", SUBJECT).await;
    assert!(error.is_err());
    let found = storage.find_clients_by_federated_subject(&realm.id, SUBJECT).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].client_id.as_str(), "exact-1");
}

pub(crate) async fn assert_federated_subject_lookup(storage: &dyn Storage) {
    const SUBJECT: &str = "spiffe://prod.example.org/ns/Workload";
    let realm = test_realm();
    storage.create_realm(&realm).await.unwrap();
    let mut other_realm = test_realm();
    other_realm.name = RealmName::new("other-realm").unwrap();
    storage.create_realm(&other_realm).await.unwrap();

    create_subject_client(storage, &other_realm, "other-realm", SUBJECT)
        .await
        .unwrap();
    for (public_id, subject) in [
        ("case-variant", "spiffe://prod.example.org/ns/workload"),
        ("path-child", "spiffe://prod.example.org/ns/Workload/child"),
        ("other-subject", "spiffe://prod.example.org/ns/other"),
    ] {
        create_subject_client(storage, &realm, public_id, subject).await.unwrap();
    }
    create_subject_client(storage, &realm, "exact-1", SUBJECT).await.unwrap();

    let found = storage.find_clients_by_federated_subject(&realm.id, SUBJECT).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].client_id.as_str(), "exact-1");
    let case_variant = storage
        .find_clients_by_federated_subject(&realm.id, "spiffe://prod.example.org/ns/workload")
        .await
        .unwrap();
    assert_eq!(case_variant.len(), 1);
    assert_eq!(case_variant[0].client_id.as_str(), "case-variant");
    assert!(storage
        .find_clients_by_federated_subject(&realm.id, "spiffe://prod.example.org/ns/Work")
        .await
        .unwrap()
        .is_empty());

    create_subject_client(storage, &realm, "exact-2", SUBJECT).await.unwrap();
    assert_eq!(
        storage
            .find_clients_by_federated_subject(&realm.id, SUBJECT)
            .await
            .unwrap()
            .len(),
        2
    );
    create_subject_client(storage, &realm, "exact-3", SUBJECT).await.unwrap();
    let capped = storage.find_clients_by_federated_subject(&realm.id, SUBJECT).await.unwrap();
    assert_eq!(capped.len(), 2);
    assert!(capped.iter().all(|client| {
        client.realm_id == realm.id
            && client
                .attributes
                .get(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE)
                .is_some_and(|subject| subject == SUBJECT)
    }));
    let unique_ids: std::collections::HashSet<&str> =
        capped.iter().map(|client| client.id.as_ref()).collect();
    assert_eq!(unique_ids.len(), 2);

    let other = storage
        .find_clients_by_federated_subject(&other_realm.id, SUBJECT)
        .await
        .unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].client_id.as_str(), "other-realm");
}
