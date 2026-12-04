// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Admin audit-event emission with per-realm events configuration gating.

use issuerd_core::Timestamp;
use issuerd_core::{
    AdminEvent, ClientId, EventId, IssuerdError, OperationType, RealmId, ResourceType,
};
use std::sync::Arc;
use tracing::warn;

use crate::{auth::AdminAuth, state::AdminApiState};

/// Apply the realm's local audit and representation preferences.
///
/// Returns `false` when local admin-event recording is disabled, independently
/// of webhook delivery. The representation is retained only when the realm has
/// opted into it. When the realm's config is unknown (the row is gone or cannot
/// be loaded) the local event is still recorded, but the representation is
/// stripped: a realm whose preferences are unknown has not opted into request
/// bodies (fail-closed on the secrecy control).
async fn apply_realm_event_config(
    state: &AdminApiState,
    realm_id: &RealmId,
    representation: &mut Option<String>,
) -> bool {
    let realm = match state.storage.get_realm(realm_id).await {
        Ok(Some(realm)) => realm,
        Ok(None) => {
            *representation = None;
            return true;
        }
        Err(e) => {
            warn!(realm = %realm_id, error = %e,
                "realm events config load failed; admin event recorded without representation (fail-closed)");
            *representation = None;
            return true;
        }
    };
    if !realm.include_representations {
        *representation = None;
    }
    realm.admin_events_enabled
}

/// Derive the issuing realm's id for `auth_realm_id` attribution.
///
/// The token's `iss` is `{issuer_url}/realms/{realm_name}` — the trailing
/// segment is the realm name (the same extraction the auth middleware's realm
/// binding applies), resolved to the realm id for persistence (the Postgres
/// column is UUID). Realm-less issuers are rejected by that middleware, so a
/// `None` here is defensive: better a missing attribution than an event that
/// fails the UUID conversion on insert.
async fn issuing_realm_id(state: &AdminApiState, auth: &AdminAuth) -> Option<RealmId> {
    let iss = auth.claims.iss.as_str();
    let name = issuerd_core::typestate::extract_realm_name_from_issuer(iss)?;
    match state.storage.get_realm_by_name(name.as_str()).await {
        Ok(realm) => realm.map(|r| r.id),
        Err(e) => {
            warn!(issuer = %iss, error = %e,
                "issuing realm lookup failed; admin event attribution dropped");
            None
        }
    }
}

async fn audit_client_id(state: &AdminApiState, auth: &AdminAuth) -> Option<ClientId> {
    let public = auth.claims.azp.as_ref()?;
    let identifier = issuerd_core::ClientIdentifier::new(public).ok()?;
    let realm_name =
        issuerd_core::typestate::extract_realm_name_from_issuer(auth.claims.iss.as_str())?;
    let realm = state.storage.get_realm_by_name(realm_name.as_str()).await.ok().flatten()?;
    let client = state
        .storage
        .get_client_by_client_id(&realm.id, &identifier)
        .await
        .ok()
        .flatten();
    match client {
        Some(client) => ClientId::new(client.log_label()).ok(),
        None if public.starts_with("spiffe://") => ClientId::new("<redacted-spiffe-id>").ok(),
        None => ClientId::new(public.clone()).ok(),
    }
}

pub async fn emit_admin_event(
    state: &Arc<AdminApiState>,
    auth: &AdminAuth,
    realm_id: &RealmId,
    operation_type: OperationType,
    resource_type: ResourceType,
    resource_path: &str,
    mut representation: Option<String>,
) {
    let store_event = apply_realm_event_config(state, realm_id, &mut representation).await;
    let event = AdminEvent {
        id: EventId::new(issuerd_core::utils::generate_id()).unwrap(),
        realm_id: realm_id.clone(),
        auth_realm_id: issuing_realm_id(state, auth).await,
        auth_client_id: audit_client_id(state, auth).await,
        auth_user_id: Some(auth.claims.sub.clone()),
        operation_type,
        resource_type,
        resource_path: resource_path.to_string(),
        representation,
        error: None,
        event_time: Timestamp::now(),
    };
    // Persistence stays non-fatal — the mutation the event describes has
    // already happened — but a failure must be visible in the logs.
    if store_event {
        if let Err(e) = state.storage.save_admin_event(&event).await {
            warn!(realm = %realm_id, resource_path = %resource_path, error = %e,
                "admin event persistence failed");
        }
    }
    if let Err(e) =
        issuerd_storage::webhooks::publish_admin_event(state.storage.as_ref(), &event).await
    {
        warn!(realm = %realm_id, resource_path = %resource_path, error = %e,
            "webhook admin event publication failed");
    }
}

pub async fn emit_admin_event_error(
    state: &Arc<AdminApiState>,
    auth: &AdminAuth,
    realm_id: &RealmId,
    resource_type: ResourceType,
    resource_path: &str,
    error: &IssuerdError,
) {
    let mut representation = None;
    let store_event = apply_realm_event_config(state, realm_id, &mut representation).await;
    let event = AdminEvent {
        id: EventId::new(issuerd_core::utils::generate_id()).unwrap(),
        realm_id: realm_id.clone(),
        auth_realm_id: issuing_realm_id(state, auth).await,
        auth_client_id: audit_client_id(state, auth).await,
        auth_user_id: Some(auth.claims.sub.clone()),
        operation_type: OperationType::Action,
        resource_type,
        resource_path: resource_path.to_string(),
        representation: None,
        error: Some(error.to_string()),
        event_time: Timestamp::now(),
    };
    if store_event {
        // Non-fatal, but logged (see emit_admin_event).
        if let Err(e) = state.storage.save_admin_event(&event).await {
            warn!(realm = %realm_id, resource_path = %resource_path, error = %e,
                "admin event persistence failed");
        }
    }
    if let Err(e) =
        issuerd_storage::webhooks::publish_admin_event(state.storage.as_ref(), &event).await
    {
        warn!(realm = %realm_id, resource_path = %resource_path, error = %e,
            "webhook admin event publication failed");
    }
}

/// Emit the admin event for a SERVER-GLOBAL mutation (signing-key
/// rotation/disable), attributed to the master realm.
///
/// Design: the event is recorded against the master realm — and only the
/// master realm — because [`require_master_token`](crate::auth::require_master_token)
/// restricts these mutations to master-realm tokens: the master realm is both
/// the actor's home realm and the realm that governs server-global state.
/// Persistence is therefore gated on the MASTER realm's events config,
/// exactly as for every other master-scoped mutation, and the path realm's
/// `admin_events_enabled` flag — irrelevant to a mutation that merely passes
/// through its namespace — can never suppress the audit trail. Emitting to
/// both realms was rejected: the keys are server-global, not path-realm
/// resources, and a second row would only duplicate the record.
pub async fn emit_global_admin_event(
    state: &Arc<AdminApiState>,
    auth: &AdminAuth,
    operation_type: OperationType,
    resource_type: ResourceType,
    resource_path: &str,
    representation: Option<String>,
) {
    let Some(realm_id) = issuing_realm_id(state, auth).await else {
        // Unreachable by design: the middleware rejects tokens whose issuer
        // carries no realm, and a master token only passes the binding when
        // the master realm row exists. A `None` here means a mid-request
        // realm deletion or a storage outage (which the event insert would
        // very likely fail on anyway); the mutation's own `info!` log line
        // remains as the record.
        warn!(resource_path = %resource_path,
            "issuing realm unresolvable; server-global admin event not recorded");
        return;
    };
    emit_admin_event(
        state,
        auth,
        &realm_id,
        operation_type,
        resource_type,
        resource_path,
        representation,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::tests::test_state;
    use issuerd_core::{
        AccessTokenClaims, AdminEventQuery, Audience, Issuer, IssuerdError, JwtId, JwtType,
        RealmAccess, ResourceType, UserId,
    };

    fn admin_auth_with_issuer(iss: &str) -> AdminAuth {
        AdminAuth {
            claims: AccessTokenClaims {
                jti: JwtId::new("jti").unwrap(),
                iss: Issuer::new(iss).unwrap(),
                sub: UserId::new("admin").unwrap(),
                aud: Audience::new("aud").unwrap(),
                exp: 9999999999,
                iat: 0,
                nbf: 0,
                scope: issuerd_core::Scope::parse("openid"),
                typ: JwtType::Bearer,
                azp: Some("admin-cli".to_string()),
                session_state: None,
                realm_access: Some(RealmAccess {
                    roles: vec![issuerd_core::RoleName::new("manage-realm").unwrap()],
                }),
                resource_access: None,
                sid: None,
                claims: None,
                cnf: None,
                authorization_details: None,
                resource: None,
            },
        }
    }

    fn admin_auth() -> AdminAuth {
        admin_auth_with_issuer("https://iss")
    }

    #[tokio::test]
    async fn direct_spiffe_actor_is_pseudonymized_in_admin_events() {
        let state = test_state(vec![]);
        let realm_id = RealmId::new("master").unwrap();
        let direct = "spiffe://example.org/ns/audit";
        let mut client =
            crate::realms::build_admin_cli_client(&realm_id, "http://localhost:8080").unwrap();
        client.client_id = issuerd_core::ClientIdentifier::new(direct).unwrap();
        client.client_authenticator_type = issuerd_core::ClientAuthenticatorType::FederatedJwt;
        let expected = client.log_label();
        state.storage.create_client(&realm_id, &client).await.unwrap();
        let mut auth = admin_auth_with_issuer("http://localhost:8080/realms/master");
        auth.claims.azp = Some(direct.to_string());

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Create,
            ResourceType::Client,
            "clients/test",
            None,
        )
        .await;
        emit_admin_event_error(
            &state,
            &auth,
            &realm_id,
            ResourceType::Client,
            "clients/test",
            &IssuerdError::InvalidRequest("test".into()),
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(
                event.auth_client_id.as_ref().map(ToString::to_string),
                Some(expected.clone())
            );
        }
        assert!(!serde_json::to_string(&events).unwrap().contains(direct));
    }

    #[tokio::test]
    async fn issuing_realm_id_resolves_name_from_issuer_url() {
        let state = test_state(vec![]);
        let auth = admin_auth_with_issuer("http://localhost:8080/realms/master");
        // The segment is the realm NAME; the id is resolved from storage.
        assert_eq!(issuing_realm_id(&state, &auth).await, Some(RealmId::new("master").unwrap()));
    }

    #[tokio::test]
    async fn issuing_realm_id_decodes_raw_and_encoded_special_realm_names() {
        let state = test_state(vec![]);
        let realm = issuerd_core::Realm {
            id: RealmId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: issuerd_core::RealmName::new("tenant{one}").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        for segment in ["tenant{one}", "tenant%7Bone%7D"] {
            let auth = admin_auth_with_issuer(&format!("http://localhost:8080/realms/{segment}"));
            assert_eq!(issuing_realm_id(&state, &auth).await, Some(realm.id.clone()));
        }
        let nested = admin_auth_with_issuer("http://localhost:8080/realms/tenant%257Bone%257D");
        assert_eq!(issuing_realm_id(&state, &nested).await, None);
    }

    #[tokio::test]
    async fn issuing_realm_id_without_resolvable_realm_is_none() {
        // `https://iss` carries no `/realms/` segment, and no realm is named
        // after it: attribution is dropped rather than persisted as a raw
        // string that would fail the Postgres UUID conversion.
        let state = test_state(vec![]);
        let auth = admin_auth();
        assert_eq!(issuing_realm_id(&state, &auth).await, None);
    }

    /// Flip the master realm's admin-event recording flags.
    async fn configure_admin_events(
        state: &Arc<AdminApiState>,
        enabled: bool,
        include_representations: bool,
    ) {
        let realm_id = RealmId::new("master").unwrap();
        let mut realm = state.storage.get_realm(&realm_id).await.unwrap().unwrap();
        realm.admin_events_enabled = enabled;
        realm.include_representations = include_representations;
        state.storage.update_realm(&realm).await.unwrap();
    }

    async fn recorded_events(state: &Arc<AdminApiState>, realm_id: &RealmId) -> Vec<AdminEvent> {
        state
            .storage
            .query_admin_events(
                realm_id,
                &AdminEventQuery {
                    operation_type: None,
                    resource_type: None,
                    auth_user_id: None,
                    date_from: None,
                    date_to: None,
                    pagination: issuerd_core::Pagination::default(),
                },
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn emit_admin_event_persists_event() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, true).await;
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Create,
            ResourceType::Realm,
            "realms/master",
            Some("{\"name\":\"master\"}".to_string()),
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_type, OperationType::Create);
        assert_eq!(events[0].resource_type, ResourceType::Realm);
        assert_eq!(events[0].resource_path, "realms/master");
        assert_eq!(events[0].representation, Some("{\"name\":\"master\"}".to_string()));
        assert_eq!(events[0].error, None);
        assert_eq!(events[0].realm_id, realm_id);
        // `https://iss` has no resolvable realm: attribution is None.
        assert_eq!(events[0].auth_realm_id, None);
    }

    #[tokio::test]
    async fn emit_admin_event_resolves_issuer_realm_name_to_id() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, true).await;
        let auth = admin_auth_with_issuer("http://localhost:8080/realms/master");
        let realm_id = RealmId::new("master").unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Create,
            ResourceType::Realm,
            "realms/master",
            None,
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        // The issuer segment is the realm NAME; the stored attribution is the
        // resolved realm id — PostgresStorage converts it via `to_uuid()`,
        // which a URL or name cannot survive.
        assert_eq!(events[0].auth_realm_id, Some(RealmId::new("master").unwrap()));
    }

    #[tokio::test]
    async fn emit_admin_event_error_persists_error() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, true).await;
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();

        emit_admin_event_error(
            &state,
            &auth,
            &realm_id,
            ResourceType::User,
            "users/alice",
            &IssuerdError::NotFound,
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_type, OperationType::Action);
        assert_eq!(events[0].resource_type, ResourceType::User);
        assert_eq!(events[0].resource_path, "users/alice");
        assert_eq!(events[0].error, Some(IssuerdError::NotFound.to_string()));
        assert_eq!(events[0].representation, None);
    }

    #[tokio::test]
    async fn webhook_outbox_runs_when_admin_recording_disabled() {
        let state = test_state(vec![]);
        configure_admin_events(&state, false, true).await;
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();
        let subscription = issuerd_core::WebhookSubscription {
            id: issuerd_core::WebhookSubscriptionId::new("webhook-1").unwrap(),
            realm_id: realm_id.clone(),
            url: "https://receiver.example/events".to_string(),
            secret: issuerd_core::WebhookSecret::new("secret").unwrap(),
            enabled: true,
            event_types: vec!["ADMIN.USER.CREATE".to_string()],
            include_representation: true,
            created_by: None,
            created_at: Timestamp::now(),
        };
        state
            .storage
            .create_webhook_subscription(&realm_id, &subscription)
            .await
            .unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Create,
            ResourceType::User,
            "users/alice",
            Some("{\"username\":\"alice\"}".to_string()),
        )
        .await;

        assert!(recorded_events(&state, &realm_id).await.is_empty());
        let deliveries = state
            .storage
            .list_webhook_deliveries(&realm_id, None, &issuerd_core::Pagination::default())
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&deliveries[0].payload).unwrap();
        assert_eq!(payload["operationType"], "CREATE");
        assert_eq!(payload["resourceType"], "USER");
        assert_eq!(payload["representation"], "{\"username\":\"alice\"}");
    }

    #[tokio::test]
    async fn emit_admin_event_skipped_when_recording_disabled() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, false, true).await;
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();
        let subscription = issuerd_core::WebhookSubscription {
            id: issuerd_core::WebhookSubscriptionId::new(issuerd_core::utils::generate_id())
                .unwrap(),
            realm_id: realm_id.clone(),
            url: "https://receiver.example/events".to_string(),
            secret: issuerd_core::WebhookSecret::new("secret").unwrap(),
            enabled: true,
            event_types: vec!["ADMIN.*".to_string()],
            include_representation: true,
            created_by: None,
            created_at: Timestamp::now(),
        };
        state
            .storage
            .create_webhook_subscription(&realm_id, &subscription)
            .await
            .unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Create,
            ResourceType::Realm,
            "realms/master",
            Some("{\"name\":\"master\"}".to_string()),
        )
        .await;
        emit_admin_event_error(
            &state,
            &auth,
            &realm_id,
            ResourceType::User,
            "users/alice",
            &IssuerdError::NotFound,
        )
        .await;

        assert!(recorded_events(&state, &realm_id).await.is_empty());
        let deliveries = state
            .storage
            .list_webhook_deliveries(&realm_id, None, &issuerd_core::Pagination::default())
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 2);
        let payload: serde_json::Value = serde_json::from_str(
            &deliveries
                .iter()
                .find(|delivery| delivery.payload.contains("realms/master"))
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(payload["representation"], "{\"name\":\"master\"}");
    }

    #[tokio::test]
    async fn emit_admin_event_drops_representation_when_details_disabled() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, false).await;
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Update,
            ResourceType::Realm,
            "realms/master",
            Some("{\"name\":\"master\"}".to_string()),
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].representation, None);
    }

    #[tokio::test]
    async fn emit_admin_event_strips_representation_when_realm_config_unknown() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        let auth = admin_auth();
        let realm_id = RealmId::new("no-such-realm").unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Delete,
            ResourceType::Realm,
            "realms/no-such-realm",
            Some("{}".to_string()),
        )
        .await;

        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        // The audit event survives, but a realm whose preferences are unknown
        // has not opted into storing request bodies (fail-closed).
        assert_eq!(events[0].representation, None);
    }

    #[tokio::test]
    async fn emit_admin_event_strips_representation_when_realm_lookup_errors() {
        let mut mock = issuerd_core::MockStorage::new();
        mock.expect_get_realm()
            .returning(|_| Err(IssuerdError::ServerError("db down".into())));
        mock.expect_get_realm_by_name().returning(|_| Ok(None));
        mock.expect_save_admin_event()
            .times(1)
            .withf(|event| event.representation.is_none())
            .returning(|_| Ok(()));
        mock.expect_list_webhook_subscriptions().times(1).returning(|_| Ok(Vec::new()));
        let state = crate::test_utils::tests::test_state_with_storage(Arc::new(mock), vec![]);
        let auth = admin_auth();
        let realm_id = RealmId::new("master").unwrap();

        emit_admin_event(
            &state,
            &auth,
            &realm_id,
            OperationType::Update,
            ResourceType::Realm,
            "realms/master",
            Some("{\"name\":\"master\"}".to_string()),
        )
        .await;
        // `times(1)` + `withf` prove the event was recorded with the
        // representation stripped despite the realm lookup failure.
    }

    #[tokio::test]
    async fn emit_global_admin_event_records_against_issuing_master_realm() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, true).await;
        let auth = admin_auth_with_issuer("http://localhost:8080/realms/master");

        emit_global_admin_event(
            &state,
            &auth,
            OperationType::Action,
            ResourceType::Realm,
            "keys/rotate",
            Some("{}".to_string()),
        )
        .await;

        // The event is attributed to the master realm (resolved from the
        // token's issuer) and gated on the master realm's events config.
        let realm_id = RealmId::new("master").unwrap();
        let events = recorded_events(&state, &realm_id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation_type, OperationType::Action);
        assert_eq!(events[0].resource_path, "keys/rotate");
        assert_eq!(events[0].representation, Some("{}".to_string()));
        assert_eq!(events[0].auth_realm_id, Some(realm_id));
    }

    #[tokio::test]
    async fn emit_global_admin_event_dropped_when_issuer_unresolvable() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-realm").unwrap()]);
        configure_admin_events(&state, true, true).await;
        // `https://iss` carries no `/realms/` segment and names no realm.
        let auth = admin_auth();

        emit_global_admin_event(
            &state,
            &auth,
            OperationType::Action,
            ResourceType::Realm,
            "keys/rotate",
            Some("{}".to_string()),
        )
        .await;

        assert!(recorded_events(&state, &RealmId::new("master").unwrap()).await.is_empty());
    }
}
