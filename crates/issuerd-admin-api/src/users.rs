// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// User management endpoints: CRUD, password reset, and role mappings.

use argon2::{password_hash::rand_core::OsRng, password_hash::SaltString, Argon2, PasswordHasher};
use axum::{
    extract::{Extension, State},
    http::StatusCode,
    Json,
};
use issuerd_core::{
    Credential, CredentialType, GroupId, IdentityProviderLink, IssuerdError, OperationType,
    Pagination, RealmId, ResourceType, Role, RoleId, Storage, UserId,
};
#[cfg(test)]
use issuerd_core::{GroupName, RoleName};
use std::sync::Arc;

use crate::{
    auth::{require_roles, AdminAuth},
    dto::{
        CountRepresentation, CredentialRepresentation, FederatedIdentityRepresentation,
        MappingsRepresentation, RoleRepresentation, UserCountQueryParams, UserQueryParams,
        UserRepresentation,
    },
    error::AdminApiError,
    roles::require_grantable,
    state::AdminApiState,
};
use tracing::{info, instrument};

/// Roles a group membership confers (its mappings plus composites); a group
/// that does not exist confers none.
async fn group_grant(
    state: &Arc<AdminApiState>,
    realm_id: &RealmId,
    group_id: &GroupId,
) -> Result<Vec<Role>, AdminApiError> {
    match issuerd_core::effective_group_roles(state.storage.as_ref(), realm_id, group_id).await {
        Ok(roles) => Ok(roles),
        Err(IssuerdError::NotFound) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// The service-account namespace is provisioned only by the clients API.
fn reject_reserved_username(username: &issuerd_core::Username) -> Result<(), AdminApiError> {
    if username.is_service_account_reserved() {
        return Err(AdminApiError::BadRequest(format!(
            "usernames starting with '{}' are reserved for client service accounts",
            issuerd_core::Username::SERVICE_ACCOUNT_PREFIX
        )));
    }
    Ok(())
}

fn reject_service_account_link(
    attributes: &std::collections::HashMap<String, Vec<String>>,
) -> Result<(), AdminApiError> {
    if attributes.contains_key(issuerd_core::Client::SERVICE_ACCOUNT_CLIENT_ID_ATTRIBUTE) {
        return Err(AdminApiError::BadRequest(
            "the service-account client link is reserved for internal provisioning".to_string(),
        ));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users",
    tag = "Users",
    summary = "List users in a realm",
    description = "Returns a paginated list of users. Supports substring searching (`search`) across username, email, first and last name, and Keycloak-parity exact-match filters (`username`, `email`) which take precedence over `search`. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        UserQueryParams
    ),
    responses(
        (status = 200, description = "List of users", body = Vec<UserRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn list_users(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path(realm): axum::extract::Path<String>,
    axum::extract::Query(params): axum::extract::Query<UserQueryParams>,
) -> Result<Json<Vec<UserRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    // Keycloak-parity exact filters take precedence over the substring search.
    if let Some(username) = params.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let user = state.storage.get_user_by_username(&realm_id, username).await?;
        return Ok(Json(user.into_iter().map(Into::into).collect()));
    }
    if let Some(email) = params.email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let user = state.storage.get_user_by_email(&realm_id, email).await?;
        return Ok(Json(user.into_iter().map(Into::into).collect()));
    }
    let users = state
        .storage
        .list_users(
            &realm_id,
            &params.search.unwrap_or_default(),
            &Pagination::new(params.first, params.max),
        )
        .await?;
    Ok(Json(users.into_iter().map(Into::into).collect()))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/count",
    tag = "Users",
    summary = "Count users in a realm",
    description = "Returns the total number of users matching the optional search filter. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        UserCountQueryParams
    ),
    responses(
        (status = 200, description = "User count", body = CountRepresentation),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn count_users(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path(realm): axum::extract::Path<String>,
    axum::extract::Query(params): axum::extract::Query<UserCountQueryParams>,
) -> Result<Json<CountRepresentation>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let count = state.storage.count_users(&realm_id, &params.search.unwrap_or_default()).await?;
    Ok(Json(CountRepresentation { count }))
}

#[utoipa::path(
    post,
    path = "/admin/realms/{realm}/users",
    tag = "Users",
    summary = "Create a new user",
    description = "Creates a user account in the specified realm. Initial password credentials are validated against the realm password policy. Requires `manage-users` role.",
    params(("realm" = String, Path, description = "Realm name")),
    request_body(description = "User representation", content = UserRepresentation),
    responses(
        (status = 201, description = "User created successfully", body = UserRepresentation),
        (status = 400, description = "Password policy violation (machine-readable `policyViolations`)", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm not found", body = crate::error::AdminApiErrorResponse),
        (status = 409, description = "Conflict - user already exists", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn create_user(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path(realm): axum::extract::Path<String>,
    Json(body): Json<UserRepresentation>,
) -> Result<(StatusCode, Json<UserRepresentation>), AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm = state.storage.get_realm_by_name(&realm).await?.ok_or(AdminApiError::NotFound)?;
    let realm_id = realm.id.clone();

    // Validate the assignable parts of the body up front so a bad request
    // cannot leave a half-created user behind.
    if body.client_roles.as_ref().is_some_and(|m| !m.is_empty()) {
        return Err(AdminApiError::BadRequest(
            "client_roles in the create body are not supported".to_string(),
        ));
    }
    let mut realm_role_ids: Vec<RoleId> = Vec::new();
    let mut granted: Vec<Role> = Vec::new();
    for name in body.realm_roles.as_deref().unwrap_or_default() {
        let role = state
            .storage
            .get_role_by_name(&realm_id, name)
            .await?
            .ok_or_else(|| AdminApiError::BadRequest(format!("unknown realm role: {name}")))?;
        realm_role_ids.push(role.id.clone());
        granted.push(role);
    }
    let mut group_ids: Vec<GroupId> = Vec::new();
    for gid in body.groups.as_deref().unwrap_or_default() {
        let group_id = GroupId::new(gid).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
        state
            .storage
            .get_group(&realm_id, &group_id)
            .await?
            .ok_or_else(|| AdminApiError::BadRequest(format!("unknown group: {gid}")))?;
        granted.extend(group_grant(&state, &realm_id, &group_id).await?);
        group_ids.push(group_id);
    }
    require_grantable(&state, &auth, &realm_id, granted).await?;
    let mut user: issuerd_core::User = body.clone().try_into()?;
    reject_reserved_username(&user.username)?;
    reject_service_account_link(&user.attributes)?;
    user.realm_id = realm_id.clone();
    // Password policy can only be evaluated against plaintext. Other credential
    // types retain their opaque secret_data import behavior.
    let mut credentials: Vec<Credential> = Vec::new();
    for cred_rep in body.credentials.as_deref().unwrap_or_default() {
        if cred_rep.credential_type == CredentialType::Password && cred_rep.value.is_none() {
            return Err(AdminApiError::BadRequest(
                "password credentials require a plaintext value; raw secret_data is not accepted"
                    .to_string(),
            ));
        }
        let mut cred: Credential = cred_rep.clone().try_into()?;
        if let Some(value) = cred_rep.value.clone() {
            if cred.credential_type == CredentialType::Password {
                realm
                    .password_policy
                    .validate(&value, &user)
                    .map_err(AdminApiError::PasswordPolicy)?;
            }
            let salt = SaltString::generate(&mut OsRng);
            let argon2 = Argon2::default();
            let password_hash = argon2.hash_password(value.as_bytes(), &salt).map_err(|e| {
                AdminApiError::Internal(anyhow::anyhow!("password hashing failed: {e}"))
            })?;
            cred.secret_data = password_hash.to_string().into_bytes();
        }
        credentials.push(cred);
    }

    state.storage.create_user(&user.realm_id, &user).await?;
    for cred in &credentials {
        state.storage.create_credential(&realm_id, &user.id, cred).await?;
    }
    for role_id in &realm_role_ids {
        state.storage.add_user_realm_role(&realm_id, &user.id, role_id).await?;
    }
    for group_id in &group_ids {
        state.storage.add_user_group(&realm_id, &user.id, group_id).await?;
    }
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Create,
        ResourceType::User,
        &format!("users/{}", user.id),
        serde_json::to_string(&body.redacted_for_audit()).ok(),
    )
    .await;
    info!(realm = %realm_id, user_id = %user.id, admin = %auth.claims.sub, "user created");
    Ok((StatusCode::CREATED, Json(user.into())))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}",
    tag = "Users",
    summary = "Get a user by ID",
    description = "Returns the user representation including realm roles and groups. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "User found", body = UserRepresentation),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<UserRepresentation>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let user = state
        .storage
        .get_user(&realm_id, &user_id)
        .await?
        .ok_or(AdminApiError::NotFound)?;
    let mut rep: UserRepresentation = user.into();
    // The representation contract is role *names*; storage returns IDs (P3-18).
    let role_ids = state.storage.list_user_realm_roles(&realm_id, &user_id).await?;
    let mut role_names = Vec::with_capacity(role_ids.len());
    for role_id in &role_ids {
        if let Some(role) = state.storage.get_role(&realm_id, role_id).await? {
            role_names.push(role.name.to_string());
        }
    }
    rep.realm_roles = Some(role_names);
    let groups = state.storage.list_user_groups(&realm_id, &user_id).await?;
    rep.groups = Some(groups.into_iter().map(|g| g.to_string()).collect());
    Ok(Json(rep))
}

#[utoipa::path(
    put,
    path = "/admin/realms/{realm}/users/{id}",
    tag = "Users",
    summary = "Update a user",
    description = "Updates an existing user account. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    request_body(description = "Updated user representation", content = UserRepresentation),
    responses(
        (status = 204, description = "User updated successfully"),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn update_user(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
    Json(body): Json<UserRepresentation>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let existing = state
        .storage
        .get_user(&realm_id, &user_id)
        .await?
        .ok_or(AdminApiError::NotFound)?;
    let mut updated: issuerd_core::User = body.clone().try_into()?;
    updated.id = existing.id;
    updated.realm_id = existing.realm_id;
    updated.created_at = existing.created_at;
    // The admin representation has no federation_link field; preserve the
    // stored value so a routine edit does not detach federated users.
    updated.federation_link = existing.federation_link;
    let link_key = issuerd_core::Client::SERVICE_ACCOUNT_CLIENT_ID_ATTRIBUTE;
    match updated.attributes.get(link_key) {
        Some(value) if existing.attributes.get(link_key) != Some(value) => {
            return Err(AdminApiError::BadRequest(
                "the service-account client link is reserved for internal provisioning".to_string(),
            ));
        }
        Some(_) => {}
        None => {
            if let Some(value) = existing.attributes.get(link_key) {
                updated.attributes.insert(link_key.to_string(), value.clone());
            }
        }
    }
    if updated.enabled
        && updated.username.is_service_account_reserved()
        && !updated.attributes.contains_key(link_key)
    {
        return Err(AdminApiError::BadRequest(
            "an unlinked reserved service-account user cannot be enabled".to_string(),
        ));
    }
    // Renaming onto an existing username must be a conflict, not a silent
    // duplicate (InMemory) or a 500 (Postgres unique violation).
    if updated.username != existing.username {
        reject_reserved_username(&updated.username)?;
        if let Some(other) =
            state.storage.get_user_by_username(&realm_id, updated.username.as_ref()).await?
        {
            if other.id != updated.id {
                return Err(AdminApiError::Conflict);
            }
        }
    }
    state.storage.update_user(&realm_id, &updated).await?;
    issuerd_cluster::invalidate::invalidate_user_claims(
        state.cache.as_ref(),
        &realm_id,
        &updated.id,
    )
    .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Update,
        ResourceType::User,
        &format!("users/{}", id),
        serde_json::to_string(&body.redacted_for_audit()).ok(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/admin/realms/{realm}/users/{id}",
    tag = "Users",
    summary = "Delete a user",
    description = "Permanently deletes a user account. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 204, description = "User deleted successfully"),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
#[instrument(skip(state, auth), fields(realm = %realm, user_id = %id))]
pub async fn delete_user(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    state.storage.delete_user(&realm_id, &user_id).await?;
    // The DB cascade removes the user's sessions without touching Rust; bump
    // the per-user session-version counter so cached session-validity
    // snapshots of this user miss on their next read (best-effort — the
    // snapshot TTL bounds staleness if the cache is down).
    if let Err(e) = state
        .cache
        .increment(
            &issuerd_cluster::cache_keys::session_version(realm_id.as_ref(), user_id.as_ref()),
            None,
        )
        .await
    {
        tracing::warn!(realm = %realm_id, error = %e, "session version bump failed");
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user_id)
        .await;
    info!(realm = %realm_id, user_id = %id, admin = %auth.claims.sub, "user deleted");
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Delete,
        ResourceType::User,
        &format!("users/{}", id),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/sessions",
    tag = "Users",
    summary = "Get user sessions",
    description = "Returns all active sessions for the given user. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "List of user sessions", body = Vec<crate::dto::UserSessionRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user_sessions(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<crate::dto::UserSessionRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let sessions = state
        .storage
        .list_sessions(&realm_id, Some(user_id), &Pagination::default())
        .await?;
    Ok(Json(sessions.into_iter().map(Into::into).collect()))
}

#[utoipa::path(
    put,
    path = "/admin/realms/{realm}/users/{id}/reset-password",
    tag = "Users",
    summary = "Reset user password",
    description = "Sets or resets the user's password credential. The plain-text value is validated against the realm password policy (including password-history reuse) and hashed with Argon2id before storage; superseded passwords are retained as inert history entries per the policy `history_size`. A temporary password also assigns the `UPDATE_PASSWORD` required action. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    request_body(description = "Password credential representation", content = CredentialRepresentation),
    responses(
        (status = 204, description = "Password reset successfully"),
        (status = 400, description = "Password policy violation (machine-readable `policyViolations`)", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
#[instrument(skip(state, auth, body), fields(realm = %realm, user_id = %id))]
pub async fn reset_password(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
    Json(body): Json<CredentialRepresentation>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm = state.storage.get_realm_by_name(&realm).await?.ok_or(AdminApiError::NotFound)?;
    let realm_id = realm.id.clone();
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    // The documented 404: resetting a password for a missing user must not
    // succeed and leave an orphaned credential behind (P3-17).
    let user = state
        .storage
        .get_user(&realm_id, &user_id)
        .await?
        .ok_or(AdminApiError::NotFound)?;

    let temporary = body.temporary == Some(true);
    if let Some(value) = body.value.clone() {
        // Policy gate first: a violating password must be rejected before any
        // stored credential is touched.
        realm
            .password_policy
            .validate(&value, &user)
            .map_err(AdminApiError::PasswordPolicy)?;
        // Federated user: write the new password through to the external
        // directory; only a non-federated user (or a dead link) keeps the
        // local credential write. Error mapping: read-only directory → 400,
        // directory failure → 500.
        match issuerd_auth_flow::built_in::write_through_federated_password(
            state.storage.as_ref(),
            Some(state.federation_manager.as_ref()),
            &realm_id,
            &user_id,
            &value,
        )
        .await?
        {
            issuerd_auth_flow::built_in::FederationWriteThrough::WrittenToDirectory => {}
            issuerd_auth_flow::built_in::FederationWriteThrough::NotApplicable => {
                set_user_password(
                    state.storage.as_ref(),
                    &realm_id,
                    &user_id,
                    &value,
                    realm.password_policy.history_size,
                    temporary,
                )
                .await?;
            }
        }
        // Keycloak parity: a new *temporary* password forces an UPDATE_PASSWORD
        // required action so the user picks their own password at next login.
        // An explicit non-temporary reset leaves required_actions untouched.
        if temporary && !user.required_actions.iter().any(|a| a == "UPDATE_PASSWORD") {
            let mut user = user;
            user.required_actions.push("UPDATE_PASSWORD".to_string());
            state.storage.update_user(&realm_id, &user).await?;
        }
    } else {
        return Err(AdminApiError::BadRequest(
            "password credentials require a plaintext value; raw secret_data is not accepted"
                .to_string(),
        ));
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user_id)
        .await;
    info!(realm = %realm_id, user_id = %id, admin = %auth.claims.sub, "user password reset");
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}", id),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Password history helpers
// ---------------------------------------------------------------------------

/// Credential type used to retain superseded password hashes for history
/// checks. Credentials of this type are never accepted for login (only
/// [`CredentialType::Password`] is), mirroring Keycloak's hidden
/// `password-history` credential type.
///
/// Ported from `issuerd_auth_flow::built_in::set_user_password` (see the doc on
/// [`set_user_password`] below) — the crate does depend on issuerd-auth-flow; the
/// copy stays because history-reuse rejections must surface as the
/// machine-readable [`AdminApiError::PasswordPolicy`] 400 rather than a
/// flattened `IssuerdError`.
const PASSWORD_HISTORY_CREDENTIAL_TYPE: &str = "password-history";

fn verify_password_hash(candidate: &str, cred: &Credential) -> bool {
    issuerd_auth_flow::password_hash::verify_password(candidate, cred)
        == issuerd_auth_flow::password_hash::PasswordVerification::Match
}

/// Set a user's password with password-history handling.
///
/// Ported from `issuerd_auth_flow::built_in::set_user_password`; the only semantic
/// difference is that history-reuse rejections surface as a machine-readable
/// [`AdminApiError::PasswordPolicy`] 400 instead of a flattened
/// `IssuerdError::InvalidRequest`. Behavior:
///
/// 1. When `history_size > 0`, the candidate is verified against the current
///    password and all retained history entries; a match is rejected with a
///    `password_history` policy violation.
/// 2. Current `Password` credentials become inert `password-history`
///    credentials (or are deleted when history is disabled).
/// 3. History is pruned to the newest `history_size - 1` entries.
/// 4. The new argon2id hash is stored as the sole `Password` credential,
///    honoring the request's `temporary` flag.
async fn set_user_password(
    storage: &dyn Storage,
    realm_id: &RealmId,
    user_id: &UserId,
    new_password: &str,
    history_size: u32,
    temporary: bool,
) -> Result<(), AdminApiError> {
    let history_type = CredentialType::Custom(PASSWORD_HISTORY_CREDENTIAL_TYPE.to_string());
    let current = storage.get_credentials(realm_id, user_id, CredentialType::Password).await?;
    let mut history = storage.get_credentials(realm_id, user_id, history_type).await?;

    if history_size > 0 {
        for cred in current.iter().chain(history.iter()) {
            if verify_password_hash(new_password, cred) {
                return Err(AdminApiError::PasswordPolicy(issuerd_core::PasswordPolicyError {
                    violations: vec![issuerd_core::PasswordPolicyViolation {
                        code: "password_history".to_string(),
                        message: format!(
                            "password must not match any of the last {history_size} passwords"
                        ),
                    }],
                }));
            }
        }
    }

    for cred in current {
        // Delete-then-recreate (not update) so the type change is portable:
        // some backends key credentials by `(realm, user, type)`, where an
        // in-place type mutation would be a silent no-op.
        storage.delete_credential(realm_id, user_id, &cred.id).await?;
        if history_size > 0 {
            let mut history_cred = cred;
            history_cred.credential_type =
                CredentialType::Custom(PASSWORD_HISTORY_CREDENTIAL_TYPE.to_string());
            if let Some(obj) = history_cred.credential_data.as_object_mut() {
                obj.remove("temporary");
            }
            storage.create_credential(realm_id, user_id, &history_cred).await?;
            history.push(history_cred);
        }
    }

    // Prune history to the newest `history_size - 1` entries; when history is
    // disabled this deletes every stale entry from a previous policy era.
    let keep = issuerd_core::password::credentials_to_retain(&history, history_size);
    for cred in history.iter().filter(|c| !keep.contains(&c.id)) {
        storage.delete_credential(realm_id, user_id, &cred.id).await?;
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(new_password.as_bytes(), &salt)
        .map_err(|e| AdminApiError::Internal(anyhow::anyhow!("password hashing failed: {e}")))?
        .to_string();
    let credential_data = if temporary {
        serde_json::json!({"hash_algorithm": "argon2id", "temporary": true})
    } else {
        serde_json::json!({"hash_algorithm": "argon2id"})
    };
    let cred = Credential {
        id: issuerd_core::CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
        credential_type: CredentialType::Password,
        user_label: Some("Password".to_string()),
        created_date: issuerd_core::Timestamp::now(),
        secret_data: hash.into_bytes(),
        credential_data,
        priority: 1,
    };
    storage.create_credential(realm_id, user_id, &cred).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Role mappings (Keycloak `/users/{id}/role-mappings/...`)
// ---------------------------------------------------------------------------

/// Resolve the path realm and load the target user (404 on either).
pub(crate) async fn load_user(
    state: &Arc<AdminApiState>,
    realm: &str,
    id: &str,
) -> Result<(RealmId, issuerd_core::User), AdminApiError> {
    let realm_id = state.storage.get_realm_by_name(realm).await?.ok_or(AdminApiError::NotFound)?.id;
    let user_id = UserId::new(id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let user = state
        .storage
        .get_user(&realm_id, &user_id)
        .await?
        .ok_or(AdminApiError::NotFound)?;
    Ok((realm_id, user))
}

/// Load the client a `role-mappings/clients/{clientId}` path addresses; the
/// path segment is the client's internal UUID (Keycloak convention).
async fn load_mapping_client(
    state: &Arc<AdminApiState>,
    realm_id: &RealmId,
    client_id: &str,
) -> Result<issuerd_core::Client, AdminApiError> {
    let client_id = issuerd_core::ClientId::new(client_id)
        .map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    state
        .storage
        .get_client(realm_id, &client_id)
        .await?
        .ok_or(AdminApiError::NotFound)
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings",
    tag = "Users",
    summary = "Get all role mappings of a user",
    description = "Returns the combined realm and client role mappings of the user. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "Combined role mappings", body = crate::dto::MappingsRepresentation),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user_role_mappings(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<MappingsRepresentation>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let realm_ids = state.storage.list_user_realm_roles(&realm_id, &user.id).await?;
    let client_ids = state.storage.list_user_client_roles(&realm_id, &user.id).await?;
    let roles =
        crate::roles::roles_by_ids(&state, &realm_id, [realm_ids, client_ids].concat()).await?;
    let mappings = crate::roles::build_mappings_representation(&state, &realm_id, roles).await?;
    Ok(Json(mappings))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/realm",
    tag = "Users",
    summary = "Get user realm roles",
    description = "Returns the realm roles assigned to the user. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "Assigned realm roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user_realm_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let ids = state.storage.list_user_realm_roles(&realm_id, &user.id).await?;
    let roles = crate::roles::roles_by_ids(&state, &realm_id, ids).await?;
    Ok(Json(roles.into_iter().filter(|r| !r.client_role).map(Into::into).collect()))
}

#[utoipa::path(
    post,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/realm",
    tag = "Users",
    summary = "Add realm roles to a user",
    description = "Assigns one or more realm roles to the user. Roles are addressed by id; an unknown id or a client role yields 404. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    request_body(description = "Role representations to assign (id required)", content = Vec<RoleRepresentation>),
    responses(
        (status = 204, description = "Roles added successfully"),
        (status = 400, description = "Role representation without id", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or role not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn add_user_realm_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
    Json(body): Json<Vec<RoleRepresentation>>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let roles = crate::roles::resolve_role_representations(&state, &realm_id, body.clone()).await?;
    require_grantable(&state, &auth, &realm_id, roles.clone()).await?;
    for role in &roles {
        // A client role id posted to the realm endpoint is "not found" here —
        // client roles live under `role-mappings/clients/{clientId}`.
        if role.client_role {
            return Err(AdminApiError::NotFound);
        }
        state.storage.add_user_realm_role(&realm_id, &user.id, &role.id).await?;
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user.id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}/role-mappings/realm", id),
        serde_json::to_string(&body).ok(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/realm",
    tag = "Users",
    summary = "Remove realm roles from a user",
    description = "Removes one or more realm roles from the user. Roles are addressed by id. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    request_body(description = "Role representations to remove (id required)", content = Vec<RoleRepresentation>),
    responses(
        (status = 204, description = "Roles removed successfully"),
        (status = 400, description = "Role representation without id", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or role not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn remove_user_realm_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
    Json(body): Json<Vec<RoleRepresentation>>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let roles = crate::roles::resolve_role_representations(&state, &realm_id, body.clone()).await?;
    for role in &roles {
        if role.client_role {
            return Err(AdminApiError::NotFound);
        }
        state.storage.remove_user_realm_role(&realm_id, &user.id, &role.id).await?;
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user.id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}/role-mappings/realm", id),
        serde_json::to_string(&body).ok(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/realm/available",
    tag = "Users",
    summary = "Get available realm roles for a user",
    description = "Returns the realm roles that are not part of the user's effective role set. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "Available realm roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_available_user_realm_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let effective =
        issuerd_core::effective_user_roles(state.storage.as_ref(), &realm_id, &user.id).await?;
    let effective_ids: std::collections::HashSet<_> =
        effective.iter().map(|r| r.id.clone()).collect();
    let all = issuerd_core::list_all_roles(state.storage.as_ref(), &realm_id).await?;
    let available = all
        .into_iter()
        .filter(|r| !r.client_role && !effective_ids.contains(&r.id))
        .map(Into::into)
        .collect();
    Ok(Json(available))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/realm/composite",
    tag = "Users",
    summary = "Get effective realm roles of a user",
    description = "Returns the user's effective realm roles: direct mappings plus group mappings, with composite expansion. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "Effective realm roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_effective_user_realm_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let effective =
        issuerd_core::effective_user_roles(state.storage.as_ref(), &realm_id, &user.id).await?;
    Ok(Json(effective.into_iter().filter(|r| !r.client_role).map(Into::into).collect()))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}",
    tag = "Users",
    summary = "Get user client roles",
    description = "Returns the roles of the given client assigned to the user. `{client_id}` is the client's internal UUID. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("client_id" = String, Path, description = "Client ID (internal UUID)")
    ),
    responses(
        (status = 200, description = "Assigned client roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or client not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user_client_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, client_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let client = load_mapping_client(&state, &realm_id, &client_id).await?;
    let ids = state.storage.list_user_client_roles(&realm_id, &user.id).await?;
    let roles = crate::roles::roles_by_ids(&state, &realm_id, ids).await?;
    let assigned = roles
        .into_iter()
        .filter(|r| r.client_role && r.client_id.as_ref() == Some(&client.id))
        .map(Into::into)
        .collect();
    Ok(Json(assigned))
}

#[utoipa::path(
    post,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}",
    tag = "Users",
    summary = "Add client roles to a user",
    description = "Assigns one or more roles of the given client to the user. Roles are addressed by id; an unknown id or a role of another container yields 404. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("client_id" = String, Path, description = "Client ID (internal UUID)")
    ),
    request_body(description = "Role representations to assign (id required)", content = Vec<RoleRepresentation>),
    responses(
        (status = 204, description = "Roles added successfully"),
        (status = 400, description = "Role representation without id", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, client, or role not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn add_user_client_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, client_id)): axum::extract::Path<(String, String, String)>,
    Json(body): Json<Vec<RoleRepresentation>>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let client = load_mapping_client(&state, &realm_id, &client_id).await?;
    let roles = crate::roles::resolve_role_representations(&state, &realm_id, body.clone()).await?;
    // A client role can be a composite of realm admin roles.
    require_grantable(&state, &auth, &realm_id, roles.clone()).await?;
    for role in &roles {
        if !role.client_role || role.client_id.as_ref() != Some(&client.id) {
            return Err(AdminApiError::NotFound);
        }
        state.storage.add_user_client_role(&realm_id, &user.id, &role.id).await?;
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user.id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}/role-mappings/clients/{}", id, client.id),
        serde_json::to_string(&body).ok(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}",
    tag = "Users",
    summary = "Remove client roles from a user",
    description = "Removes one or more roles of the given client from the user. Roles are addressed by id. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("client_id" = String, Path, description = "Client ID (internal UUID)")
    ),
    request_body(description = "Role representations to remove (id required)", content = Vec<RoleRepresentation>),
    responses(
        (status = 204, description = "Roles removed successfully"),
        (status = 400, description = "Role representation without id", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, client, or role not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn remove_user_client_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, client_id)): axum::extract::Path<(String, String, String)>,
    Json(body): Json<Vec<RoleRepresentation>>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let client = load_mapping_client(&state, &realm_id, &client_id).await?;
    let roles = crate::roles::resolve_role_representations(&state, &realm_id, body.clone()).await?;
    for role in &roles {
        if !role.client_role || role.client_id.as_ref() != Some(&client.id) {
            return Err(AdminApiError::NotFound);
        }
        state.storage.remove_user_client_role(&realm_id, &user.id, &role.id).await?;
    }
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user.id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}/role-mappings/clients/{}", id, client.id),
        serde_json::to_string(&body).ok(),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}/available",
    tag = "Users",
    summary = "Get available client roles for a user",
    description = "Returns the roles of the given client that are not part of the user's effective role set. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("client_id" = String, Path, description = "Client ID (internal UUID)")
    ),
    responses(
        (status = 200, description = "Available client roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or client not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_available_user_client_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, client_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let client = load_mapping_client(&state, &realm_id, &client_id).await?;
    let effective =
        issuerd_core::effective_user_roles(state.storage.as_ref(), &realm_id, &user.id).await?;
    Ok(Json(
        crate::composites::available_client_roles(&state, &realm_id, &client.id, effective).await?,
    ))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}/composite",
    tag = "Users",
    summary = "Get effective client roles of a user",
    description = "Returns the user's effective roles of the given client: direct mappings plus group mappings, with composite expansion. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("client_id" = String, Path, description = "Client ID (internal UUID)")
    ),
    responses(
        (status = 200, description = "Effective client roles", body = Vec<RoleRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or client not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_effective_user_client_roles(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, client_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let client = load_mapping_client(&state, &realm_id, &client_id).await?;
    let effective =
        issuerd_core::effective_user_roles(state.storage.as_ref(), &realm_id, &user.id).await?;
    let roles = effective
        .into_iter()
        .filter(|r| r.client_role && r.client_id.as_ref() == Some(&client.id))
        .map(Into::into)
        .collect();
    Ok(Json(roles))
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/groups",
    tag = "Users",
    summary = "Get user groups",
    description = "Returns the group IDs the user belongs to. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "List of group IDs", body = Vec<String>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn get_user_groups(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<String>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let groups = state.storage.list_user_groups(&realm_id, &user_id).await?;
    Ok(Json(groups.into_iter().map(|g| g.to_string()).collect()))
}

#[utoipa::path(
    put,
    path = "/admin/realms/{realm}/users/{id}/groups/{group_id}",
    tag = "Users",
    summary = "Add user to a group",
    description = "Assigns the user to the specified group. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("group_id" = String, Path, description = "Group ID")
    ),
    responses(
        (status = 204, description = "User added to group successfully"),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or group not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn add_user_group(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, group_id)): axum::extract::Path<(String, String, String)>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let group_id = GroupId::new(&group_id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let granted = group_grant(&state, &realm_id, &group_id).await?;
    require_grantable(&state, &auth, &realm_id, granted).await?;
    state.storage.add_user_group(&realm_id, &user_id, &group_id).await?;
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user_id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}", id),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/admin/realms/{realm}/users/{id}/groups/{group_id}",
    tag = "Users",
    summary = "Remove user from a group",
    description = "Removes the user from the specified group. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("group_id" = String, Path, description = "Group ID")
    ),
    responses(
        (status = 204, description = "User removed from group successfully"),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or group not found", body = crate::error::AdminApiErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn remove_user_group(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, group_id)): axum::extract::Path<(String, String, String)>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let realm_id = state
        .storage
        .get_realm_by_name(&realm)
        .await?
        .ok_or(AdminApiError::NotFound)?
        .id;
    let user_id = UserId::new(&id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    let group_id = GroupId::new(&group_id).map_err(|e| AdminApiError::BadRequest(e.to_string()))?;
    state.storage.remove_user_group(&realm_id, &user_id, &group_id).await?;
    issuerd_cluster::invalidate::invalidate_user_claims(state.cache.as_ref(), &realm_id, &user_id)
        .await;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Action,
        ResourceType::User,
        &format!("users/{}", id),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/admin/realms/{realm}/users/{id}/federated-identity",
    tag = "Users",
    summary = "List linked external identities",
    description = "Returns identity-provider links without stored tokens. Requires `view-users` or `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "Linked identities", body = Vec<FederatedIdentityRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm or user not found", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn list_federated_identities(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> Result<Json<Vec<FederatedIdentityRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-users", "manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let links = state
        .storage
        .list_identity_provider_links(&realm_id, &user.id)
        .await?
        .into_iter()
        .map(FederatedIdentityRepresentation::from)
        .collect();
    Ok(Json(links))
}

#[utoipa::path(
    post,
    path = "/admin/realms/{realm}/users/{id}/federated-identity/{provider}",
    tag = "Users",
    summary = "Link an external identity",
    description = "Creates one identity-provider link for ID-JAG and brokering. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("provider" = String, Path, description = "Identity provider alias")
    ),
    request_body(description = "External identity", content = FederatedIdentityRepresentation),
    responses(
        (status = 201, description = "Identity linked"),
        (status = 400, description = "Invalid link", body = crate::error::AdminApiErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or provider not found", body = crate::error::AdminApiErrorResponse),
        (status = 409, description = "Duplicate link", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn add_federated_identity(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, provider)): axum::extract::Path<(String, String, String)>,
    Json(body): Json<FederatedIdentityRepresentation>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    if provider != body.identity_provider {
        return Err(AdminApiError::BadRequest("identity provider path/body mismatch".into()));
    }
    if body.user_id.trim().is_empty()
        || body.user_id.len() > 2048
        || body.user_id.chars().any(char::is_control)
        || body.user_name.as_ref().is_some_and(|value| value.chars().any(char::is_control))
    {
        return Err(AdminApiError::BadRequest("invalid external identity".into()));
    }
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    let idp = state
        .storage
        .get_identity_provider_by_alias(&realm_id, &provider)
        .await?
        .ok_or(AdminApiError::NotFound)?;
    if !idp.enabled {
        return Err(AdminApiError::BadRequest("identity provider is disabled".into()));
    }
    let link = IdentityProviderLink {
        user_id: user.id,
        provider_alias: provider.clone(),
        external_subject: body.user_id,
        external_username: body.user_name,
        stored_refresh_token: None,
        created_at: issuerd_core::Timestamp::now(),
    };
    state.storage.create_identity_provider_link(&realm_id, &link).await?;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Create,
        ResourceType::User,
        &format!("users/{id}/federated-identity/{provider}"),
        serde_json::to_string(&serde_json::json!({"identityProvider": provider})).ok(),
    )
    .await;
    Ok(StatusCode::CREATED)
}

#[utoipa::path(
    delete,
    path = "/admin/realms/{realm}/users/{id}/federated-identity/{provider}",
    tag = "Users",
    summary = "Remove a linked external identity",
    description = "Deletes one identity-provider link. Requires `manage-users` role.",
    params(
        ("realm" = String, Path, description = "Realm name"),
        ("id" = String, Path, description = "User ID"),
        ("provider" = String, Path, description = "Identity provider alias")
    ),
    responses(
        (status = 204, description = "Identity unlinked"),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
        (status = 404, description = "Realm, user, or link not found", body = crate::error::AdminApiErrorResponse),
    )
)]
pub async fn remove_federated_identity(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
    axum::extract::Path((realm, id, provider)): axum::extract::Path<(String, String, String)>,
) -> Result<StatusCode, AdminApiError> {
    require_roles(&auth, &["manage-users"])?;
    let (realm_id, user) = load_user(&state, &realm, &id).await?;
    if state
        .storage
        .get_identity_provider_link_for_user(&realm_id, &user.id, &provider)
        .await?
        .is_none()
    {
        return Err(AdminApiError::NotFound);
    }
    state
        .storage
        .delete_identity_provider_link(&realm_id, &user.id, &provider)
        .await?;
    crate::audit::emit_admin_event(
        &state,
        &auth,
        &realm_id,
        OperationType::Delete,
        ResourceType::User,
        &format!("users/{id}/federated-identity/{provider}"),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::{get, post, put},
        Router,
    };
    use issuerd_core::{AccessTokenClaims, AuthMethod, Client, Email, JwtType, RealmAccess};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(roles: Vec<issuerd_core::RoleName>) -> Arc<AdminApiState> {
        crate::test_utils::tests::test_state(roles)
    }

    fn user_routes(state: Arc<AdminApiState>) -> Router {
        Router::new()
            .route("/admin/realms/{realm}/users", get(list_users).post(create_user))
            .route("/admin/realms/{realm}/users/count", get(count_users))
            .route(
                "/admin/realms/{realm}/users/{id}",
                get(get_user).put(update_user).delete(delete_user),
            )
            .route("/admin/realms/{realm}/users/{id}/sessions", get(get_user_sessions))
            .route("/admin/realms/{realm}/users/{id}/reset-password", put(reset_password))
            .route(
                "/admin/realms/{realm}/users/{id}/federated-identity",
                get(list_federated_identities),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/federated-identity/{provider}",
                post(add_federated_identity).delete(remove_federated_identity),
            )
            .route("/admin/realms/{realm}/users/{id}/role-mappings", get(get_user_role_mappings))
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/realm",
                get(get_user_realm_roles)
                    .post(add_user_realm_roles)
                    .delete(remove_user_realm_roles),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/realm/available",
                get(get_available_user_realm_roles),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/realm/composite",
                get(get_effective_user_realm_roles),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}",
                get(get_user_client_roles)
                    .post(add_user_client_roles)
                    .delete(remove_user_client_roles),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}/available",
                get(get_available_user_client_roles),
            )
            .route(
                "/admin/realms/{realm}/users/{id}/role-mappings/clients/{client_id}/composite",
                get(get_effective_user_client_roles),
            )
            .route("/admin/realms/{realm}/users/{id}/groups", get(get_user_groups))
            .route(
                "/admin/realms/{realm}/users/{id}/groups/{group_id}",
                put(add_user_group).delete(remove_user_group),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::auth::admin_auth_middleware,
            ))
            .with_state(state)
    }

    async fn create_test_realm_and_user(state: &Arc<AdminApiState>) -> (String, String) {
        let realm = issuerd_core::Realm {
            id: issuerd_core::RealmId::new("realm-1").unwrap(),
            name: issuerd_core::RealmName::new("test").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();
        let user = issuerd_core::User {
            id: issuerd_core::UserId::new("user-1").unwrap(),
            realm_id: realm.id.clone(),
            username: issuerd_core::Username::new("alice").unwrap(),
            email: Some(Email::new("alice@example.com").unwrap()),
            email_verified: true,
            first_name: Some(issuerd_core::DisplayName::new("Alice").unwrap()),
            last_name: Some(issuerd_core::DisplayName::new("Smith").unwrap()),
            enabled: true,
            federation_link: None,
            attributes: HashMap::new(),
            required_actions: vec![],
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm.id, &user).await.unwrap();
        (realm.name.to_string(), user.id.to_string())
    }

    async fn create_test_client(
        state: &Arc<AdminApiState>,
        realm_id: &issuerd_core::RealmId,
        id: &str,
        client_id: &str,
    ) -> Client {
        let client = Client {
            id: issuerd_core::ClientId::new(id).unwrap(),
            realm_id: realm_id.clone(),
            client_id: issuerd_core::ClientIdentifier::new(client_id).unwrap(),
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
        };
        state.storage.create_client(realm_id, &client).await.unwrap();
        client
    }

    async fn create_test_role(
        state: &Arc<AdminApiState>,
        realm_id: &issuerd_core::RealmId,
        id: &str,
        name: &str,
        client: Option<&Client>,
    ) -> issuerd_core::Role {
        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new(id).unwrap(),
            name: RoleName::new(name).unwrap(),
            description: None,
            realm_id: realm_id.clone(),
            client_role: client.is_some(),
            client_id: client.map(|c| c.id.clone()),
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        state.storage.create_role(realm_id, &role).await.unwrap();
        role
    }

    #[tokio::test]
    async fn federated_identity_crud_is_scoped_and_never_exposes_tokens() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        state
            .storage
            .create_identity_provider(
                &realm_id,
                &issuerd_core::IdentityProviderConfig {
                    id: issuerd_core::IdentityProviderId::new("idp-1").unwrap(),
                    alias: issuerd_core::Alias::new("enterprise").unwrap(),
                    provider_id: issuerd_core::ProviderId::Oidc,
                    enabled: true,
                    config: HashMap::new(),
                },
            )
            .await
            .unwrap();
        let uri = format!("/admin/realms/{realm}/users/{user_id}/federated-identity/enterprise");
        let payload = serde_json::json!({
            "identityProvider": "enterprise",
            "userId": "external-subject",
            "userName": "alice"
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("Authorization", "Bearer valid-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let user = UserId::new(&user_id).unwrap();
        state
            .storage
            .delete_identity_provider_link(&realm_id, &user, "enterprise")
            .await
            .unwrap();
        state
            .storage
            .create_identity_provider_link(
                &realm_id,
                &IdentityProviderLink {
                    user_id: user.clone(),
                    provider_alias: "enterprise".into(),
                    external_subject: "external-subject".into(),
                    external_username: Some("alice".into()),
                    stored_refresh_token: Some("secret-canary".into()),
                    created_at: issuerd_core::Timestamp::now(),
                },
            )
            .await
            .unwrap();

        let list_uri = format!("/admin/realms/{realm}/users/{user_id}/federated-identity");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&list_uri)
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret-canary"));
        let links: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(links[0]["identityProvider"], "enterprise");
        assert_eq!(links[0]["userId"], "external-subject");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("Authorization", "Bearer valid-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(&uri)
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(state
            .storage
            .get_identity_provider_link_for_user(&realm_id, &user, "enterprise")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn create_user_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());

        let realm = issuerd_core::Realm {
            id: issuerd_core::RealmId::new("realm-1").unwrap(),
            name: issuerd_core::RealmName::new("test").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/realms/test/users")
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob","email":"bob@example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn create_user_with_required_actions_persists() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());

        let realm = issuerd_core::Realm {
            id: issuerd_core::RealmId::new("realm-1").unwrap(),
            name: issuerd_core::RealmName::new("test").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/realms/test/users")
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        r#"{"username":"bob","email":"bob@example.com","requiredActions":["VERIFY_EMAIL","UPDATE_PROFILE"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: UserRepresentation = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            rep.required_actions,
            Some(vec!["VERIFY_EMAIL".to_string(), "UPDATE_PROFILE".to_string()])
        );

        // The actions are persisted on the stored user, not just echoed back.
        let stored = state
            .storage
            .get_user_by_username(&issuerd_core::RealmId::new("realm-1").unwrap(), "bob")
            .await
            .unwrap()
            .expect("user should be stored");
        assert_eq!(
            stored.required_actions,
            vec!["VERIFY_EMAIL".to_string(), "UPDATE_PROFILE".to_string()]
        );
    }

    #[tokio::test]
    async fn get_user_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn update_user_email() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"alice","email":"new@example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: UserRepresentation = serde_json::from_slice(&body).unwrap();
        assert_eq!(rep.email, Some("new@example.com".to_string()));
    }

    #[tokio::test]
    async fn update_user_drops_claims_cache_key() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        // Seed the claims read-model entry the userinfo path would have written.
        let key = issuerd_cluster::cache_keys::user_claims("realm-1", &user_id);
        state.cache.set(&key, b"{}".to_vec(), None).await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"alice","email":"new@example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            state.cache.get(&key).await.unwrap().is_none(),
            "update_user invalidated the claims cache entry"
        );
    }

    #[tokio::test]
    async fn delete_user_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_user_bumps_session_version_counter() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The DB cascade removed the user's sessions without touching Rust;
        // the version bump makes every cached session-validity snapshot of
        // this user miss on its next read.
        let v = state
            .cache
            .get(&issuerd_cluster::cache_keys::session_version("realm-1", &user_id))
            .await
            .unwrap()
            .expect("session version counter bumped");
        assert_eq!(std::str::from_utf8(&v).unwrap(), "1");
    }

    #[tokio::test]
    async fn delete_user_malformed_id_returns_bad_request() {
        // Route matching never yields an empty `{id}` segment, but the
        // handler must still surface newtype validation failures as a clean
        // 400 instead of panicking on untrusted input.
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let auth = AdminAuth {
            claims: AccessTokenClaims {
                jti: issuerd_core::JwtId::new("jti").unwrap(),
                iss: issuerd_core::Issuer::new("http://localhost:8080/realms/master").unwrap(),
                sub: issuerd_core::UserId::new("admin").unwrap(),
                aud: issuerd_core::Audience::new("aud").unwrap(),
                exp: 9999999999,
                iat: 0,
                nbf: 0,
                scope: issuerd_core::Scope::parse("openid"),
                typ: JwtType::Bearer,
                azp: None,
                session_state: None,
                realm_access: Some(RealmAccess {
                    roles: vec![issuerd_core::RoleName::new("manage-users").unwrap()],
                }),
                resource_access: None,
                sid: None,
                claims: None,
                cnf: None,
                authorization_details: None,
                resource: None,
            },
        };
        let result = delete_user(
            State(state),
            Extension(auth),
            axum::extract::Path(("master".to_string(), String::new())),
        )
        .await;
        assert!(matches!(result, Err(AdminApiError::BadRequest(_))));
    }

    #[tokio::test]
    async fn search_users_by_username() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users?search=alice"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(reps.len(), 1);
    }

    #[tokio::test]
    async fn list_users_exact_username_filter() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        // Exact match returns exactly that user.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users?username=alice"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].username.as_str(), "alice");

        // A substring is NOT an exact match — empty list, no fall-through to search.
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users?username=ali"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert!(reps.is_empty());
    }

    #[tokio::test]
    async fn list_users_exact_email_filter() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users?email=alice%40example.com"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].username.as_str(), "alice");

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users?email=nobody%40example.com"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert!(reps.is_empty());
    }

    #[tokio::test]
    async fn reset_password_creates_credential() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/reset-password"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"type":"password","value":"secret123"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let creds = state
            .storage
            .get_credentials(
                &issuerd_core::RealmId::new("realm-1").unwrap(),
                &issuerd_core::UserId::new(&user_id).unwrap(),
                CredentialType::Password,
            )
            .await
            .unwrap();
        assert_eq!(creds.len(), 1);
    }

    #[tokio::test]
    async fn assign_realm_role_to_user() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new("role-1").unwrap(),
            name: RoleName::new("admin").unwrap(),
            description: None,
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            client_role: false,
            client_id: None,
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        state.storage.create_role(&role.realm_id, &role).await.unwrap();

        // Keycloak payload: role representations addressed by id.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-1","name":"admin"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: UserRepresentation = serde_json::from_slice(&body).unwrap();
        assert_eq!(rep.realm_roles, Some(vec!["admin".to_string()]));
    }

    #[tokio::test]
    async fn assign_unknown_role_id_returns_404() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"no-such-role","name":"ghost"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn add_user_to_group() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let group = issuerd_core::Group {
            id: issuerd_core::GroupId::new("group-1").unwrap(),
            name: GroupName::new("admins").unwrap(),
            path: issuerd_core::GroupPath::new("/admins").unwrap(),
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            parent_id: None,
            sub_groups: vec![],
            attributes: HashMap::new(),
            realm_roles: vec![],
            client_roles: HashMap::new(),
        };
        state.storage.create_group(&group.realm_id, &group).await.unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/groups/group-1"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: UserRepresentation = serde_json::from_slice(&body).unwrap();
        assert_eq!(rep.groups, Some(vec!["group-1".to_string()]));
    }

    #[tokio::test]
    async fn insufficient_roles_returns_403() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-realm").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn list_users_without_search() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(reps.len(), 1);
    }

    #[tokio::test]
    async fn get_user_sessions_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let session = issuerd_core::UserSession {
            id: issuerd_core::SessionId::new("session-1").unwrap(),
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            user_id: issuerd_core::UserId::new(&user_id).unwrap(),
            login_username: issuerd_core::Username::new("alice").unwrap(),
            ip_address: "127.0.0.1".parse().unwrap(),
            auth_method: AuthMethod::Password,
            remember_me: false,
            offline: false,
            started: issuerd_core::Timestamp::now(),
            last_session_refresh: issuerd_core::Timestamp::now(),
            auth_time: issuerd_core::Timestamp::now(),
            impersonator: None,
            clients: vec![],
        };
        state
            .storage
            .create_user_session(&issuerd_core::RealmId::new("realm-1").unwrap(), &session)
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/sessions"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let reps: Vec<crate::dto::UserSessionRepresentation> =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(reps.len(), 1);
    }

    #[tokio::test]
    async fn get_user_realm_roles_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new("role-1").unwrap(),
            name: RoleName::new("admin").unwrap(),
            description: None,
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            client_role: false,
            client_id: None,
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        state.storage.create_role(&role.realm_id, &role).await.unwrap();
        state
            .storage
            .add_user_realm_role(
                &role.realm_id,
                &issuerd_core::UserId::new(&user_id).unwrap(),
                &role.id,
            )
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].id, Some("role-1".to_string()));
        assert_eq!(roles[0].name, "admin");
    }

    #[tokio::test]
    async fn remove_user_realm_roles_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let role = issuerd_core::Role {
            id: issuerd_core::RoleId::new("role-1").unwrap(),
            name: RoleName::new("admin").unwrap(),
            description: None,
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            client_role: false,
            client_id: None,
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        state.storage.create_role(&role.realm_id, &role).await.unwrap();
        state
            .storage
            .add_user_realm_role(
                &role.realm_id,
                &issuerd_core::UserId::new(&user_id).unwrap(),
                &role.id,
            )
            .await
            .unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-1","name":"admin"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let roles = state
            .storage
            .list_user_realm_roles(
                &issuerd_core::RealmId::new("realm-1").unwrap(),
                &issuerd_core::UserId::new(&user_id).unwrap(),
            )
            .await
            .unwrap();
        assert!(roles.is_empty());
    }

    #[tokio::test]
    async fn get_user_groups_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let group = issuerd_core::Group {
            id: issuerd_core::GroupId::new("group-1").unwrap(),
            name: GroupName::new("admins").unwrap(),
            path: issuerd_core::GroupPath::new("/admins").unwrap(),
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            parent_id: None,
            sub_groups: vec![],
            attributes: HashMap::new(),
            realm_roles: vec![],
            client_roles: HashMap::new(),
        };
        state.storage.create_group(&group.realm_id, &group).await.unwrap();
        state
            .storage
            .add_user_group(
                &group.realm_id,
                &issuerd_core::UserId::new(&user_id).unwrap(),
                &group.id,
            )
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/groups"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let groups: Vec<String> = serde_json::from_slice(&body).unwrap();
        assert_eq!(groups, vec!["group-1"]);
    }

    #[tokio::test]
    async fn remove_user_group_success() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let group = issuerd_core::Group {
            id: issuerd_core::GroupId::new("group-1").unwrap(),
            name: GroupName::new("admins").unwrap(),
            path: issuerd_core::GroupPath::new("/admins").unwrap(),
            realm_id: issuerd_core::RealmId::new("realm-1").unwrap(),
            parent_id: None,
            sub_groups: vec![],
            attributes: HashMap::new(),
            realm_roles: vec![],
            client_roles: HashMap::new(),
        };
        state.storage.create_group(&group.realm_id, &group).await.unwrap();
        state
            .storage
            .add_user_group(
                &group.realm_id,
                &issuerd_core::UserId::new(&user_id).unwrap(),
                &group.id,
            )
            .await
            .unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/groups/group-1"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let groups = state
            .storage
            .list_user_groups(
                &issuerd_core::RealmId::new("realm-1").unwrap(),
                &issuerd_core::UserId::new(&user_id).unwrap(),
            )
            .await
            .unwrap();
        assert!(groups.is_empty());
    }

    #[tokio::test]
    async fn create_user_realm_not_found() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/realms/nonexistent/users")
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn update_user_404() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/nonexistent"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// PUT a reset-password request body, returning the raw response.
    async fn do_reset_password(
        app: &Router,
        realm_name: &str,
        user_id: &str,
        body: &str,
    ) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/reset-password"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn reset_password_policy_violation_returns_400() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.require_digits = true;
        state.storage.update_realm(&realm).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"onlylowercase"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json.get("errorMessage").and_then(|m| m.as_str()).is_some());
        let violations = json.get("policyViolations").and_then(|v| v.as_array()).unwrap();
        assert!(violations
            .iter()
            .any(|v| v.get("code").and_then(|c| c.as_str()) == Some("require_digits")));
        // Rejected before storage: no password credential may have been created.
        let creds = state
            .storage
            .get_credentials(
                &issuerd_core::RealmId::new("realm-1").unwrap(),
                &issuerd_core::UserId::new(&user_id).unwrap(),
                CredentialType::Password,
            )
            .await
            .unwrap();
        assert!(creds.is_empty());
    }

    #[tokio::test]
    async fn reset_password_history_reuse_returns_400() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.history_size = 3;
        state.storage.update_realm(&realm).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"First!pass1"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"Sec0nd!pass"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The superseded first password is retained as an inert history entry
        // with the temporary flag stripped.
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();
        let history = state
            .storage
            .get_credentials(
                &realm_id,
                &uid,
                CredentialType::Custom(PASSWORD_HISTORY_CREDENTIAL_TYPE.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].credential_data.get("temporary").is_none());

        // Reusing the first password is now a history violation.
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"First!pass1"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let violations = json.get("policyViolations").and_then(|v| v.as_array()).unwrap();
        assert!(violations
            .iter()
            .any(|v| v.get("code").and_then(|c| c.as_str()) == Some("password_history")));
    }

    #[tokio::test]
    async fn reset_password_history_reuse_checks_imported_pbkdf2() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.history_size = 3;
        state.storage.update_realm(&realm).await.unwrap();
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();
        let imported = Credential {
            id: issuerd_core::CredentialId::new("imported-pbkdf2").unwrap(),
            credential_type: CredentialType::Password,
            user_label: None,
            created_date: issuerd_core::Timestamp::now(),
            secret_data: b"$pbkdf2-sha256$i=27500$a2V5Y2xvYWstc2FsdA$fZsA3lrhB3Lu++1OVC26KsBFQNHNEbwPfTA1tUW4dEg".to_vec(),
            credential_data: serde_json::json!({
                "hash_algorithm": "pbkdf2-sha256",
                "hash_iterations": 27500
            }),
            priority: 1,
        };
        state.storage.create_credential(&realm_id, &uid, &imported).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"First!pass1"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let current = state
            .storage
            .get_credentials(&realm_id, &uid, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(current, vec![imported]);
    }

    #[tokio::test]
    async fn reset_password_temporary_adds_update_password_action() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"Temp!pass1","temporary":true}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert_eq!(
            user.required_actions.iter().filter(|a| *a == "UPDATE_PASSWORD").count(),
            1,
            "temporary reset must add UPDATE_PASSWORD exactly once"
        );

        // A non-temporary reset leaves required_actions untouched.
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"An0ther!pass","temporary":false}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert_eq!(
            user.required_actions.iter().filter(|a| *a == "UPDATE_PASSWORD").count(),
            1,
            "non-temporary reset must not add or remove UPDATE_PASSWORD"
        );
    }

    // -----------------------------------------------------------------------
    // Federation password write-through
    // -----------------------------------------------------------------------

    /// Stub provider recording password writes.
    struct StubFederationProvider {
        id: String,
        update_result: std::sync::Mutex<Result<(), issuerd_core::FederationError>>,
        written: std::sync::Mutex<Vec<(String, String)>>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::FederationProvider for StubFederationProvider {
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
            Ok(true)
        }

        async fn update_password(
            &self,
            username: &str,
            password: &str,
        ) -> Result<(), issuerd_core::FederationError> {
            self.written.lock().unwrap().push((username.to_string(), password.to_string()));
            let guard = self.update_result.lock().unwrap();
            match &*guard {
                Ok(()) => Ok(()),
                Err(issuerd_core::FederationError::NotSupported) => {
                    Err(issuerd_core::FederationError::NotSupported)
                }
                Err(_) => Err(issuerd_core::FederationError::NetworkError("stub".into())),
            }
        }

        fn supports_password_update(&self) -> bool {
            true
        }
    }

    struct StubFederationManager {
        providers: Vec<Arc<dyn issuerd_core::FederationProvider>>,
    }

    #[async_trait::async_trait]
    impl issuerd_core::FederationManager for StubFederationManager {
        async fn providers_for_realm(
            &self,
            _realm_id: &issuerd_core::RealmId,
        ) -> Result<Vec<Arc<dyn issuerd_core::FederationProvider>>, issuerd_core::IssuerdError>
        {
            Ok(self.providers.clone())
        }

        async fn find_user(
            &self,
            _realm_id: &issuerd_core::RealmId,
            _username: &str,
        ) -> Result<
            Option<(Arc<dyn issuerd_core::FederationProvider>, issuerd_core::FederatedUser)>,
            issuerd_core::IssuerdError,
        > {
            Ok(None)
        }

        async fn find_user_by_email(
            &self,
            _realm_id: &issuerd_core::RealmId,
            _email: &str,
        ) -> Result<
            Option<(Arc<dyn issuerd_core::FederationProvider>, issuerd_core::FederatedUser)>,
            issuerd_core::IssuerdError,
        > {
            Ok(None)
        }
    }

    /// `test_state` with the federation manager swapped for the stub.
    fn test_state_with_federation(
        roles: Vec<issuerd_core::RoleName>,
        fm: Arc<dyn issuerd_core::FederationManager>,
    ) -> Arc<AdminApiState> {
        let base = test_state(roles);
        Arc::new(AdminApiState {
            storage: base.storage.clone(),
            token_service: base.token_service.clone(),
            crypto: base.crypto.clone(),
            federation_manager: fm,
            plugin_registry: base.plugin_registry.clone(),
            cache: base.cache.clone(),
            email_sender: base.email_sender.clone(),
            broker_client: base.broker_client.clone(),
            logout_notifier: base.logout_notifier.clone(),
            available_themes: base.available_themes.clone(),
            token_issuer: base.token_issuer.clone(),
            signing_key_reload: base.signing_key_reload.clone(),
            mcp_enabled: false,
            spiffe_enabled: false,
            spiffe_max_assertion_lifetime_secs:
                issuerd_core::spiffe::DEFAULT_MAX_ASSERTION_LIFETIME_SECS,
            base_url: base.base_url.clone(),
            email_bundle: base.email_bundle.clone(),
            available_locales: base.available_locales.clone(),
        })
    }

    #[tokio::test]
    async fn reset_password_federated_writes_through_to_directory() {
        let provider = Arc::new(StubFederationProvider {
            id: "ldap-1".to_string(),
            update_result: std::sync::Mutex::new(Ok(())),
            written: std::sync::Mutex::new(vec![]),
        });
        let state = test_state_with_federation(
            vec![issuerd_core::RoleName::new("manage-users").unwrap()],
            Arc::new(StubFederationManager {
                providers: vec![provider.clone()],
            }),
        );
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();
        let mut user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        user.federation_link = Some("ldap-1".to_string());
        state.storage.update_user(&realm_id, &user).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"New!pass123","temporary":true}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The directory received the password; no local credential exists.
        assert_eq!(
            provider.written.lock().unwrap().as_slice(),
            [("alice".to_string(), "New!pass123".to_string())]
        );
        let creds = state
            .storage
            .get_credentials(&realm_id, &uid, CredentialType::Password)
            .await
            .unwrap();
        assert!(creds.is_empty(), "write-through must not create a local credential");
        // The temporary flag still drives the UPDATE_PASSWORD required action.
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert!(user.required_actions.iter().any(|a| a == "UPDATE_PASSWORD"));
    }

    #[tokio::test]
    async fn reset_password_federated_readonly_directory_returns_400() {
        let provider = Arc::new(StubFederationProvider {
            id: "ldap-1".to_string(),
            update_result: std::sync::Mutex::new(Err(issuerd_core::FederationError::NotSupported)),
            written: std::sync::Mutex::new(vec![]),
        });
        let state = test_state_with_federation(
            vec![issuerd_core::RoleName::new("manage-users").unwrap()],
            Arc::new(StubFederationManager {
                providers: vec![provider.clone()],
            }),
        );
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();
        let mut user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        user.federation_link = Some("ldap-1".to_string());
        state.storage.update_user(&realm_id, &user).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"New!pass123"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let creds = state
            .storage
            .get_credentials(&realm_id, &uid, CredentialType::Password)
            .await
            .unwrap();
        assert!(creds.is_empty(), "a rejected directory write must not fall back to local");
    }

    #[tokio::test]
    async fn update_user_required_actions_roundtrip() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"alice","requiredActions":["VERIFY_EMAIL"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: UserRepresentation = serde_json::from_slice(&body).unwrap();
        assert_eq!(rep.required_actions, Some(vec!["VERIFY_EMAIL".to_string()]));
    }

    #[tokio::test]
    async fn get_user_role_mappings_combines_realm_and_client() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        let realm_role = create_test_role(&state, &realm_id, "role-1", "admin", None).await;
        let client = create_test_client(&state, &realm_id, "client-1", "my-app").await;
        let client_role =
            create_test_role(&state, &realm_id, "role-2", "app-admin", Some(&client)).await;
        state
            .storage
            .add_user_realm_role(&realm_id, &uid, &realm_role.id)
            .await
            .unwrap();
        state
            .storage
            .add_user_client_role(&realm_id, &uid, &client_role.id)
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let mappings: crate::dto::MappingsRepresentation = serde_json::from_slice(&body).unwrap();
        let realm_mappings = mappings.realm_mappings.unwrap();
        assert_eq!(realm_mappings.len(), 1);
        assert_eq!(realm_mappings[0].name, "admin");
        let client_mappings = mappings.client_mappings.unwrap();
        let entry = client_mappings.get("my-app").expect("keyed by client_id string");
        assert_eq!(entry.id, "client-1");
        assert_eq!(entry.client, "my-app");
        assert_eq!(entry.mappings.len(), 1);
        assert_eq!(entry.mappings[0].name, "app-admin");
    }

    #[tokio::test]
    async fn user_realm_roles_available_and_effective() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        let assigned = create_test_role(&state, &realm_id, "role-1", "assigned", None).await;
        create_test_role(&state, &realm_id, "role-2", "free", None).await;
        state.storage.add_user_realm_role(&realm_id, &uid, &assigned.id).await.unwrap();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm/composite"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["assigned"]);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm/available"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["free"]);
    }

    #[tokio::test]
    async fn user_client_role_mappings_roundtrip() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();

        let client = create_test_client(&state, &realm_id, "client-1", "my-app").await;
        create_test_role(&state, &realm_id, "role-a", "app-admin", Some(&client)).await;
        create_test_role(&state, &realm_id, "role-b", "app-viewer", Some(&client)).await;

        // Assign role-a by id.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-a","name":"app-admin"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // Assigned list.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["app-admin"]);
        assert_eq!(roles[0].container_id, Some("client-1".to_string()));

        // Available = the other client role; effective = the assigned one.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1/available"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["app-viewer"]);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1/composite"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["app-admin"]);

        // Remove.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-a","name":"app-admin"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let roles = state
            .storage
            .list_user_client_roles(&realm_id, &issuerd_core::UserId::new(&user_id).unwrap())
            .await
            .unwrap();
        assert!(roles.is_empty());
    }

    #[tokio::test]
    async fn user_client_roles_reject_foreign_container() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();

        let client = create_test_client(&state, &realm_id, "client-1", "my-app").await;
        let other = create_test_client(&state, &realm_id, "client-2", "other-app").await;
        create_test_role(&state, &realm_id, "role-x", "other-role", Some(&other)).await;

        // Posting a role of `other-app` to `my-app`'s mapping endpoint is a 404.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/{}",
                        client.id
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-x","name":"other-role"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // Unknown client in the path is a 404 too.
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/no-such-client"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn role_mappings_unknown_user_returns_404() {
        let state = test_state(vec![issuerd_core::RoleName::new("view-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/no-such-user/role-mappings"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn get_user_count(app: &Router, realm_name: &str) -> i64 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users/count"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let rep: CountRepresentation = serde_json::from_slice(&body).unwrap();
        rep.count
    }

    #[tokio::test]
    async fn count_users_tracks_creates_and_deletes() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        // The seeded fixture user is counted and listed.
        assert_eq!(get_user_count(&app, &realm_name).await, 1);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let users: Vec<UserRepresentation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "alice");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(get_user_count(&app, &realm_name).await, 2);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/realms/{realm_name}/users/{user_id}"))
                    .header("Authorization", "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(get_user_count(&app, &realm_name).await, 1);
    }

    #[tokio::test]
    async fn create_user_with_client_roles_rejected() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let realm = issuerd_core::Realm {
            id: issuerd_core::RealmId::new("realm-1").unwrap(),
            name: issuerd_core::RealmName::new("test").unwrap(),
            ..Default::default()
        };
        state.storage.create_realm(&realm).await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/realms/test/users")
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"bob","client_roles":{"my-app":["admin"]}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // The rejected request must not have created the user.
        let stored = state
            .storage
            .get_user_by_username(&issuerd_core::RealmId::new("realm-1").unwrap(), "bob")
            .await
            .unwrap();
        assert!(stored.is_none());
    }

    #[tokio::test]
    async fn update_user_rename_onto_existing_username_conflicts() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let bob = issuerd_core::User {
            id: issuerd_core::UserId::new("user-2").unwrap(),
            realm_id: realm_id.clone(),
            username: issuerd_core::Username::new("bob").unwrap(),
            email: None,
            email_verified: false,
            first_name: None,
            last_name: None,
            enabled: true,
            federation_link: None,
            attributes: HashMap::new(),
            required_actions: vec![],
            created_at: issuerd_core::Timestamp::now(),
            updated_at: issuerd_core::Timestamp::now(),
        };
        state.storage.create_user(&realm_id, &bob).await.unwrap();

        // Renaming bob onto the already-taken username "alice" conflicts.
        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/realms/{realm_name}/users/user-2"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"username":"alice"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        // The conflicting rename was not persisted.
        let stored = state
            .storage
            .get_user(&realm_id, &issuerd_core::UserId::new("user-2").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username, issuerd_core::Username::new("bob").unwrap());
    }

    #[tokio::test]
    async fn create_user_applies_password_policy_to_password_credentials() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.require_digits = true;
        state.storage.update_realm(&realm).await.unwrap();

        // A digit-less initial password violates the policy: the whole create
        // is rejected, no user is persisted.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        r#"{"username":"bob","credentials":[{"type":"password","value":"onlylowercase"}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let violations = json.get("policyViolations").and_then(|v| v.as_array()).unwrap();
        assert!(violations
            .iter()
            .any(|v| v.get("code").and_then(|c| c.as_str()) == Some("require_digits")));
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        assert!(
            state.storage.get_user_by_username(&realm_id, "bob").await.unwrap().is_none(),
            "policy-rejected create persists nothing"
        );

        // A compliant password passes the same policy gate.
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/realms/{realm_name}/users"))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        r#"{"username":"carol","credentials":[{"type":"password","value":"has1digit"}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn create_user_requires_plaintext_for_password_credentials() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.require_digits = true;
        state.storage.update_realm(&realm).await.unwrap();

        let weak_hash = Argon2::default()
            .hash_password(b"onlylowercase", &SaltString::generate(&mut OsRng))
            .unwrap()
            .to_string();
        for credential in [
            serde_json::json!({"type": "password", "secret_data": weak_hash}),
            serde_json::json!({"type": "password"}),
        ] {
            let body = serde_json::json!({
                "username": "bob",
                "credentials": [credential],
            })
            .to_string();
            let status =
                send(&app, "POST", format!("/admin/realms/{realm_name}/users"), &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(
                state
                    .storage
                    .get_user_by_username(&RealmId::new("realm-1").unwrap(), "bob")
                    .await
                    .unwrap()
                    .is_none(),
                "a password credential without plaintext must not create a user"
            );
        }
    }

    #[tokio::test]
    async fn create_user_accepts_secret_data_for_non_password_credentials() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;
        let secret = "JBSWY3DPEHPK3PXP";
        let body = serde_json::json!({
            "username": "otp-user",
            "credentials": [{"type": "totp", "secret_data": secret}],
        })
        .to_string();

        let status = send(&app, "POST", format!("/admin/realms/{realm_name}/users"), &body).await;
        assert_eq!(status, StatusCode::CREATED);

        let realm_id = RealmId::new("realm-1").unwrap();
        let user = state
            .storage
            .get_user_by_username(&realm_id, "otp-user")
            .await
            .unwrap()
            .unwrap();
        let credentials = state
            .storage
            .get_credentials(&realm_id, &user.id, CredentialType::Totp)
            .await
            .unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].secret_data.as_slice(), secret.as_bytes());
    }

    #[tokio::test]
    async fn reset_password_requires_plaintext_and_preserves_current_password() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let mut realm = state.storage.get_realm_by_name(&realm_name).await.unwrap().unwrap();
        realm.password_policy.history_size = 3;
        state.storage.update_realm(&realm).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"First!pass1"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let realm_id = RealmId::new("realm-1").unwrap();
        let uid = UserId::new(&user_id).unwrap();
        let current = state
            .storage
            .get_credentials(&realm_id, &uid, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(current.len(), 1);
        let original_id = current[0].id.clone();
        let original_secret = current[0].secret_data.clone();
        let reused_hash = String::from_utf8(original_secret.clone()).unwrap();

        for body in [
            serde_json::json!({"type": "password", "secret_data": reused_hash}).to_string(),
            serde_json::json!({"type": "password"}).to_string(),
        ] {
            let response = do_reset_password(&app, &realm_name, &user_id, &body).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let after = state
                .storage
                .get_credentials(&realm_id, &uid, CredentialType::Password)
                .await
                .unwrap();
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].id, original_id);
            assert_eq!(after[0].secret_data, original_secret);
        }
    }

    #[tokio::test]
    async fn reset_password_non_temporary_leaves_required_actions_untouched() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        // A user with NO required actions must not gain UPDATE_PASSWORD from
        // an explicit non-temporary reset.
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"N0n-temp!pass","temporary":false}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert!(
            !user.required_actions.iter().any(|a| a == "UPDATE_PASSWORD"),
            "non-temporary reset adds nothing: {:?}",
            user.required_actions
        );
    }

    #[tokio::test]
    async fn reset_password_temporary_adds_update_password_alongside_other_actions() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        // The user already carries an unrelated required action: the
        // membership check must look for UPDATE_PASSWORD specifically (any
        // other action must not suppress the push).
        let mut user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        user.required_actions = vec!["VERIFY_EMAIL".to_string()];
        state.storage.update_user(&realm_id, &user).await.unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"Temp!pass1","temporary":true}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert!(
            user.required_actions.iter().any(|a| a == "VERIFY_EMAIL"),
            "unrelated action preserved: {:?}",
            user.required_actions
        );
        assert_eq!(
            user.required_actions.iter().filter(|a| *a == "UPDATE_PASSWORD").count(),
            1,
            "UPDATE_PASSWORD added exactly once: {:?}",
            user.required_actions
        );

        // A second temporary reset does not duplicate the action.
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"Temp!pass2","temporary":true}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let user = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert_eq!(
            user.required_actions.iter().filter(|a| *a == "UPDATE_PASSWORD").count(),
            1,
            "second temporary reset deduped: {:?}",
            user.required_actions
        );
    }

    #[tokio::test]
    async fn reset_password_same_value_allowed_when_history_disabled() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        // history_size defaults to 0: no history is kept and reusing the
        // current password is NOT a violation.
        for _ in 0..2 {
            let response = do_reset_password(
                &app,
                &realm_name,
                &user_id,
                r#"{"type":"password","value":"Same!pass1"}"#,
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::NO_CONTENT,
                "history disabled: re-setting the same password is allowed"
            );
        }
    }

    #[tokio::test]
    async fn reset_password_retains_no_history_when_disabled() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();
        let uid = issuerd_core::UserId::new(&user_id).unwrap();

        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"First!pass1"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = do_reset_password(
            &app,
            &realm_name,
            &user_id,
            r#"{"type":"password","value":"Sec0nd!pass"}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // With history_size = 0 the superseded password is deleted, not
        // retained as an inert history credential.
        let history = state
            .storage
            .get_credentials(
                &realm_id,
                &uid,
                CredentialType::Custom(PASSWORD_HISTORY_CREDENTIAL_TYPE.to_string()),
            )
            .await
            .unwrap();
        assert!(history.is_empty(), "history disabled: no retained credentials");
        let current = state
            .storage
            .get_credentials(&realm_id, &uid, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(current.len(), 1, "exactly one live password credential");
    }

    #[tokio::test]
    async fn user_client_roles_filter_to_the_addressed_client() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();

        let client = create_test_client(&state, &realm_id, "client-1", "my-app").await;
        let other = create_test_client(&state, &realm_id, "client-2", "other-app").await;
        create_test_role(&state, &realm_id, "role-a", "app-admin", Some(&client)).await;
        create_test_role(&state, &realm_id, "role-x", "other-role", Some(&other)).await;

        // Assign one role per client.
        for (client_uuid, role_id, role_name) in [
            ("client-1", "role-a", "app-admin"),
            ("client-2", "role-x", "other-role"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!(
                            "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/{client_uuid}"
                        ))
                        .header("Authorization", "Bearer valid-token")
                        .header("Content-Type", "application/json")
                        .body(Body::from(format!(
                            r#"[{{"id":"{role_id}","name":"{role_name}"}}]"#
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        // Assigned and effective listings for client-1 show only its role —
        // an OR-ed filter would leak client-2's role into both.
        for suffix in ["", "/composite"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1{suffix}"
                        ))
                        .header("Authorization", "Bearer valid-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{suffix}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let roles: Vec<RoleRepresentation> = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
                vec!["app-admin"],
                "{suffix}"
            );
        }
    }

    #[tokio::test]
    async fn remove_user_client_roles_rejects_foreign_container() {
        let state = test_state(vec![issuerd_core::RoleName::new("manage-users").unwrap()]);
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = issuerd_core::RealmId::new("realm-1").unwrap();

        create_test_client(&state, &realm_id, "client-1", "my-app").await;
        let other = create_test_client(&state, &realm_id, "client-2", "other-app").await;
        create_test_role(&state, &realm_id, "role-x", "other-role", Some(&other)).await;

        // A role of client-2 addressed through client-1's removal endpoint is
        // a 404, exactly like the add path.
        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!(
                        "/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/client-1"
                    ))
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"[{"id":"role-x","name":"other-role"}]"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // -- admin role grants (privilege boundary) -------------------------------

    fn roles(names: &[&str]) -> Vec<RoleName> {
        names.iter().map(|n| RoleName::new(*n).unwrap()).collect()
    }

    async fn send(app: &Router, method: &str, uri: String, body: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("Authorization", "Bearer valid-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn create_composite_role(
        state: &Arc<AdminApiState>,
        id: &str,
        name: &str,
        client: Option<&Client>,
        composites: &[&str],
    ) {
        let mut role =
            create_test_role(state, &RealmId::new("realm-1").unwrap(), id, name, client).await;
        role.composite = true;
        role.composites = roles(composites);
        state.storage.update_role(&role.realm_id, &role).await.unwrap();
    }

    async fn user_realm_role_count(state: &Arc<AdminApiState>, user_id: &str) -> usize {
        state
            .storage
            .list_user_realm_roles(
                &RealmId::new("realm-1").unwrap(),
                &UserId::new(user_id).unwrap(),
            )
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn manage_users_cannot_grant_admin_role_it_lacks() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-mr", "manage-realm", None).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm");
        let status = send(&app, "POST", uri, r#"[{"id":"r-mr","name":"manage-realm"}]"#).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(user_realm_role_count(&state, &user_id).await, 0);
    }

    #[tokio::test]
    async fn manage_users_cannot_grant_composite_carrying_admin_role() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-imp", "impersonation", None).await;
        create_composite_role(&state, "r-plus", "helpdesk-plus", None, &["impersonation"]).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm");
        let status = send(&app, "POST", uri, r#"[{"id":"r-plus","name":"helpdesk-plus"}]"#).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(user_realm_role_count(&state, &user_id).await, 0);
    }

    #[tokio::test]
    async fn admin_role_grantable_when_caller_holds_or_covers_it() {
        let state = test_state(roles(&["manage-users", "impersonation"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-imp", "impersonation", None).await;
        create_test_role(&state, &realm_id, "r-vu", "view-users", None).await;
        create_test_role(&state, &realm_id, "r-plain", "reader", None).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm");
        let body = r#"[{"id":"r-imp","name":"impersonation"},{"id":"r-vu","name":"view-users"},{"id":"r-plain","name":"reader"}]"#;
        assert_eq!(send(&app, "POST", uri, body).await, StatusCode::NO_CONTENT);
        assert_eq!(user_realm_role_count(&state, &user_id).await, 3);
    }

    #[tokio::test]
    async fn manage_realm_caller_may_grant_admin_roles() {
        let state = test_state(roles(&["manage-users", "manage-realm"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-imp", "impersonation", None).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/realm");
        let status = send(&app, "POST", uri, r#"[{"id":"r-imp","name":"impersonation"}]"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn manage_users_cannot_grant_client_role_composite_of_admin_role() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        let client = create_test_client(&state, &realm_id, "c-1", "app").await;
        create_test_role(&state, &realm_id, "r-mr", "manage-realm", None).await;
        create_composite_role(&state, "cr-1", "app-admin", Some(&client), &["manage-realm"]).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/role-mappings/clients/c-1");
        let status = send(&app, "POST", uri, r#"[{"id":"cr-1","name":"app-admin"}]"#).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn manage_users_cannot_join_group_carrying_admin_role() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-mr", "manage-realm", None).await;
        let group = issuerd_core::Group {
            id: GroupId::new("group-adm").unwrap(),
            name: GroupName::new("realm-admins").unwrap(),
            path: issuerd_core::GroupPath::new("/realm-admins").unwrap(),
            realm_id: realm_id.clone(),
            parent_id: None,
            sub_groups: vec![],
            attributes: HashMap::new(),
            realm_roles: roles(&["manage-realm"]),
            client_roles: HashMap::new(),
        };
        state.storage.create_group(&realm_id, &group).await.unwrap();

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}/groups/group-adm");
        assert_eq!(send(&app, "PUT", uri, "").await, StatusCode::FORBIDDEN);
        let groups = state
            .storage
            .list_user_groups(&realm_id, &UserId::new(&user_id).unwrap())
            .await
            .unwrap();
        assert!(groups.is_empty());

        let body = r#"{"username":"eve","groups":["group-adm"]}"#;
        let status = send(&app, "POST", format!("/admin/realms/{realm_name}/users"), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn create_user_cannot_carry_admin_role_caller_lacks() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        create_test_role(&state, &realm_id, "r-mr", "manage-realm", None).await;

        let body = r#"{"username":"eve","realm_roles":["manage-realm"]}"#;
        let status = send(&app, "POST", format!("/admin/realms/{realm_name}/users"), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(state.storage.get_user_by_username(&realm_id, "eve").await.unwrap().is_none());
    }

    // -- service-account username namespace -----------------------------------

    #[tokio::test]
    async fn create_user_rejects_service_account_username() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let body = r#"{"username":"service-account-terraform"}"#;
        let status = send(&app, "POST", format!("/admin/realms/{realm_name}/users"), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_user_rejects_service_account_link_attribute() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, _) = create_test_realm_and_user(&state).await;

        let body = r#"{"username":"eve","attributes":{"service_account_client_id":["client-1"]}}"#;
        let status = send(&app, "POST", format!("/admin/realms/{realm_name}/users"), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn update_user_rejects_rename_into_service_account_namespace() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}");
        let status = send(&app, "PUT", uri, r#"{"username":"service-account-terraform"}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let stored = state
            .storage
            .get_user(&RealmId::new("realm-1").unwrap(), &UserId::new(&user_id).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username.as_str(), "alice");
    }

    #[tokio::test]
    async fn update_user_rejects_reenabling_unlinked_service_account() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        let uid = UserId::new(&user_id).unwrap();
        let mut legacy = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        legacy.username = issuerd_core::Username::new("service-account-terraform").unwrap();
        legacy.enabled = false;
        state.storage.update_user(&realm_id, &legacy).await.unwrap();

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}");
        let body = r#"{"username":"service-account-terraform","enabled":true}"#;
        assert_eq!(send(&app, "PUT", uri, body).await, StatusCode::BAD_REQUEST);
        let stored = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert!(!stored.enabled);
    }

    #[tokio::test]
    async fn update_user_allows_linked_service_account() {
        let state = test_state(roles(&["manage-users"]));
        let app = user_routes(state.clone());
        let (realm_name, user_id) = create_test_realm_and_user(&state).await;
        let realm_id = RealmId::new("realm-1").unwrap();
        let uid = UserId::new(&user_id).unwrap();
        let mut linked = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        linked.username = issuerd_core::Username::new("service-account-terraform").unwrap();
        linked.enabled = false;
        linked.attributes.insert(
            Client::SERVICE_ACCOUNT_CLIENT_ID_ATTRIBUTE.to_string(),
            vec!["client-1".to_string()],
        );
        state.storage.update_user(&realm_id, &linked).await.unwrap();

        let uri = format!("/admin/realms/{realm_name}/users/{user_id}");
        let body = r#"{"username":"service-account-terraform","enabled":true}"#;
        assert_eq!(send(&app, "PUT", uri, body).await, StatusCode::NO_CONTENT);
        let stored = state.storage.get_user(&realm_id, &uid).await.unwrap().unwrap();
        assert!(stored.enabled);
        assert_eq!(stored.attributes, linked.attributes);
    }
}
