// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Loads and applies a ProvisionConfig file (TOML/YAML/JSON) to storage exactly once.

use std::collections::HashMap;
use std::path::Path;

use argon2::password_hash::rand_core::OsRng;
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use issuerd_core::{
    validate_webhook_filters, validate_webhook_url, Alias, Client, ClientAuthenticatorType,
    ClientId, ClientIdentifier, ClientProtocol, Credential, CredentialId, CredentialType,
    DisplayName, Email, FlowConfig, FlowStage, FlowStageId, Group, GroupId, GroupName, GroupPath,
    IdentityProviderConfig, IdentityProviderId, IdentityProviderLink, PasswordPolicy,
    ProvisionClient, ProvisionConfig, Realm, RealmId, RealmName, RedirectUri, Requirement, Role,
    RoleId, RoleName, Scope, SecondsNonZero, SslRequired, Storage, User, UserId, Username,
    WebOrigin, WebhookSecret, WebhookSubscription,
};
use tracing::{info, warn};

/// Loads and applies a `ProvisionConfig` to `Storage` exactly once.
pub struct Provisioner {
    config: ProvisionConfig,
}

impl Provisioner {
    /// Load a provision config from a file path.
    ///
    /// Supported formats: TOML, YAML, JSON (detected by extension).
    /// Environment variable substitution (`${VAR}`) is performed on all
    /// string values after deserialization.
    pub fn from_file(path: &Path) -> Result<Self, issuerd_core::IssuerdError> {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();

        let raw = std::fs::read_to_string(path).map_err(|e| {
            issuerd_core::IssuerdError::ServerError(format!("cannot read provision file: {e}"))
        })?;

        let mut config: ProvisionConfig = match ext.as_str() {
            "yaml" | "yml" => serde_saphyr::from_str(&raw).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("provision yaml parse: {e}"))
            })?,
            "json" => serde_json::from_str(&raw).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("provision json parse: {e}"))
            })?,
            _ => toml::from_str(&raw).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("provision toml parse: {e}"))
            })?,
        };

        Self::substitute_env(&mut config)?;
        Ok(Self { config })
    }

    /// Apply the provision config to storage **once**.
    ///
    /// If the marker is already `applied`, this is a no-op. Other nodes wait
    /// for an in-progress attempt instead of treating it as completed.
    /// `base_url` (typically the configured issuer URL) is used to build the
    /// redirect URIs of the per-realm built-in clients.
    pub async fn apply_once(
        &self,
        storage: &dyn Storage,
        base_url: &str,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.apply_once_with_mcp(storage, base_url, false).await
    }

    pub async fn apply_once_with_mcp(
        &self,
        storage: &dyn Storage,
        base_url: &str,
        mcp_enabled: bool,
    ) -> Result<(), issuerd_core::IssuerdError> {
        self.apply_once_with_capabilities(
            storage,
            base_url,
            mcp_enabled,
            issuerd_core::spiffe::DEFAULT_MAX_ASSERTION_LIFETIME_SECS,
            None,
        )
        .await
    }

    pub async fn apply_once_with_capabilities(
        &self,
        storage: &dyn Storage,
        base_url: &str,
        mcp_enabled: bool,
        spiffe_max_assertion_lifetime_secs: u64,
        cache: Option<&dyn issuerd_core::DistributedCache>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        let marker = self.config.marker_name();

        // Claim the marker atomically *before* applying: a concurrent first
        // boot must not run the whole provisioning twice (P3-14). Only a
        // fully completed attempt is marked applied.
        loop {
            if storage.claim_provision_marker(marker, "in_progress").await? {
                break;
            }
            if Self::wait_for_other_provisioner(storage, marker).await? {
                info!(marker = %marker, "provision already applied; skipping");
                return Ok(());
            }
        }

        info!(marker = %marker, "applying provision config");
        let result = async {
            self.apply_realms(storage, base_url, cache).await?;
            self.apply_roles(storage).await?;
            self.apply_clients(storage, mcp_enabled, cache).await?;
            // Groups after clients: group client-role mappings resolve clients.
            self.apply_groups(storage).await?;
            self.apply_users(storage).await?;
            self.apply_identity_providers(storage).await?;
            self.validate_id_jag_configuration(storage).await?;
            self.apply_federated_identities(storage).await?;
            self.validate_spiffe_configuration(storage, spiffe_max_assertion_lifetime_secs, cache)
                .await?;
            self.apply_webhooks(storage).await?;
            self.apply_flow_configs(storage).await?;
            storage.set_provision_marker(marker, "applied").await
        }
        .await;
        if let Err(error) = result {
            if let Err(cleanup_error) = storage.delete_provision_marker(marker).await {
                warn!(marker = %marker, error = %cleanup_error, "failed to clear in-progress provision marker");
            }
            return Err(error);
        }

        info!(marker = %marker, "provision config applied successfully");
        Ok(())
    }

    // ------------------------------------------------------------------
    // Realms
    // ------------------------------------------------------------------

    /// Return true only when the peer's attempt has completed successfully.
    /// An interrupted marker is never mistaken for a completed provision.
    async fn wait_for_other_provisioner(
        storage: &dyn Storage,
        marker: &str,
    ) -> Result<bool, issuerd_core::IssuerdError> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            match storage.get_provision_marker(marker).await?.as_deref() {
                Some("applied") => return Ok(true),
                Some("in_progress") if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Some("in_progress") => {
                    return Err(issuerd_core::IssuerdError::TemporarilyUnavailable);
                }
                Some(_) => {
                    return Err(issuerd_core::IssuerdError::ServerError(
                        "unrecognized provisioning marker state".to_string(),
                    ));
                }
                None => return Ok(false),
            }
        }
    }

    async fn apply_realms(
        &self,
        storage: &dyn Storage,
        base_url: &str,
        cache: Option<&dyn issuerd_core::DistributedCache>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.realms {
            let name = RealmName::new(&p.name).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("realm '{}': {e}", p.name))
            })?;

            // Use a generated UUID for the realm ID so PostgresStorage is happy.
            let id = RealmId::new(issuerd_core::utils::generate_id()).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("realm '{}': {e}", p.name))
            })?;

            if storage.get_realm_by_name(&p.name).await?.is_some() {
                warn!(realm = %p.name, "realm already exists; skipping");
                continue;
            }

            let defaults = Realm::default();
            let realm = Realm {
                id,
                name,
                display_name: p.display_name.as_ref().and_then(|d| DisplayName::new(d).ok()),
                enabled: p.enabled,
                ssl_required: parse_ssl_required(p.ssl_required.as_deref()),
                password_policy: PasswordPolicy::default(),
                login_theme: p
                    .login_theme
                    .as_ref()
                    .and_then(|t| issuerd_core::ThemeName::new(t).ok()),
                email_theme: p
                    .email_theme
                    .as_ref()
                    .and_then(|t| issuerd_core::ThemeName::new(t).ok()),
                admin_theme: p
                    .admin_theme
                    .as_ref()
                    .and_then(|t| issuerd_core::ThemeName::new(t).ok()),
                // Optional i18n settings fall back to the `Realm` defaults when
                // the provision file omits them (empty locales / no default).
                internationalization_enabled: p
                    .internationalization_enabled
                    .unwrap_or(defaults.internationalization_enabled),
                supported_locales: p.supported_locales.clone().unwrap_or_default(),
                default_locale: p.default_locale.clone(),
                default_role: p.default_role.clone(),
                access_token_lifespan: nonzero_lifespan(
                    p.access_token_lifespan,
                    300,
                    "access_token_lifespan",
                    &p.name,
                )?,
                refresh_token_lifespan: nonzero_lifespan(
                    p.refresh_token_lifespan,
                    1800,
                    "refresh_token_lifespan",
                    &p.name,
                )?,
                sso_session_idle_timeout: nonzero_lifespan(
                    p.sso_session_idle_timeout,
                    1800,
                    "sso_session_idle_timeout",
                    &p.name,
                )?,
                sso_session_max_lifespan: nonzero_lifespan(
                    p.sso_session_max_lifespan,
                    36000,
                    "sso_session_max_lifespan",
                    &p.name,
                )?,
                offline_session_idle_timeout: nonzero_lifespan(
                    p.offline_session_idle_timeout,
                    2592000,
                    "offline_session_idle_timeout",
                    &p.name,
                )?,
                // Optional login/registration flags and flow bindings fall back
                // to the `Realm` defaults when the provision file omits them.
                registration_enabled: p
                    .registration_enabled
                    .unwrap_or(defaults.registration_enabled),
                verify_email_enabled: p
                    .verify_email_enabled
                    .unwrap_or(defaults.verify_email_enabled),
                reset_password_allowed: p
                    .reset_password_allowed
                    .unwrap_or(defaults.reset_password_allowed),
                remember_me_enabled: p.remember_me_enabled.unwrap_or(defaults.remember_me_enabled),
                login_with_email_allowed: p
                    .login_with_email_allowed
                    .unwrap_or(defaults.login_with_email_allowed),
                browser_flow: p.browser_flow.clone(),
                registration_flow: p.registration_flow.clone(),
                attributes: p.attributes.clone(),
                ..defaults
            };

            storage.create_realm(&realm).await?;

            // Auto-provision built-in clients (account-console, admin-cli) so
            // the account SPA and admin-style logins work for this realm,
            // matching what the Admin API does on realm creation.
            let account_client = issuerd_admin_api::realms::build_account_console_client(
                &realm.id,
                realm.name.as_str(),
                base_url,
            )?;
            if let Err(e) = storage.create_client(&realm.id, &account_client).await {
                warn!(realm = %p.name, client = "account-console", error = %e, "failed to create built-in client");
            }
            let admin_cli = issuerd_admin_api::realms::build_admin_cli_client(&realm.id, base_url)?;
            if let Err(e) = storage.create_client(&realm.id, &admin_cli).await {
                warn!(realm = %p.name, client = "admin-cli", error = %e, "failed to create built-in client");
            }
            if let Some(cache) = cache {
                issuerd_cluster::invalidate::bump_claims_epoch(cache, &realm.id).await;
            }

            info!(realm = %p.name, "provisioned realm");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Roles
    // ------------------------------------------------------------------

    async fn apply_roles(&self, storage: &dyn Storage) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.roles {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let name = RoleName::new(&p.name).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("role '{}': {e}", p.name))
            })?;

            if storage.get_role_by_name(&realm_id, &p.name).await?.is_some() {
                warn!(realm = %p.realm, role = %p.name, "role already exists; skipping");
                continue;
            }

            let role = Role {
                id: RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
                name,
                description: p.description.clone(),
                realm_id,
                client_role: false,
                client_id: None,
                composite: false,
                composites: vec![],
                attributes: HashMap::new(),
            };

            storage.create_role(&role.realm_id, &role).await?;
            info!(realm = %p.realm, role = %p.name, "provisioned role");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Groups
    // ------------------------------------------------------------------

    async fn apply_groups(&self, storage: &dyn Storage) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.groups {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let name = GroupName::new(&p.name).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("group '{}': {e}", p.name))
            })?;

            // Dedup by name within realm via a direct lookup — paging through
            // `list_groups` would miss groups past the first page.
            if storage.get_group_by_name(&realm_id, &p.name).await?.is_some() {
                warn!(realm = %p.realm, group = %p.name, "group already exists; skipping");
                continue;
            }

            let path = p
                .path
                .as_ref()
                .and_then(|p| GroupPath::new(p).ok())
                .unwrap_or_else(|| GroupPath::new(format!("/{}", p.name)).unwrap());

            let mut realm_roles = Vec::new();
            for role_name in &p.realm_roles {
                if storage.get_role_by_name(&realm_id, role_name).await?.is_some() {
                    realm_roles.push(RoleName::new(role_name).map_err(|e| {
                        issuerd_core::IssuerdError::ServerError(format!("role '{role_name}': {e}"))
                    })?);
                } else {
                    warn!(realm = %p.realm, group = %p.name, role = %role_name, "role not found; skipping group mapping");
                }
            }

            let mut client_roles = HashMap::new();
            for (client_id, names) in &p.client_roles {
                let Ok(identifier) = ClientIdentifier::new(client_id) else {
                    warn!(realm = %p.realm, group = %p.name, client = %crate::spiffe_client::pseudonymous_client_id(client_id), "invalid client_id; skipping group mapping");
                    continue;
                };
                let Some(client) = storage.get_client_by_client_id(&realm_id, &identifier).await?
                else {
                    warn!(realm = %p.realm, group = %p.name, client = %crate::spiffe_client::pseudonymous_client_id(client_id), "client not found; skipping group mapping");
                    continue;
                };
                let mut resolved = Vec::new();
                for role_name in names {
                    if storage
                        .get_client_role_by_name(&realm_id, &client.id, role_name)
                        .await?
                        .is_some()
                    {
                        resolved.push(RoleName::new(role_name).map_err(|e| {
                            issuerd_core::IssuerdError::ServerError(format!(
                                "role '{role_name}': {e}"
                            ))
                        })?);
                    } else {
                        warn!(realm = %p.realm, group = %p.name, client = %client.log_label(), role = %role_name, "client role not found; skipping group mapping");
                    }
                }
                if !resolved.is_empty() {
                    client_roles.insert(client.id, resolved);
                }
            }

            let group = Group {
                id: GroupId::new(issuerd_core::utils::generate_id()).unwrap(),
                name,
                path,
                realm_id,
                parent_id: None,
                sub_groups: vec![],
                attributes: p.attributes.clone(),
                realm_roles,
                client_roles,
            };

            storage.create_group(&group.realm_id, &group).await?;
            info!(realm = %p.realm, group = %p.name, "provisioned group");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Clients
    // ------------------------------------------------------------------

    async fn apply_clients(
        &self,
        storage: &dyn Storage,
        mcp_enabled: bool,
        cache: Option<&dyn issuerd_core::DistributedCache>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        // Clients whose service account gets role assignments. Applied after
        // the create loop so `service_account_client_roles` may reference
        // clients defined later in the same file.
        let mut service_account_jobs: Vec<(&ProvisionClient, ClientId, RealmId)> = Vec::new();
        for p in &self.config.clients {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let client_id = ClientIdentifier::new(&p.client_id).map_err(|_| {
                issuerd_core::IssuerdError::InvalidRequest(
                    "invalid provision client identifier".to_string(),
                )
            })?;

            if let Some(existing) = storage.get_client_by_client_id(&realm_id, &client_id).await? {
                warn!(realm = %p.realm, client = %existing.log_label(), "client already exists; skipping");
                continue;
            }
            issuerd_core::validate_no_default_mcp_scopes(&p.default_scopes, mcp_enabled)?;

            let internal_id = ClientId::new(issuerd_core::utils::generate_id()).unwrap();
            let authenticator =
                p.client_authenticator_type.unwrap_or(ClientAuthenticatorType::ClientSecret);
            let log_label = Client::log_label_for(authenticator, &internal_id, &client_id);
            let wants_service_account_roles = !p.service_account_realm_roles.is_empty()
                || !p.service_account_client_roles.is_empty();
            if wants_service_account_roles && !p.service_accounts_enabled {
                info!(realm = %p.realm, client = %log_label, "service-account roles requested; enabling service_accounts_enabled");
            }

            let secret = p.secret.clone().or_else(|| {
                if p.public_client || authenticator == ClientAuthenticatorType::FederatedJwt {
                    None
                } else {
                    Some(issuerd_core::utils::generate_id())
                }
            });

            let client = Client {
                id: internal_id,
                realm_id,
                client_id,
                name: p.name.as_ref().and_then(|n| DisplayName::new(n).ok()),
                description: p.description.clone(),
                enabled: p.enabled,
                protocol: ClientProtocol::OpenIdConnect,
                public_client: p.public_client,
                bearer_only: p.bearer_only,
                client_authenticator_type: authenticator,
                secret,
                redirect_uris: p
                    .redirect_uris
                    .iter()
                    .filter_map(|u| match RedirectUri::new(u) {
                        Ok(uri) => Some(uri),
                        Err(e) => {
                            warn!(realm = %p.realm, client = %log_label, uri = %u, error = %e, "invalid redirect URI in provision config; dropping");
                            None
                        }
                    })
                    .collect(),
                web_origins: p
                    .web_origins
                    .iter()
                    .filter_map(|o| match WebOrigin::new(o) {
                        Ok(origin) => Some(origin),
                        Err(e) => {
                            warn!(realm = %p.realm, client = %log_label, origin = %o, error = %e, "invalid web origin in provision config; dropping");
                            None
                        }
                    })
                    .collect(),
                default_scopes: if p.default_scopes.is_empty() {
                    Scope::parse("openid profile")
                } else {
                    Scope::parse(&p.default_scopes.join(" "))
                },
                optional_scopes: if p.optional_scopes.is_empty() {
                    Scope::empty()
                } else {
                    Scope::parse(&p.optional_scopes.join(" "))
                },
                consent_required: p.consent_required,
                full_scope_allowed: p.full_scope_allowed,
                // Role assignments imply a usable service account: the
                // user must exist (created eagerly below) and the
                // client-credentials grant must accept it.
                service_accounts_enabled: p.service_accounts_enabled || wants_service_account_roles,
                protocol_mappers: Vec::new(),
                scope_mappings: Default::default(),
                attributes: p.attributes.clone(),
            };

            client.validate_mtls_metadata()?;
            storage.create_client(&client.realm_id, &client).await?;
            if let Some(cache) = cache {
                issuerd_cluster::invalidate::invalidate_client_claims(
                    cache,
                    &client.realm_id,
                    &client.id,
                    client.client_id.as_ref(),
                )
                .await;
            }
            info!(realm = %p.realm, client = %client.log_label(), "provisioned client");

            if wants_service_account_roles {
                service_account_jobs.push((p, client.id.clone(), client.realm_id.clone()));
            }
        }

        for (p, created_client_id, realm_id) in service_account_jobs {
            self.apply_service_account_roles(storage, p, &created_client_id, &realm_id)
                .await?;
        }
        Ok(())
    }

    /// Create the service-account user for a freshly provisioned client and
    /// assign the requested realm/client roles. Unknown roles are skipped
    /// with a warning, matching `users[].realm_roles`.
    async fn apply_service_account_roles(
        &self,
        storage: &dyn Storage,
        p: &ProvisionClient,
        client_id: &ClientId,
        realm_id: &RealmId,
    ) -> Result<(), issuerd_core::IssuerdError> {
        let Some(client) = storage.get_client(realm_id, client_id).await? else {
            warn!(realm = %p.realm, client = %client_id, "provisioned client missing; skipping service-account roles");
            return Ok(());
        };
        let user =
            issuerd_core::service_account::ensure_service_account_user(storage, realm_id, &client)
                .await?;
        info!(realm = %p.realm, client = %client.log_label(), "provisioned service-account user");

        for role_name in &p.service_account_realm_roles {
            if let Some(role) = storage.get_role_by_name(realm_id, role_name).await? {
                storage.add_user_realm_role(realm_id, &user.id, &role.id).await?;
            } else {
                warn!(realm = %p.realm, client = %client.log_label(), role = %role_name, "role not found; skipping service-account assignment");
            }
        }

        for (target_client_id, role_names) in &p.service_account_client_roles {
            let Ok(identifier) = ClientIdentifier::new(target_client_id) else {
                warn!(realm = %p.realm, client = %client.log_label(), target_client = %crate::spiffe_client::pseudonymous_client_id(target_client_id), "invalid client_id; skipping service-account assignment");
                continue;
            };
            let Some(target) = storage.get_client_by_client_id(realm_id, &identifier).await? else {
                warn!(realm = %p.realm, client = %client.log_label(), target_client = %crate::spiffe_client::pseudonymous_client_id(target_client_id), "client not found; skipping service-account assignment");
                continue;
            };
            for role_name in role_names {
                if let Some(role) =
                    storage.get_client_role_by_name(realm_id, &target.id, role_name).await?
                {
                    storage.add_user_client_role(realm_id, &user.id, &role.id).await?;
                } else {
                    warn!(realm = %p.realm, client = %client.log_label(), target_client = %target.log_label(), role = %role_name, "client role not found; skipping service-account assignment");
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Users
    // ------------------------------------------------------------------

    async fn apply_users(&self, storage: &dyn Storage) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.users {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let username = Username::new(&p.username).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("user '{}': {e}", p.username))
            })?;

            if storage.get_user_by_username(&realm_id, &p.username).await?.is_some() {
                warn!(realm = %p.realm, user = %p.username, "user already exists; skipping");
                continue;
            }

            let user_id = UserId::new(issuerd_core::utils::generate_id()).unwrap();
            let user = User {
                id: user_id.clone(),
                realm_id: realm_id.clone(),
                username,
                email: p.email.as_ref().and_then(|e| Email::new(e).ok()),
                email_verified: p.email_verified,
                first_name: p.first_name.as_ref().and_then(|n| DisplayName::new(n).ok()),
                last_name: p.last_name.as_ref().and_then(|n| DisplayName::new(n).ok()),
                enabled: p.enabled,
                federation_link: None,
                attributes: p.attributes.clone(),
                required_actions: Vec::new(),
                created_at: issuerd_core::Timestamp::now(),
                updated_at: issuerd_core::Timestamp::now(),
            };

            storage.create_user(&realm_id, &user).await?;

            // Password
            if let Some(plain) = &p.password {
                let hash = hash_password(plain)?;
                let cred = Credential {
                    id: CredentialId::new(issuerd_core::utils::generate_id()).unwrap(),
                    credential_type: CredentialType::Password,
                    user_label: Some("Password".to_string()),
                    created_date: issuerd_core::Timestamp::now(),
                    secret_data: hash.into_bytes(),
                    credential_data: serde_json::json!({"hash_algorithm": "argon2id"}),
                    priority: 1,
                };
                storage.create_credential(&realm_id, &user_id, &cred).await?;
                info!(realm = %p.realm, user = %p.username, "provisioned user with password");
            } else {
                info!(realm = %p.realm, user = %p.username, "provisioned user without password");
            }

            // Realm roles
            for role_name in &p.realm_roles {
                if let Some(role) = storage.get_role_by_name(&realm_id, role_name).await? {
                    storage.add_user_realm_role(&realm_id, &user_id, &role.id).await?;
                } else {
                    warn!(realm = %p.realm, user = %p.username, role = %role_name, "role not found; skipping assignment");
                }
            }

            // Groups
            for group_name in &p.groups {
                if let Some(group) = storage.get_group_by_name(&realm_id, group_name).await? {
                    storage.add_user_group(&realm_id, &user_id, &group.id).await?;
                } else {
                    warn!(realm = %p.realm, user = %p.username, group = %group_name, "group not found; skipping assignment");
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Identity Providers
    // ------------------------------------------------------------------

    async fn apply_identity_providers(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.identity_providers {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let alias = Alias::new(&p.alias).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("idp '{}': {e}", p.alias))
            })?;

            if storage.get_identity_provider_by_alias(&realm_id, &p.alias).await?.is_some() {
                warn!(realm = %p.realm, alias = %p.alias, "identity provider already exists; skipping");
                continue;
            }

            let mut config = p.config.clone();
            if !p.mappers.is_empty() {
                let raw = serde_json::to_string(&p.mappers).map_err(|e| {
                    issuerd_core::IssuerdError::ServerError(format!(
                        "idp '{}': mapper serialization failed: {e}",
                        p.alias
                    ))
                })?;
                config.insert("mappers".to_string(), raw);
            }

            let idp = IdentityProviderConfig {
                id: IdentityProviderId::new(issuerd_core::utils::generate_id()).unwrap(),
                alias,
                provider_id: parse_provider_id(&p.provider_id),
                enabled: p.enabled,
                config,
            };

            storage.create_identity_provider(&realm_id, &idp).await?;
            info!(realm = %p.realm, alias = %p.alias, "provisioned identity provider");
        }
        Ok(())
    }

    async fn validate_id_jag_configuration(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), issuerd_core::IssuerdError> {
        for provisioned in &self.config.clients {
            let realm_id = self.resolve_realm_id(storage, &provisioned.realm).await?;
            let identifier = ClientIdentifier::new(&provisioned.client_id).map_err(|error| {
                issuerd_core::IssuerdError::InvalidRequest(format!(
                    "invalid ID-JAG client identifier: {error}"
                ))
            })?;
            let client = storage
                .get_client_by_client_id(&realm_id, &identifier)
                .await?
                .ok_or_else(|| {
                    issuerd_core::IssuerdError::InvalidRequest(format!(
                        "ID-JAG client '{}' was not provisioned",
                        provisioned.client_id
                    ))
                })?;
            let Some(alias) = issuerd_core::id_jag::client_provider_alias(&client)? else {
                continue;
            };
            let idp = storage
                .get_identity_provider_by_alias(&realm_id, alias.as_str())
                .await?
                .ok_or_else(|| {
                    issuerd_core::IssuerdError::InvalidRequest(format!(
                        "ID-JAG provider alias '{}' does not exist",
                        alias
                    ))
                })?;
            if !idp.enabled {
                return Err(issuerd_core::IssuerdError::InvalidRequest(format!(
                    "ID-JAG provider alias '{alias}' is disabled"
                )));
            }
            issuerd_core::id_jag::provider_policy(&idp)?;
        }
        for provisioned in &self.config.identity_providers {
            let realm_id = self.resolve_realm_id(storage, &provisioned.realm).await?;
            if let Some(idp) =
                storage.get_identity_provider_by_alias(&realm_id, &provisioned.alias).await?
            {
                issuerd_core::id_jag::provider_policy(&idp)?;
            }
        }
        Ok(())
    }

    async fn apply_federated_identities(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), issuerd_core::IssuerdError> {
        let mut planned = Vec::new();
        let mut subject_keys = std::collections::HashSet::new();
        let mut user_provider_keys = std::collections::HashSet::new();
        for provisioned in &self.config.users {
            if provisioned.federated_identities.is_empty() {
                continue;
            }
            let realm_id = self.resolve_realm_id(storage, &provisioned.realm).await?;
            let user = storage
                .get_user_by_username(&realm_id, &provisioned.username)
                .await?
                .ok_or_else(|| {
                    issuerd_core::IssuerdError::InvalidRequest(format!(
                        "user '{}' was not provisioned",
                        provisioned.username
                    ))
                })?;
            for identity in &provisioned.federated_identities {
                if identity.external_subject.trim().is_empty()
                    || identity.external_subject.len() > 2048
                    || identity.external_subject.chars().any(char::is_control)
                    || identity
                        .external_username
                        .as_ref()
                        .is_some_and(|value| value.chars().any(char::is_control))
                {
                    return Err(issuerd_core::IssuerdError::InvalidRequest(
                        "invalid federated identity in provision config".into(),
                    ));
                }
                let idp = storage
                    .get_identity_provider_by_alias(&realm_id, &identity.provider)
                    .await?
                    .ok_or_else(|| {
                        issuerd_core::IssuerdError::InvalidRequest(format!(
                            "identity provider '{}' does not exist",
                            identity.provider
                        ))
                    })?;
                if !idp.enabled {
                    return Err(issuerd_core::IssuerdError::InvalidRequest(format!(
                        "identity provider '{}' is disabled",
                        identity.provider
                    )));
                }
                if storage
                    .get_identity_provider_link_for_user(&realm_id, &user.id, &identity.provider)
                    .await?
                    .is_some()
                {
                    continue;
                }
                if storage
                    .get_identity_provider_link(
                        &realm_id,
                        &identity.provider,
                        &identity.external_subject,
                    )
                    .await?
                    .is_some()
                {
                    return Err(issuerd_core::IssuerdError::Conflict);
                }
                if !subject_keys.insert((
                    realm_id.clone(),
                    identity.provider.clone(),
                    identity.external_subject.clone(),
                )) || !user_provider_keys.insert((
                    realm_id.clone(),
                    user.id.clone(),
                    identity.provider.clone(),
                )) {
                    return Err(issuerd_core::IssuerdError::Conflict);
                }
                planned.push((
                    realm_id.clone(),
                    IdentityProviderLink {
                        user_id: user.id.clone(),
                        provider_alias: identity.provider.clone(),
                        external_subject: identity.external_subject.clone(),
                        external_username: identity.external_username.clone(),
                        stored_refresh_token: None,
                        created_at: issuerd_core::Timestamp::now(),
                    },
                ));
            }
        }
        for (realm_id, link) in planned {
            storage.create_identity_provider_link(&realm_id, &link).await?;
        }
        Ok(())
    }

    async fn validate_spiffe_configuration(
        &self,
        storage: &dyn Storage,
        max_assertion_lifetime_secs: u64,
        cache: Option<&dyn issuerd_core::DistributedCache>,
    ) -> Result<(), issuerd_core::IssuerdError> {
        let has_spiffe = self
            .config
            .identity_providers
            .iter()
            .any(|provider| provider.provider_id == issuerd_core::spiffe::SPIFFE_PROVIDER_ID)
            || self.config.clients.iter().any(|client| {
                client.client_authenticator_type == Some(ClientAuthenticatorType::FederatedJwt)
            });
        if !has_spiffe {
            return Ok(());
        }
        for provider in self
            .config
            .identity_providers
            .iter()
            .filter(|provider| provider.provider_id == issuerd_core::spiffe::SPIFFE_PROVIDER_ID)
        {
            issuerd_core::spiffe::SpiffeProviderConfig::parse(
                &provider.config,
                max_assertion_lifetime_secs,
            )?;
        }
        for provisioned in self.config.clients.iter().filter(|client| {
            client.client_authenticator_type == Some(ClientAuthenticatorType::FederatedJwt)
        }) {
            let realm_id = self.resolve_realm_id(storage, &provisioned.realm).await?;
            let identifier = ClientIdentifier::new(&provisioned.client_id).map_err(|_| {
                issuerd_core::IssuerdError::InvalidRequest(
                    "invalid provision client identifier".to_string(),
                )
            })?;
            let mut candidate = storage
                .get_client_by_client_id(&realm_id, &identifier)
                .await?
                .ok_or_else(|| {
                    issuerd_core::IssuerdError::ServerError(
                        "provisioned SPIFFE client is missing after creation".to_string(),
                    )
                })?;
            candidate.enabled = provisioned.enabled;
            candidate.public_client = provisioned.public_client;
            candidate.client_authenticator_type = ClientAuthenticatorType::FederatedJwt;
            candidate.attributes = provisioned.attributes.clone();
            issuerd_core::spiffe::validate_spiffe_client(
                storage,
                &realm_id,
                &candidate,
                Some(&candidate.id),
                max_assertion_lifetime_secs,
            )
            .await?;
        }

        let Some(cache) = cache else {
            return Ok(());
        };
        for provider in self
            .config
            .identity_providers
            .iter()
            .filter(|provider| provider.provider_id == issuerd_core::spiffe::SPIFFE_PROVIDER_ID)
        {
            let realm_id = self.resolve_realm_id(storage, &provider.realm).await?;
            if let Some(stored) = storage
                .get_identity_provider_by_alias(&realm_id, &provider.alias)
                .await?
                .filter(|provider| {
                    provider.provider_id.as_str() == issuerd_core::spiffe::SPIFFE_PROVIDER_ID
                })
            {
                cache
                    .delete(&issuerd_core::spiffe::spiffe_bundle_cache_key(&realm_id, &stored))
                    .await?;
                cache
                    .delete(&issuerd_core::spiffe::spiffe_bundle_kid_miss_cache_key(
                        &realm_id, &stored,
                    ))
                    .await?;
                cache
                    .delete(&issuerd_core::spiffe::spiffe_bundle_fetch_failure_cache_key(
                        &realm_id, &stored,
                    ))
                    .await?;
            }
        }
        for client in &self.config.clients {
            if let Some(subject) =
                client.attributes.get(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE)
            {
                let realm_id = self.resolve_realm_id(storage, &client.realm).await?;
                cache
                    .delete(&issuerd_core::spiffe::spiffe_subject_client_miss_cache_key(
                        &realm_id, subject,
                    ))
                    .await?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Webhook Subscriptions
    // ------------------------------------------------------------------

    async fn apply_webhooks(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.webhooks {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            validate_webhook_url(&p.url)?;
            validate_webhook_filters(&p.event_types)?;
            if storage
                .list_webhook_subscriptions(&realm_id)
                .await?
                .iter()
                .any(|existing| existing.url == p.url)
            {
                warn!(realm = %p.realm, "webhook subscription already exists; skipping");
                continue;
            }
            let subscription = WebhookSubscription {
                id: issuerd_core::WebhookSubscriptionId::new(issuerd_core::utils::generate_id())?,
                realm_id: realm_id.clone(),
                url: p.url.clone(),
                secret: WebhookSecret::new(&p.secret)?,
                enabled: p.enabled,
                event_types: p.event_types.clone(),
                include_representation: p.include_representation,
                created_by: None,
                created_at: issuerd_core::Timestamp::now(),
            };
            subscription.validate()?;
            storage.create_webhook_subscription(&realm_id, &subscription).await?;
            info!(realm = %p.realm, "provisioned webhook subscription");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Flow Configs
    // ------------------------------------------------------------------

    async fn apply_flow_configs(
        &self,
        storage: &dyn Storage,
    ) -> Result<(), issuerd_core::IssuerdError> {
        for p in &self.config.flow_configs {
            let realm_id = self.resolve_realm_id(storage, &p.realm).await?;
            let alias = Alias::new(&p.alias).map_err(|e| {
                issuerd_core::IssuerdError::ServerError(format!("flow '{}': {e}", p.alias))
            })?;

            if storage.get_flow_config(&realm_id, &p.alias).await?.is_some() {
                warn!(realm = %p.realm, alias = %p.alias, "flow config already exists; skipping");
                continue;
            }

            let stages: Result<Vec<FlowStage>, issuerd_core::IssuerdError> = p
                .stages
                .iter()
                .map(|s| {
                    Ok(FlowStage {
                        id: FlowStageId::new(&s.id).map_err(|e| {
                            issuerd_core::IssuerdError::ServerError(format!(
                                "flow stage '{}': {e}",
                                s.id
                            ))
                        })?,
                        requirement: parse_requirement(&s.requirement)?,
                        authenticator: Alias::new(&s.authenticator).map_err(|e| {
                            issuerd_core::IssuerdError::ServerError(format!(
                                "authenticator '{}': {e}",
                                s.authenticator
                            ))
                        })?,
                        priority: s.priority,
                        sub_flow_alias: s.sub_flow_alias.as_ref().and_then(|a| Alias::new(a).ok()),
                        authenticator_config: None,
                    })
                })
                .collect();

            let flow = FlowConfig {
                alias,
                realm_id: realm_id.clone(),
                provider_id: p.provider_id.clone().unwrap_or_else(|| "basic-flow".to_string()),
                top_level: p.top_level,
                built_in: p.built_in,
                stages: stages?,
            };

            storage.create_flow_config(&realm_id, &flow).await?;
            info!(realm = %p.realm, alias = %p.alias, "provisioned flow config");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    async fn resolve_realm_id(
        &self,
        storage: &dyn Storage,
        name: &str,
    ) -> Result<RealmId, issuerd_core::IssuerdError> {
        storage.get_realm_by_name(name).await?.map(|r| r.id).ok_or_else(|| {
            issuerd_core::IssuerdError::ServerError(format!("realm '{}' not found", name))
        })
    }

    /// Recursively substitute `${VAR}` patterns in all string fields.
    fn substitute_env(config: &mut ProvisionConfig) -> Result<(), issuerd_core::IssuerdError> {
        let mut errors = Vec::new();

        for realm in &mut config.realms {
            realm.name = substitute(&realm.name, &mut errors);
            realm.display_name = realm.display_name.as_ref().map(|s| substitute(s, &mut errors));
            realm.ssl_required = realm.ssl_required.as_ref().map(|s| substitute(s, &mut errors));
            realm.login_theme = realm.login_theme.as_ref().map(|s| substitute(s, &mut errors));
            realm.email_theme = realm.email_theme.as_ref().map(|s| substitute(s, &mut errors));
            realm.admin_theme = realm.admin_theme.as_ref().map(|s| substitute(s, &mut errors));
            if let Some(locales) = realm.supported_locales.as_mut() {
                for locale in locales {
                    *locale = substitute(locale, &mut errors);
                }
            }
            realm.default_locale =
                realm.default_locale.as_ref().map(|s| substitute(s, &mut errors));
            realm.default_role = realm.default_role.as_ref().map(|s| substitute(s, &mut errors));
            realm.browser_flow = realm.browser_flow.as_ref().map(|s| substitute(s, &mut errors));
            realm.registration_flow =
                realm.registration_flow.as_ref().map(|s| substitute(s, &mut errors));
            for v in realm.attributes.values_mut() {
                *v = substitute(v, &mut errors);
            }
        }

        for role in &mut config.roles {
            role.realm = substitute(&role.realm, &mut errors);
            role.name = substitute(&role.name, &mut errors);
            role.description = role.description.as_ref().map(|s| substitute(s, &mut errors));
        }

        for group in &mut config.groups {
            group.realm = substitute(&group.realm, &mut errors);
            group.name = substitute(&group.name, &mut errors);
            group.path = group.path.as_ref().map(|s| substitute(s, &mut errors));
        }

        for client in &mut config.clients {
            client.realm = substitute(&client.realm, &mut errors);
            client.client_id = substitute(&client.client_id, &mut errors);
            client.name = client.name.as_ref().map(|s| substitute(s, &mut errors));
            client.description = client.description.as_ref().map(|s| substitute(s, &mut errors));
            client.secret = client.secret.as_ref().map(|s| substitute(s, &mut errors));
            for uri in &mut client.redirect_uris {
                *uri = substitute(uri, &mut errors);
            }
            for origin in &mut client.web_origins {
                *origin = substitute(origin, &mut errors);
            }
            for value in client.attributes.values_mut() {
                *value = substitute(value, &mut errors);
            }
        }

        for user in &mut config.users {
            user.realm = substitute(&user.realm, &mut errors);
            user.username = substitute(&user.username, &mut errors);
            user.email = user.email.as_ref().map(|s| substitute(s, &mut errors));
            user.first_name = user.first_name.as_ref().map(|s| substitute(s, &mut errors));
            user.last_name = user.last_name.as_ref().map(|s| substitute(s, &mut errors));
            user.password = user.password.as_ref().map(|s| substitute(s, &mut errors));
            for role in &mut user.realm_roles {
                *role = substitute(role, &mut errors);
            }
            for group in &mut user.groups {
                *group = substitute(group, &mut errors);
            }
        }

        for idp in &mut config.identity_providers {
            idp.realm = substitute(&idp.realm, &mut errors);
            idp.alias = substitute(&idp.alias, &mut errors);
            idp.provider_id = substitute(&idp.provider_id, &mut errors);
            for v in idp.config.values_mut() {
                *v = substitute(v, &mut errors);
            }
            for mapper in &mut idp.mappers {
                mapper.name = substitute(&mapper.name, &mut errors);
                for v in mapper.config.values_mut() {
                    *v = substitute(v, &mut errors);
                }
            }
        }

        for webhook in &mut config.webhooks {
            webhook.realm = substitute(&webhook.realm, &mut errors);
            webhook.url = substitute(&webhook.url, &mut errors);
            webhook.secret = substitute(&webhook.secret, &mut errors);
            for filter in &mut webhook.event_types {
                *filter = substitute(filter, &mut errors);
            }
        }

        for flow in &mut config.flow_configs {
            flow.realm = substitute(&flow.realm, &mut errors);
            flow.alias = substitute(&flow.alias, &mut errors);
            for stage in &mut flow.stages {
                stage.id = substitute(&stage.id, &mut errors);
                stage.requirement = substitute(&stage.requirement, &mut errors);
                stage.authenticator = substitute(&stage.authenticator, &mut errors);
                stage.sub_flow_alias =
                    stage.sub_flow_alias.as_ref().map(|s| substitute(s, &mut errors));
            }
        }

        if !errors.is_empty() {
            return Err(issuerd_core::IssuerdError::ServerError(format!(
                "environment substitution failed: {}",
                errors.join(", ")
            )));
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

fn hash_password(plain: &str) -> Result<String, issuerd_core::IssuerdError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| issuerd_core::IssuerdError::ServerError(format!("password hash failed: {e}")))
        .map(|h| h.to_string())
}

fn substitute(value: &str, errors: &mut Vec<String>) -> String {
    let mut result = value.to_string();
    let mut pos = 0;
    while let Some(rel) = result[pos..].find("${") {
        let start = pos + rel;
        let Some(end) = result[start..].find('}') else {
            break;
        };
        let var_name = &result[start + 2..start + end];
        match std::env::var(var_name) {
            Ok(v) => {
                result.replace_range(start..start + end + 1, &v);
                // Continue scanning *after* the substituted text: never
                // rescan it, so a self-referential value cannot loop (P3-12).
                pos = start + v.len();
            }
            Err(_) => {
                errors.push(format!("${{{}}}", var_name));
                // Skip past the unresolved placeholder and keep scanning.
                pos = start + end + 1;
            }
        }
    }
    result
}

/// Build a [`SecondsNonZero`] lifespan, rejecting zero values from the
/// provision config instead of panicking (P3-11).
fn nonzero_lifespan(
    value: Option<u64>,
    default: u64,
    field: &str,
    realm: &str,
) -> Result<SecondsNonZero, issuerd_core::IssuerdError> {
    SecondsNonZero::try_from(value.unwrap_or(default)).map_err(|e| {
        issuerd_core::IssuerdError::ServerError(format!("realm '{realm}': invalid {field}: {e}"))
    })
}

fn parse_ssl_required(raw: Option<&str>) -> SslRequired {
    match raw {
        Some("none") => SslRequired::None,
        Some("all") => SslRequired::All,
        _ => SslRequired::External,
    }
}

fn parse_provider_id(raw: &str) -> issuerd_core::ProviderId {
    match raw {
        "ldap" => issuerd_core::ProviderId::Ldap,
        "kerberos" => issuerd_core::ProviderId::Kerberos,
        "oidc" => issuerd_core::ProviderId::Oidc,
        "saml" => issuerd_core::ProviderId::Saml,
        "social" => issuerd_core::ProviderId::Social,
        other => issuerd_core::ProviderId::Custom(other.to_string()),
    }
}

fn parse_requirement(raw: &str) -> Result<Requirement, issuerd_core::IssuerdError> {
    match raw {
        "required" => Ok(Requirement::Required),
        "alternative" => Ok(Requirement::Alternative),
        "optional" => Ok(Requirement::Optional),
        "disabled" => Ok(Requirement::Disabled),
        "conditional" => Ok(Requirement::Conditional),
        other => Err(issuerd_core::IssuerdError::ServerError(format!(
            "unknown requirement '{}'",
            other
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::{
        CredentialType, DistributedCache, Pagination, ProvisionClient, ProvisionFlowConfig,
        ProvisionFlowStage, ProvisionGroup, ProvisionIdentityProvider, ProvisionRealm,
        ProvisionRole, ProvisionUser,
    };
    use issuerd_storage::InMemoryStorage;
    use std::io::Write;

    pub(crate) fn sample_config() -> ProvisionConfig {
        ProvisionConfig {
            marker: Some("test-marker".to_string()),
            realms: vec![ProvisionRealm {
                name: "testrealm".to_string(),
                display_name: Some("Test Realm".to_string()),
                enabled: true,
                ssl_required: Some("external".to_string()),
                login_theme: None,
                email_theme: None,
                admin_theme: None,
                internationalization_enabled: None,
                supported_locales: None,
                default_locale: None,
                default_role: None,
                access_token_lifespan: None,
                refresh_token_lifespan: None,
                sso_session_idle_timeout: None,
                sso_session_max_lifespan: None,
                offline_session_idle_timeout: None,
                registration_enabled: None,
                verify_email_enabled: None,
                reset_password_allowed: None,
                remember_me_enabled: None,
                login_with_email_allowed: None,
                browser_flow: None,
                registration_flow: None,
                attributes: HashMap::new(),
            }],
            roles: vec![ProvisionRole {
                realm: "testrealm".to_string(),
                name: "admin".to_string(),
                description: Some("Administrator".to_string()),
            }],
            groups: vec![ProvisionGroup {
                realm: "testrealm".to_string(),
                name: "developers".to_string(),
                path: None,
                attributes: HashMap::new(),
                realm_roles: vec![],
                client_roles: HashMap::new(),
            }],
            clients: vec![
                ProvisionClient {
                    realm: "testrealm".to_string(),
                    client_id: "my-app".to_string(),
                    name: Some("My App".to_string()),
                    description: None,
                    enabled: true,
                    public_client: false,
                    bearer_only: false,
                    client_authenticator_type: None,
                    secret: None,
                    redirect_uris: vec!["http://localhost:3000/callback".to_string()],
                    web_origins: vec!["http://localhost:3000".to_string()],
                    default_scopes: vec![],
                    optional_scopes: vec![],
                    consent_required: false,
                    full_scope_allowed: true,
                    service_accounts_enabled: false,
                    service_account_realm_roles: vec![],
                    service_account_client_roles: HashMap::new(),
                    attributes: HashMap::from([
                        ("logo_uri".to_string(), "https://app.example.com/logo.svg".to_string()),
                        (
                            "post_logout_redirect_uris".to_string(),
                            "[\"https://app.example.com/logged-out\"]".to_string(),
                        ),
                    ]),
                },
                ProvisionClient {
                    realm: "testrealm".to_string(),
                    client_id: "public-app".to_string(),
                    name: Some("Public App".to_string()),
                    description: None,
                    enabled: true,
                    public_client: true,
                    bearer_only: false,
                    client_authenticator_type: None,
                    secret: None,
                    redirect_uris: vec!["http://localhost:3000/callback".to_string()],
                    web_origins: vec![],
                    default_scopes: vec![],
                    optional_scopes: vec![],
                    consent_required: false,
                    full_scope_allowed: true,
                    service_accounts_enabled: false,
                    service_account_realm_roles: vec![],
                    service_account_client_roles: HashMap::new(),
                    attributes: HashMap::new(),
                },
            ],
            users: vec![ProvisionUser {
                realm: "testrealm".to_string(),
                username: "alice".to_string(),
                email: Some("alice@example.com".to_string()),
                email_verified: true,
                first_name: Some("Alice".to_string()),
                last_name: Some("Anderson".to_string()),
                enabled: true,
                password: Some("secret123".to_string()),
                realm_roles: vec!["admin".to_string()],
                groups: vec!["developers".to_string()],
                attributes: HashMap::new(),
                federated_identities: vec![],
            }],
            identity_providers: vec![ProvisionIdentityProvider {
                realm: "testrealm".to_string(),
                alias: "ldap-test".to_string(),
                provider_id: "ldap".to_string(),
                enabled: true,
                config: {
                    let mut m = HashMap::new();
                    m.insert("url".to_string(), "ldap://localhost:389".to_string());
                    m
                },
                mappers: vec![],
            }],
            webhooks: vec![],
            flow_configs: vec![ProvisionFlowConfig {
                realm: "testrealm".to_string(),
                alias: "custom-browser".to_string(),
                provider_id: Some("basic-flow".to_string()),
                top_level: true,
                built_in: false,
                stages: vec![ProvisionFlowStage {
                    id: "cookie".to_string(),
                    requirement: "alternative".to_string(),
                    authenticator: "auth-cookie".to_string(),
                    priority: 10,
                    sub_flow_alias: None,
                }],
            }],
        }
    }

    #[tokio::test]
    async fn groups_get_role_mappings() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.groups[0].realm_roles = vec!["admin".to_string(), "ghost".to_string()];
        config.groups[0].client_roles =
            HashMap::from([("my-app".to_string(), vec!["editor".to_string()])]);

        // Pre-seed the realm, the my-app client and its "editor" client role so
        // the group mappings can resolve them (provisioning skips existing
        // entities and never creates client roles itself).
        let realm = Realm {
            id: RealmId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: RealmName::new("testrealm").unwrap(),
            ..Default::default()
        };
        storage.create_realm(&realm).await.unwrap();
        let client = Client {
            id: ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm.id.clone(),
            client_id: ClientIdentifier::new("my-app").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::default(),
            optional_scopes: Scope::default(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: vec![],
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        };
        storage.create_client(&realm.id, &client).await.unwrap();
        let editor = Role {
            id: RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: RoleName::new("editor").unwrap(),
            description: None,
            realm_id: realm.id.clone(),
            client_role: true,
            client_id: Some(client.id.clone()),
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        storage.create_role(&realm.id, &editor).await.unwrap();

        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let group = storage.get_group_by_name(&realm.id, "developers").await.unwrap().unwrap();
        // "ghost" does not exist — skipped with a warning.
        assert_eq!(group.realm_roles, vec![RoleName::new("admin").unwrap()]);
        assert_eq!(
            group.client_roles.get(&client.id),
            Some(&vec![RoleName::new("editor").unwrap()])
        );
    }

    #[tokio::test]
    async fn apply_once_is_idempotent() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };

        // First call should apply everything.
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage
            .get_realm_by_name("testrealm")
            .await
            .unwrap()
            .expect("realm should exist");
        assert_eq!(realm.name.as_str(), "testrealm");

        // Second call should be a no-op because the marker exists.
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        // Realm should still exist (and not be recreated / duplicated).
        let realms = storage.list_realms(&Pagination::default()).await.unwrap();
        assert_eq!(realms.len(), 1);
    }

    #[tokio::test]
    async fn mcp_scope_policy_follows_the_feature_gate_during_provisioning() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.clients[0].default_scopes = vec!["mcp:write".to_string()];
        Provisioner { config }
            .apply_once(&storage, "http://localhost:8080")
            .await
            .unwrap();
        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(client.default_scopes.contains("mcp:write"));

        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.clients[0].default_scopes = vec!["mcp:write".to_string()];
        let err = Provisioner { config }
            .apply_once_with_mcp(&storage, "http://localhost:8080", true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("optional scope"));

        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.clients[0].optional_scopes = vec!["mcp:read".to_string()];
        Provisioner { config }
            .apply_once_with_mcp(&storage, "http://localhost:8080", true)
            .await
            .unwrap();
        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(client.optional_scopes.contains("mcp:read"));
        assert!(!client.default_scopes.contains("mcp:read"));
    }

    #[tokio::test]
    async fn realm_themes_are_applied() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.realms[0].login_theme = Some("acme-login".to_string());
        config.realms[0].email_theme = Some("acme-email".to_string());
        config.realms[0].admin_theme = Some("acme-admin".to_string());
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        assert_eq!(realm.login_theme.as_ref().map(|t| t.as_str()), Some("acme-login"));
        assert_eq!(realm.email_theme.as_ref().map(|t| t.as_str()), Some("acme-email"));
        assert_eq!(realm.admin_theme.as_ref().map(|t| t.as_str()), Some("acme-admin"));
    }

    #[tokio::test]
    async fn realm_i18n_settings_are_applied() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        {
            let realm = &mut config.realms[0];
            realm.internationalization_enabled = Some(true);
            realm.supported_locales = Some(vec!["en".to_string(), "de".to_string()]);
            realm.default_locale = Some("en".to_string());
        }
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        assert!(realm.internationalization_enabled);
        assert_eq!(realm.supported_locales, vec!["en".to_string(), "de".to_string()]);
        assert_eq!(realm.default_locale.as_deref(), Some("en"));
    }

    #[tokio::test]
    async fn realm_i18n_settings_default_when_unset() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        let defaults = Realm::default();
        assert_eq!(realm.internationalization_enabled, defaults.internationalization_enabled);
        assert_eq!(realm.supported_locales, defaults.supported_locales);
        assert_eq!(realm.default_locale, defaults.default_locale);
    }

    #[tokio::test]
    async fn failed_attempt_clears_marker_and_allows_retry() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.roles.push(ProvisionRole {
            realm: "missing-realm".to_string(),
            name: "unresolvable".to_string(),
            description: None,
        });
        let mut provisioner = Provisioner { config };

        assert!(provisioner.apply_once(&storage, "http://localhost:8080").await.is_err());
        assert_eq!(storage.get_provision_marker("test-marker").await.unwrap(), None);

        provisioner.config.roles.pop();
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();
        assert_eq!(
            storage.get_provision_marker("test-marker").await.unwrap(),
            Some("applied".to_string())
        );
        assert!(storage.get_realm_by_name("testrealm").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn provisions_all_entity_types() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        assert!(realm.enabled);
        assert_eq!(realm.display_name.as_ref().map(|d| d.as_str()), Some("Test Realm"));

        let role = storage
            .get_role_by_name(&realm.id, "admin")
            .await
            .unwrap()
            .expect("role missing");
        assert_eq!(role.name.as_str(), "admin");
        assert!(!role.client_role);

        let groups = storage.list_groups(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name.as_str(), "developers");
        assert_eq!(groups[0].path.as_str(), "/developers");

        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .expect("client missing");
        assert_eq!(client.client_id.as_str(), "my-app");
        assert!(!client.public_client);
        assert!(client.secret.is_some());

        let user = storage
            .get_user_by_username(&realm.id, "alice")
            .await
            .unwrap()
            .expect("user missing");
        assert_eq!(user.username.as_str(), "alice");
        assert_eq!(user.email.as_ref().map(|e| e.as_str()), Some("alice@example.com"));
        assert!(user.enabled);

        let creds = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(creds.len(), 1);

        let user_roles = storage.list_user_realm_roles(&realm.id, &user.id).await.unwrap();
        assert_eq!(user_roles.len(), 1);
        assert_eq!(user_roles[0], role.id);

        let user_groups = storage.list_user_groups(&realm.id, &user.id).await.unwrap();
        assert_eq!(user_groups.len(), 1);
        assert_eq!(user_groups[0], groups[0].id);

        let idp = storage
            .get_identity_provider_by_alias(&realm.id, "ldap-test")
            .await
            .unwrap()
            .expect("idp missing");
        assert_eq!(idp.alias.as_str(), "ldap-test");
        assert_eq!(idp.config.get("url"), Some(&"ldap://localhost:389".to_string()));

        let flow = storage
            .get_flow_config(&realm.id, "custom-browser")
            .await
            .unwrap()
            .expect("flow missing");
        assert_eq!(flow.alias.as_str(), "custom-browser");
        assert!(flow.top_level);
        assert_eq!(flow.stages.len(), 1);
        assert_eq!(flow.stages[0].authenticator.as_str(), "auth-cookie");
    }

    #[tokio::test]
    async fn id_jag_provisioning_creates_prelinked_identity() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.identity_providers.clear();
        config.identity_providers.push(ProvisionIdentityProvider {
            realm: "testrealm".into(),
            alias: "enterprise".into(),
            provider_id: "oidc".into(),
            enabled: true,
            config: HashMap::from([
                ("issuer".into(), "https://idp.example".into()),
                (issuerd_core::id_jag::IDP_GRANT_ENABLED_CONFIG.into(), "true".into()),
            ]),
            mappers: vec![],
        });
        config.clients[0]
            .attributes
            .insert(issuerd_core::id_jag::CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "true".into());
        config.clients[0]
            .attributes
            .insert(issuerd_core::id_jag::CLIENT_GRANT_IDP_ATTRIBUTE.into(), "enterprise".into());
        config.users[0].federated_identities = vec![issuerd_core::ProvisionFederatedIdentity {
            provider: "enterprise".into(),
            external_subject: "external-subject".into(),
            external_username: Some("alice".into()),
        }];
        Provisioner {
            config: config.clone(),
        }
        .apply_once(&storage, "http://localhost:8080")
        .await
        .unwrap();
        Provisioner { config }
            .apply_once(&storage, "http://localhost:8080")
            .await
            .unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let user = storage.get_user_by_username(&realm.id, "alice").await.unwrap().unwrap();
        let link = storage
            .get_identity_provider_link_for_user(&realm.id, &user.id, "enterprise")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(link.external_subject, "external-subject");
        assert_eq!(link.external_username.as_deref(), Some("alice"));
        assert_eq!(link.stored_refresh_token, None);
    }

    #[tokio::test]
    async fn id_jag_provisioning_rejects_missing_provider_alias() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.identity_providers.clear();
        config.clients[0]
            .attributes
            .insert(issuerd_core::id_jag::CLIENT_GRANT_ENABLED_ATTRIBUTE.into(), "true".into());
        config.clients[0]
            .attributes
            .insert(issuerd_core::id_jag::CLIENT_GRANT_IDP_ATTRIBUTE.into(), "missing".into());
        let error = Provisioner { config }
            .apply_once(&storage, "http://localhost:8080")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("does not exist"));
        assert!(storage.get_provision_marker("default").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn identity_provider_mappers_land_in_config() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.identity_providers[0].mappers = vec![
            issuerd_core::IdpMapper {
                name: "email".to_string(),
                mapper_type: issuerd_core::IdpMapperType::UserAttributeLdap,
                config: HashMap::from([
                    ("user.attribute".to_string(), "email".to_string()),
                    ("ldap.attribute".to_string(), "mail".to_string()),
                ]),
            },
            issuerd_core::IdpMapper {
                name: "full name".to_string(),
                mapper_type: issuerd_core::IdpMapperType::FullNameLdap,
                config: HashMap::new(),
            },
        ];
        Provisioner { config }
            .apply_once(&storage, "http://localhost:8080")
            .await
            .unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        let idp = storage
            .get_identity_provider_by_alias(&realm.id, "ldap-test")
            .await
            .unwrap()
            .expect("idp missing");
        // The mappers round-trip through the `mappers` config key as the same
        // JSON shape the Admin API mapper sub-resource reads and writes.
        let stored: Vec<issuerd_core::IdpMapper> =
            serde_json::from_str(idp.config.get("mappers").expect("mappers key missing")).unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].mapper_type, issuerd_core::IdpMapperType::UserAttributeLdap);
        // ...and the federation layer builds working LDAP mappers from them.
        let built = issuerd_federation::mapper::mappers_from_config(&idp.config);
        let ids: Vec<&str> = built.iter().map(|m| m.id()).collect();
        assert_eq!(ids, vec!["user-attribute-ldap-mapper", "full-name-ldap-mapper"]);
    }

    #[tokio::test]
    async fn realm_login_flags_and_flow_bindings_applied() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        {
            let realm = &mut config.realms[0];
            realm.registration_enabled = Some(true);
            realm.verify_email_enabled = Some(true);
            realm.reset_password_allowed = Some(true);
            realm.remember_me_enabled = Some(true);
            realm.login_with_email_allowed = Some(false);
            realm.browser_flow = Some("custom-browser".to_string());
            realm.registration_flow = Some("custom-registration".to_string());
        }
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        assert!(realm.registration_enabled);
        assert!(realm.verify_email_enabled);
        assert!(realm.reset_password_allowed);
        assert!(realm.remember_me_enabled);
        assert!(!realm.login_with_email_allowed);
        assert_eq!(realm.browser_flow.as_deref(), Some("custom-browser"));
        assert_eq!(realm.registration_flow.as_deref(), Some("custom-registration"));
    }

    #[tokio::test]
    async fn realm_login_flags_default_when_unset() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().expect("realm missing");
        let defaults = Realm::default();
        assert_eq!(realm.registration_enabled, defaults.registration_enabled);
        assert_eq!(realm.verify_email_enabled, defaults.verify_email_enabled);
        assert_eq!(realm.reset_password_allowed, defaults.reset_password_allowed);
        assert_eq!(realm.remember_me_enabled, defaults.remember_me_enabled);
        assert_eq!(realm.login_with_email_allowed, defaults.login_with_email_allowed);
        assert_eq!(realm.browser_flow, defaults.browser_flow);
        assert_eq!(realm.registration_flow, defaults.registration_flow);
    }

    #[tokio::test]
    async fn password_is_hashed() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let user = storage.get_user_by_username(&realm.id, "alice").await.unwrap().unwrap();
        let creds = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(creds.len(), 1);

        let secret = std::str::from_utf8(&creds[0].secret_data).unwrap();
        // The hash should be an Argon2id-encoded string, not the raw plaintext.
        assert!(!secret.contains("secret123"), "password must not be stored in plaintext");
        assert!(secret.starts_with("$argon2id$"), "expected argon2id hash prefix");
    }

    #[tokio::test]
    async fn client_secret_auto_generated_for_confidential() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(client.secret.is_some());
        assert!(!client.secret.as_ref().unwrap().is_empty());
    }

    #[tokio::test]
    async fn client_attributes_apply_on_create_but_not_update() {
        let storage = InMemoryStorage::new();
        let config = sample_config();
        let expected = config.clients[0].attributes.clone();
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let identifier = ClientIdentifier::new("my-app").unwrap();
        let client =
            storage.get_client_by_client_id(&realm.id, &identifier).await.unwrap().unwrap();
        assert_eq!(client.attributes, expected);
        let public = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("public-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(public.attributes.is_empty());

        let mut changed = sample_config();
        changed.marker = Some("changed-client-attributes".to_string());
        changed.clients[0]
            .attributes
            .insert("logo_uri".to_string(), "https://changed.example.com/logo.svg".to_string());
        Provisioner { config: changed }
            .apply_once(&storage, "http://localhost:8080")
            .await
            .unwrap();
        let client =
            storage.get_client_by_client_id(&realm.id, &identifier).await.unwrap().unwrap();
        assert_eq!(client.attributes, expected);
    }

    #[tokio::test]
    async fn service_account_flag_applies_on_create() {
        let storage = InMemoryStorage::new();
        let mut config = sample_config();
        config.clients[0].service_accounts_enabled = true;
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let enabled = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(enabled.service_accounts_enabled);
        let disabled = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("public-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!disabled.service_accounts_enabled);
    }

    #[tokio::test]
    async fn service_account_roles_assign_on_create() {
        let storage = InMemoryStorage::new();
        // Pre-create the realm plus a target client and its client role so the
        // provisioner can resolve the client-role reference (the target may
        // live outside the provision file entirely).
        let realm = Realm {
            id: RealmId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: RealmName::new("testrealm").unwrap(),
            ..Realm::default()
        };
        storage.create_realm(&realm).await.unwrap();
        let target = Client {
            id: ClientId::new(issuerd_core::utils::generate_id()).unwrap(),
            realm_id: realm.id.clone(),
            client_id: ClientIdentifier::new("target-app").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientSecret,
            secret: Some("s3cret".to_string()),
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::default(),
            optional_scopes: Scope::default(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: vec![],
            scope_mappings: Default::default(),
            attributes: HashMap::new(),
        };
        storage.create_client(&realm.id, &target).await.unwrap();
        let publisher = Role {
            id: RoleId::new(issuerd_core::utils::generate_id()).unwrap(),
            name: RoleName::new("publisher").unwrap(),
            description: None,
            realm_id: realm.id.clone(),
            client_role: true,
            client_id: Some(target.id.clone()),
            composite: false,
            composites: vec![],
            attributes: HashMap::new(),
        };
        storage.create_role(&realm.id, &publisher).await.unwrap();

        let mut config = sample_config();
        // sample_config re-creates testrealm; the existing one is kept, so the
        // roles list still applies. Request one known and one unknown role on
        // each axis, plus an unresolvable target client.
        config.clients[0].service_account_realm_roles =
            vec!["admin".to_string(), "ghost".to_string()];
        config.clients[0].service_account_client_roles = HashMap::from([
            ("target-app".to_string(), vec!["publisher".to_string(), "ghost".to_string()]),
            ("missing-app".to_string(), vec!["publisher".to_string()]),
        ]);
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        // Role assignments imply a usable service account.
        assert!(client.service_accounts_enabled);

        // The service-account user exists eagerly, bound to the client.
        let user =
            issuerd_core::service_account::find_service_account_user(&storage, &realm.id, &client)
                .await
                .unwrap()
                .expect("service-account user must be provisioned eagerly");

        let realm_role_ids = storage.list_user_realm_roles(&realm.id, &user.id).await.unwrap();
        let mut realm_role_names = Vec::new();
        for id in &realm_role_ids {
            realm_role_names.push(storage.get_role(&realm.id, id).await.unwrap().unwrap().name);
        }
        assert!(realm_role_names.contains(&RoleName::new("admin").unwrap()));
        assert!(!realm_role_names.contains(&RoleName::new("ghost").unwrap()));

        let client_role_ids = storage.list_user_client_roles(&realm.id, &user.id).await.unwrap();
        assert_eq!(client_role_ids, vec![publisher.id]);
    }

    #[test]
    fn client_attribute_values_use_env_substitution() {
        std::env::set_var("ISSUERD_TEST_CLIENT_LOGO", "https://env.example.com/logo.svg");
        let mut config = sample_config();
        config.clients[0]
            .attributes
            .insert("logo_uri".to_string(), "${ISSUERD_TEST_CLIENT_LOGO}".to_string());

        Provisioner::substitute_env(&mut config).unwrap();
        assert_eq!(
            config.clients[0].attributes.get("logo_uri").map(String::as_str),
            Some("https://env.example.com/logo.svg")
        );
        std::env::remove_var("ISSUERD_TEST_CLIENT_LOGO");
    }

    #[tokio::test]
    async fn public_client_has_no_secret() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("public-app").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(client.public_client);
        assert!(client.secret.is_none());
    }

    #[tokio::test]
    async fn env_substitution() {
        std::env::set_var("ISSUERD_TEST_REALM", "envrealm");
        std::env::set_var("ISSUERD_TEST_USER", "envuser");
        std::env::set_var("ISSUERD_TEST_FLOW", "custom-flow");

        let mut config = ProvisionConfig {
            marker: Some("env-marker".to_string()),
            realms: vec![ProvisionRealm {
                name: "${ISSUERD_TEST_REALM}".to_string(),
                display_name: None,
                enabled: true,
                ssl_required: None,
                login_theme: None,
                email_theme: None,
                admin_theme: None,
                internationalization_enabled: None,
                supported_locales: None,
                default_locale: None,
                default_role: None,
                access_token_lifespan: None,
                refresh_token_lifespan: None,
                sso_session_idle_timeout: None,
                sso_session_max_lifespan: None,
                offline_session_idle_timeout: None,
                registration_enabled: None,
                verify_email_enabled: None,
                reset_password_allowed: None,
                remember_me_enabled: None,
                login_with_email_allowed: None,
                browser_flow: Some("${ISSUERD_TEST_FLOW}".to_string()),
                registration_flow: Some("reg-${ISSUERD_TEST_FLOW}".to_string()),
                attributes: HashMap::new(),
            }],
            roles: vec![],
            groups: vec![],
            clients: vec![],
            users: vec![ProvisionUser {
                realm: "${ISSUERD_TEST_REALM}".to_string(),
                username: "${ISSUERD_TEST_USER}".to_string(),
                email: None,
                email_verified: false,
                first_name: None,
                last_name: None,
                enabled: true,
                password: None,
                realm_roles: vec![],
                groups: vec![],
                attributes: HashMap::new(),
                federated_identities: vec![],
            }],
            identity_providers: vec![],
            webhooks: vec![],
            flow_configs: vec![],
        };

        Provisioner::substitute_env(&mut config).unwrap();
        let provisioner = Provisioner { config };
        let storage = InMemoryStorage::new();
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage
            .get_realm_by_name("envrealm")
            .await
            .unwrap()
            .expect("envrealm should exist");
        assert_eq!(realm.browser_flow.as_deref(), Some("custom-flow"));
        assert_eq!(realm.registration_flow.as_deref(), Some("reg-custom-flow"));
        let user = storage
            .get_user_by_username(&realm.id, "envuser")
            .await
            .unwrap()
            .expect("envuser should exist");
        assert_eq!(user.username.as_str(), "envuser");

        std::env::remove_var("ISSUERD_TEST_REALM");
        std::env::remove_var("ISSUERD_TEST_USER");
        std::env::remove_var("ISSUERD_TEST_FLOW");
    }

    #[tokio::test]
    async fn load_from_yaml_file() {
        let mut tmp = std::env::temp_dir();
        tmp.push("issuerd_provision_test.yaml");
        let yaml = r#"
marker: file-marker
realms:
  - name: filerealm
    display_name: File Realm
users:
  - realm: filerealm
    username: fileuser
    password: filepass
"#;
        {
            let mut f = std::fs::File::create(&tmp).unwrap();
            f.write_all(yaml.as_bytes()).unwrap();
        }

        let provisioner = Provisioner::from_file(&tmp).unwrap();
        let storage = InMemoryStorage::new();
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage
            .get_realm_by_name("filerealm")
            .await
            .unwrap()
            .expect("filerealm should exist");
        assert_eq!(realm.display_name.as_ref().map(|d| d.as_str()), Some("File Realm"));

        let user = storage
            .get_user_by_username(&realm.id, "fileuser")
            .await
            .unwrap()
            .expect("fileuser should exist");
        assert_eq!(user.username.as_str(), "fileuser");

        std::fs::remove_file(&tmp).ok();
    }

    #[tokio::test]
    async fn skips_existing_entities() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        // Run again with the same marker — should be a total no-op.
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let users = storage.list_users(&realm.id, "", &Pagination::default()).await.unwrap();
        assert_eq!(users.len(), 1, "user should not be duplicated");

        let roles = storage.list_roles(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(roles.len(), 1, "role should not be duplicated");

        let groups = storage.list_groups(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(groups.len(), 1, "group should not be duplicated");

        let clients = storage.list_clients(&realm.id, &Pagination::default()).await.unwrap();
        // 2 provisioned clients + 2 built-in clients (account-console, admin-cli).
        assert_eq!(clients.len(), 4, "clients should not be duplicated");
    }

    #[tokio::test]
    async fn provisions_builtin_clients_per_realm() {
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: sample_config(),
        };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();

        let account = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("account-console").unwrap())
            .await
            .unwrap()
            .expect("account-console should be provisioned");
        assert!(account.public_client);
        let account_redirects: Vec<String> =
            account.redirect_uris.iter().map(|r| r.to_string()).collect();
        assert!(account_redirects
            .contains(&"http://localhost:8080/realms/testrealm/account".to_string()));

        let admin_cli = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("admin-cli").unwrap())
            .await
            .unwrap()
            .expect("admin-cli should be provisioned");
        assert!(admin_cli.public_client);
    }
    fn spiffe_provision_config() -> ProvisionConfig {
        let mut config = sample_config();
        config.clients.truncate(1);
        let client = &mut config.clients[0];
        client.client_id = "payments-api".to_string();
        client.client_authenticator_type = Some(ClientAuthenticatorType::FederatedJwt);
        client.service_accounts_enabled = true;
        client.attributes = HashMap::from([
            (
                issuerd_core::spiffe::CLIENT_PROVIDER_ALIAS_ATTRIBUTE.to_string(),
                "spire".to_string(),
            ),
            (
                issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE.to_string(),
                "spiffe://example.org/ns/payments/sa/api".to_string(),
            ),
        ]);
        config.identity_providers.push(ProvisionIdentityProvider {
            realm: "testrealm".to_string(),
            alias: "spire".to_string(),
            provider_id: "spiffe".to_string(),
            enabled: true,
            config: HashMap::from([
                ("trustDomain".to_string(), "spiffe://example.org".to_string()),
                (
                    "bundleEndpoint".to_string(),
                    "https://spire.example.org/bundle.json".to_string(),
                ),
            ]),
            mappers: vec![],
        });
        config.identity_providers.retain(|provider| provider.provider_id == "spiffe");
        config
    }

    #[tokio::test]
    async fn spiffe_provisioning_preserves_mapping_and_invalidates_cache() {
        let storage = InMemoryStorage::new();
        let realm = Realm {
            id: RealmId::new("realm-1").unwrap(),
            name: RealmName::new("testrealm").unwrap(),
            ..Default::default()
        };
        storage.create_realm(&realm).await.unwrap();
        let provider = IdentityProviderConfig {
            id: IdentityProviderId::new("spire-id").unwrap(),
            alias: Alias::new("spire").unwrap(),
            provider_id: issuerd_core::ProviderId::new("spiffe"),
            enabled: true,
            config: spiffe_provision_config().identity_providers[0].config.clone(),
        };
        storage.create_identity_provider(&realm.id, &provider).await.unwrap();
        let cache = issuerd_cluster::InMemoryCache::new();
        let bundle_key = issuerd_core::spiffe::spiffe_bundle_cache_key(&realm.id, &provider);
        let cooldown_key =
            issuerd_core::spiffe::spiffe_bundle_kid_miss_cache_key(&realm.id, &provider);
        let failure_key =
            issuerd_core::spiffe::spiffe_bundle_fetch_failure_cache_key(&realm.id, &provider);
        let subject_key = issuerd_core::spiffe::spiffe_subject_client_miss_cache_key(
            &realm.id,
            "spiffe://example.org/ns/payments/sa/api",
        );
        for key in [&bundle_key, &cooldown_key, &failure_key, &subject_key] {
            cache.set(key, vec![1], None).await.unwrap();
        }

        let provisioner = Provisioner {
            config: spiffe_provision_config(),
        };
        provisioner
            .apply_once_with_capabilities(
                &storage,
                "http://localhost:8080",
                false,
                600,
                Some(&cache),
            )
            .await
            .unwrap();
        let client = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("payments-api").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.client_authenticator_type, ClientAuthenticatorType::FederatedJwt);
        assert_eq!(client.secret, None);
        assert!(client.service_accounts_enabled);
        assert_eq!(
            client
                .attributes
                .get(issuerd_core::spiffe::CLIENT_SUBJECT_ATTRIBUTE)
                .map(String::as_str),
            Some("spiffe://example.org/ns/payments/sa/api")
        );
        assert!(!client.log_label().contains("payments-api"));
        for key in [&bundle_key, &cooldown_key, &failure_key, &subject_key] {
            assert_eq!(cache.get(key).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn spiffe_provisioning_rejects_invalid_trust_references() {
        let mut wrong_domain = spiffe_provision_config();
        wrong_domain.identity_providers[0]
            .config
            .insert("trustDomain".to_string(), "spiffe://other.example".to_string());
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: wrong_domain,
        };
        assert!(matches!(
            provisioner.apply_once(&storage, "http://localhost:8080").await,
            Err(issuerd_core::IssuerdError::InvalidRequest(_))
        ));

        let mut missing_provider = spiffe_provision_config();
        missing_provider.identity_providers.clear();
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: missing_provider,
        };
        assert!(matches!(
            provisioner.apply_once(&storage, "http://localhost:8080").await,
            Err(issuerd_core::IssuerdError::InvalidRequest(_))
        ));

        let mut excessive_lifetime = spiffe_provision_config();
        excessive_lifetime.identity_providers[0]
            .config
            .insert("federatedClientAssertionMaxExpiration".to_string(), "301".to_string());
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner {
            config: excessive_lifetime,
        };
        assert!(matches!(
            provisioner
                .apply_once_with_capabilities(&storage, "http://localhost:8080", false, 300, None,)
                .await,
            Err(issuerd_core::IssuerdError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn spiffe_provisioning_rejects_duplicate_subjects() {
        let mut config = spiffe_provision_config();
        let mut duplicate = config.clients[0].clone();
        duplicate.client_id = "duplicate-api".to_string();
        config.clients.push(duplicate);
        let storage = InMemoryStorage::new();
        let provisioner = Provisioner { config };
        assert!(matches!(
            provisioner.apply_once(&storage, "http://localhost:8080").await,
            Err(issuerd_core::IssuerdError::Conflict)
        ));
    }
}

#[cfg(test)]
mod webhook_tests {
    use super::*;
    use issuerd_core::ProvisionWebhook;
    use issuerd_storage::InMemoryStorage;

    #[tokio::test]
    async fn webhooks_are_provisioned_idempotently() {
        let storage = InMemoryStorage::new();
        let mut config = tests::sample_config();
        config.webhooks.push(ProvisionWebhook {
            realm: "testrealm".to_string(),
            url: "https://receiver.example/events".to_string(),
            secret: "secret".to_string(),
            enabled: true,
            event_types: vec![
                "USER.REGISTER".to_string(),
                "GROUP.*".to_string(),
                "GROUP.CREATE".to_string(),
            ],
            include_representation: false,
        });
        let repeated_config = config.clone();
        let provisioner = Provisioner { config };
        provisioner.apply_once(&storage, "http://localhost:8080").await.unwrap();

        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        let subscriptions = storage.list_webhook_subscriptions(&realm.id).await.unwrap();
        assert_eq!(subscriptions.len(), 1);
        assert_eq!(subscriptions[0].url, "https://receiver.example/events");
        assert_eq!(
            subscriptions[0].event_types,
            vec![
                "USER.REGISTER".to_string(),
                "GROUP.*".to_string(),
                "GROUP.CREATE".to_string(),
            ]
        );
        assert!(subscriptions[0].enabled);

        let mut repeated = Provisioner {
            config: repeated_config,
        };
        repeated.config.marker = Some("webhook-second-marker".to_string());
        repeated.apply_once(&storage, "http://localhost:8080").await.unwrap();
        assert_eq!(storage.list_webhook_subscriptions(&realm.id).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn insecure_webhook_provisioning_is_rejected() {
        let storage = InMemoryStorage::new();
        let mut config = tests::sample_config();
        config.webhooks.push(ProvisionWebhook {
            realm: "testrealm".to_string(),
            url: "http://receiver.example/events".to_string(),
            secret: "secret".to_string(),
            enabled: true,
            event_types: vec!["USER.REGISTER".to_string()],
            include_representation: false,
        });
        let provisioner = Provisioner { config };
        assert!(matches!(
            provisioner.apply_once(&storage, "http://localhost:8080").await,
            Err(issuerd_core::IssuerdError::InvalidRequest(_))
        ));
        let realm = storage.get_realm_by_name("testrealm").await.unwrap().unwrap();
        assert!(storage.list_webhook_subscriptions(&realm.id).await.unwrap().is_empty());
    }
}
