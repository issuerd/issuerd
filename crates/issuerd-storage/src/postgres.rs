// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// PostgreSQL storage adapter (sqlx).

use async_trait::async_trait;
use issuerd_core::*;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::{error, info, instrument, warn};
use zeroize::Zeroizing;

use crate::db_types::*;

/// PostgreSQL storage adapter.
pub struct PostgresStorage {
    pool: PgPool,
    /// Envelope-encryption (KEK) provider for signing keys at rest. `None`
    /// keeps the pre-encryption behavior: keys are stored in plaintext and
    /// ciphertext-only rows are rejected with a hard error.
    kek: Option<Arc<dyn KeyEncryptionKeyProvider>>,
}

impl PostgresStorage {
    #[instrument(skip_all)]
    pub async fn connect(database_url: &str) -> Result<Self, IssuerdError> {
        Self::connect_with_key_encryption(database_url, None).await
    }

    /// Connect, optionally enabling envelope encryption of signing keys at
    /// rest (SECURITY_REVIEW_PLAN.md, item 3).
    ///
    /// With a KEK provider, `create_signing_key`/`update_signing_key` write
    /// ciphertext-only rows (`private_der` NULL) and `list_signing_keys`
    /// transparently decrypts; legacy plaintext rows stay readable and are
    /// rewritten by [`Self::reencrypt_signing_keys_with_active_kek`]. Without
    /// one, behavior is byte-identical to pre-encryption versions except that
    /// ciphertext-only rows now fail loudly instead of decoding garbage.
    #[instrument(skip_all)]
    pub async fn connect_with_key_encryption(
        database_url: &str,
        kek: Option<Arc<dyn KeyEncryptionKeyProvider>>,
    ) -> Result<Self, IssuerdError> {
        info!("connecting to PostgreSQL");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .connect(database_url)
            .await
            .map_err(|e| {
                error!(error = %e, "PostgreSQL connection failed");
                IssuerdError::ServerError(format!("db connect failed: {e}"))
            })?;
        Ok(Self { pool, kek })
    }

    pub async fn run_migrations(&self) -> Result<(), IssuerdError> {
        crate::migration::run_migrations(&self.pool).await?;
        // Data migration: realms/clients that predate the
        // client_scopes tables get the built-in scopes and per-client
        // assignments seeded (idempotent — also covers a plain restart).
        let realms = self.list_realms(&Pagination::new(0, i32::MAX)).await?;
        for realm in realms {
            crate::seed::seed_builtin_client_scopes(self, &realm.id).await?;
            // Realms that predate flow seeding get the built-in
            // browser + registration flows backfilled (idempotent).
            crate::seed::seed_builtin_flows(self, &realm.id).await?;
            // Realms that predate pairwise subjects get the
            // sector key backfilled (idempotent).
            crate::seed::backfill_pairwise_sector_key(self, &realm.id).await?;
            let clients = self.list_clients(&realm.id, &Pagination::new(0, i32::MAX)).await?;
            for client in clients {
                crate::seed::seed_client_scope_assignments(self, &realm.id, &client).await?;
            }
        }
        Ok(())
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    // ------------------------------------------------------------------
    // Signing-key envelope encryption (transparent to the Storage trait)
    // ------------------------------------------------------------------

    /// Resolve the plaintext private key material of one signing-key row per
    /// the read matrix:
    ///
    /// | Row state              | KEK configured | Result |
    /// |------------------------|----------------|--------|
    /// | plaintext only         | any            | serve plaintext |
    /// | plaintext + ciphertext | no             | serve plaintext + WARN |
    /// | plaintext + ciphertext | yes            | decrypt (ciphertext authoritative) |
    /// | ciphertext only        | yes, kid known | decrypt |
    /// | ciphertext only        | no / kid unknown / wrong KEK | hard error (fail closed) |
    /// | neither                | any            | hard error (corrupt row) |
    fn resolve_signing_key_plaintext(
        &self,
        row: &PgSigningKey,
    ) -> Result<Zeroizing<Vec<u8>>, IssuerdError> {
        match (&row.private_der, &row.private_der_enc) {
            (Some(der), None) => Ok(Zeroizing::new(der.clone())),
            (Some(der), Some(_)) => {
                if self.kek.is_some() {
                    self.decrypt_signing_key_row(row)
                } else {
                    warn!(
                        kid = %row.kid,
                        "signing-key row holds both plaintext and ciphertext key material; \
                         serving plaintext (configure [crypto.key_encryption] to encrypt at rest)"
                    );
                    Ok(Zeroizing::new(der.clone()))
                }
            }
            (None, Some(_)) => {
                if self.kek.is_none() {
                    return Err(IssuerdError::KeyEncryption(format!(
                        "signing key '{}' is encrypted at rest (kek_kid '{}') but no \
                         [crypto.key_encryption] KEK is configured",
                        row.kid,
                        row.kek_kid.as_deref().unwrap_or("<none>")
                    )));
                }
                self.decrypt_signing_key_row(row)
            }
            (None, None) => Err(IssuerdError::KeyEncryption(format!(
                "signing key '{}' row holds neither plaintext nor ciphertext key material",
                row.kid
            ))),
        }
    }

    /// Decrypt the ciphertext of a row with the KEK named by its `kek_kid`.
    /// Callers must have established that the row carries ciphertext and that
    /// a KEK provider is configured.
    fn decrypt_signing_key_row(
        &self,
        row: &PgSigningKey,
    ) -> Result<Zeroizing<Vec<u8>>, IssuerdError> {
        let kek = self.kek.as_ref().expect("caller checked KEK is configured");
        let blob = row.private_der_enc.as_ref().expect("caller checked ciphertext present");
        let kek_kid = row.kek_kid.as_deref().ok_or_else(|| {
            IssuerdError::KeyEncryption(format!(
                "signing key '{}' carries ciphertext but no kek_kid",
                row.kid
            ))
        })?;
        kek.decrypt(kek_kid, blob)
            .map(Zeroizing::new)
            .map_err(|e| IssuerdError::KeyEncryption(format!("signing key '{}': {e}", row.kid)))
    }

    /// One-shot expand pass for envelope encryption: rewrite every signing-key
    /// row that is not already ciphertext-only under the active KEK — legacy
    /// plaintext rows, plaintext+ciphertext rows (normalized to
    /// ciphertext-only), and rows encrypted under a previous KEK (KEK rotation
    /// convergence). Returns the number of rewritten rows; a no-op without a
    /// configured KEK.
    ///
    /// Fails closed: an undecryptable row (wrong/missing KEK) aborts the sweep
    /// — and with it daemon boot, which calls this between migrations and the
    /// keystore load. Never falls back to plaintext.
    pub async fn reencrypt_signing_keys_with_active_kek(&self) -> Result<u64, IssuerdError> {
        let Some(kek) = &self.kek else {
            return Ok(0);
        };
        let rows: Vec<PgSigningKey> =
            sqlx::query_as("SELECT * FROM signing_keys ORDER BY created_at ASC, kid ASC")
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let mut rewritten = 0u64;
        for row in rows {
            let current = row.private_der.is_none()
                && row.private_der_enc.is_some()
                && row.kek_kid.as_deref() == Some(kek.active_key_id());
            // Resolve (decrypt) EVERY row, including ones that look current:
            // a KEK whose bytes changed under a reused key_id is otherwise
            // invisible to the sweep, and the wrong-KEK case must surface
            // here as a boot-fatal error naming the row kid.
            let der = self.resolve_signing_key_plaintext(&row)?;
            if current {
                continue;
            }
            let blob = kek.encrypt(&der)?;
            sqlx::query(
                "UPDATE signing_keys SET private_der = NULL, private_der_enc = $2, kek_kid = $3 \
                 WHERE kid = $1",
            )
            .bind(&row.kid)
            .bind(blob)
            .bind(kek.active_key_id())
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
            rewritten += 1;
        }
        Ok(rewritten)
    }
}

pub(crate) fn sqlx_err(e: sqlx::Error) -> IssuerdError {
    match e {
        // SQLSTATE 23505: unique_violation.
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23505") => {
            IssuerdError::Conflict
        }
        sqlx::Error::Database(ref db) if db.constraint().is_some() => {
            IssuerdError::InvalidRequest(format!("database constraint violation: {db}"))
        }
        sqlx::Error::RowNotFound => IssuerdError::NotFound,
        _ => IssuerdError::ServerError(e.to_string()),
    }
}

fn to_uuid(id: &str) -> Result<uuid::Uuid, IssuerdError> {
    uuid::Uuid::parse_str(id)
        .map_err(|e| IssuerdError::InvalidRequest(format!("invalid uuid: {e}")))
}

#[async_trait]
impl Storage for PostgresStorage {
    async fn close(&self) {
        self.pool.close().await;
    }

    // ------------------------------------------------------------------
    // Realm
    // ------------------------------------------------------------------
    async fn get_realm(&self, id: &RealmId) -> Result<Option<Realm>, IssuerdError> {
        let pg: Option<PgRealm> = sqlx::query_as("SELECT * FROM realms WHERE id = $1")
            .bind(to_uuid(id.as_ref())?)
            .fetch_optional(self.pool())
            .await
            .map_err(sqlx_err)?;
        pg.map(|r| r.try_into()).transpose()
    }

    async fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IssuerdError> {
        let pg: Option<PgRealm> = sqlx::query_as("SELECT * FROM realms WHERE name = $1")
            .bind(name)
            .fetch_optional(self.pool())
            .await
            .map_err(sqlx_err)?;
        pg.map(|r| r.try_into()).transpose()
    }

    async fn list_realms(&self, pagination: &Pagination) -> Result<Vec<Realm>, IssuerdError> {
        let rows: Vec<PgRealm> =
            sqlx::query_as("SELECT * FROM realms ORDER BY name LIMIT $1 OFFSET $2")
                .bind(pagination.max as i64)
                .bind(pagination.first as i64)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        rows.into_iter().map(|r| r.try_into()).collect()
    }

    async fn count_realms(&self) -> Result<i64, IssuerdError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM realms")
            .fetch_one(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_realm(&self, realm: &Realm) -> Result<(), IssuerdError> {
        let mut realm = realm.clone();
        // Every realm carries a pairwise sector key from birth.
        crate::seed::ensure_realm_pairwise_sector_key(&mut realm);
        let pg: PgRealm = (&realm).try_into()?;
        sqlx::query(
            r#"INSERT INTO realms (
                id, name, display_name, enabled, ssl_required, password_policy,
                login_theme, email_theme, admin_theme, default_role,
                access_token_lifespan, refresh_token_lifespan,
                sso_session_idle_timeout, sso_session_max_lifespan,
                offline_session_idle_timeout,
                brute_force_protected, max_login_failures, wait_increment_secs,
                max_failure_wait_secs, lockout_duration_secs,
                registration_enabled, reset_password_allowed, remember_me_enabled,
                verify_email_enabled, login_with_email_allowed,
                duplicate_emails_allowed, edit_username_allowed,
                remember_me_session_idle_secs,
                otp_algorithm, otp_digits, otp_period_secs, otp_look_ahead_window,
                attributes,
                internationalization_enabled, supported_locales, default_locale,
                events_enabled, events_expiration_secs, admin_events_enabled,
                include_representations, events_listeners, not_before, default_groups,
                browser_flow, direct_grant_flow, reset_credentials_flow,
                first_broker_login_flow, registration_flow
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26,
                $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38,
                $39, $40, $41, $42, $43, $44, $45, $46, $47, $48
            )"#,
        )
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.display_name)
        .bind(pg.enabled)
        .bind(&pg.ssl_required)
        .bind(&pg.password_policy)
        .bind(&pg.login_theme)
        .bind(&pg.email_theme)
        .bind(&pg.admin_theme)
        .bind(&pg.default_role)
        .bind(pg.access_token_lifespan)
        .bind(pg.refresh_token_lifespan)
        .bind(pg.sso_session_idle_timeout)
        .bind(pg.sso_session_max_lifespan)
        .bind(pg.offline_session_idle_timeout)
        .bind(pg.brute_force_protected)
        .bind(pg.max_login_failures)
        .bind(pg.wait_increment_secs)
        .bind(pg.max_failure_wait_secs)
        .bind(pg.lockout_duration_secs)
        .bind(pg.registration_enabled)
        .bind(pg.reset_password_allowed)
        .bind(pg.remember_me_enabled)
        .bind(pg.verify_email_enabled)
        .bind(pg.login_with_email_allowed)
        .bind(pg.duplicate_emails_allowed)
        .bind(pg.edit_username_allowed)
        .bind(pg.remember_me_session_idle_secs)
        .bind(&pg.otp_algorithm)
        .bind(pg.otp_digits)
        .bind(pg.otp_period_secs)
        .bind(pg.otp_look_ahead_window)
        .bind(&pg.attributes)
        .bind(pg.internationalization_enabled)
        .bind(&pg.supported_locales)
        .bind(&pg.default_locale)
        .bind(pg.events_enabled)
        .bind(pg.events_expiration_secs)
        .bind(pg.admin_events_enabled)
        .bind(pg.include_representations)
        .bind(&pg.events_listeners)
        .bind(pg.not_before)
        .bind(&pg.default_groups)
        .bind(&pg.browser_flow)
        .bind(&pg.direct_grant_flow)
        .bind(&pg.reset_credentials_flow)
        .bind(&pg.first_broker_login_flow)
        .bind(&pg.registration_flow)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        // Every realm carries the built-in client scopes (and the
        // realm default scope sets) from birth, on every backend.
        crate::seed::seed_builtin_client_scopes(self, &realm.id).await?;
        // Every realm also carries the built-in browser and
        // registration flows from birth (idempotent).
        crate::seed::seed_builtin_flows(self, &realm.id).await?;
        Ok(())
    }

    async fn update_realm(&self, realm: &Realm) -> Result<(), IssuerdError> {
        let pg: PgRealm = realm.try_into()?;
        let result = sqlx::query(
            r#"UPDATE realms SET
                name = $2, display_name = $3, enabled = $4, ssl_required = $5,
                password_policy = $6, login_theme = $7, email_theme = $8,
                admin_theme = $9, default_role = $10,
                access_token_lifespan = $11, refresh_token_lifespan = $12,
                sso_session_idle_timeout = $13, sso_session_max_lifespan = $14,
                offline_session_idle_timeout = $15,
                brute_force_protected = $16, max_login_failures = $17,
                wait_increment_secs = $18, max_failure_wait_secs = $19,
                lockout_duration_secs = $20,
                registration_enabled = $21, reset_password_allowed = $22,
                remember_me_enabled = $23, verify_email_enabled = $24,
                login_with_email_allowed = $25, duplicate_emails_allowed = $26,
                edit_username_allowed = $27,
                remember_me_session_idle_secs = $28,
                otp_algorithm = $29, otp_digits = $30,
                otp_period_secs = $31, otp_look_ahead_window = $32,
                attributes = $33,
                internationalization_enabled = $34, supported_locales = $35,
                default_locale = $36,
                events_enabled = $37, events_expiration_secs = $38,
                admin_events_enabled = $39, include_representations = $40,
                events_listeners = $41, not_before = $42, default_groups = $43,
                browser_flow = $44, direct_grant_flow = $45,
                reset_credentials_flow = $46, first_broker_login_flow = $47,
                registration_flow = $48,
                updated_at = now()
            WHERE id = $1"#,
        )
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.display_name)
        .bind(pg.enabled)
        .bind(&pg.ssl_required)
        .bind(&pg.password_policy)
        .bind(&pg.login_theme)
        .bind(&pg.email_theme)
        .bind(&pg.admin_theme)
        .bind(&pg.default_role)
        .bind(pg.access_token_lifespan)
        .bind(pg.refresh_token_lifespan)
        .bind(pg.sso_session_idle_timeout)
        .bind(pg.sso_session_max_lifespan)
        .bind(pg.offline_session_idle_timeout)
        .bind(pg.brute_force_protected)
        .bind(pg.max_login_failures)
        .bind(pg.wait_increment_secs)
        .bind(pg.max_failure_wait_secs)
        .bind(pg.lockout_duration_secs)
        .bind(pg.registration_enabled)
        .bind(pg.reset_password_allowed)
        .bind(pg.remember_me_enabled)
        .bind(pg.verify_email_enabled)
        .bind(pg.login_with_email_allowed)
        .bind(pg.duplicate_emails_allowed)
        .bind(pg.edit_username_allowed)
        .bind(pg.remember_me_session_idle_secs)
        .bind(&pg.otp_algorithm)
        .bind(pg.otp_digits)
        .bind(pg.otp_period_secs)
        .bind(pg.otp_look_ahead_window)
        .bind(&pg.attributes)
        .bind(pg.internationalization_enabled)
        .bind(&pg.supported_locales)
        .bind(&pg.default_locale)
        .bind(pg.events_enabled)
        .bind(pg.events_expiration_secs)
        .bind(pg.admin_events_enabled)
        .bind(pg.include_representations)
        .bind(&pg.events_listeners)
        .bind(pg.not_before)
        .bind(&pg.default_groups)
        .bind(&pg.browser_flow)
        .bind(&pg.direct_grant_flow)
        .bind(&pg.reset_credentials_flow)
        .bind(&pg.first_broker_login_flow)
        .bind(&pg.registration_flow)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;

        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_realm(&self, id: &RealmId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM realms WHERE id = $1")
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // User
    // ------------------------------------------------------------------
    async fn get_user(&self, realm: &RealmId, id: &UserId) -> Result<Option<User>, IssuerdError> {
        let pg: Option<PgUser> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|u| u.try_into()).transpose()
    }

    async fn get_user_by_username(
        &self,
        realm: &RealmId,
        username: &str,
    ) -> Result<Option<User>, IssuerdError> {
        let pg: Option<PgUser> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND username = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(username)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|u| u.try_into()).transpose()
    }

    async fn get_user_by_email(
        &self,
        realm: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IssuerdError> {
        let pg: Option<PgUser> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND email = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(email)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|u| u.try_into()).transpose()
    }

    async fn get_user_by_federation_link(
        &self,
        realm: &RealmId,
        link: &str,
    ) -> Result<Vec<User>, IssuerdError> {
        let rows: Vec<PgUser> =
            sqlx::query_as("SELECT * FROM users WHERE realm_id = $1 AND federation_link = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(link)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        rows.into_iter().map(|u| u.try_into()).collect()
    }

    async fn list_users(
        &self,
        realm: &RealmId,
        query: &str,
        pagination: &Pagination,
    ) -> Result<Vec<User>, IssuerdError> {
        let pattern = if query.is_empty() {
            "%".to_string()
        } else {
            format!("%{query}%")
        };
        let rows: Vec<PgUser> = sqlx::query_as(
            "SELECT * FROM users WHERE realm_id = $1 AND (username ILIKE $2 OR email ILIKE $2) ORDER BY username LIMIT $3 OFFSET $4",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(&pattern)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|u| u.try_into()).collect()
    }

    async fn count_users(&self, realm: &RealmId, query: &str) -> Result<i64, IssuerdError> {
        let pattern = if query.is_empty() {
            "%".to_string()
        } else {
            format!("%{query}%")
        };
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE realm_id = $1 AND (username ILIKE $2 OR email ILIKE $2)",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(&pattern)
        .fetch_one(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_user(&self, realm: &RealmId, user: &User) -> Result<(), IssuerdError> {
        let mut pg: PgUser = user.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO users (
                id, realm_id, username, email, email_verified,
                first_name, last_name, enabled, federation_link, attributes,
                required_actions, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(&pg.username)
        .bind(&pg.email)
        .bind(pg.email_verified)
        .bind(&pg.first_name)
        .bind(&pg.last_name)
        .bind(pg.enabled)
        .bind(&pg.federation_link)
        .bind(&pg.attributes)
        .bind(&pg.required_actions)
        .bind(pg.created_at)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn bulk_create_users(&self, realm: &RealmId, users: &[User]) -> Result<(), IssuerdError> {
        if users.is_empty() {
            return Ok(());
        }
        let realm_uuid = to_uuid(realm.as_ref())?;
        let mut ids = Vec::with_capacity(users.len());
        let mut realm_ids = Vec::with_capacity(users.len());
        let mut usernames = Vec::with_capacity(users.len());
        let mut emails = Vec::with_capacity(users.len());
        let mut email_verified = Vec::with_capacity(users.len());
        let mut first_names = Vec::with_capacity(users.len());
        let mut last_names = Vec::with_capacity(users.len());
        let mut enabled = Vec::with_capacity(users.len());
        let mut federation_links = Vec::with_capacity(users.len());
        let mut attributes = Vec::with_capacity(users.len());
        let mut required_actions = Vec::with_capacity(users.len());
        let mut updated_ats = Vec::with_capacity(users.len());
        for user in users {
            let pg: PgUser = user.try_into()?;
            ids.push(pg.id);
            realm_ids.push(realm_uuid);
            usernames.push(pg.username);
            emails.push(pg.email);
            email_verified.push(pg.email_verified);
            first_names.push(pg.first_name);
            last_names.push(pg.last_name);
            enabled.push(pg.enabled);
            federation_links.push(pg.federation_link);
            attributes.push(pg.attributes);
            required_actions.push(pg.required_actions);
            updated_ats.push(pg.created_at);
        }
        sqlx::query(
            r#"INSERT INTO users (
                id, realm_id, username, email, email_verified,
                first_name, last_name, enabled, federation_link, attributes,
                required_actions, updated_at
            )
            SELECT * FROM UNNEST($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"#,
        )
        .bind(&ids)
        .bind(&realm_ids)
        .bind(&usernames)
        .bind(&emails)
        .bind(&email_verified)
        .bind(&first_names)
        .bind(&last_names)
        .bind(&enabled)
        .bind(&federation_links)
        .bind(&attributes)
        .bind(&required_actions)
        .bind(&updated_ats)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_user(&self, realm: &RealmId, user: &User) -> Result<(), IssuerdError> {
        let pg: PgUser = user.try_into()?;
        let result = sqlx::query(
            r#"UPDATE users SET
                username = $3, email = $4, email_verified = $5,
                first_name = $6, last_name = $7, enabled = $8,
                federation_link = $9, attributes = $10, required_actions = $11,
                updated_at = now()
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(&pg.username)
        .bind(&pg.email)
        .bind(pg.email_verified)
        .bind(&pg.first_name)
        .bind(&pg.last_name)
        .bind(pg.enabled)
        .bind(&pg.federation_link)
        .bind(&pg.attributes)
        .bind(&pg.required_actions)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_user(&self, realm: &RealmId, id: &UserId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM users WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Client
    // ------------------------------------------------------------------
    async fn get_client(
        &self,
        realm: &RealmId,
        id: &ClientId,
    ) -> Result<Option<Client>, IssuerdError> {
        let pg: Option<PgClient> =
            sqlx::query_as("SELECT * FROM clients WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|c| c.try_into()).transpose()
    }

    async fn get_client_by_client_id(
        &self,
        realm: &RealmId,
        client_id: &ClientIdentifier,
    ) -> Result<Option<Client>, IssuerdError> {
        let pg: Option<PgClient> =
            sqlx::query_as("SELECT * FROM clients WHERE realm_id = $1 AND client_id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(client_id.as_str())
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|c| c.try_into()).transpose()
    }

    async fn find_clients_by_federated_subject(
        &self,
        realm: &RealmId,
        subject: &str,
    ) -> Result<Vec<Client>, IssuerdError> {
        let rows: Vec<PgClient> = sqlx::query_as(
            "SELECT * FROM clients WHERE realm_id = $1 AND attributes->>'jwt.credential.sub' = $2 COLLATE \"C\" LIMIT 2",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(subject)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|c| c.try_into()).collect()
    }

    async fn get_clients_batch(
        &self,
        realm: &RealmId,
        ids: &[ClientId],
    ) -> Result<Vec<Client>, IssuerdError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids = ids.iter().map(|id| to_uuid(id.as_ref())).collect::<Result<Vec<_>, _>>()?;
        let rows: Vec<PgClient> =
            sqlx::query_as("SELECT * FROM clients WHERE realm_id = $1 AND id = ANY($2)")
                .bind(to_uuid(realm.as_ref())?)
                .bind(&uuids)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let clients: Vec<Client> =
            rows.into_iter().map(|c| c.try_into()).collect::<Result<_, _>>()?;
        // ANY() does not preserve input order; restore it in Rust (unknown
        // ids are absent from the result set and get skipped).
        let by_id: std::collections::HashMap<String, Client> =
            clients.into_iter().map(|c| (c.id.to_string(), c)).collect();
        Ok(ids.iter().filter_map(|id| by_id.get(id.as_ref()).cloned()).collect())
    }

    async fn list_clients(
        &self,
        realm: &RealmId,
        pagination: &Pagination,
    ) -> Result<Vec<Client>, IssuerdError> {
        let rows: Vec<PgClient> = sqlx::query_as(
            "SELECT * FROM clients WHERE realm_id = $1 ORDER BY client_id LIMIT $2 OFFSET $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|c| c.try_into()).collect()
    }

    async fn count_clients(&self, realm: &RealmId) -> Result<i64, IssuerdError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE realm_id = $1")
            .bind(to_uuid(realm.as_ref())?)
            .fetch_one(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_client(&self, realm: &RealmId, client: &Client) -> Result<(), IssuerdError> {
        let mut pg: PgClient = client.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO clients (
                id, realm_id, client_id, name, description, enabled, protocol,
                public_client, bearer_only, client_authenticator_type, secret,
                redirect_uris, web_origins, default_scopes, optional_scopes,
                consent_required, full_scope_allowed, service_accounts_enabled,
                protocol_mappers, scope_mappings, attributes
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(pg.client_id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(pg.enabled)
        .bind(&pg.protocol)
        .bind(pg.public_client)
        .bind(pg.bearer_only)
        .bind(&pg.client_authenticator_type)
        .bind(&pg.secret)
        .bind(&pg.redirect_uris)
        .bind(&pg.web_origins)
        .bind(&pg.default_scopes)
        .bind(&pg.optional_scopes)
        .bind(pg.consent_required)
        .bind(pg.full_scope_allowed)
        .bind(pg.service_accounts_enabled)
        .bind(&pg.protocol_mappers)
        .bind(&pg.scope_mappings)
        .bind(&pg.attributes)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        // Seed scope assignments from the client's legacy
        // default/optional scope string lists (plus the `roles` carve-out).
        crate::seed::seed_client_scope_assignments(self, realm, client).await?;
        Ok(())
    }

    async fn update_client(&self, realm: &RealmId, client: &Client) -> Result<(), IssuerdError> {
        let pg: PgClient = client.try_into()?;
        let result = sqlx::query(
            r#"UPDATE clients SET
                client_id = $3, name = $4, description = $5, enabled = $6,
                protocol = $7, public_client = $8, bearer_only = $9,
                client_authenticator_type = $10, secret = $11,
                redirect_uris = $12, web_origins = $13, default_scopes = $14,
                optional_scopes = $15, consent_required = $16,
                full_scope_allowed = $17, service_accounts_enabled = $18,
                protocol_mappers = $19, scope_mappings = $20, attributes = $21
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(pg.client_id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(pg.enabled)
        .bind(&pg.protocol)
        .bind(pg.public_client)
        .bind(pg.bearer_only)
        .bind(&pg.client_authenticator_type)
        .bind(&pg.secret)
        .bind(&pg.redirect_uris)
        .bind(&pg.web_origins)
        .bind(&pg.default_scopes)
        .bind(&pg.optional_scopes)
        .bind(pg.consent_required)
        .bind(pg.full_scope_allowed)
        .bind(pg.service_accounts_enabled)
        .bind(&pg.protocol_mappers)
        .bind(&pg.scope_mappings)
        .bind(&pg.attributes)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_client(&self, realm: &RealmId, id: &ClientId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM clients WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Credentials
    // ------------------------------------------------------------------
    async fn get_credentials(
        &self,
        realm: &RealmId,
        user: &UserId,
        cred_type: CredentialType,
    ) -> Result<Vec<Credential>, IssuerdError> {
        let type_str = serde_json::to_string(&cred_type)
            .map_err(|e| IssuerdError::ServerError(format!("json error: {e}")))?
            .trim_matches('"')
            .to_string();
        let rows: Vec<PgCredential> = sqlx::query_as(
            "SELECT * FROM credentials WHERE realm_id = $1 AND user_id = $2 AND credential_type = $3 ORDER BY priority",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(&type_str)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|c| c.try_into()).collect()
    }

    async fn list_credentials(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<Credential>, IssuerdError> {
        let rows: Vec<PgCredential> = sqlx::query_as(
            "SELECT * FROM credentials WHERE realm_id = $1 AND user_id = $2 ORDER BY credential_type, priority",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|c| c.try_into()).collect()
    }

    async fn create_credential(
        &self,
        realm: &RealmId,
        user: &UserId,
        cred: &Credential,
    ) -> Result<(), IssuerdError> {
        let mut pg: PgCredential = cred.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        pg.user_id = to_uuid(user.as_ref())?;
        sqlx::query(
            r#"INSERT INTO credentials (
                id, realm_id, user_id, credential_type, user_label, created_date,
                secret_data, credential_data, priority
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(pg.user_id)
        .bind(&pg.credential_type)
        .bind(&pg.user_label)
        .bind(pg.created_date)
        .bind(&pg.secret_data)
        .bind(&pg.credential_data)
        .bind(pg.priority)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_credential(
        &self,
        realm: &RealmId,
        user: &UserId,
        cred: &Credential,
    ) -> Result<(), IssuerdError> {
        let pg: PgCredential = cred.try_into()?;
        let result = sqlx::query(
            r#"UPDATE credentials SET
                credential_type = $4, user_label = $5, created_date = $6,
                secret_data = $7, credential_data = $8, priority = $9
            WHERE realm_id = $1 AND user_id = $2 AND id = $3"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(pg.id)
        .bind(&pg.credential_type)
        .bind(&pg.user_label)
        .bind(pg.created_date)
        .bind(&pg.secret_data)
        .bind(&pg.credential_data)
        .bind(pg.priority)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn consume_totp_step(
        &self,
        realm: &RealmId,
        user: &UserId,
        credential_id: &CredentialId,
        matched_step: u64,
    ) -> Result<bool, IssuerdError> {
        let result = sqlx::query(
            r#"UPDATE credentials
            SET credential_data = jsonb_set(
                COALESCE(credential_data, '{}'::jsonb),
                '{last_used_step}',
                to_jsonb($4::text::numeric),
                true
            )
            WHERE realm_id = $1 AND user_id = $2 AND id = $3
                AND credential_type = 'totp'
                AND COALESCE((credential_data->>'last_used_step')::numeric, 0)
                    < $4::text::numeric"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(credential_id.as_ref())?)
        .bind(matched_step.to_string())
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn delete_credential(
        &self,
        realm: &RealmId,
        user: &UserId,
        cred_id: &CredentialId,
    ) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM credentials WHERE realm_id = $1 AND user_id = $2 AND id = $3")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(user.as_ref())?)
            .bind(to_uuid(cred_id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------
    async fn get_user_session(
        &self,
        realm: &RealmId,
        id: &SessionId,
    ) -> Result<Option<UserSession>, IssuerdError> {
        let pg: Option<PgUserSession> =
            sqlx::query_as("SELECT * FROM user_sessions WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;

        let mut session: UserSession = match pg {
            Some(s) => s.try_into()?,
            None => return Ok(None),
        };

        let clients: Vec<PgClientSession> =
            sqlx::query_as("SELECT * FROM client_sessions WHERE session_id = $1")
                .bind(to_uuid(id.as_ref())?)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        session.clients =
            clients.into_iter().map(|c| c.try_into()).collect::<Result<Vec<_>, _>>()?;
        Ok(Some(session))
    }

    async fn list_sessions(
        &self,
        realm: &RealmId,
        user: Option<UserId>,
        pagination: &Pagination,
    ) -> Result<Vec<UserSession>, IssuerdError> {
        let user_id_opt = user.map(|u| to_uuid(u.as_ref())).transpose()?;
        let rows: Vec<PgUserSession> = sqlx::query_as(
            r#"SELECT * FROM user_sessions
               WHERE realm_id = $1
                 AND ($2::uuid IS NULL OR user_id = $2)
               ORDER BY last_session_refresh DESC
               LIMIT $3 OFFSET $4"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(user_id_opt)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;

        let mut sessions: Vec<UserSession> = Vec::new();
        let mut session_ids = Vec::new();
        for pg in rows {
            let id = pg.id;
            sessions.push(pg.try_into()?);
            session_ids.push(id);
        }

        if !session_ids.is_empty() {
            let clients: Vec<PgClientSession> =
                sqlx::query_as("SELECT * FROM client_sessions WHERE session_id = ANY($1)")
                    .bind(&session_ids)
                    .fetch_all(self.pool())
                    .await
                    .map_err(sqlx_err)?;

            for client_pg in clients {
                let cs: ClientSession = client_pg.try_into()?;
                if let Some(session) = sessions.iter_mut().find(|s| s.id == cs.session_id) {
                    session.clients.push(cs);
                }
            }
        }

        Ok(sessions)
    }

    async fn count_sessions(
        &self,
        realm: &RealmId,
        user: Option<UserId>,
    ) -> Result<i64, IssuerdError> {
        let user_id_opt = user.map(|u| to_uuid(u.as_ref())).transpose()?;
        let count: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*) FROM user_sessions
               WHERE realm_id = $1
                 AND ($2::uuid IS NULL OR user_id = $2)"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(user_id_opt)
        .fetch_one(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_user_session(
        &self,
        realm: &RealmId,
        session: &UserSession,
    ) -> Result<(), IssuerdError> {
        let mut txn = self.pool().begin().await.map_err(sqlx_err)?;
        let pg: PgUserSession = session.try_into()?;

        sqlx::query(
            r#"INSERT INTO user_sessions (
                id, realm_id, user_id, login_username, ip_address,
                auth_method, remember_me, offline, started, last_session_refresh, auth_time,
                impersonator
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"#,
        )
        .bind(pg.id)
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.user_id)
        .bind(&pg.login_username)
        .bind(&pg.ip_address)
        .bind(&pg.auth_method)
        .bind(pg.remember_me)
        .bind(pg.offline)
        .bind(pg.started)
        .bind(pg.last_session_refresh)
        .bind(pg.auth_time)
        .bind(&pg.impersonator)
        .execute(&mut *txn)
        .await
        .map_err(sqlx_err)?;

        for client_session in &session.clients {
            let cs: PgClientSession = client_session.try_into()?;
            sqlx::query(
                r#"INSERT INTO client_sessions (
                    id, client_id, session_id, redirect_uri, state, auth_method, timestamp
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
            )
            .bind(cs.id)
            .bind(cs.client_id)
            .bind(cs.session_id)
            .bind(&cs.redirect_uri)
            .bind(&cs.state)
            .bind(&cs.auth_method)
            .bind(cs.timestamp)
            .execute(&mut *txn)
            .await
            .map_err(sqlx_err)?;
        }

        txn.commit().await.map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_user_session(
        &self,
        realm: &RealmId,
        session: &UserSession,
    ) -> Result<(), IssuerdError> {
        let mut txn = self.pool().begin().await.map_err(sqlx_err)?;
        let pg: PgUserSession = session.try_into()?;

        let result = sqlx::query(
            r#"UPDATE user_sessions SET
                user_id = $3, login_username = $4, ip_address = $5,
                auth_method = $6, remember_me = $7, offline = $8,
                started = $9, last_session_refresh = $10, auth_time = $11,
                impersonator = $12
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(pg.user_id)
        .bind(&pg.login_username)
        .bind(&pg.ip_address)
        .bind(&pg.auth_method)
        .bind(pg.remember_me)
        .bind(pg.offline)
        .bind(pg.started)
        .bind(pg.last_session_refresh)
        .bind(pg.auth_time)
        .bind(&pg.impersonator)
        .execute(&mut *txn)
        .await
        .map_err(sqlx_err)?;

        if result.rows_affected() == 0 {
            txn.rollback().await.map_err(sqlx_err)?;
            return Err(IssuerdError::NotFound);
        }

        sqlx::query("DELETE FROM client_sessions WHERE session_id = $1")
            .bind(pg.id)
            .execute(&mut *txn)
            .await
            .map_err(sqlx_err)?;

        for client_session in &session.clients {
            let cs: PgClientSession = client_session.try_into()?;
            sqlx::query(
                r#"INSERT INTO client_sessions (
                    id, client_id, session_id, redirect_uri, state, auth_method, timestamp
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
            )
            .bind(cs.id)
            .bind(cs.client_id)
            .bind(cs.session_id)
            .bind(&cs.redirect_uri)
            .bind(&cs.state)
            .bind(&cs.auth_method)
            .bind(cs.timestamp)
            .execute(&mut *txn)
            .await
            .map_err(sqlx_err)?;
        }

        txn.commit().await.map_err(sqlx_err)?;
        Ok(())
    }

    async fn delete_user_session(
        &self,
        realm: &RealmId,
        id: &SessionId,
    ) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM user_sessions WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Roles
    // ------------------------------------------------------------------
    async fn get_role(&self, realm: &RealmId, id: &RoleId) -> Result<Option<Role>, IssuerdError> {
        let pg: Option<PgRole> =
            sqlx::query_as("SELECT * FROM roles WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|r| r.try_into()).transpose()
    }

    async fn get_role_by_name(
        &self,
        realm: &RealmId,
        name: &str,
    ) -> Result<Option<Role>, IssuerdError> {
        // A realm role (client_role = false) wins over same-named client
        // roles; client roles are addressed via `get_client_role_by_name`.
        let pg: Option<PgRole> = sqlx::query_as(
            "SELECT * FROM roles WHERE realm_id = $1 AND name = $2 \
             ORDER BY client_role ASC, id LIMIT 1",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(name)
        .fetch_optional(self.pool())
        .await
        .map_err(sqlx_err)?;
        pg.map(|r| r.try_into()).transpose()
    }

    async fn list_roles(
        &self,
        realm: &RealmId,
        pagination: &Pagination,
    ) -> Result<Vec<Role>, IssuerdError> {
        let rows: Vec<PgRole> = sqlx::query_as(
            "SELECT * FROM roles WHERE realm_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|r| r.try_into()).collect()
    }

    async fn count_roles(&self, realm: &RealmId) -> Result<i64, IssuerdError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE realm_id = $1")
            .bind(to_uuid(realm.as_ref())?)
            .fetch_one(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_role(&self, realm: &RealmId, role: &Role) -> Result<(), IssuerdError> {
        let mut pg: PgRole = role.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO roles (
                id, name, description, realm_id, client_role, client_id,
                composite, composites, attributes
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
        )
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(pg.realm_id)
        .bind(pg.client_role)
        .bind(pg.client_id)
        .bind(pg.composite)
        .bind(&pg.composites)
        .bind(&pg.attributes)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_role(&self, realm: &RealmId, role: &Role) -> Result<(), IssuerdError> {
        let pg: PgRole = role.try_into()?;
        let result = sqlx::query(
            r#"UPDATE roles SET
                name = $3, description = $4, client_role = $5, client_id = $6,
                composite = $7, composites = $8, attributes = $9
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(pg.client_role)
        .bind(pg.client_id)
        .bind(pg.composite)
        .bind(&pg.composites)
        .bind(&pg.attributes)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_role(&self, realm: &RealmId, id: &RoleId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM roles WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Client roles (roles rows with `client_id` set)
    // ------------------------------------------------------------------
    async fn get_client_role_by_name(
        &self,
        realm: &RealmId,
        client: &ClientId,
        name: &str,
    ) -> Result<Option<Role>, IssuerdError> {
        let pg: Option<PgRole> = sqlx::query_as(
            "SELECT * FROM roles WHERE realm_id = $1 AND client_id = $2 AND name = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .bind(name)
        .fetch_optional(self.pool())
        .await
        .map_err(sqlx_err)?;
        pg.map(|r| r.try_into()).transpose()
    }

    async fn get_client_roles_by_names(
        &self,
        realm: &RealmId,
        client: &ClientId,
        names: &[String],
    ) -> Result<Vec<Role>, IssuerdError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<PgRole> = sqlx::query_as(
            "SELECT * FROM roles WHERE realm_id = $1 AND client_id = $2 AND name = ANY($3)",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .bind(names)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        let roles: Vec<Role> = rows.into_iter().map(|r| r.try_into()).collect::<Result<_, _>>()?;
        // ANY() does not preserve input order; restore it in Rust.
        let by_name: std::collections::HashMap<String, Role> =
            roles.into_iter().map(|r| (r.name.to_string(), r)).collect();
        Ok(names.iter().filter_map(|n| by_name.get(n).cloned()).collect())
    }

    async fn list_client_roles(
        &self,
        realm: &RealmId,
        client: &ClientId,
        pagination: &Pagination,
    ) -> Result<Vec<Role>, IssuerdError> {
        let rows: Vec<PgRole> = sqlx::query_as(
            "SELECT * FROM roles WHERE realm_id = $1 AND client_id = $2 \
             ORDER BY name LIMIT $3 OFFSET $4",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|r| r.try_into()).collect()
    }

    // ------------------------------------------------------------------
    // Client scopes
    // ------------------------------------------------------------------
    async fn get_client_scope(
        &self,
        realm: &RealmId,
        id: &ClientScopeId,
    ) -> Result<Option<ClientScope>, IssuerdError> {
        let pg: Option<PgClientScope> =
            sqlx::query_as("SELECT * FROM client_scopes WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|s| s.try_into()).transpose()
    }

    async fn get_client_scope_by_name(
        &self,
        realm: &RealmId,
        name: &str,
    ) -> Result<Option<ClientScope>, IssuerdError> {
        let pg: Option<PgClientScope> =
            sqlx::query_as("SELECT * FROM client_scopes WHERE realm_id = $1 AND name = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(name)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|s| s.try_into()).transpose()
    }

    async fn get_client_scopes_by_names(
        &self,
        realm: &RealmId,
        names: &[String],
    ) -> Result<Vec<ClientScope>, IssuerdError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<PgClientScope> =
            sqlx::query_as("SELECT * FROM client_scopes WHERE realm_id = $1 AND name = ANY($2)")
                .bind(to_uuid(realm.as_ref())?)
                .bind(names)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let scopes: Vec<ClientScope> =
            rows.into_iter().map(|s| s.try_into()).collect::<Result<_, _>>()?;
        // ANY() does not preserve input order; restore it in Rust.
        let by_name: std::collections::HashMap<String, ClientScope> =
            scopes.into_iter().map(|s| (s.name.clone(), s)).collect();
        Ok(names.iter().filter_map(|n| by_name.get(n).cloned()).collect())
    }

    async fn get_client_scopes_by_ids(
        &self,
        realm: &RealmId,
        ids: &[ClientScopeId],
    ) -> Result<Vec<ClientScope>, IssuerdError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids = ids.iter().map(|id| to_uuid(id.as_ref())).collect::<Result<Vec<_>, _>>()?;
        let rows: Vec<PgClientScope> =
            sqlx::query_as("SELECT * FROM client_scopes WHERE realm_id = $1 AND id = ANY($2)")
                .bind(to_uuid(realm.as_ref())?)
                .bind(&uuids)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let scopes: Vec<ClientScope> =
            rows.into_iter().map(|s| s.try_into()).collect::<Result<_, _>>()?;
        // ANY() does not preserve input order; restore it in Rust.
        let by_id: std::collections::HashMap<String, ClientScope> =
            scopes.into_iter().map(|s| (s.id.to_string(), s)).collect();
        Ok(ids.iter().filter_map(|id| by_id.get(id.as_ref()).cloned()).collect())
    }

    async fn list_client_scopes(
        &self,
        realm: &RealmId,
        pagination: &Pagination,
    ) -> Result<Vec<ClientScope>, IssuerdError> {
        let rows: Vec<PgClientScope> = sqlx::query_as(
            "SELECT * FROM client_scopes WHERE realm_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|s| s.try_into()).collect()
    }

    async fn create_client_scope(
        &self,
        realm: &RealmId,
        scope: &ClientScope,
    ) -> Result<(), IssuerdError> {
        let mut pg: PgClientScope = scope.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO client_scopes (
                id, realm_id, name, description, protocol,
                attributes, protocol_mappers, scope_mappings
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(&pg.protocol)
        .bind(&pg.attributes)
        .bind(&pg.protocol_mappers)
        .bind(&pg.scope_mappings)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_client_scope(
        &self,
        realm: &RealmId,
        scope: &ClientScope,
    ) -> Result<(), IssuerdError> {
        let pg: PgClientScope = scope.try_into()?;
        let result = sqlx::query(
            r#"UPDATE client_scopes SET
                name = $3, description = $4, protocol = $5,
                attributes = $6, protocol_mappers = $7, scope_mappings = $8
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.description)
        .bind(&pg.protocol)
        .bind(&pg.attributes)
        .bind(&pg.protocol_mappers)
        .bind(&pg.scope_mappings)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_client_scope(
        &self,
        realm: &RealmId,
        id: &ClientScopeId,
    ) -> Result<(), IssuerdError> {
        // client_client_scopes / realm_default_client_scopes rows cascade
        // via their scope_id FKs.
        sqlx::query("DELETE FROM client_scopes WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Client <-> client-scope assignments
    // ------------------------------------------------------------------
    async fn assign_client_scope(
        &self,
        realm: &RealmId,
        client: &ClientId,
        scope: &ClientScopeId,
        is_default: bool,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            r#"INSERT INTO client_client_scopes (realm_id, client_id, scope_id, is_default)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT (client_id, scope_id) DO UPDATE SET is_default = EXCLUDED.is_default"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .bind(to_uuid(scope.as_ref())?)
        .bind(is_default)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn unassign_client_scope(
        &self,
        realm: &RealmId,
        client: &ClientId,
        scope: &ClientScopeId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM client_client_scopes \
             WHERE realm_id = $1 AND client_id = $2 AND scope_id = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .bind(to_uuid(scope.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn list_client_scope_assignments(
        &self,
        realm: &RealmId,
        client: &ClientId,
    ) -> Result<Vec<(ClientScopeId, bool)>, IssuerdError> {
        let rows: Vec<(uuid::Uuid, bool)> = sqlx::query_as(
            "SELECT scope_id, is_default FROM client_client_scopes \
             WHERE realm_id = $1 AND client_id = $2 ORDER BY scope_id",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(client.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter()
            .map(|(id, is_default)| ClientScopeId::new(id.to_string()).map(|s| (s, is_default)))
            .collect::<Result<Vec<_>, _>>()
    }

    // ------------------------------------------------------------------
    // Realm default client scopes
    // ------------------------------------------------------------------
    async fn list_realm_default_client_scopes(
        &self,
        realm: &RealmId,
    ) -> Result<Vec<(ClientScopeId, bool)>, IssuerdError> {
        let rows: Vec<(uuid::Uuid, bool)> = sqlx::query_as(
            "SELECT scope_id, is_default FROM realm_default_client_scopes \
             WHERE realm_id = $1 ORDER BY scope_id",
        )
        .bind(to_uuid(realm.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter()
            .map(|(id, is_default)| ClientScopeId::new(id.to_string()).map(|s| (s, is_default)))
            .collect::<Result<Vec<_>, _>>()
    }

    async fn add_realm_default_client_scope(
        &self,
        realm: &RealmId,
        scope: &ClientScopeId,
        is_default: bool,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            r#"INSERT INTO realm_default_client_scopes (realm_id, scope_id, is_default)
               VALUES ($1, $2, $3)
               ON CONFLICT (realm_id, scope_id) DO UPDATE SET is_default = EXCLUDED.is_default"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(scope.as_ref())?)
        .bind(is_default)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn remove_realm_default_client_scope(
        &self,
        realm: &RealmId,
        scope: &ClientScopeId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM realm_default_client_scopes WHERE realm_id = $1 AND scope_id = $2",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(scope.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Groups
    // ------------------------------------------------------------------
    async fn get_group(
        &self,
        realm: &RealmId,
        id: &GroupId,
    ) -> Result<Option<Group>, IssuerdError> {
        let pg: Option<PgGroup> =
            sqlx::query_as("SELECT * FROM groups WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|g| g.try_into()).transpose()
    }

    async fn get_group_by_name(
        &self,
        realm: &RealmId,
        name: &str,
    ) -> Result<Option<Group>, IssuerdError> {
        let pg: Option<PgGroup> =
            sqlx::query_as("SELECT * FROM groups WHERE realm_id = $1 AND name = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(name)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|g| g.try_into()).transpose()
    }

    async fn get_groups_batch(
        &self,
        realm: &RealmId,
        ids: &[GroupId],
    ) -> Result<Vec<Group>, IssuerdError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids = ids.iter().map(|id| to_uuid(id.as_ref())).collect::<Result<Vec<_>, _>>()?;
        let rows: Vec<PgGroup> =
            sqlx::query_as("SELECT * FROM groups WHERE realm_id = $1 AND id = ANY($2)")
                .bind(to_uuid(realm.as_ref())?)
                .bind(&uuids)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let groups: Vec<Group> =
            rows.into_iter().map(|g| g.try_into()).collect::<Result<_, _>>()?;
        // ANY() does not preserve input order; restore it in Rust.
        let by_id: std::collections::HashMap<String, Group> =
            groups.into_iter().map(|g| (g.id.to_string(), g)).collect();
        Ok(ids.iter().filter_map(|id| by_id.get(id.as_ref()).cloned()).collect())
    }

    async fn list_groups(
        &self,
        realm: &RealmId,
        pagination: &Pagination,
    ) -> Result<Vec<Group>, IssuerdError> {
        let rows: Vec<PgGroup> = sqlx::query_as(
            "SELECT * FROM groups WHERE realm_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pagination.max as i64)
        .bind(pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|g| g.try_into()).collect()
    }

    async fn count_groups(&self, realm: &RealmId) -> Result<i64, IssuerdError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE realm_id = $1")
            .bind(to_uuid(realm.as_ref())?)
            .fetch_one(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(count)
    }

    async fn create_group(&self, realm: &RealmId, group: &Group) -> Result<(), IssuerdError> {
        let mut pg: PgGroup = group.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO groups (
                id, name, path, realm_id, parent_id, attributes, realm_roles, client_roles
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
        )
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.path)
        .bind(pg.realm_id)
        .bind(pg.parent_id)
        .bind(&pg.attributes)
        .bind(&pg.realm_roles)
        .bind(&pg.client_roles)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_group(&self, realm: &RealmId, group: &Group) -> Result<(), IssuerdError> {
        let pg: PgGroup = group.try_into()?;
        let result = sqlx::query(
            r#"UPDATE groups SET
                name = $3, path = $4, parent_id = $5, attributes = $6,
                realm_roles = $7, client_roles = $8
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(&pg.name)
        .bind(&pg.path)
        .bind(pg.parent_id)
        .bind(&pg.attributes)
        .bind(&pg.realm_roles)
        .bind(&pg.client_roles)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_group(&self, realm: &RealmId, id: &GroupId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM groups WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // User realm roles
    // ------------------------------------------------------------------
    async fn add_user_realm_role(
        &self,
        realm: &RealmId,
        user: &UserId,
        role_id: &RoleId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "INSERT INTO user_realm_roles (realm_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(role_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn remove_user_realm_role(
        &self,
        realm: &RealmId,
        user: &UserId,
        role_id: &RoleId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM user_realm_roles WHERE realm_id = $1 AND user_id = $2 AND role_id = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(role_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn list_user_realm_roles(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<RoleId>, IssuerdError> {
        let rows: Vec<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT role_id::uuid FROM user_realm_roles WHERE realm_id = $1 AND user_id = $2",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter()
            .map(|r| RoleId::new(r.0.to_string()))
            .collect::<Result<Vec<_>, _>>()
    }

    // ------------------------------------------------------------------
    // User client roles
    // ------------------------------------------------------------------
    async fn add_user_client_role(
        &self,
        realm: &RealmId,
        user: &UserId,
        role_id: &RoleId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "INSERT INTO user_client_roles (realm_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(role_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn remove_user_client_role(
        &self,
        realm: &RealmId,
        user: &UserId,
        role_id: &RoleId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM user_client_roles WHERE realm_id = $1 AND user_id = $2 AND role_id = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(role_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn list_user_client_roles(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<RoleId>, IssuerdError> {
        let rows: Vec<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT role_id::uuid FROM user_client_roles WHERE realm_id = $1 AND user_id = $2",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter()
            .map(|r| RoleId::new(r.0.to_string()))
            .collect::<Result<Vec<_>, _>>()
    }

    // ------------------------------------------------------------------
    // User groups
    // ------------------------------------------------------------------
    async fn add_user_group(
        &self,
        realm: &RealmId,
        user: &UserId,
        group_id: &GroupId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "INSERT INTO user_groups (realm_id, user_id, group_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(group_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn remove_user_group(
        &self,
        realm: &RealmId,
        user: &UserId,
        group_id: &GroupId,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM user_groups WHERE realm_id = $1 AND user_id = $2 AND group_id = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(to_uuid(group_id.as_ref())?)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn list_user_groups(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<GroupId>, IssuerdError> {
        let rows: Vec<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT group_id::uuid FROM user_groups WHERE realm_id = $1 AND user_id = $2",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter()
            .map(|r| GroupId::new(r.0.to_string()))
            .collect::<Result<Vec<_>, _>>()
    }

    async fn list_group_members(
        &self,
        realm: &RealmId,
        group: &GroupId,
        first: i32,
        max: i32,
    ) -> Result<Vec<User>, IssuerdError> {
        let rows: Vec<PgUser> = sqlx::query_as(
            r#"SELECT u.* FROM users u
               JOIN user_groups ug
                 ON ug.realm_id = u.realm_id AND ug.user_id = u.id
               WHERE ug.realm_id = $1 AND ug.group_id = $2
               ORDER BY u.username
               LIMIT $3 OFFSET $4"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(group.as_ref())?)
        .bind(max.max(0) as i64)
        .bind(first.max(0) as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|u| u.try_into()).collect()
    }

    // ------------------------------------------------------------------
    // Consent
    // ------------------------------------------------------------------
    async fn get_consents(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<Consent>, IssuerdError> {
        let rows: Vec<PgConsent> =
            sqlx::query_as("SELECT * FROM consents WHERE realm_id = $1 AND user_id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(user.as_ref())?)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        rows.into_iter().map(|c| c.try_into()).collect()
    }

    async fn create_consent(&self, realm: &RealmId, consent: &Consent) -> Result<(), IssuerdError> {
        let mut pg: PgConsent = consent.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO consents (
                realm_id, user_id, client_id, granted_scopes,
                granted_realm_roles, granted_client_roles, created_at, last_updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (realm_id, user_id, client_id) DO UPDATE SET
                granted_scopes = EXCLUDED.granted_scopes,
                granted_realm_roles = EXCLUDED.granted_realm_roles,
                granted_client_roles = EXCLUDED.granted_client_roles,
                last_updated_at = EXCLUDED.last_updated_at"#,
        )
        .bind(pg.realm_id)
        .bind(pg.user_id)
        .bind(pg.client_id)
        .bind(&pg.granted_scopes)
        .bind(&pg.granted_realm_roles)
        .bind(&pg.granted_client_roles)
        .bind(pg.created_at)
        .bind(pg.last_updated_at)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn delete_consent(
        &self,
        realm: &RealmId,
        user: &UserId,
        client_id: &ClientId,
    ) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM consents WHERE realm_id = $1 AND user_id = $2 AND client_id = $3")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(user.as_ref())?)
            .bind(client_id.to_string())
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Identity Providers
    // ------------------------------------------------------------------
    async fn get_identity_provider(
        &self,
        realm: &RealmId,
        id: &IdentityProviderId,
    ) -> Result<Option<IdentityProviderConfig>, IssuerdError> {
        let pg: Option<PgIdentityProvider> =
            sqlx::query_as("SELECT * FROM identity_providers WHERE realm_id = $1 AND id = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(to_uuid(id.as_ref())?)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|i| i.try_into()).transpose()
    }

    async fn get_identity_provider_by_alias(
        &self,
        realm: &RealmId,
        alias: &str,
    ) -> Result<Option<IdentityProviderConfig>, IssuerdError> {
        let realm_uuid = uuid::Uuid::parse_str(realm.as_ref())
            .map_err(|e| IssuerdError::InvalidRequest(format!("invalid realm id: {e}")))?;
        let row = sqlx::query_as::<_, crate::db_types::PgIdentityProvider>(
            "SELECT * FROM identity_providers WHERE realm_id = $1 AND alias = $2",
        )
        .bind(realm_uuid)
        .bind(alias)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_err)?;
        row.map(|r| r.try_into()).transpose()
    }

    async fn list_identity_providers(
        &self,
        realm: &RealmId,
    ) -> Result<Vec<IdentityProviderConfig>, IssuerdError> {
        let rows: Vec<PgIdentityProvider> =
            sqlx::query_as("SELECT * FROM identity_providers WHERE realm_id = $1")
                .bind(to_uuid(realm.as_ref())?)
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        rows.into_iter().map(|i| i.try_into()).collect()
    }

    async fn create_identity_provider(
        &self,
        realm: &RealmId,
        idp: &IdentityProviderConfig,
    ) -> Result<(), IssuerdError> {
        let mut pg: PgIdentityProvider = idp.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO identity_providers (id, realm_id, alias, provider_id, enabled, config)
            VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(&pg.alias)
        .bind(&pg.provider_id)
        .bind(pg.enabled)
        .bind(&pg.config)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_identity_provider(
        &self,
        realm: &RealmId,
        idp: &IdentityProviderConfig,
    ) -> Result<(), IssuerdError> {
        let pg: PgIdentityProvider = idp.try_into()?;
        let result = sqlx::query(
            r#"UPDATE identity_providers SET
                alias = $3, provider_id = $4, enabled = $5, config = $6
            WHERE realm_id = $1 AND id = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(pg.id)
        .bind(&pg.alias)
        .bind(&pg.provider_id)
        .bind(pg.enabled)
        .bind(&pg.config)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_identity_provider(
        &self,
        realm: &RealmId,
        id: &IdentityProviderId,
    ) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM identity_providers WHERE realm_id = $1 AND id = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(to_uuid(id.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        // identity_provider_links rows cascade via fk_idp_links_provider.
        Ok(())
    }

    // ------------------------------------------------------------------
    // Identity Provider Links
    // ------------------------------------------------------------------
    async fn get_identity_provider_link(
        &self,
        realm: &RealmId,
        alias: &str,
        external_subject: &str,
    ) -> Result<Option<IdentityProviderLink>, IssuerdError> {
        let row: Option<PgIdentityProviderLink> = sqlx::query_as(
            "SELECT * FROM identity_provider_links \
             WHERE realm_id = $1 AND provider_alias = $2 AND external_subject = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(alias)
        .bind(external_subject)
        .fetch_optional(self.pool())
        .await
        .map_err(sqlx_err)?;
        row.map(|r| r.try_into()).transpose()
    }

    async fn get_identity_provider_link_for_user(
        &self,
        realm: &RealmId,
        user: &UserId,
        alias: &str,
    ) -> Result<Option<IdentityProviderLink>, IssuerdError> {
        let row: Option<PgIdentityProviderLink> = sqlx::query_as(
            "SELECT * FROM identity_provider_links \
             WHERE realm_id = $1 AND user_id = $2 AND provider_alias = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(alias)
        .fetch_optional(self.pool())
        .await
        .map_err(sqlx_err)?;
        row.map(|r| r.try_into()).transpose()
    }

    async fn list_identity_provider_links(
        &self,
        realm: &RealmId,
        user: &UserId,
    ) -> Result<Vec<IdentityProviderLink>, IssuerdError> {
        let rows: Vec<PgIdentityProviderLink> = sqlx::query_as(
            "SELECT * FROM identity_provider_links WHERE realm_id = $1 AND user_id = $2 \
             ORDER BY provider_alias",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|r| r.try_into()).collect()
    }

    async fn create_identity_provider_link(
        &self,
        realm: &RealmId,
        link: &IdentityProviderLink,
    ) -> Result<(), IssuerdError> {
        // Unique violations (duplicate external subject, or a second link for
        // the same user+provider) surface as IssuerdError::Conflict via sqlx_err.
        sqlx::query(
            r#"INSERT INTO identity_provider_links (
                realm_id, user_id, provider_alias, external_subject,
                external_username, stored_refresh_token, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(link.user_id.as_ref())?)
        .bind(&link.provider_alias)
        .bind(&link.external_subject)
        .bind(&link.external_username)
        .bind(&link.stored_refresh_token)
        .bind(link.created_at.into_offset_date_time())
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn delete_identity_provider_link(
        &self,
        realm: &RealmId,
        user: &UserId,
        alias: &str,
    ) -> Result<(), IssuerdError> {
        sqlx::query(
            "DELETE FROM identity_provider_links \
             WHERE realm_id = $1 AND user_id = $2 AND provider_alias = $3",
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(to_uuid(user.as_ref())?)
        .bind(alias)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Flow Config
    // ------------------------------------------------------------------
    async fn get_flow_config(
        &self,
        realm: &RealmId,
        alias: &str,
    ) -> Result<Option<FlowConfig>, IssuerdError> {
        let pg: Option<PgFlowConfig> =
            sqlx::query_as("SELECT * FROM flow_configs WHERE realm_id = $1 AND alias = $2")
                .bind(to_uuid(realm.as_ref())?)
                .bind(alias)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        pg.map(|f| f.try_into()).transpose()
    }

    async fn create_flow_config(
        &self,
        realm: &RealmId,
        config: &FlowConfig,
    ) -> Result<(), IssuerdError> {
        let mut pg: PgFlowConfig = config.try_into()?;
        pg.realm_id = to_uuid(realm.as_ref())?;
        sqlx::query(
            r#"INSERT INTO flow_configs (alias, realm_id, provider_id, top_level, built_in, stages)
            VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(&pg.alias)
        .bind(pg.realm_id)
        .bind(&pg.provider_id)
        .bind(pg.top_level)
        .bind(pg.built_in)
        .bind(&pg.stages)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_flow_config(
        &self,
        realm: &RealmId,
        config: &FlowConfig,
    ) -> Result<(), IssuerdError> {
        let pg: PgFlowConfig = config.try_into()?;
        let result = sqlx::query(
            r#"UPDATE flow_configs SET
                provider_id = $3, top_level = $4, built_in = $5, stages = $6
            WHERE realm_id = $1 AND alias = $2"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(&pg.alias)
        .bind(&pg.provider_id)
        .bind(pg.top_level)
        .bind(pg.built_in)
        .bind(&pg.stages)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn delete_flow_config(&self, realm: &RealmId, alias: &str) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM flow_configs WHERE realm_id = $1 AND alias = $2")
            .bind(to_uuid(realm.as_ref())?)
            .bind(alias)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    async fn list_flow_configs(&self, realm: &RealmId) -> Result<Vec<FlowConfig>, IssuerdError> {
        let realm_uuid = uuid::Uuid::parse_str(realm.as_ref())
            .map_err(|e| IssuerdError::InvalidRequest(format!("invalid realm id: {e}")))?;
        let rows = sqlx::query_as::<_, crate::db_types::PgFlowConfig>(
            "SELECT * FROM flow_configs WHERE realm_id = $1 ORDER BY alias",
        )
        .bind(realm_uuid)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|r| r.try_into()).collect()
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------
    async fn save_event(&self, _realm: &RealmId, event: &Event) -> Result<(), IssuerdError> {
        let pg: PgEvent = event.try_into()?;
        sqlx::query(
            r#"INSERT INTO events (
                id, realm_id, event_time, event_type, ip_address,
                client_id, user_id, session_id, error, details
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(pg.event_time)
        .bind(&pg.event_type)
        .bind(&pg.ip_address)
        .bind(pg.client_id)
        .bind(pg.user_id)
        .bind(pg.session_id)
        .bind(&pg.error)
        .bind(&pg.details)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn query_events(
        &self,
        realm: &RealmId,
        query: &EventQuery,
    ) -> Result<Vec<Event>, IssuerdError> {
        let event_type_opt = query
            .event_type
            .as_ref()
            .map(|et| serde_json::to_string(et).unwrap_or_default().trim_matches('"').to_string());
        let client_id_opt = query.client_id.as_ref().map(|c| to_uuid(c.as_ref())).transpose()?;
        let user_id_opt = query.user_id.as_ref().map(|u| to_uuid(u.as_ref())).transpose()?;

        let rows: Vec<PgEvent> = sqlx::query_as(
            r#"SELECT * FROM events
               WHERE realm_id = $1
                 AND ($2::text IS NULL OR event_type = $2)
                 AND ($3::timestamptz IS NULL OR event_time >= $3)
                 AND ($4::timestamptz IS NULL OR event_time <= $4)
                 AND ($5::uuid IS NULL OR client_id = $5)
                 AND ($6::uuid IS NULL OR user_id = $6)
               ORDER BY event_time DESC
               LIMIT $7 OFFSET $8"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(event_type_opt)
        .bind(query.date_from.map(Timestamp::into_offset_date_time))
        .bind(query.date_to.map(Timestamp::into_offset_date_time))
        .bind(client_id_opt)
        .bind(user_id_opt)
        .bind(query.pagination.max as i64)
        .bind(query.pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|e| e.try_into()).collect()
    }

    async fn count_events(&self, realm: &RealmId, query: &EventQuery) -> Result<i64, IssuerdError> {
        let event_type_opt = query
            .event_type
            .as_ref()
            .map(|et| serde_json::to_string(et).unwrap_or_default().trim_matches('"').to_string());
        let client_id_opt = query.client_id.as_ref().map(|c| to_uuid(c.as_ref())).transpose()?;
        let user_id_opt = query.user_id.as_ref().map(|u| to_uuid(u.as_ref())).transpose()?;

        let row: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM events
               WHERE realm_id = $1
                 AND ($2::text IS NULL OR event_type = $2)
                 AND ($3::timestamptz IS NULL OR event_time >= $3)
                 AND ($4::timestamptz IS NULL OR event_time <= $4)
                 AND ($5::uuid IS NULL OR client_id = $5)
                 AND ($6::uuid IS NULL OR user_id = $6)"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(event_type_opt)
        .bind(query.date_from.map(Timestamp::into_offset_date_time))
        .bind(query.date_to.map(Timestamp::into_offset_date_time))
        .bind(client_id_opt)
        .bind(user_id_opt)
        .fetch_one(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(row.0)
    }

    async fn delete_events(&self, realm: &RealmId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM events WHERE realm_id = $1")
            .bind(to_uuid(realm.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    async fn save_admin_event(&self, event: &AdminEvent) -> Result<(), IssuerdError> {
        let pg: PgAdminEvent = event.try_into()?;
        sqlx::query(
            r#"INSERT INTO admin_events (
                id, realm_id, auth_realm_id, auth_client_id, auth_user_id,
                operation_type, resource_type, resource_path, representation, error, event_time
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"#,
        )
        .bind(pg.id)
        .bind(pg.realm_id)
        .bind(pg.auth_realm_id)
        .bind(pg.auth_client_id)
        .bind(pg.auth_user_id)
        .bind(&pg.operation_type)
        .bind(&pg.resource_type)
        .bind(&pg.resource_path)
        .bind(&pg.representation)
        .bind(&pg.error)
        .bind(pg.event_time)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn query_admin_events(
        &self,
        realm: &RealmId,
        query: &AdminEventQuery,
    ) -> Result<Vec<AdminEvent>, IssuerdError> {
        let operation_type_opt = query
            .operation_type
            .as_ref()
            .map(|ot| serde_json::to_string(ot).unwrap_or_default().trim_matches('"').to_string());
        let resource_type_opt = query
            .resource_type
            .as_ref()
            .map(|rt| serde_json::to_string(rt).unwrap_or_default().trim_matches('"').to_string());
        let auth_user_id_opt =
            query.auth_user_id.as_ref().map(|u| to_uuid(u.as_ref())).transpose()?;

        let rows: Vec<PgAdminEvent> = sqlx::query_as(
            r#"SELECT * FROM admin_events
               WHERE realm_id = $1
                 AND ($2::text IS NULL OR operation_type = $2)
                 AND ($3::text IS NULL OR resource_type = $3)
                 AND ($4::timestamptz IS NULL OR event_time >= $4)
                 AND ($5::timestamptz IS NULL OR event_time <= $5)
                 AND ($6::uuid IS NULL OR auth_user_id = $6)
               ORDER BY event_time DESC
               LIMIT $7 OFFSET $8"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(operation_type_opt)
        .bind(resource_type_opt)
        .bind(query.date_from.map(Timestamp::into_offset_date_time))
        .bind(query.date_to.map(Timestamp::into_offset_date_time))
        .bind(auth_user_id_opt)
        .bind(query.pagination.max as i64)
        .bind(query.pagination.first as i64)
        .fetch_all(self.pool())
        .await
        .map_err(sqlx_err)?;
        rows.into_iter().map(|e| e.try_into()).collect()
    }

    async fn count_admin_events(
        &self,
        realm: &RealmId,
        query: &AdminEventQuery,
    ) -> Result<i64, IssuerdError> {
        let operation_type_opt = query
            .operation_type
            .as_ref()
            .map(|ot| serde_json::to_string(ot).unwrap_or_default().trim_matches('"').to_string());
        let resource_type_opt = query
            .resource_type
            .as_ref()
            .map(|rt| serde_json::to_string(rt).unwrap_or_default().trim_matches('"').to_string());
        let auth_user_id_opt =
            query.auth_user_id.as_ref().map(|u| to_uuid(u.as_ref())).transpose()?;

        let row: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM admin_events
               WHERE realm_id = $1
                 AND ($2::text IS NULL OR operation_type = $2)
                 AND ($3::text IS NULL OR resource_type = $3)
                 AND ($4::timestamptz IS NULL OR event_time >= $4)
                 AND ($5::timestamptz IS NULL OR event_time <= $5)
                 AND ($6::uuid IS NULL OR auth_user_id = $6)"#,
        )
        .bind(to_uuid(realm.as_ref())?)
        .bind(operation_type_opt)
        .bind(resource_type_opt)
        .bind(query.date_from.map(Timestamp::into_offset_date_time))
        .bind(query.date_to.map(Timestamp::into_offset_date_time))
        .bind(auth_user_id_opt)
        .fetch_one(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(row.0)
    }

    async fn delete_admin_events(&self, realm: &RealmId) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM admin_events WHERE realm_id = $1")
            .bind(to_uuid(realm.as_ref())?)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    async fn create_webhook_subscription(
        &self,
        realm: &RealmId,
        subscription: &WebhookSubscription,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::create_webhook_subscription(self, realm, subscription).await
    }
    async fn get_webhook_subscription(
        &self,
        realm: &RealmId,
        id: &WebhookSubscriptionId,
    ) -> Result<Option<WebhookSubscription>, IssuerdError> {
        PostgresStorage::get_webhook_subscription(self, realm, id).await
    }
    async fn list_webhook_subscriptions(
        &self,
        realm: &RealmId,
    ) -> Result<Vec<WebhookSubscription>, IssuerdError> {
        PostgresStorage::list_webhook_subscriptions(self, realm).await
    }
    async fn update_webhook_subscription(
        &self,
        realm: &RealmId,
        subscription: &WebhookSubscription,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::update_webhook_subscription(self, realm, subscription).await
    }
    async fn delete_webhook_subscription(
        &self,
        realm: &RealmId,
        id: &WebhookSubscriptionId,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::delete_webhook_subscription(self, realm, id).await
    }
    async fn enqueue_webhook_delivery(
        &self,
        realm: &RealmId,
        subscription_id: &WebhookSubscriptionId,
        event: &WebhookEvent,
    ) -> Result<bool, IssuerdError> {
        PostgresStorage::enqueue_webhook_delivery(self, realm, subscription_id, event).await
    }
    async fn claim_webhook_deliveries(
        &self,
        worker_id: &str,
        limit: u32,
        lease_duration: std::time::Duration,
    ) -> Result<Vec<WebhookDeliveryTask>, IssuerdError> {
        PostgresStorage::claim_webhook_deliveries(self, worker_id, limit, lease_duration).await
    }
    async fn complete_webhook_delivery(
        &self,
        realm: &RealmId,
        id: &WebhookDeliveryId,
        lease_owner: &str,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::complete_webhook_delivery(self, realm, id, lease_owner).await
    }
    async fn fail_webhook_delivery(
        &self,
        realm: &RealmId,
        id: &WebhookDeliveryId,
        lease_owner: &str,
        error: &str,
        next_attempt_at: Option<issuerd_core::Timestamp>,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::fail_webhook_delivery(self, realm, id, lease_owner, error, next_attempt_at)
            .await
    }
    async fn get_webhook_delivery(
        &self,
        realm: &RealmId,
        subscription_id: &WebhookSubscriptionId,
        id: &WebhookDeliveryId,
    ) -> Result<Option<WebhookDelivery>, IssuerdError> {
        PostgresStorage::get_webhook_delivery(self, realm, subscription_id, id).await
    }
    async fn replay_webhook_delivery(
        &self,
        realm: &RealmId,
        id: &WebhookDeliveryId,
    ) -> Result<(), IssuerdError> {
        PostgresStorage::replay_webhook_delivery(self, realm, id).await
    }
    async fn list_webhook_deliveries(
        &self,
        realm: &RealmId,
        subscription_id: Option<WebhookSubscriptionId>,
        pagination: &Pagination,
    ) -> Result<Vec<WebhookDelivery>, IssuerdError> {
        PostgresStorage::list_webhook_deliveries(self, realm, subscription_id, pagination).await
    }

    async fn get_provision_marker(&self, name: &str) -> Result<Option<String>, IssuerdError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT value FROM provision_markers WHERE name = $1")
                .bind(name)
                .fetch_optional(self.pool())
                .await
                .map_err(sqlx_err)?;
        Ok(row.map(|r| r.0))
    }

    async fn set_provision_marker(&self, name: &str, value: &str) -> Result<(), IssuerdError> {
        sqlx::query(
            r#"INSERT INTO provision_markers (name, value)
               VALUES ($1, $2)
               ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value"#,
        )
        .bind(name)
        .bind(value)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn delete_provision_marker(&self, name: &str) -> Result<(), IssuerdError> {
        sqlx::query("DELETE FROM provision_markers WHERE name = $1")
            .bind(name)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
        Ok(())
    }

    async fn claim_provision_marker(&self, name: &str, value: &str) -> Result<bool, IssuerdError> {
        let result = sqlx::query(
            r#"INSERT INTO provision_markers (name, value)
               VALUES ($1, $2)
               ON CONFLICT (name) DO NOTHING"#,
        )
        .bind(name)
        .bind(value)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(result.rows_affected() == 1)
    }

    // ------------------------------------------------------------------
    // Signing keys
    // ------------------------------------------------------------------
    async fn list_signing_keys(&self) -> Result<Vec<StoredSigningKey>, IssuerdError> {
        let rows: Vec<PgSigningKey> =
            sqlx::query_as("SELECT * FROM signing_keys ORDER BY created_at ASC, kid ASC")
                .fetch_all(self.pool())
                .await
                .map_err(sqlx_err)?;
        let mut keys = Vec::with_capacity(rows.len());
        for mut row in rows {
            // Transparent decrypt-on-read; the returned buffer moves into the
            // model (whose Drop zeroizes it), the wrapper keeps nothing.
            let mut der = self.resolve_signing_key_plaintext(&row)?;
            row.private_der = Some(std::mem::take(&mut *der));
            keys.push(row.try_into()?);
        }
        Ok(keys)
    }

    async fn create_signing_key(&self, key: &StoredSigningKey) -> Result<(), IssuerdError> {
        if let Some(kek) = &self.kek {
            // Encrypt-on-write: the row carries ciphertext only. Callers still
            // pass the plaintext model; encryption happens at the SQL boundary.
            let blob = kek.encrypt(&key.private_der)?;
            sqlx::query(
                r#"INSERT INTO signing_keys (
                    kid, alg, created_at, private_der, private_der_enc, kek_kid, public_jwk, active
                ) VALUES ($1, $2, $3, NULL, $4, $5, $6, $7)"#,
            )
            .bind(key.kid.to_string())
            .bind(key.alg.as_str())
            .bind(key.created_at.into_offset_date_time())
            .bind(blob)
            .bind(kek.active_key_id())
            .bind(map_to_json(&key.public_jwk)?)
            .bind(key.active)
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?;
            return Ok(());
        }
        let pg: PgSigningKey = key.try_into()?;
        sqlx::query(
            r#"INSERT INTO signing_keys (
                kid, alg, created_at, private_der, public_jwk, active
            ) VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(&pg.kid)
        .bind(&pg.alg)
        .bind(pg.created_at)
        .bind(&pg.private_der)
        .bind(&pg.public_jwk)
        .bind(pg.active)
        .execute(self.pool())
        .await
        .map_err(sqlx_err)?;
        Ok(())
    }

    async fn update_signing_key(&self, key: &StoredSigningKey) -> Result<(), IssuerdError> {
        let result = if let Some(kek) = &self.kek {
            // Re-encrypt-on-write: every update normalizes the row to
            // ciphertext-only under the active KEK. Admin rotation calls this
            // for every key, so each rotation rewrites the table encrypted.
            let blob = kek.encrypt(&key.private_der)?;
            sqlx::query(
                "UPDATE signing_keys SET active = $2, private_der = NULL, private_der_enc = $3, \
                 kek_kid = $4 WHERE kid = $1",
            )
            .bind(key.kid.to_string())
            .bind(key.active)
            .bind(blob)
            .bind(kek.active_key_id())
            .execute(self.pool())
            .await
            .map_err(sqlx_err)?
        } else {
            sqlx::query("UPDATE signing_keys SET active = $2 WHERE kid = $1")
                .bind(key.kid.to_string())
                .bind(key.active)
                .execute(self.pool())
                .await
                .map_err(sqlx_err)?
        };
        if result.rows_affected() == 0 {
            return Err(IssuerdError::NotFound);
        }
        Ok(())
    }

    async fn get_mcp_step_up_grant(
        &self,
        token_jti: &JwtId,
    ) -> Result<Option<McpStepUpGrant>, IssuerdError> {
        crate::step_up::get_grant(self, token_jti).await
    }

    async fn create_mcp_step_up_grant(&self, grant: &McpStepUpGrant) -> Result<(), IssuerdError> {
        crate::step_up::create_grant(self, grant).await
    }

    async fn execute_mcp_step_up(
        &self,
        token_jti: &JwtId,
        operation_hash: &str,
        mutation: &McpStepUpMutation,
        result_json: serde_json::Value,
    ) -> Result<McpStepUpExecution, IssuerdError> {
        crate::step_up::execute_grant(self, token_jti, operation_hash, mutation, result_json).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::Timestamp;
    use testcontainers::{core::WaitFor, runners::AsyncRunner, GenericImage, ImageExt};

    fn docker_available() -> bool {
        std::process::Command::new("docker")
            .arg("info")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    async fn start_pg_container() -> (String, testcontainers::ContainerAsync<GenericImage>) {
        let img = GenericImage::new("postgres", "15-alpine")
            .with_wait_for(WaitFor::message_on_stderr(
                "database system is ready to accept connections",
            ))
            .with_env_var("POSTGRES_USER", "postgres")
            .with_env_var("POSTGRES_PASSWORD", "postgres")
            .with_env_var("POSTGRES_DB", "test");
        let container = img.start().await.expect("postgres container start");
        let host = container.get_host().await.expect("host");
        let port = container.get_host_port_ipv4(5432).await.expect("port");
        let url = format!("postgres://postgres:postgres@{host}:{port}/test");
        (url, container)
    }

    async fn setup_pg() -> (PostgresStorage, testcontainers::ContainerAsync<GenericImage>) {
        let (url, container) = start_pg_container().await;
        let storage = PostgresStorage::connect(&url).await.expect("connect");
        storage.run_migrations().await.expect("migrations");
        (storage, container)
    }

    /// Postgres with an envelope-encryption (KEK) provider wired in.
    async fn setup_pg_with_kek(
        kek: Arc<dyn KeyEncryptionKeyProvider>,
    ) -> (PostgresStorage, testcontainers::ContainerAsync<GenericImage>) {
        let (url, container) = start_pg_container().await;
        let storage = PostgresStorage::connect_with_key_encryption(&url, Some(kek))
            .await
            .expect("connect");
        storage.run_migrations().await.expect("migrations");
        (storage, container)
    }

    fn test_kek(kid: &str, byte: u8) -> Arc<dyn KeyEncryptionKeyProvider> {
        Arc::new(
            crate::key_encryption::Aes256GcmKekProvider::new(kid.to_string(), [byte; 32], vec![])
                .unwrap(),
        )
    }

    use crate::test_fixtures::*;

    // ------------------------------------------------------------------
    // Realm CRUD
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_realm_crud_and_uniqueness() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let found = storage.get_realm(&realm.id).await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "test-realm");

        let by_name = storage.get_realm_by_name("test-realm").await.unwrap();
        assert!(by_name.is_some());

        // Duplicate name
        let mut dup = realm.clone();
        dup.id = RealmId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(storage.create_realm(&dup).await.is_err());

        storage.delete_realm(&realm.id).await.unwrap();
        assert!(storage.get_realm(&realm.id).await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // User CRUD
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_user_crud_and_uniqueness() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let user = test_user(&realm.id);
        storage.create_user(&realm.id, &user).await.unwrap();

        let found = storage.get_user(&realm.id, &user.id).await.unwrap();
        assert!(found.is_some());

        let by_username = storage.get_user_by_username(&realm.id, "alice").await.unwrap();
        assert!(by_username.is_some());

        let by_email = storage.get_user_by_email(&realm.id, "alice@example.com").await.unwrap();
        assert!(by_email.is_some());

        // Duplicate username in same realm
        let mut dup = user.clone();
        dup.id = UserId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(storage.create_user(&realm.id, &dup).await.is_err());

        storage.delete_user(&realm.id, &user.id).await.unwrap();
        assert!(storage.get_user(&realm.id, &user.id).await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // Client CRUD
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_federated_subject_lookup_contract() {
        let (url, _container) = start_pg_container().await;
        let storage = PostgresStorage::connect(&url).await.unwrap();
        storage.run_migrations().await.unwrap();
        sqlx::query("DROP INDEX IF EXISTS clients_federated_subject_unique")
            .execute(storage.pool())
            .await
            .unwrap();
        assert_federated_subject_lookup(&storage).await;

        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 20")
            .execute(storage.pool())
            .await
            .unwrap();
        assert!(storage.run_migrations().await.is_err());
        delete_subject_client(&storage, &test_realm(), "exact-2").await;
        delete_subject_client(&storage, &test_realm(), "exact-3").await;
        storage.run_migrations().await.unwrap();

        storage.close().await;
        let storage = PostgresStorage::connect(&url).await.unwrap();
        storage.run_migrations().await.unwrap();
        assert_duplicate_federated_subject_rejected(&storage).await;
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_migration_cancellation_releases_lock() {
        let (storage, _container) = setup_pg().await;
        let mut transaction = storage.pool().begin().await.unwrap();
        sqlx::query("LOCK TABLE _sqlx_migrations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let pool = storage.pool().clone();
        let migration = tokio::spawn(async move { crate::migration::run_migrations(&pool).await });
        tokio::task::yield_now().await;
        for _ in 0..500 {
            let locks: i64 =
                sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")
                    .fetch_one(storage.pool())
                    .await
                    .unwrap();
            if locks > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let locks: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")
                .fetch_one(storage.pool())
                .await
                .unwrap();
        assert!(locks > 0, "migration did not acquire its advisory lock");
        migration.abort();
        assert!(migration.await.unwrap_err().is_cancelled());
        transaction.rollback().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), storage.run_migrations())
            .await
            .expect("cancelled migration retained its advisory lock")
            .unwrap();
        storage.close().await;
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_client_crud_and_uniqueness() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let client = test_client(&realm.id);
        storage.create_client(&realm.id, &client).await.unwrap();

        let found = storage.get_client(&realm.id, &client.id).await.unwrap();
        assert!(found.is_some());

        let by_client_id = storage
            .get_client_by_client_id(&realm.id, &ClientIdentifier::new("my-app").unwrap())
            .await
            .unwrap();
        assert!(by_client_id.is_some());

        // Duplicate client_id
        let mut dup = client.clone();
        dup.id = ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(storage.create_client(&realm.id, &dup).await.is_err());

        storage.delete_client(&realm.id, &client.id).await.unwrap();
        assert!(storage.get_client(&realm.id, &client.id).await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // Role / Group
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_role_and_group_crud() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let role = test_role(&realm.id);
        storage.create_role(&realm.id, &role).await.unwrap();

        let found = storage.get_role(&realm.id, &role.id).await.unwrap();
        assert!(found.is_some());

        let by_name = storage.get_role_by_name(&realm.id, "admin").await.unwrap();
        assert!(by_name.is_some());

        storage.delete_role(&realm.id, &role.id).await.unwrap();
        assert!(storage.get_role(&realm.id, &role.id).await.unwrap().is_none());

        let group = test_group(&realm.id);
        storage.create_group(&realm.id, &group).await.unwrap();
        let g = storage.get_group(&realm.id, &group.id).await.unwrap();
        assert!(g.is_some());
    }

    // ------------------------------------------------------------------
    // Credentials
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_credential_crud() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        let user = test_user(&realm.id);
        storage.create_realm(&realm).await.unwrap();
        storage.create_user(&realm.id, &user).await.unwrap();

        let cred = test_credential();
        storage.create_credential(&realm.id, &user.id, &cred).await.unwrap();

        let list = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(list.len(), 1);

        let mut updated = cred.clone();
        updated.priority = 5;
        storage.update_credential(&realm.id, &user.id, &updated).await.unwrap();
        let list = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        assert_eq!(list[0].priority, 5);

        storage.delete_credential(&realm.id, &user.id, &cred.id).await.unwrap();
        let list = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        assert!(list.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn pg_consume_totp_step_is_atomic_and_monotonic() {
        const BURST: usize = 64;

        let docker = std::process::Command::new("docker")
            .arg("info")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !docker {
            eprintln!("skipping pg_consume_totp_step_is_atomic_and_monotonic: docker unavailable");
            return;
        }

        let (storage, _container) = setup_pg().await;
        let storage = std::sync::Arc::new(storage);
        let realm = test_realm();
        let user = test_user(&realm.id);
        storage.create_realm(&realm).await.unwrap();
        storage.create_user(&realm.id, &user).await.unwrap();

        let password = test_credential();
        let mut totp = test_credential();
        totp.credential_type = CredentialType::Totp;
        totp.credential_data = serde_json::json!({
            "algorithm": "HmacSHA1",
            "digits": 6,
            "last_used_step": null
        });
        storage.create_credential(&realm.id, &user.id, &password).await.unwrap();
        storage.create_credential(&realm.id, &user.id, &totp).await.unwrap();

        let missing = CredentialId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(!storage.consume_totp_step(&realm.id, &user.id, &missing, 100).await.unwrap());
        assert!(!storage.consume_totp_step(&realm.id, &user.id, &password.id, 100).await.unwrap());
        assert!(storage.consume_totp_step(&realm.id, &user.id, &totp.id, 100).await.unwrap());
        assert!(!storage.consume_totp_step(&realm.id, &user.id, &totp.id, 100).await.unwrap());
        assert!(!storage.consume_totp_step(&realm.id, &user.id, &totp.id, 99).await.unwrap());

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(BURST));
        let mut tasks = Vec::with_capacity(BURST);
        for _ in 0..BURST {
            let storage = std::sync::Arc::clone(&storage);
            let barrier = std::sync::Arc::clone(&barrier);
            let realm_id = realm.id.clone();
            let user_id = user.id.clone();
            let credential_id = totp.id.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                storage
                    .consume_totp_step(&realm_id, &user_id, &credential_id, 101)
                    .await
                    .unwrap()
            }));
        }
        let mut successes = 0;
        for task in tasks {
            if task.await.unwrap() {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
        assert!(storage.consume_totp_step(&realm.id, &user.id, &totp.id, 102).await.unwrap());

        let mut expected = totp.clone();
        expected.credential_data["last_used_step"] = serde_json::json!(102);
        expected.created_date =
            issuerd_core::Timestamp::from_timestamp_micros(totp.created_date.timestamp_micros())
                .unwrap();
        let stored = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Totp)
            .await
            .unwrap();
        assert_eq!(stored, vec![expected]);
        let stored_password = storage
            .get_credentials(&realm.id, &user.id, CredentialType::Password)
            .await
            .unwrap();
        let mut expected_password = password.clone();
        expected_password.created_date = issuerd_core::Timestamp::from_timestamp_micros(
            password.created_date.timestamp_micros(),
        )
        .unwrap();
        assert_eq!(stored_password, vec![expected_password]);
    }

    // ------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_session_lifecycle() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        let user = test_user(&realm.id);
        storage.create_realm(&realm).await.unwrap();
        storage.create_user(&realm.id, &user).await.unwrap();

        let client = test_client(&realm.id);
        storage.create_client(&realm.id, &client).await.unwrap();

        let mut session = test_session(&realm.id, &user.id);
        session.clients.push(ClientSession {
            id: ClientSessionId::new(uuid::Uuid::new_v4().to_string()).unwrap(),
            client_id: client.id.clone(),
            session_id: session.id.clone(),
            redirect_uri: Some(issuerd_core::RedirectUri::new("https://app.example.com").unwrap()),
            state: Some("xyz".to_string()),
            auth_method: AuthMethod::Password,
            timestamp: Timestamp::now(),
        });

        storage.create_user_session(&realm.id, &session).await.unwrap();

        let found = storage.get_user_session(&realm.id, &session.id).await.unwrap();
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(found.clients.len(), 1);
        assert_eq!(
            found.clients[0].redirect_uri,
            Some(issuerd_core::RedirectUri::new("https://app.example.com").unwrap())
        );

        let list = storage
            .list_sessions(&realm.id, Some(user.id.clone()), &Pagination::default())
            .await
            .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].clients.len(), 1);

        storage.delete_user_session(&realm.id, &session.id).await.unwrap();
        assert!(storage.get_user_session(&realm.id, &session.id).await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // Consent
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_consent_lifecycle() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let user = test_user(&realm.id);
        storage.create_user(&realm.id, &user).await.unwrap();

        let mut consent = test_consent();
        consent.user_id = user.id.clone();
        consent.client_id = ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap();

        storage.create_consent(&realm.id, &consent).await.unwrap();

        let list = storage.get_consents(&realm.id, &consent.user_id).await.unwrap();
        assert_eq!(list.len(), 1);

        storage
            .delete_consent(&realm.id, &consent.user_id, &consent.client_id)
            .await
            .unwrap();
        let list = storage.get_consents(&realm.id, &consent.user_id).await.unwrap();
        assert!(list.is_empty());
    }

    // ------------------------------------------------------------------
    // Identity Providers
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_idp_lifecycle() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let idp = test_idp();
        storage.create_identity_provider(&realm.id, &idp).await.unwrap();

        let list = storage.list_identity_providers(&realm.id).await.unwrap();
        assert_eq!(list.len(), 1);

        let mut updated = idp.clone();
        updated.enabled = false;
        storage.update_identity_provider(&realm.id, &updated).await.unwrap();
        let found = storage.get_identity_provider(&realm.id, &idp.id).await.unwrap();
        assert!(!found.unwrap().enabled);

        storage.delete_identity_provider(&realm.id, &idp.id).await.unwrap();
        assert!(storage.get_identity_provider(&realm.id, &idp.id).await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // Flow Configs
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_flow_config_lifecycle() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        // A fresh alias: `create_realm` already seeded the built-in `browser`
        // and `registration` flows.
        let mut flow = test_flow_config(&realm.id);
        flow.alias = Alias::new("custom-flow").unwrap();
        storage.create_flow_config(&realm.id, &flow).await.unwrap();

        let found = storage.get_flow_config(&realm.id, "custom-flow").await.unwrap();
        assert!(found.is_some());

        let mut updated = flow.clone();
        updated.provider_id = "updated".to_string();
        storage.update_flow_config(&realm.id, &updated).await.unwrap();
        let found = storage.get_flow_config(&realm.id, "custom-flow").await.unwrap();
        assert_eq!(found.unwrap().provider_id, "updated");

        storage.delete_flow_config(&realm.id, "custom-flow").await.unwrap();
        assert!(storage.get_flow_config(&realm.id, "custom-flow").await.unwrap().is_none());
    }

    // ------------------------------------------------------------------
    // Signing keys
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_roundtrip() {
        let (storage, _container) = setup_pg().await;

        let older = test_signing_key(
            "key-1",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        let newer = test_signing_key(
            "key-2",
            issuerd_core::Timestamp::from_timestamp(1_800_000_000, 0).unwrap(),
        );

        // Insert newest first to prove list ordering is not insertion order.
        storage.create_signing_key(&newer).await.unwrap();
        storage.create_signing_key(&older).await.unwrap();

        let keys = storage.list_signing_keys().await.unwrap();
        assert_eq!(keys, vec![older.clone(), newer.clone()]);

        // Duplicate kid is rejected with a primary-key violation.
        assert!(storage.create_signing_key(&older).await.is_err());
    }

    // ------------------------------------------------------------------
    // Signing-key envelope encryption (KEK at rest)
    // ------------------------------------------------------------------

    /// Raw row state of one signing key: (private_der, private_der_enc, kek_kid).
    async fn raw_signing_key_row(
        storage: &PostgresStorage,
        kid: &str,
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>, Option<String>) {
        sqlx::query_as(
            "SELECT private_der, private_der_enc, kek_kid FROM signing_keys WHERE kid = $1",
        )
        .bind(kid)
        .fetch_one(storage.pool())
        .await
        .expect("raw signing-key row")
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_encrypted_roundtrip() {
        let (storage, _container) = setup_pg_with_kek(test_kek("kek-1", 7)).await;
        let key = test_signing_key(
            "key-enc",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );

        storage.create_signing_key(&key).await.unwrap();

        // The DB holds ciphertext only — the acceptance criterion.
        let (der, enc, kek_kid) = raw_signing_key_row(&storage, "key-enc").await;
        assert!(der.is_none(), "private_der must be NULL");
        assert!(enc.is_some(), "private_der_enc must hold the ciphertext blob");
        assert_eq!(kek_kid.as_deref(), Some("kek-1"));

        // Transparent decrypt-on-read returns the original model.
        let keys = storage.list_signing_keys().await.unwrap();
        assert_eq!(keys, vec![key]);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_legacy_plaintext_row_swept_to_ciphertext() {
        let (url, _container) = start_pg_container().await;
        // Legacy binary (no KEK): writes a plaintext row with the six old columns.
        let plain = PostgresStorage::connect(&url).await.unwrap();
        plain.run_migrations().await.unwrap();
        let key = test_signing_key(
            "key-legacy",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        plain.create_signing_key(&key).await.unwrap();
        let (der, enc, kek_kid) = raw_signing_key_row(&plain, "key-legacy").await;
        assert!(der.is_some() && enc.is_none() && kek_kid.is_none());

        // New binary with KEK: decrypt-on-read serves the legacy row...
        let with_kek =
            PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-1", 7)))
                .await
                .unwrap();
        assert_eq!(with_kek.list_signing_keys().await.unwrap(), vec![key.clone()]);

        // ...the boot sweep rewrites it to ciphertext-only...
        assert_eq!(with_kek.reencrypt_signing_keys_with_active_kek().await.unwrap(), 1);
        let (der, enc, kek_kid) = raw_signing_key_row(&with_kek, "key-legacy").await;
        assert!(der.is_none() && enc.is_some());
        assert_eq!(kek_kid.as_deref(), Some("kek-1"));

        // ...a repeat sweep converges (no-op) and the row still reads back.
        assert_eq!(with_kek.reencrypt_signing_keys_with_active_kek().await.unwrap(), 0);
        assert_eq!(with_kek.list_signing_keys().await.unwrap(), vec![key]);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_update_reencrypts_plaintext_row() {
        let (url, _container) = start_pg_container().await;
        let plain = PostgresStorage::connect(&url).await.unwrap();
        plain.run_migrations().await.unwrap();
        let key = test_signing_key(
            "key-upd",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        plain.create_signing_key(&key).await.unwrap();

        let with_kek =
            PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-1", 7)))
                .await
                .unwrap();
        // Admin rotation calls update_signing_key for every key — each call
        // normalizes its row to ciphertext-only (re-encrypt-on-write).
        let mut disabled = key.clone();
        disabled.active = false;
        with_kek.update_signing_key(&disabled).await.unwrap();

        let (der, enc, kek_kid) = raw_signing_key_row(&with_kek, "key-upd").await;
        assert!(der.is_none() && enc.is_some());
        assert_eq!(kek_kid.as_deref(), Some("kek-1"));
        let keys = with_kek.list_signing_keys().await.unwrap();
        assert_eq!(keys, vec![disabled]);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_encrypted_row_without_kek_fails_closed() {
        let (url, _container) = start_pg_container().await;
        let with_kek =
            PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-1", 7)))
                .await
                .unwrap();
        with_kek.run_migrations().await.unwrap();
        let key = test_signing_key(
            "key-sealed",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        with_kek.create_signing_key(&key).await.unwrap();

        // A node without the KEK must fail loudly, naming kid and kek_kid.
        let plain = PostgresStorage::connect(&url).await.unwrap();
        let err = plain.list_signing_keys().await.unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, IssuerdError::KeyEncryption(_)));
        assert!(msg.contains("key-sealed"), "error names the row kid: {msg}");
        assert!(msg.contains("kek-1"), "error names the kek_kid: {msg}");
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_wrong_kek_fails_closed() {
        let (url, _container) = start_pg_container().await;
        let with_kek =
            PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-1", 1)))
                .await
                .unwrap();
        with_kek.run_migrations().await.unwrap();
        let key = test_signing_key(
            "key-wrong",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        with_kek.create_signing_key(&key).await.unwrap();

        // Same key_id, different key bytes: read and sweep both fail closed.
        let wrong = PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-1", 2)))
            .await
            .unwrap();
        assert!(wrong.list_signing_keys().await.is_err());
        assert!(wrong.reencrypt_signing_keys_with_active_kek().await.is_err());

        // Unknown kek_kid on the row: hard error naming both ids.
        let other = PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("kek-2", 1)))
            .await
            .unwrap();
        let err = other.list_signing_keys().await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("key-wrong"), "error names the row kid: {msg}");
        assert!(msg.contains("kek-1"), "error names the row kek_kid: {msg}");
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_signing_key_kek_rotation_via_previous_keys() {
        let (url, _container) = start_pg_container().await;
        let old_kek = PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("old", 9)))
            .await
            .unwrap();
        old_kek.run_migrations().await.unwrap();
        let key = test_signing_key(
            "key-rot",
            issuerd_core::Timestamp::from_timestamp(1_700_000_000, 0).unwrap(),
        );
        old_kek.create_signing_key(&key).await.unwrap();

        // Rotation window: new active KEK, old one demoted to previous_keys.
        let rotated: Arc<dyn KeyEncryptionKeyProvider> = Arc::new(
            crate::key_encryption::Aes256GcmKekProvider::new(
                "new".to_string(),
                [8u8; 32],
                vec![("old".to_string(), [9u8; 32])],
            )
            .unwrap(),
        );
        let new_kek =
            PostgresStorage::connect_with_key_encryption(&url, Some(rotated)).await.unwrap();
        // Decrypt-on-read via the previous KEK...
        assert_eq!(new_kek.list_signing_keys().await.unwrap(), vec![key.clone()]);
        // ...and the boot sweep migrates the row to the active KEK.
        assert_eq!(new_kek.reencrypt_signing_keys_with_active_kek().await.unwrap(), 1);
        let (der, enc, kek_kid) = raw_signing_key_row(&new_kek, "key-rot").await;
        assert!(der.is_none() && enc.is_some());
        assert_eq!(kek_kid.as_deref(), Some("new"));

        // After the sweep the old KEK can leave the config: the row reads
        // under the new KEK alone.
        let new_only = PostgresStorage::connect_with_key_encryption(&url, Some(test_kek("new", 8)))
            .await
            .unwrap();
        assert_eq!(new_only.list_signing_keys().await.unwrap(), vec![key]);
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_event_save_and_query() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        for i in 0..10 {
            let mut ev = test_event(&realm.id, EventType::Login);
            ev.id = EventId::new(uuid::Uuid::new_v4().to_string()).unwrap();
            ev.event_time = Timestamp::now() + time::Duration::milliseconds(i as i64 * 10);
            storage.save_event(&realm.id, &ev).await.unwrap();
        }

        let all = storage
            .query_events(
                &realm.id,
                &EventQuery {
                    event_type: None,
                    client_id: None,
                    user_id: None,
                    date_from: None,
                    date_to: None,
                    pagination: Pagination::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(all.len(), 10);

        let query = EventQuery {
            event_type: Some(EventType::Login),
            client_id: None,
            user_id: None,
            date_from: None,
            date_to: None,
            pagination: Pagination { first: 0, max: 5 },
        };
        let results = storage.query_events(&realm.id, &query).await.unwrap();
        assert_eq!(results.len(), 5);
    }

    // ------------------------------------------------------------------
    // Transaction rollback on error
    // ------------------------------------------------------------------
    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_transaction_rollback_on_invalid_session() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        // Create a session for a non-existent user - should fail at FK level
        let session =
            test_session(&realm.id, &UserId::new(uuid::Uuid::new_v4().to_string()).unwrap());
        assert!(storage.create_user_session(&realm.id, &session).await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_provision_marker_delete_allows_reclaim() {
        let (storage, _container) = setup_pg().await;
        assert!(storage.claim_provision_marker("retry", "in_progress").await.unwrap());
        assert!(!storage.claim_provision_marker("retry", "in_progress").await.unwrap());
        storage.delete_provision_marker("retry").await.unwrap();
        assert_eq!(storage.get_provision_marker("retry").await.unwrap(), None);
        assert!(storage.claim_provision_marker("retry", "in_progress").await.unwrap());
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_list_and_update_operations() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        // list_realms
        let realms = storage.list_realms(&Pagination::default()).await.unwrap();
        assert_eq!(realms.len(), 1);

        // update_realm
        let mut updated_realm = realm.clone();
        updated_realm.name = RealmName::new("updated-realm").unwrap();
        storage.update_realm(&updated_realm).await.unwrap();
        let fetched = storage.get_realm(&realm.id).await.unwrap().unwrap();
        assert_eq!(fetched.name, "updated-realm");

        // User list and update
        let user = test_user(&realm.id);
        storage.create_user(&realm.id, &user).await.unwrap();
        let users = storage.list_users(&realm.id, "", &Pagination::default()).await.unwrap();
        assert_eq!(users.len(), 1);

        let mut updated_user = user.clone();
        updated_user.first_name = Some(DisplayName::new("Updated").unwrap());
        storage.update_user(&realm.id, &updated_user).await.unwrap();

        // Client list and update
        let client = test_client(&realm.id);
        storage.create_client(&realm.id, &client).await.unwrap();
        let clients = storage.list_clients(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(clients.len(), 1);

        let mut updated_client = client.clone();
        updated_client.name = Some(issuerd_core::DisplayName::new("Updated App").unwrap());
        storage.update_client(&realm.id, &updated_client).await.unwrap();

        // Role list and update
        let role = test_role(&realm.id);
        storage.create_role(&realm.id, &role).await.unwrap();
        let roles = storage.list_roles(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(roles.len(), 1);

        let mut updated_role = role.clone();
        updated_role.description = Some("Updated".to_string());
        storage.update_role(&realm.id, &updated_role).await.unwrap();

        // Group list and update
        let group = test_group(&realm.id);
        storage.create_group(&realm.id, &group).await.unwrap();
        let groups = storage.list_groups(&realm.id, &Pagination::default()).await.unwrap();
        assert_eq!(groups.len(), 1);

        let mut updated_group = group.clone();
        updated_group.path = GroupPath::new("/updated").unwrap();
        storage.update_group(&realm.id, &updated_group).await.unwrap();

        // update_user_session
        let session = test_session(&realm.id, &user.id);
        storage.create_user_session(&realm.id, &session).await.unwrap();
        let mut updated_session = session.clone();
        updated_session.ip_address = "10.0.0.1".parse().unwrap();
        storage.update_user_session(&realm.id, &updated_session).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_user_membership_and_idp_alias() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let user = test_user(&realm.id);
        storage.create_user(&realm.id, &user).await.unwrap();

        let role = test_role(&realm.id);
        storage.create_role(&realm.id, &role).await.unwrap();

        storage.add_user_realm_role(&realm.id, &user.id, &role.id).await.unwrap();
        let roles = storage.list_user_realm_roles(&realm.id, &user.id).await.unwrap();
        assert_eq!(roles.len(), 1);
        storage.remove_user_realm_role(&realm.id, &user.id, &role.id).await.unwrap();
        let roles = storage.list_user_realm_roles(&realm.id, &user.id).await.unwrap();
        assert!(roles.is_empty());

        let group = test_group(&realm.id);
        storage.create_group(&realm.id, &group).await.unwrap();

        storage.add_user_group(&realm.id, &user.id, &group.id).await.unwrap();
        let groups = storage.list_user_groups(&realm.id, &user.id).await.unwrap();
        assert_eq!(groups.len(), 1);
        storage.remove_user_group(&realm.id, &user.id, &group.id).await.unwrap();
        let groups = storage.list_user_groups(&realm.id, &user.id).await.unwrap();
        assert!(groups.is_empty());

        let idp = test_idp();
        storage.create_identity_provider(&realm.id, &idp).await.unwrap();
        let by_alias = storage.get_identity_provider_by_alias(&realm.id, "google").await.unwrap();
        assert!(by_alias.is_some());

        let flows = storage.list_flow_configs(&realm.id).await.unwrap();
        // create_realm seeds the built-in browser + registration flows.
        let aliases: Vec<&str> = flows.iter().map(|f| f.alias.as_str()).collect();
        assert_eq!(aliases.len(), 2);
        assert!(aliases.contains(&"browser"));
        assert!(aliases.contains(&"registration"));
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_event_query_filters() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let client = test_client(&realm.id);
        storage.create_client(&realm.id, &client).await.unwrap();

        let user = test_user(&realm.id);
        storage.create_user(&realm.id, &user).await.unwrap();

        let mut ev1 = test_event(&realm.id, EventType::Login);
        ev1.id = EventId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        ev1.event_time = Timestamp::now() - time::Duration::hours(1);
        ev1.client_id = Some(client.id.clone());
        ev1.user_id = Some(user.id.clone());
        storage.save_event(&realm.id, &ev1).await.unwrap();

        let mut ev2 = test_event(&realm.id, EventType::Logout);
        ev2.id = EventId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        ev2.event_time = Timestamp::now();
        storage.save_event(&realm.id, &ev2).await.unwrap();

        let query = EventQuery {
            event_type: Some(EventType::Login),
            client_id: Some(client.id.clone()),
            user_id: Some(user.id.clone()),
            date_from: Some(Timestamp::now() - time::Duration::minutes(90)),
            date_to: Some(Timestamp::now() - time::Duration::minutes(30)),
            pagination: Pagination::default(),
        };
        let results = storage.query_events(&realm.id, &query).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn pg_update_not_found_errors() {
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();

        let mut realm_unknown = realm.clone();
        realm_unknown.id = RealmId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(storage.update_realm(&realm_unknown).await.unwrap_err(), IssuerdError::NotFound);

        let user = test_user(&realm.id);
        let mut user_unknown = user.clone();
        user_unknown.id = UserId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_user(&realm.id, &user_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let client = test_client(&realm.id);
        let mut client_unknown = client.clone();
        client_unknown.id = ClientId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_client(&realm.id, &client_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let role = test_role(&realm.id);
        let mut role_unknown = role.clone();
        role_unknown.id = RoleId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_role(&realm.id, &role_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let group = test_group(&realm.id);
        let mut group_unknown = group.clone();
        group_unknown.id = GroupId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_group(&realm.id, &group_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let session = test_session(&realm.id, &user.id);
        let mut session_unknown = session.clone();
        session_unknown.id = SessionId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_user_session(&realm.id, &session_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let idp = test_idp();
        let mut idp_unknown = idp.clone();
        idp_unknown.id = IdentityProviderId::new(uuid::Uuid::new_v4().to_string()).unwrap();
        assert_eq!(
            storage.update_identity_provider(&realm.id, &idp_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );

        let flow = test_flow_config(&realm.id);
        let mut flow_unknown = flow.clone();
        flow_unknown.alias = Alias::new("unknown").unwrap();
        assert_eq!(
            storage.update_flow_config(&realm.id, &flow_unknown).await.unwrap_err(),
            IssuerdError::NotFound
        );
    }

    // ------------------------------------------------------------------
    // Helper unit tests (no Docker required)
    // ------------------------------------------------------------------
    #[test]
    fn to_uuid_valid() {
        let uuid_str = "550e8400-e29b-41d4-a716-446655440000";
        assert!(to_uuid(uuid_str).is_ok());
    }

    #[test]
    fn to_uuid_invalid() {
        let result = to_uuid("not-a-uuid");
        assert!(result.is_err());
    }

    #[test]
    fn sqlx_err_row_not_found() {
        let err = sqlx_err(sqlx::Error::RowNotFound);
        assert_eq!(err, IssuerdError::NotFound);
    }

    #[test]
    fn sqlx_err_generic() {
        let io_err = std::io::Error::other("test error");
        let err = sqlx_err(sqlx::Error::Io(io_err));
        assert!(matches!(err, IssuerdError::ServerError(_)));
    }

    #[tokio::test]
    async fn connect_invalid_url() {
        let result = PostgresStorage::connect("not-a-valid-url").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn concurrent_builtin_scope_backfill_is_idempotent() {
        if !docker_available() {
            eprintln!(
                "skipping concurrent_builtin_scope_backfill_is_idempotent: docker unavailable"
            );
            return;
        }
        let (url, _container) = start_pg_container().await;
        let first = PostgresStorage::connect(&url).await.unwrap();
        first.run_migrations().await.unwrap();
        let second = PostgresStorage::connect(&url).await.unwrap();
        let realm = test_realm();
        first.create_realm(&realm).await.unwrap();
        for name in [MCP_SCOPE_READ, MCP_SCOPE_WRITE] {
            let scope = first.get_client_scope_by_name(&realm.id, name).await.unwrap().unwrap();
            first.delete_client_scope(&realm.id, &scope.id).await.unwrap();
        }

        let (a, b) = tokio::join!(
            crate::seed::seed_builtin_client_scopes(&first, &realm.id),
            crate::seed::seed_builtin_client_scopes(&second, &realm.id),
        );
        a.unwrap();
        b.unwrap();
        let scopes = first
            .list_client_scopes(&realm.id, &Pagination::new(0, i32::MAX))
            .await
            .unwrap();
        assert_eq!(scopes.len(), 11);
    }

    #[tokio::test]
    async fn postgres_mcp_backfill_rejects_legacy_default_assignment() {
        if !docker_available() {
            eprintln!(
                "skipping postgres_mcp_backfill_rejects_legacy_default_assignment: docker unavailable"
            );
            return;
        }
        let (storage, _container) = setup_pg().await;
        let realm = test_realm();
        storage.create_realm(&realm).await.unwrap();
        let mut client = test_client(&realm.id);
        client.default_scopes = Scope::parse("openid mcp:write");
        storage.create_client(&realm.id, &client).await.unwrap();
        storage.run_migrations().await.unwrap();

        let err = crate::seed::validate_mcp_scope_policy(&storage).await.unwrap_err();
        assert!(err.to_string().contains("default list"));
    }

    #[test]
    fn sqlx_err_pool_timed_out() {
        let err = sqlx_err(sqlx::Error::PoolTimedOut);
        assert!(matches!(err, IssuerdError::ServerError(_)));
    }

    #[test]
    fn sqlx_err_pool_closed() {
        let err = sqlx_err(sqlx::Error::PoolClosed);
        assert!(matches!(err, IssuerdError::ServerError(_)));
    }
}
