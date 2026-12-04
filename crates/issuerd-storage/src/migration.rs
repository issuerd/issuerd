// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Embedded SQLx migration runner.

use issuerd_core::IssuerdError;
use sqlx::migrate::{Migrate, MigrateError};
use tracing::info;

pub(crate) const SQLITE_BUSY: &str = "SQLite database is locked";

pub(crate) fn is_sqlite_busy_error(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db)
    if db.code().and_then(|code| code.parse::<i32>().ok()).is_some_and(
        |code| matches!(code & 0xff, 5 | 6),
    ))
}

fn map_sqlite_migration_error(error: MigrateError) -> IssuerdError {
    match &error {
        MigrateError::Execute(inner) | MigrateError::ExecuteMigration(inner, _)
            if is_sqlite_busy_error(inner) =>
        {
            IssuerdError::ServerError(SQLITE_BUSY.into())
        }
        _ => IssuerdError::ServerError(format!("migration failed: {error}")),
    }
}

/// Run embedded SQLx migrations.
pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<(), IssuerdError> {
    info!("running database schema migrations");
    let mut connection = pool
        .acquire()
        .await
        .map_err(|e| IssuerdError::ServerError(format!("migration connection failed: {e}")))?;
    connection.close_on_drop();
    connection
        .lock()
        .await
        .map_err(|e| IssuerdError::ServerError(format!("migration lock failed: {e}")))?;
    let result = sqlx::migrate!()
        .set_locking(false)
        .run_direct(None, &mut *connection, false)
        .await;
    let unlock_result = connection.unlock().await;
    match (result, unlock_result) {
        (Ok(()), Ok(())) => {
            info!("database schema migrations completed");
            Ok(())
        }
        (Err(error), _) => Err(IssuerdError::ServerError(format!("migration failed: {error}"))),
        (Ok(()), Err(error)) => {
            Err(IssuerdError::ServerError(format!("migration unlock failed: {error}")))
        }
    }
}

/// Run the embedded SQLite schema migrations.
pub async fn run_sqlite_migrations(pool: &sqlx::SqlitePool) -> Result<(), IssuerdError> {
    info!("running SQLite schema migrations");
    sqlx::migrate!("./migrations-sqlite")
        .run(pool)
        .await
        .map_err(map_sqlite_migration_error)?;
    info!("SQLite schema migrations completed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_migrations_surfaces_connection_failures() {
        // Nothing listens on 127.0.0.1:1 and the pool connects lazily, so the
        // connection error must surface as an Err here — never be swallowed
        // as a fake Ok (a silent no-op migration run boots against an
        // unmigrated schema). The pool retries failed connects until
        // acquire_timeout — bound it so the refusal surfaces fast.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy("postgres://issuerd:issuerd@127.0.0.1:1/issuerd")
            .expect("lazy pool construction does not connect");
        let err = run_migrations(&pool).await.unwrap_err();
        assert!(matches!(err, IssuerdError::ServerError(_)));
    }
}
