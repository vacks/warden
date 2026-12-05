use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use sqlx::Connection;
use sqlx::postgres::{PgConnection, PgPool, PgPoolOptions};

mod auth;
mod body;
mod ca;
mod capture;
mod copy;
mod dns;
mod host_cert;
mod query;
mod retention;
mod rules;
mod stream;

pub use auth::{SessionUser, UserRow};
pub use body::{BodySummary, NewBody};
pub use ca::{CaRow, NewCa};
pub use capture::{CaptureBatch, NewConnection, NewTransaction, NewTransactionDetails};
pub use dns::{DnsPolicyRow, NewDnsPolicy, NewDnsQuery};
pub use host_cert::{HostCertRow, NewHostCert};
pub use query::{
    ConnectionListRow, CursorDirection, DashboardStats, Page, QueryCursor, TrafficQuery,
    TransactionDetail, TransactionListRow,
};
pub use retention::{RetentionReport, RetentionStats};
pub use rules::{NewRule, RuleGroupRow, RuleRow, RulesRevision};
pub use stream::NewStream;

/// Bits stored in `transactions.flags`. They survive metadata retention and
/// let the API distinguish "no body was ever captured" from a body row that
/// was removed by the body retention policy.
pub const TRANSACTION_FLAG_REQUEST_BODY: i32 = 1 << 30;
pub const TRANSACTION_FLAG_RESPONSE_BODY: i32 = 1 << 29;

/// Session advisory lock held while applying migrations.
const MIGRATION_LOCK_ID: i64 = 924372;

/// Serialises body file writes against retention GC so a content-addressed
/// object cannot be deleted between the reference check and a new row insert.
pub static BODY_FILE_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[derive(Clone)]
pub struct Store {
    pool: PgPool,
    migrations_dir: PathBuf,
}

impl Store {
    /// Takes a cross-process advisory lock for maintenance work. The lock is
    /// released when the returned transaction commits or rolls back.
    pub async fn try_maintenance_lock(
        &self,
    ) -> anyhow::Result<Option<sqlx::Transaction<'_, sqlx::Postgres>>> {
        let mut tx = self.pool.begin().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(924371)")
            .fetch_one(&mut *tx)
            .await?;
        if locked {
            Ok(Some(tx))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }

    pub async fn connect(
        url: &str,
        max_connections: u32,
        migrations_dir: PathBuf,
    ) -> anyhow::Result<Self> {
        tracing::info!("probing PostgreSQL connection");
        let probe = PgConnection::connect(url).await?;
        probe.close().await?;
        tracing::info!("PostgreSQL probe connection ok");

        tracing::info!("opening PostgreSQL pool");
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.max(1))
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await?;
        tracing::info!("PostgreSQL pool ready");
        Ok(Self {
            pool,
            migrations_dir,
        })
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        // Serialise schema changes across processes and across concurrent test
        // tasks. Without this, two runners can both observe a migration as
        // unapplied and race on the same CREATE TABLE.
        let mut conn = self.pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATION_LOCK_ID)
            .execute(&mut *conn)
            .await?;
        let result = self.migrate_locked(&mut conn).await;
        if let Err(error) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(MIGRATION_LOCK_ID)
            .execute(&mut *conn)
            .await
        {
            tracing::warn!(%error, "failed to release migration advisory lock");
        }
        result
    }

    async fn migrate_locked(&self, conn: &mut PgConnection) -> anyhow::Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _warden_migrations (
                version BIGINT PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )",
        )
        .execute(&mut *conn)
        .await?;

        let mut migrations = Vec::new();
        for entry in fs::read_dir(&self.migrations_dir)? {
            let path = entry?.path();
            if path.extension().and_then(|value| value.to_str()) == Some("sql") {
                migrations.push(path);
            }
        }
        migrations.sort();

        for path in migrations {
            let file_name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_string();
            let version: i64 = file_name
                .split('_')
                .next()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("invalid migration filename: {file_name}"))?;

            let applied = sqlx::query_scalar::<_, i64>(
                "SELECT version FROM _warden_migrations WHERE version = $1",
            )
            .bind(version)
            .fetch_optional(&mut *conn)
            .await?;
            if applied.is_some() {
                continue;
            }

            tracing::info!(version, file = %file_name, "applying migration");
            let sql = fs::read_to_string(&path)?;
            let mut tx = conn.begin().await?;
            sqlx::raw_sql(&sql).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO _warden_migrations (version, name) VALUES ($1, $2)")
                .bind(version)
                .bind(&file_name)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }

        Ok(())
    }

    pub async fn ping(&self) -> anyhow::Result<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}
