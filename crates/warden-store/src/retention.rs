use chrono::{DateTime, NaiveDate, Utc};

use crate::Store;

#[derive(Debug, Default, Clone)]
pub struct RetentionReport {
    pub connections: u64,
    pub transactions: u64,
    pub details: u64,
    pub bodies: u64,
    pub streams: u64,
    pub dns_queries: u64,
    pub audit_log: u64,
}

impl Store {
    /// Drops whole daily partitions that are entirely older than the cutoff.
    /// Partitions are named `<table>_YYYY_MM_DD` by `ensure_partitions`.
    async fn drop_old_partitions(&self, table: &str, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        let pattern = format!("{table}\\_%");
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT tablename FROM pg_tables
             WHERE schemaname = ANY (current_schemas(false)) AND tablename LIKE $1",
        )
        .bind(pattern)
        .fetch_all(&self.pool)
        .await?;
        let cutoff_day = cutoff.date_naive();
        let mut dropped = 0u64;
        for name in names {
            let Some(suffix) = name.strip_prefix(&format!("{table}_")) else {
                continue;
            };
            let Ok(day) = NaiveDate::parse_from_str(suffix, "%Y_%m_%d") else {
                continue;
            };
            if day >= cutoff_day {
                continue;
            }
            let valid = name
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_');
            if !valid {
                continue;
            }
            let sql = format!("DROP TABLE IF EXISTS {name}");
            sqlx::query(&sql).execute(&self.pool).await?;
            dropped += 1;
        }
        if dropped > 0 {
            tracing::info!(table, dropped, "dropped expired partitions");
        }
        Ok(dropped)
    }

    /// Drops old daily partitions only when they contain no rows. Body rows
    /// are deleted first so their object keys can be garbage-collected; once
    /// the partition is empty it can be dropped without leaking files.
    pub(crate) async fn drop_empty_old_partitions(
        &self,
        table: &str,
        cutoff: DateTime<Utc>,
    ) -> anyhow::Result<u64> {
        let pattern = format!(r"{table}\_%");
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT tablename FROM pg_tables
             WHERE schemaname = ANY (current_schemas(false)) AND tablename LIKE $1",
        )
        .bind(pattern)
        .fetch_all(&self.pool)
        .await?;
        let cutoff_day = cutoff.date_naive();
        let mut dropped = 0u64;
        for name in names {
            let Some(suffix) = name.strip_prefix(&format!("{table}_")) else {
                continue;
            };
            let Ok(day) = NaiveDate::parse_from_str(suffix, "%Y_%m_%d") else {
                continue;
            };
            if day >= cutoff_day
                || !name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
            {
                continue;
            }
            let sql = format!("SELECT EXISTS (SELECT 1 FROM {name} LIMIT 1)");
            let has_rows: bool = sqlx::query_scalar(&sql).fetch_one(&self.pool).await?;
            if has_rows {
                continue;
            }
            sqlx::query(&format!("DROP TABLE IF EXISTS {name}"))
                .execute(&self.pool)
                .await?;
            dropped += 1;
        }
        if dropped > 0 {
            tracing::info!(table, dropped, "dropped empty expired partitions");
        }
        Ok(dropped)
    }

    pub async fn prune_metadata_before(
        &self,
        cutoff: DateTime<Utc>,
    ) -> anyhow::Result<(u64, u64, u64)> {
        self.drop_old_partitions("transaction_details", cutoff)
            .await?;
        self.drop_old_partitions("transactions", cutoff).await?;
        self.drop_old_partitions("connections", cutoff).await?;
        let details = self
            .delete_before_in_batches("transaction_details", cutoff)
            .await?;
        let transactions = self
            .delete_before_in_batches("transactions", cutoff)
            .await?;
        let connections = self.delete_before_in_batches("connections", cutoff).await?;
        Ok((connections, transactions, details))
    }

    async fn delete_before_in_batches(
        &self,
        table: &str,
        cutoff: DateTime<Utc>,
    ) -> anyhow::Result<u64> {
        let valid = table
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_');
        if !valid {
            anyhow::bail!("invalid retention table name");
        }
        let sql = format!(
            "DELETE FROM {table} WHERE ctid IN (
                 SELECT ctid FROM {table} WHERE ts < $1 LIMIT 10000
             )"
        );
        let mut total = 0u64;
        loop {
            let rows = sqlx::query(&sql)
                .bind(cutoff)
                .execute(&self.pool)
                .await?
                .rows_affected();
            total += rows;
            if rows < 10000 {
                return Ok(total);
            }
        }
    }

    pub async fn prune_streams_before(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        self.drop_old_partitions("stream_messages", cutoff).await?;
        self.drop_old_partitions("streams", cutoff).await?;
        sqlx::query("DELETE FROM stream_messages WHERE ts < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        let rows = self.delete_before_in_batches("streams", cutoff).await?;
        Ok(rows)
    }

    pub async fn prune_dns_before(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        self.drop_old_partitions("dns_queries", cutoff).await?;
        let rows = self.delete_before_in_batches("dns_queries", cutoff).await?;
        Ok(rows)
    }

    pub async fn prune_audit_before(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        self.drop_old_partitions("audit_log", cutoff).await?;
        let rows = self.delete_before_in_batches("audit_log", cutoff).await?;
        Ok(rows)
    }
}
