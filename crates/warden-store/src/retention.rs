use chrono::{DateTime, NaiveDate, Utc};
use sqlx::Row;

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

#[derive(Debug, Default, Clone)]
pub struct RetentionStats {
    pub transactions: i64,
    pub connections: i64,
    pub transaction_details: i64,
    pub expired_transactions: i64,
    pub expired_connections: i64,
    pub expired_transaction_details: i64,
    pub bodies: i64,
    pub body_bytes: i64,
    pub expired_bodies: i64,
    pub streams: i64,
    pub expired_streams: i64,
    pub dns_queries: i64,
    pub expired_dns_queries: i64,
    pub audit_log: i64,
    pub expired_audit_log: i64,
    pub database_bytes: i64,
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

    /// Current row counts, sizes and expired-row estimates for the retention
    /// page. Counts are exact; the page is loaded on demand rather than polled.
    pub async fn retention_stats(
        &self,
        metadata_days: i64,
        body_days: i64,
        dns_days: i64,
        audit_days: i64,
    ) -> anyhow::Result<RetentionStats> {
        let metadata_days = metadata_days.clamp(1, 3650) as i32;
        let body_days = body_days.clamp(1, 3650) as i32;
        let dns_days = dns_days.clamp(1, 3650) as i32;
        let audit_days = audit_days.clamp(1, 3650) as i32;

        let metadata = sqlx::query(
            "SELECT
                (SELECT count(*) FROM transactions) AS transactions,
                (SELECT count(*) FROM connections) AS connections,
                (SELECT count(*) FROM transaction_details) AS transaction_details,
                (SELECT count(*) FROM transactions
                 WHERE ts < now() - make_interval(days => $1)) AS expired_transactions,
                (SELECT count(*) FROM connections
                 WHERE ts < now() - make_interval(days => $1)) AS expired_connections,
                (SELECT count(*) FROM transaction_details
                 WHERE ts < now() - make_interval(days => $1)) AS expired_transaction_details",
        )
        .bind(metadata_days)
        .fetch_one(&self.pool)
        .await?;

        let body = sqlx::query(
            "SELECT
                count(*) AS bodies,
                coalesce(sum(wire_size), 0)::bigint AS body_bytes,
                count(*) FILTER (
                    WHERE ts < now() - make_interval(days => $1)
                ) AS expired_bodies
             FROM bodies",
        )
        .bind(body_days)
        .fetch_one(&self.pool)
        .await?;

        let streams = sqlx::query(
            "SELECT
                count(*) AS streams,
                count(*) FILTER (
                    WHERE ts < now() - make_interval(days => $1)
                ) AS expired_streams
             FROM streams",
        )
        .bind(body_days)
        .fetch_one(&self.pool)
        .await?;

        let dns = sqlx::query(
            "SELECT
                count(*) AS dns_queries,
                count(*) FILTER (
                    WHERE ts < now() - make_interval(days => $1)
                ) AS expired_dns_queries
             FROM dns_queries",
        )
        .bind(dns_days)
        .fetch_one(&self.pool)
        .await?;

        let audit = sqlx::query(
            "SELECT
                count(*) AS audit_log,
                count(*) FILTER (
                    WHERE ts < now() - make_interval(days => $1)
                ) AS expired_audit_log
             FROM audit_log",
        )
        .bind(audit_days)
        .fetch_one(&self.pool)
        .await?;

        let database_bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
            .fetch_one(&self.pool)
            .await?;

        Ok(RetentionStats {
            transactions: metadata.get("transactions"),
            connections: metadata.get("connections"),
            transaction_details: metadata.get("transaction_details"),
            expired_transactions: metadata.get("expired_transactions"),
            expired_connections: metadata.get("expired_connections"),
            expired_transaction_details: metadata.get("expired_transaction_details"),
            bodies: body.get("bodies"),
            body_bytes: body.get("body_bytes"),
            expired_bodies: body.get("expired_bodies"),
            streams: streams.get("streams"),
            expired_streams: streams.get("expired_streams"),
            dns_queries: dns.get("dns_queries"),
            expired_dns_queries: dns.get("expired_dns_queries"),
            audit_log: audit.get("audit_log"),
            expired_audit_log: audit.get("expired_audit_log"),
            database_bytes,
        })
    }
}
