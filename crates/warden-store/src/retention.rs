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
    pub bodies: i64,
    pub streams: i64,
    pub stream_messages: i64,
    pub dns_queries: i64,
    pub audit_log: i64,
    pub metadata_bytes: i64,
    pub body_bytes: i64,
    pub dns_bytes: i64,
    pub audit_bytes: i64,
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
        // ctid is unique only inside a partition, so the outer DELETE must
        // carry the same timestamp predicate. Without it, a ctid from an old
        // partition can match a recent row in another partition and delete it.
        let sql = format!(
            "DELETE FROM {table} WHERE ts < $1 AND ctid IN (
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
        self.delete_before_in_batches("stream_messages", cutoff)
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
    /// Uses PostgreSQL catalog/statistics views instead of count(*) so loading
    /// the retention page does not scan every partition. Row counts are
    /// approximate (live tuples per partition) and sizes are exact.
    pub async fn retention_stats(&self) -> anyhow::Result<RetentionStats> {
        let rows = sqlx::query(
            "SELECT
                p.relname AS parent,
                coalesce(sum(s.n_live_tup), 0)::bigint AS rows,
                coalesce(sum(pg_total_relation_size(c.oid)), 0)::bigint AS bytes
             FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_class p ON p.oid = i.inhparent
             LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
             WHERE p.oid IN (
                'transactions'::regclass,
                'connections'::regclass,
                'transaction_details'::regclass,
                'bodies'::regclass,
                'streams'::regclass,
                'stream_messages'::regclass,
                'dns_queries'::regclass,
                'audit_log'::regclass
             )
             GROUP BY p.relname",
        )
        .fetch_all(&self.pool)
        .await?;

        let lookup = |name: &str| {
            rows.iter()
                .find(|row| row.get::<String, _>("parent") == name)
                .map(|row| (row.get::<i64, _>("rows"), row.get::<i64, _>("bytes")))
                .unwrap_or((0, 0))
        };
        let (transactions, transactions_bytes) = lookup("transactions");
        let (connections, connections_bytes) = lookup("connections");
        let (transaction_details, details_bytes) = lookup("transaction_details");
        let (bodies, bodies_bytes) = lookup("bodies");
        let (streams, streams_bytes) = lookup("streams");
        let (stream_messages, stream_messages_bytes) = lookup("stream_messages");
        let (dns_queries, dns_bytes) = lookup("dns_queries");
        let (audit_log, audit_bytes) = lookup("audit_log");
        let database_bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
            .fetch_one(&self.pool)
            .await?;

        Ok(RetentionStats {
            transactions,
            connections,
            transaction_details,
            bodies,
            streams,
            stream_messages,
            dns_queries,
            audit_log,
            metadata_bytes: transactions_bytes + connections_bytes + details_bytes,
            body_bytes: bodies_bytes + streams_bytes + stream_messages_bytes,
            dns_bytes,
            audit_bytes,
            database_bytes,
        })
    }
}
