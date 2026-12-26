use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::Store;
use crate::stream::NewStream;

async fn copy_rows(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    statement: &str,
    data: &str,
) -> anyhow::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut copy = tx.copy_in_raw(statement).await?;
    copy.send(data.as_bytes()).await?;
    copy.finish().await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewConnection {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub client_ip: IpAddr,
    pub client_port: i32,
    pub server_ip: Option<IpAddr>,
    pub server_port: Option<i32>,
    pub sni: Option<String>,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub close_reason: Option<String>,
    #[serde(default)]
    pub error_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTransaction {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub connection_id: Option<Uuid>,
    pub client_ip: IpAddr,
    pub scheme: String,
    pub host: String,
    pub port: i32,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub http_version: Option<String>,
    pub status: Option<i32>,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    pub duration_us: Option<i64>,
    pub ttfb_us: Option<i64>,
    pub rule_ids: Option<Vec<Uuid>>,
    pub action: Option<String>,
    pub error: Option<String>,
    pub flags: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTransactionDetails {
    pub ts: DateTime<Utc>,
    pub transaction_id: Uuid,
    pub req_headers: Option<Value>,
    pub resp_headers: Option<Value>,
    pub trailers: Option<Value>,
    pub tls: Option<Value>,
    pub timings: Option<Value>,
    /// Complete small text bodies kept out of the `bodies` table.
    pub inline_bodies: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureBatch {
    pub connections: Vec<NewConnection>,
    pub transactions: Vec<NewTransaction>,
    pub details: Vec<NewTransactionDetails>,
    pub streams: Vec<NewStream>,
}

impl CaptureBatch {
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
            && self.transactions.is_empty()
            && self.details.is_empty()
            && self.streams.is_empty()
    }
}

impl Store {
    /// Inserts a capture batch in one transaction. Rows are grouped with
    /// multi-row VALUES so the database round trips stay bounded.
    pub async fn insert_capture_batch(&self, batch: &CaptureBatch) -> anyhow::Result<()> {
        self.insert_capture_batch_inner(batch, false).await
    }

    /// Replay path: duplicate rows are ignored so a crash after commit and
    /// before WAL deletion cannot fail the whole batch.
    pub async fn insert_capture_batch_replay(&self, batch: &CaptureBatch) -> anyhow::Result<()> {
        self.insert_capture_batch_inner(batch, true).await
    }

    async fn insert_capture_batch_inner(
        &self,
        batch: &CaptureBatch,
        idempotent: bool,
    ) -> anyhow::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if !idempotent {
            return self.copy_capture_batch(batch).await;
        }

        let mut tx = self.pool.begin().await?;

        if !batch.connections.is_empty() {
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
                "INSERT INTO connections (
                    ts, id, client_ip, client_port, server_ip, server_port, sni,
                    tls_version, alpn, started_at, ended_at, bytes_up, bytes_down, close_reason,
                    error_detail
                 ) ",
            );
            qb.push_values(&batch.connections, |mut b, c| {
                b.push_bind(c.ts)
                    .push_bind(c.id)
                    .push_bind(c.client_ip)
                    .push_bind(c.client_port)
                    .push_bind(c.server_ip)
                    .push_bind(c.server_port)
                    .push_bind(c.sni.clone())
                    .push_bind(c.tls_version.clone())
                    .push_bind(c.alpn.clone())
                    .push_bind(c.started_at)
                    .push_bind(c.ended_at)
                    .push_bind(c.bytes_up)
                    .push_bind(c.bytes_down)
                    .push_bind(c.close_reason.clone())
                    .push_bind(c.error_detail.clone());
            });
            if idempotent {
                qb.push(" ON CONFLICT DO NOTHING");
            }
            qb.build().execute(&mut *tx).await?;
        }

        if !batch.transactions.is_empty() {
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
                "INSERT INTO transactions (
                    ts, id, connection_id, client_ip, scheme, host, port, method, path, query,
                    http_version, status, req_bytes, resp_bytes, duration_us, ttfb_us,
                    rule_ids, action, error, flags
                 ) ",
            );
            qb.push_values(&batch.transactions, |mut b, t| {
                b.push_bind(t.ts)
                    .push_bind(t.id)
                    .push_bind(t.connection_id)
                    .push_bind(t.client_ip)
                    .push_bind(t.scheme.clone())
                    .push_bind(t.host.clone())
                    .push_bind(t.port)
                    .push_bind(t.method.clone())
                    .push_bind(t.path.clone())
                    .push_bind(t.query.clone())
                    .push_bind(t.http_version.clone())
                    .push_bind(t.status)
                    .push_bind(t.req_bytes)
                    .push_bind(t.resp_bytes)
                    .push_bind(t.duration_us)
                    .push_bind(t.ttfb_us)
                    .push_bind(t.rule_ids.clone())
                    .push_bind(t.action.clone())
                    .push_bind(t.error.clone())
                    .push_bind(t.flags);
            });
            if idempotent {
                qb.push(" ON CONFLICT DO NOTHING");
            }
            qb.build().execute(&mut *tx).await?;
        }

        if !batch.streams.is_empty() {
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
                "INSERT INTO streams (
                    ts, id, connection_id, transaction_id, protocol, host, path, mode,
                    status, error, grpc_status, trailers, rule_ids, started_at, ended_at,
                    messages_up, messages_down, bytes_up, bytes_down, close_code, truncated
                 ) ",
            );
            qb.push_values(&batch.streams, |mut b, s| {
                b.push_bind(s.ts)
                    .push_bind(s.id)
                    .push_bind(s.connection_id)
                    .push_bind(s.transaction_id)
                    .push_bind(s.protocol.clone())
                    .push_bind(s.host.clone())
                    .push_bind(s.path.clone())
                    .push_bind(s.mode.clone())
                    .push_bind(s.status.clone())
                    .push_bind(s.error.clone())
                    .push_bind(s.grpc_status.clone())
                    .push_bind(s.trailers.clone())
                    .push_bind(s.rule_ids.clone())
                    .push_bind(s.started_at)
                    .push_bind(s.ended_at)
                    .push_bind(s.messages_up)
                    .push_bind(s.messages_down)
                    .push_bind(s.bytes_up)
                    .push_bind(s.bytes_down)
                    .push_bind(s.close_code.clone())
                    .push_bind(s.truncated);
            });
            if idempotent {
                qb.push(" ON CONFLICT DO NOTHING");
            }
            qb.build().execute(&mut *tx).await?;
        }

        if !batch.details.is_empty() {
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
                "INSERT INTO transaction_details (
                    ts, transaction_id, req_headers, resp_headers, trailers, tls, timings,
                    inline_bodies
                 ) ",
            );
            qb.push_values(&batch.details, |mut b, d| {
                b.push_bind(d.ts)
                    .push_bind(d.transaction_id)
                    .push_bind(d.req_headers.clone())
                    .push_bind(d.resp_headers.clone())
                    .push_bind(d.trailers.clone())
                    .push_bind(d.tls.clone())
                    .push_bind(d.timings.clone())
                    .push_bind(d.inline_bodies.clone());
            });
            if idempotent {
                qb.push(" ON CONFLICT DO NOTHING");
            }
            qb.build().execute(&mut *tx).await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Creates daily partitions for the current day and the next `days_ahead`
    /// days. Existing partitions are left untouched.
    async fn copy_capture_batch(&self, batch: &CaptureBatch) -> anyhow::Result<()> {
        use std::fmt::Write as _;

        let mut tx = self.pool.begin().await?;

        if !batch.connections.is_empty() {
            let mut data = String::with_capacity(batch.connections.len() * 128);
            for row in &batch.connections {
                writeln!(
                    data,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    crate::copy::timestamp(row.ts),
                    row.id,
                    row.client_ip,
                    row.client_port,
                    crate::copy::opt_ip(row.server_ip),
                    crate::copy::opt_i32(row.server_port),
                    crate::copy::opt_string(row.sni.as_ref()),
                    crate::copy::opt_string(row.tls_version.as_ref()),
                    crate::copy::opt_string(row.alpn.as_ref()),
                    crate::copy::timestamp(row.started_at),
                    crate::copy::opt_timestamp(row.ended_at),
                    row.bytes_up,
                    row.bytes_down,
                    crate::copy::opt_string(row.close_reason.as_ref()),
                    crate::copy::opt_string(row.error_detail.as_ref()),
                )?;
            }
            copy_rows(
                &mut tx,
                "COPY connections (
                    ts, id, client_ip, client_port, server_ip, server_port, sni,
                    tls_version, alpn, started_at, ended_at, bytes_up, bytes_down, close_reason,
                    error_detail
                 ) FROM STDIN WITH (FORMAT text, NULL '\\N')",
                &data,
            )
            .await?;
        }

        if !batch.transactions.is_empty() {
            let mut data = String::with_capacity(batch.transactions.len() * 256);
            for row in &batch.transactions {
                writeln!(
                    data,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    crate::copy::timestamp(row.ts),
                    row.id,
                    crate::copy::opt_uuid(row.connection_id),
                    row.client_ip,
                    crate::copy::text(&row.scheme),
                    crate::copy::text(&row.host),
                    row.port,
                    crate::copy::text(&row.method),
                    crate::copy::text(&row.path),
                    crate::copy::opt_string(row.query.as_ref()),
                    crate::copy::opt_string(row.http_version.as_ref()),
                    crate::copy::opt_i32(row.status),
                    row.req_bytes,
                    row.resp_bytes,
                    crate::copy::opt_i64(row.duration_us),
                    crate::copy::opt_i64(row.ttfb_us),
                    crate::copy::uuid_array(row.rule_ids.as_ref()),
                    crate::copy::opt_string(row.action.as_ref()),
                    crate::copy::opt_string(row.error.as_ref()),
                    row.flags,
                )?;
            }
            copy_rows(
                &mut tx,
                "COPY transactions (
                    ts, id, connection_id, client_ip, scheme, host, port, method, path, query,
                    http_version, status, req_bytes, resp_bytes, duration_us, ttfb_us,
                    rule_ids, action, error, flags
                 ) FROM STDIN WITH (FORMAT text, NULL '\\N')",
                &data,
            )
            .await?;
        }

        if !batch.details.is_empty() {
            let mut data = String::with_capacity(batch.details.len() * 256);
            for row in &batch.details {
                writeln!(
                    data,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    crate::copy::timestamp(row.ts),
                    row.transaction_id,
                    crate::copy::opt_json(row.req_headers.as_ref()),
                    crate::copy::opt_json(row.resp_headers.as_ref()),
                    crate::copy::opt_json(row.trailers.as_ref()),
                    crate::copy::opt_json(row.tls.as_ref()),
                    crate::copy::opt_json(row.timings.as_ref()),
                    crate::copy::opt_json(row.inline_bodies.as_ref()),
                )?;
            }
            copy_rows(
                &mut tx,
                "COPY transaction_details (
                    ts, transaction_id, req_headers, resp_headers, trailers, tls, timings,
                    inline_bodies
                 ) FROM STDIN WITH (FORMAT text, NULL '\\N')",
                &data,
            )
            .await?;
        }

        if !batch.streams.is_empty() {
            let mut data = String::with_capacity(batch.streams.len() * 256);
            for row in &batch.streams {
                writeln!(
                    data,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    crate::copy::timestamp(row.ts),
                    row.id,
                    crate::copy::opt_uuid(row.connection_id),
                    crate::copy::opt_uuid(row.transaction_id),
                    crate::copy::text(&row.protocol),
                    crate::copy::opt_string(row.host.as_ref()),
                    crate::copy::opt_string(row.path.as_ref()),
                    crate::copy::text(&row.mode),
                    crate::copy::opt_string(row.status.as_ref()),
                    crate::copy::opt_string(row.error.as_ref()),
                    crate::copy::opt_string(row.grpc_status.as_ref()),
                    crate::copy::opt_json(row.trailers.as_ref()),
                    crate::copy::uuid_array(row.rule_ids.as_ref()),
                    crate::copy::timestamp(row.started_at),
                    crate::copy::opt_timestamp(row.ended_at),
                    row.messages_up,
                    row.messages_down,
                    row.bytes_up,
                    row.bytes_down,
                    crate::copy::opt_string(row.close_code.as_ref()),
                    crate::copy::boolean(row.truncated),
                )?;
            }
            copy_rows(
                &mut tx,
                "COPY streams (
                    ts, id, connection_id, transaction_id, protocol, host, path, mode,
                    status, error, grpc_status, trailers, rule_ids, started_at, ended_at,
                    messages_up, messages_down, bytes_up, bytes_down, close_code, truncated
                 ) FROM STDIN WITH (FORMAT text, NULL '\\N')",
                &data,
            )
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn ensure_partitions(&self, days_ahead: u32) -> anyhow::Result<()> {
        const TABLES: &[&str] = &[
            "connections",
            "transactions",
            "transaction_details",
            "bodies",
            "streams",
            "stream_messages",
            "dns_queries",
            "audit_log",
        ];

        let today = Utc::now().date_naive();
        let mut wanted = Vec::new();
        for offset in 0..=days_ahead {
            let day = today + chrono::Duration::days(i64::from(offset));
            let next = day + chrono::Duration::days(1);
            for table in TABLES {
                let partition = format!("{table}_{}", day.format("%Y_%m_%d"));
                wanted.push((partition, *table, day, next));
            }
        }

        let names: Vec<String> = wanted.iter().map(|(name, ..)| name.clone()).collect();
        let existing: Vec<String> = sqlx::query_scalar(
            "SELECT tablename FROM pg_tables
             WHERE schemaname = ANY (current_schemas(false)) AND tablename = ANY ($1)",
        )
        .bind(&names)
        .fetch_all(&self.pool)
        .await?;

        for (partition, table, day, next) in wanted {
            if existing.iter().any(|name| name == &partition) {
                continue;
            }
            let sql = format!(
                "CREATE TABLE IF NOT EXISTS {partition} PARTITION OF {table} \
                 FOR VALUES FROM ('{day}') TO ('{next}')"
            );
            sqlx::query(&sql).execute(&self.pool).await?;
        }
        Ok(())
    }
}
