use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorDirection {
    Older,
    Newer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCursor {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub direction: CursorDirection,
}

#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub has_more_older: bool,
    pub has_more_newer: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficQuery {
    pub limit: Option<i64>,
    pub cursor: Option<QueryCursor>,
    pub host: Option<String>,
    pub client_ip: Option<String>,
    pub status: Option<i32>,
    pub method: Option<String>,
    pub action: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub search: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TransactionListRow {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub connection_id: Option<Uuid>,
    pub client_ip: String,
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

#[derive(Debug, Clone)]
pub struct TransactionDetail {
    pub transaction: TransactionListRow,
    pub req_headers: Option<Value>,
    pub resp_headers: Option<Value>,
    pub trailers: Option<Value>,
    pub tls: Option<Value>,
    pub timings: Option<Value>,
    pub inline_bodies: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct ConnectionListRow {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub client_ip: String,
    pub client_port: i32,
    pub server_ip: Option<String>,
    pub server_port: Option<i32>,
    pub sni: Option<String>,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub close_reason: Option<String>,
    pub error_detail: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DashboardStats {
    pub requests_24h: i64,
    pub connections_24h: i64,
    pub errors_24h: i64,
    pub blocked_24h: i64,
    pub bytes_in_24h: i64,
    pub bytes_out_24h: i64,
    pub dns_24h: i64,
    pub active_rules: i64,
    pub dns_policies: i64,
}

impl Store {
    pub async fn query_transactions(
        &self,
        filter: &TrafficQuery,
    ) -> anyhow::Result<Page<TransactionListRow>> {
        let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT ts, id, connection_id, host(client_ip) AS client_ip, scheme, host, port,
                    method, path, query, http_version, status, req_bytes, resp_bytes,
                    duration_us, ttfb_us, rule_ids, action, error, flags
             FROM transactions WHERE 1=1",
        );
        push_time_filters(&mut builder, filter, "ts");
        if let Some(host) = &filter.host {
            builder
                .push(" AND host ILIKE ")
                .push_bind(format!("%{host}%"));
        }
        if let Some(client) = filter.client_ip.as_deref() {
            push_ip_filter(&mut builder, "client_ip", client);
        }
        if let Some(status) = filter.status {
            builder.push(" AND status = ").push_bind(status);
        }
        if let Some(method) = &filter.method {
            builder
                .push(" AND upper(method) = ")
                .push_bind(method.to_ascii_uppercase());
        }
        if let Some(action) = &filter.action {
            builder.push(" AND action = ").push_bind(action.clone());
        }
        if let Some(search) = &filter.search {
            let pattern = format!("%{search}%");
            builder
                .push(" AND (host ILIKE ")
                .push_bind(pattern.clone())
                .push(" OR path ILIKE ")
                .push_bind(pattern)
                .push(")");
        }
        let limit = filter.limit.unwrap_or(50).clamp(1, 500);
        push_cursor(&mut builder, filter.cursor);
        let newer = filter
            .cursor
            .is_some_and(|cursor| cursor.direction == CursorDirection::Newer);
        builder.push(if newer {
            " ORDER BY ts ASC, id ASC LIMIT "
        } else {
            " ORDER BY ts DESC, id DESC LIMIT "
        });
        builder.push_bind(limit + 1);

        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut items: Vec<TransactionListRow> = rows.iter().map(row_to_transaction).collect();
        let more = items.len() as i64 > limit;
        if newer {
            // ASC LIMIT limit+1 returns the rows closest to the cursor first.
            // Keep that prefix, then reverse for the newest-first UI order.
            items.truncate(limit as usize);
            items.reverse();
        } else {
            items.truncate(limit as usize);
        }
        Ok(Page {
            items,
            has_more_older: if newer { true } else { more },
            has_more_newer: if newer { more } else { filter.cursor.is_some() },
        })
    }

    pub async fn recent_live_transactions(
        &self,
        limit: i64,
    ) -> anyhow::Result<Vec<TransactionListRow>> {
        let limit = limit.clamp(1, 5000);
        let rows = sqlx::query(
            "SELECT ts, id, connection_id, host(client_ip) AS client_ip, scheme, host, port,
                    method, path, query, http_version, status, req_bytes, resp_bytes,
                    duration_us, ttfb_us, rule_ids, action, error, flags
             FROM transactions
             ORDER BY ts DESC, id DESC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_transaction).collect())
    }

    pub async fn transaction_detail(
        &self,
        id: Uuid,
        ts: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Option<TransactionDetail>> {
        let row = if let Some(ts) = ts {
            sqlx::query(
                "SELECT ts, id, connection_id, host(client_ip) AS client_ip, scheme, host, port,
                        method, path, query, http_version, status, req_bytes, resp_bytes,
                        duration_us, ttfb_us, rule_ids, action, error, flags
                 FROM transactions WHERE ts = $1 AND id = $2",
            )
            .bind(ts)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT ts, id, connection_id, host(client_ip) AS client_ip, scheme, host, port,
                        method, path, query, http_version, status, req_bytes, resp_bytes,
                        duration_us, ttfb_us, rule_ids, action, error, flags
                 FROM transactions WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        };
        let Some(row) = row else {
            return Ok(None);
        };
        let ts: DateTime<Utc> = row.get("ts");
        let details = sqlx::query(
            "SELECT req_headers, resp_headers, trailers, tls, timings, inline_bodies
             FROM transaction_details WHERE ts = $1 AND transaction_id = $2",
        )
        .bind(ts)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(Some(TransactionDetail {
            transaction: row_to_transaction(&row),
            req_headers: details.as_ref().and_then(|row| row.get("req_headers")),
            resp_headers: details.as_ref().and_then(|row| row.get("resp_headers")),
            trailers: details.as_ref().and_then(|row| row.get("trailers")),
            tls: details.as_ref().and_then(|row| row.get("tls")),
            timings: details.as_ref().and_then(|row| row.get("timings")),
            inline_bodies: details.as_ref().and_then(|row| row.get("inline_bodies")),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn query_connections(
        &self,
        limit: i64,
        cursor: Option<QueryCursor>,
        host: Option<&str>,
        client_ip: Option<&str>,
        server_ip: Option<&str>,
        transport: Option<&str>,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Page<ConnectionListRow>> {
        let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT ts, id, host(client_ip) AS client_ip, client_port,
                    host(server_ip) AS server_ip, server_port, sni, tls_version, alpn,
                    started_at, ended_at, bytes_up, bytes_down, close_reason, error_detail
             FROM connections WHERE 1=1",
        );
        if let Some(host) = host {
            builder
                .push(" AND sni ILIKE ")
                .push_bind(format!("%{host}%"));
        }
        if let Some(client_ip) = client_ip {
            push_ip_filter(&mut builder, "client_ip", client_ip);
        }
        if let Some(server_ip) = server_ip {
            push_ip_filter(&mut builder, "server_ip", server_ip);
        }
        match transport {
            Some("tls") => {
                builder.push(" AND tls_version IS NOT NULL");
            }
            Some("tcp") => {
                builder.push(" AND tls_version IS NULL");
            }
            _ => {}
        }
        if let Some(since) = since {
            builder.push(" AND ts >= ").push_bind(since);
        }
        if let Some(until) = until {
            builder.push(" AND ts < ").push_bind(until);
        }
        let limit = limit.clamp(1, 500);
        push_cursor(&mut builder, cursor);
        let newer = cursor.is_some_and(|cursor| cursor.direction == CursorDirection::Newer);
        builder.push(if newer {
            " ORDER BY ts ASC, id ASC LIMIT "
        } else {
            " ORDER BY ts DESC, id DESC LIMIT "
        });
        builder.push_bind(limit + 1);
        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut items: Vec<ConnectionListRow> = rows
            .iter()
            .map(|row| ConnectionListRow {
                ts: row.get("ts"),
                id: row.get("id"),
                client_ip: row.get("client_ip"),
                client_port: row.get("client_port"),
                server_ip: row.get("server_ip"),
                server_port: row.get("server_port"),
                sni: row.get("sni"),
                tls_version: row.get("tls_version"),
                alpn: row.get("alpn"),
                started_at: row.get("started_at"),
                ended_at: row.get("ended_at"),
                bytes_up: row.get("bytes_up"),
                bytes_down: row.get("bytes_down"),
                close_reason: row.get("close_reason"),
                error_detail: row.get("error_detail"),
            })
            .collect();
        let more = items.len() as i64 > limit;
        if newer {
            // ASC LIMIT limit+1 returns the rows closest to the cursor first.
            // Keep that prefix, then reverse for the newest-first UI order.
            items.truncate(limit as usize);
            items.reverse();
        } else {
            items.truncate(limit as usize);
        }
        Ok(Page {
            items,
            has_more_older: if newer { true } else { more },
            has_more_newer: if newer { more } else { cursor.is_some() },
        })
    }

    pub async fn dashboard_stats(&self) -> anyhow::Result<DashboardStats> {
        let traffic = sqlx::query(
            "SELECT
                count(*) FILTER (WHERE true) AS requests,
                count(*) FILTER (WHERE status >= 400) AS errors,
                count(*) FILTER (WHERE action IN ('block', 'reset')) AS blocked,
                coalesce(sum(req_bytes), 0)::bigint AS bytes_in,
                coalesce(sum(resp_bytes), 0)::bigint AS bytes_out
             FROM transactions
             WHERE ts >= now() - interval '24 hours'",
        )
        .fetch_one(&self.pool)
        .await?;
        let connections: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM connections WHERE ts >= now() - interval '24 hours'",
        )
        .fetch_one(&self.pool)
        .await?;
        let dns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM dns_queries WHERE ts >= now() - interval '24 hours'",
        )
        .fetch_one(&self.pool)
        .await?;
        let active_rules: i64 = sqlx::query_scalar("SELECT count(*) FROM rules WHERE enabled")
            .fetch_one(&self.pool)
            .await?;
        let dns_policies: i64 =
            sqlx::query_scalar("SELECT count(*) FROM dns_policies WHERE enabled")
                .fetch_one(&self.pool)
                .await?;
        Ok(DashboardStats {
            requests_24h: traffic.get("requests"),
            connections_24h: connections,
            errors_24h: traffic.get("errors"),
            blocked_24h: traffic.get("blocked"),
            bytes_in_24h: traffic.get("bytes_in"),
            bytes_out_24h: traffic.get("bytes_out"),
            dns_24h: dns,
            active_rules,
            dns_policies,
        })
    }

    pub async fn traffic_series(&self, hours: i64) -> anyhow::Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT date_trunc('hour', ts) AS bucket,
                    count(*) AS requests,
                    coalesce(sum(req_bytes), 0)::bigint AS bytes_in,
                    coalesce(sum(resp_bytes), 0)::bigint AS bytes_out,
                    count(*) FILTER (WHERE status >= 400) AS errors
             FROM transactions
             WHERE ts >= now() - make_interval(hours => $1)
             GROUP BY bucket ORDER BY bucket",
        )
        .bind(hours.clamp(1, 168) as i32)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                Value::Object(
                    [
                        (
                            "bucket".to_string(),
                            Value::String(row.get::<DateTime<Utc>, _>("bucket").to_rfc3339()),
                        ),
                        (
                            "requests".to_string(),
                            Value::from(row.get::<i64, _>("requests")),
                        ),
                        (
                            "bytes_in".to_string(),
                            Value::from(row.get::<i64, _>("bytes_in")),
                        ),
                        (
                            "bytes_out".to_string(),
                            Value::from(row.get::<i64, _>("bytes_out")),
                        ),
                        (
                            "errors".to_string(),
                            Value::from(row.get::<i64, _>("errors")),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                )
            })
            .collect())
    }

    pub async fn top_hosts(&self, limit: i64) -> anyhow::Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT host, count(*) AS requests,
                    coalesce(sum(resp_bytes), 0)::bigint AS bytes
             FROM transactions
             WHERE ts >= now() - interval '24 hours'
             GROUP BY host ORDER BY requests DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 50))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                Value::Object(
                    [
                        ("host".to_string(), Value::String(row.get("host"))),
                        (
                            "requests".to_string(),
                            Value::from(row.get::<i64, _>("requests")),
                        ),
                        ("bytes".to_string(), Value::from(row.get::<i64, _>("bytes"))),
                    ]
                    .into_iter()
                    .collect(),
                )
            })
            .collect())
    }

    pub async fn protocol_breakdown(&self) -> anyhow::Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT coalesce(http_version, scheme) AS protocol, count(*) AS requests
             FROM transactions
             WHERE ts >= now() - interval '24 hours'
             GROUP BY protocol ORDER BY requests DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "protocol": row.get::<Option<String>, _>("protocol"),
                    "requests": row.get::<i64, _>("requests"),
                })
            })
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn query_dns_queries(
        &self,
        limit: i64,
        cursor: Option<QueryCursor>,
        qname: Option<&str>,
        action: Option<&str>,
        qtype: Option<i32>,
        client_ip: Option<&str>,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Page<Value>> {
        let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT ts, id, host(client_ip) AS client_ip, qname, qtype, action, answers,
                    upstream, latency_us, cache_hit, policy_id
             FROM dns_queries WHERE 1=1",
        );
        if let Some(qname) = qname {
            builder
                .push(" AND qname ILIKE ")
                .push_bind(format!("%{qname}%"));
        }
        if let Some(action) = action {
            builder.push(" AND action = ").push_bind(action.to_string());
        }
        if let Some(qtype) = qtype {
            builder.push(" AND qtype = ").push_bind(qtype);
        }
        if let Some(client_ip) = client_ip {
            push_ip_filter(&mut builder, "client_ip", client_ip);
        }
        if let Some(since) = since {
            builder.push(" AND ts >= ").push_bind(since);
        }
        if let Some(until) = until {
            builder.push(" AND ts < ").push_bind(until);
        }
        let limit = limit.clamp(1, 500);
        push_cursor(&mut builder, cursor);
        let newer = cursor.is_some_and(|cursor| cursor.direction == CursorDirection::Newer);
        builder.push(if newer {
            " ORDER BY ts ASC, id ASC LIMIT "
        } else {
            " ORDER BY ts DESC, id DESC LIMIT "
        });
        builder.push_bind(limit + 1);
        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut items: Vec<Value> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "ts": row.get::<DateTime<Utc>, _>("ts"),
                    "id": row.get::<Uuid, _>("id"),
                    "client_ip": row.get::<String, _>("client_ip"),
                    "qname": row.get::<String, _>("qname"),
                    "qtype": row.get::<i32, _>("qtype"),
                    "action": row.get::<String, _>("action"),
                    "answers": row.get::<Option<Value>, _>("answers"),
                    "upstream": row.get::<Option<String>, _>("upstream"),
                    "latency_us": row.get::<Option<i32>, _>("latency_us"),
                    "cache_hit": row.get::<bool, _>("cache_hit"),
                    "policy_id": row.get::<Option<Uuid>, _>("policy_id"),
                })
            })
            .collect();
        let more = items.len() as i64 > limit;
        if newer {
            // ASC LIMIT limit+1 returns the rows closest to the cursor first.
            // Keep that prefix, then reverse for the newest-first UI order.
            items.truncate(limit as usize);
            items.reverse();
        } else {
            items.truncate(limit as usize);
        }
        Ok(Page {
            items,
            has_more_older: if newer { true } else { more },
            has_more_newer: if newer { more } else { cursor.is_some() },
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn query_audit(
        &self,
        limit: i64,
        cursor: Option<QueryCursor>,
        q: Option<&str>,
        action: Option<&str>,
        actor: Option<&str>,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Page<Value>> {
        let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT ts, id, actor, action, target, detail, host(client_ip) AS client_ip
             FROM audit_log WHERE 1=1",
        );
        if let Some(q) = q {
            let pattern = format!("%{q}%");
            builder
                .push(" AND (actor ILIKE ")
                .push_bind(pattern.clone())
                .push(" OR action ILIKE ")
                .push_bind(pattern.clone())
                .push(" OR target ILIKE ")
                .push_bind(pattern.clone())
                .push(" OR COALESCE(detail::text, '') ILIKE ")
                .push_bind(pattern)
                .push(")");
        }
        if let Some(action) = action {
            builder.push(" AND action = ").push_bind(action.to_string());
        }
        if let Some(actor) = actor {
            builder.push(" AND actor = ").push_bind(actor.to_string());
        }
        if let Some(since) = since {
            builder.push(" AND ts >= ").push_bind(since);
        }
        if let Some(until) = until {
            builder.push(" AND ts < ").push_bind(until);
        }
        let limit = limit.clamp(1, 500);
        push_cursor(&mut builder, cursor);
        let newer = cursor.is_some_and(|cursor| cursor.direction == CursorDirection::Newer);
        builder.push(if newer {
            " ORDER BY ts ASC, id ASC LIMIT "
        } else {
            " ORDER BY ts DESC, id DESC LIMIT "
        });
        builder.push_bind(limit + 1);
        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut items: Vec<Value> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "ts": row.get::<DateTime<Utc>, _>("ts"),
                    "id": row.get::<Uuid, _>("id"),
                    "actor": row.get::<String, _>("actor"),
                    "action": row.get::<String, _>("action"),
                    "target": row.get::<Option<String>, _>("target"),
                    "detail": row.get::<Option<Value>, _>("detail"),
                    "client_ip": row.get::<Option<String>, _>("client_ip"),
                })
            })
            .collect();
        let more = items.len() as i64 > limit;
        if newer {
            items.truncate(limit as usize);
            items.reverse();
        } else {
            items.truncate(limit as usize);
        }
        Ok(Page {
            items,
            has_more_older: if newer { true } else { more },
            has_more_newer: if newer { more } else { cursor.is_some() },
        })
    }
}

/// Exact IP values use the inet index; partial text remains available for the
/// UI's substring search without turning every valid IP into a table scan.
fn push_ip_filter(builder: &mut QueryBuilder<Postgres>, column: &str, value: &str) {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        builder.push(format!(" AND {column} = ")).push_bind(ip);
    } else {
        builder
            .push(format!(" AND host({column}) ILIKE "))
            .push_bind(format!("%{value}%"));
    }
}

fn push_cursor(builder: &mut QueryBuilder<Postgres>, cursor: Option<QueryCursor>) {
    let Some(cursor) = cursor else {
        return;
    };
    let op = match cursor.direction {
        CursorDirection::Older => "<",
        CursorDirection::Newer => ">",
    };
    builder
        .push(format!(" AND (ts, id) {op} ("))
        .push_bind(cursor.ts)
        .push(", ")
        .push_bind(cursor.id)
        .push(")");
}

fn push_time_filters(builder: &mut QueryBuilder<Postgres>, filter: &TrafficQuery, column: &str) {
    if let Some(since) = filter.since {
        builder.push(format!(" AND {column} >= ")).push_bind(since);
    }
    if let Some(until) = filter.until {
        builder.push(format!(" AND {column} < ")).push_bind(until);
    }
}

fn row_to_transaction(row: &sqlx::postgres::PgRow) -> TransactionListRow {
    TransactionListRow {
        ts: row.get("ts"),
        id: row.get("id"),
        connection_id: row.get("connection_id"),
        client_ip: row.get("client_ip"),
        scheme: row.get("scheme"),
        host: row.get("host"),
        port: row.get("port"),
        method: row.get("method"),
        path: row.get("path"),
        query: row.get("query"),
        http_version: row.get("http_version"),
        status: row.get("status"),
        req_bytes: row.get("req_bytes"),
        resp_bytes: row.get("resp_bytes"),
        duration_us: row.get("duration_us"),
        ttfb_us: row.get("ttfb_us"),
        rule_ids: row.get("rule_ids"),
        action: row.get("action"),
        error: row.get("error"),
        flags: row.get("flags"),
    }
}
