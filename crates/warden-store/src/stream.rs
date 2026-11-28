use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::Store;
use crate::query::{CursorDirection, Page, QueryCursor};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewStream {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub connection_id: Option<Uuid>,
    pub transaction_id: Option<Uuid>,
    pub protocol: String,
    pub host: Option<String>,
    pub path: Option<String>,
    pub mode: String,
    pub status: Option<String>,
    pub error: Option<String>,
    pub grpc_status: Option<String>,
    pub trailers: Option<Value>,
    pub rule_ids: Option<Vec<Uuid>>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub messages_up: i64,
    pub messages_down: i64,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub close_code: Option<String>,
    pub truncated: bool,
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub async fn recent_streams(
        &self,
        limit: i64,
        cursor: Option<QueryCursor>,
        protocol: Option<&str>,
        host: Option<&str>,
        client_ip: Option<&str>,
        server_ip: Option<&str>,
        status: Option<&str>,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Page<Value>> {
        let limit = limit.clamp(1, 500);
        let mut builder: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "SELECT s.ts, s.id, s.connection_id, s.transaction_id, s.protocol, s.host, s.path, s.mode,
                    s.status, s.error, s.grpc_status, s.trailers, s.rule_ids, s.started_at, s.ended_at,
                    s.messages_up, s.messages_down, s.bytes_up, s.bytes_down, s.close_code, s.truncated,
                    host(c.client_ip) AS client_ip, c.client_port,
                    host(c.server_ip) AS server_ip, c.server_port
             FROM streams s LEFT JOIN connections c ON c.id = s.connection_id
             WHERE 1=1",
        );
        if let Some(protocol) = protocol {
            builder
                .push(" AND s.protocol = ")
                .push_bind(protocol.to_string());
        }
        if let Some(host) = host {
            builder
                .push(" AND s.host ILIKE ")
                .push_bind(format!("%{host}%"));
        }
        if let Some(client_ip) = client_ip {
            push_ip_filter(&mut builder, "c.client_ip", client_ip);
        }
        if let Some(server_ip) = server_ip {
            push_ip_filter(&mut builder, "c.server_ip", server_ip);
        }
        if let Some(status) = status {
            builder
                .push(" AND s.status = ")
                .push_bind(status.to_string());
        }
        if let Some(since) = since {
            builder.push(" AND s.ts >= ").push_bind(since);
        }
        if let Some(until) = until {
            builder.push(" AND s.ts < ").push_bind(until);
        }
        if let Some(cursor) = cursor {
            let op = match cursor.direction {
                CursorDirection::Older => "<",
                CursorDirection::Newer => ">",
            };
            builder
                .push(format!(" AND (s.ts, s.id) {op} ("))
                .push_bind(cursor.ts)
                .push(", ")
                .push_bind(cursor.id)
                .push(")");
        }
        let newer = cursor.is_some_and(|cursor| cursor.direction == CursorDirection::Newer);
        builder.push(if newer {
            " ORDER BY s.ts ASC, s.id ASC LIMIT "
        } else {
            " ORDER BY s.ts DESC, s.id DESC LIMIT "
        });
        builder.push_bind(limit + 1);
        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut items: Vec<Value> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "ts": row.get::<DateTime<Utc>, _>("ts"),
                    "id": row.get::<Uuid, _>("id"),
                    "connection_id": row.get::<Option<Uuid>, _>("connection_id"),
                    "transaction_id": row.get::<Option<Uuid>, _>("transaction_id"),
                    "protocol": row.get::<String, _>("protocol"),
                    "host": row.get::<Option<String>, _>("host"),
                    "path": row.get::<Option<String>, _>("path"),
                    "mode": row.get::<String, _>("mode"),
                    "status": row.get::<Option<String>, _>("status"),
                    "error": row.get::<Option<String>, _>("error"),
                    "grpc_status": row.get::<Option<String>, _>("grpc_status"),
                    "trailers": row.get::<Option<Value>, _>("trailers"),
                    "rule_ids": row.get::<Option<Vec<Uuid>>, _>("rule_ids"),
                    "started_at": row.get::<DateTime<Utc>, _>("started_at"),
                    "ended_at": row.get::<Option<DateTime<Utc>>, _>("ended_at"),
                    "messages_up": row.get::<i64, _>("messages_up"),
                    "messages_down": row.get::<i64, _>("messages_down"),
                    "bytes_up": row.get::<i64, _>("bytes_up"),
                    "bytes_down": row.get::<i64, _>("bytes_down"),
                    "close_code": row.get::<Option<String>, _>("close_code"),
                    "truncated": row.get::<bool, _>("truncated"),
                    "client_ip": row.get::<Option<String>, _>("client_ip"),
                    "client_port": row.get::<Option<i32>, _>("client_port"),
                    "server_ip": row.get::<Option<String>, _>("server_ip"),
                    "server_port": row.get::<Option<i32>, _>("server_port"),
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
}

fn push_ip_filter(builder: &mut sqlx::QueryBuilder<sqlx::Postgres>, column: &str, value: &str) {
    use std::net::IpAddr;
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        builder.push(format!(" AND {column} = ")).push_bind(ip);
    } else {
        builder
            .push(format!(" AND host({column}) ILIKE "))
            .push_bind(format!("%{value}%"));
    }
}

impl Store {
    /// Correct a gRPC stream's request-message count after the request body
    /// finishes, which can happen after the response stream is recorded.
    pub async fn update_stream_messages_up(
        &self,
        transaction_id: uuid::Uuid,
        messages_up: i64,
    ) -> anyhow::Result<u64> {
        let result = sqlx::query(
            "UPDATE streams SET messages_up = GREATEST(messages_up, $2)
             WHERE transaction_id = $1",
        )
        .bind(transaction_id)
        .bind(messages_up)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}
