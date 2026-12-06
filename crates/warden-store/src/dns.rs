use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone)]
pub struct DnsPolicyRow {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_json: Value,
    pub action: String,
    pub params: Value,
    pub audit: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewDnsPolicy {
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_json: Value,
    pub action: String,
    pub params: Value,
    pub audit: bool,
}

#[derive(Debug, Clone)]
pub struct NewDnsQuery {
    pub ts: DateTime<Utc>,
    pub client_ip: IpAddr,
    pub qname: String,
    pub qtype: i32,
    pub action: String,
    pub answers: Option<Value>,
    pub upstream: Option<String>,
    pub latency_us: i32,
    pub cache_hit: bool,
    pub policy_id: Option<Uuid>,
}

impl Store {
    pub async fn dns_policy_revision(&self) -> anyhow::Result<(i64, Option<DateTime<Utc>>)> {
        let row = sqlx::query(
            "SELECT count(*) AS count, max(updated_at) AS updated_at FROM dns_policies",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get("count"), row.get("updated_at")))
    }

    pub async fn list_dns_policies(&self) -> anyhow::Result<Vec<DnsPolicyRow>> {
        let rows = sqlx::query(
            "SELECT id, name, enabled, priority, match, action, params, audit,
                    created_at, updated_at
             FROM dns_policies
             ORDER BY priority, id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_policy).collect())
    }

    pub async fn upsert_dns_policy(
        &self,
        id: Option<Uuid>,
        policy: &NewDnsPolicy,
    ) -> anyhow::Result<Option<DnsPolicyRow>> {
        let row = match id {
            Some(id) => {
                sqlx::query(
                    "UPDATE dns_policies SET
                        name = $2, enabled = $3, priority = $4, match = $5,
                        action = $6, params = $7, audit = $8, updated_at = now()
                     WHERE id = $1
                     RETURNING id, name, enabled, priority, match, action, params, audit,
                               created_at, updated_at",
                )
                .bind(id)
                .bind(&policy.name)
                .bind(policy.enabled)
                .bind(policy.priority)
                .bind(&policy.match_json)
                .bind(&policy.action)
                .bind(&policy.params)
                .bind(policy.audit)
                .fetch_optional(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "INSERT INTO dns_policies (
                        name, enabled, priority, match, action, params, audit
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     RETURNING id, name, enabled, priority, match, action, params, audit,
                               created_at, updated_at",
                )
                .bind(&policy.name)
                .bind(policy.enabled)
                .bind(policy.priority)
                .bind(&policy.match_json)
                .bind(&policy.action)
                .bind(&policy.params)
                .bind(policy.audit)
                .fetch_optional(&self.pool)
                .await?
            }
        };
        Ok(row.as_ref().map(row_to_policy))
    }

    pub async fn delete_dns_policy(&self, id: Uuid) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM dns_policies WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn insert_dns_queries(&self, queries: &[NewDnsQuery]) -> anyhow::Result<()> {
        if queries.is_empty() {
            return Ok(());
        }
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO dns_queries (
                ts, client_ip, qname, qtype, action, answers, upstream,
                latency_us, cache_hit, policy_id
             ) ",
        );
        qb.push_values(queries, |mut b, query| {
            b.push_bind(query.ts)
                .push_bind(query.client_ip)
                .push_bind(query.qname.clone())
                .push_bind(query.qtype)
                .push_bind(query.action.clone())
                .push_bind(query.answers.clone())
                .push_bind(query.upstream.clone())
                .push_bind(query.latency_us)
                .push_bind(query.cache_hit)
                .push_bind(query.policy_id);
        });
        qb.build().execute(&self.pool).await?;
        Ok(())
    }

    pub async fn recent_dns_queries(&self, limit: i64) -> anyhow::Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT ts, client_ip::text AS client_ip, qname, qtype, action, answers,
                    upstream, latency_us, cache_hit
             FROM dns_queries
             ORDER BY ts DESC
             LIMIT $1",
        )
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "ts": row.get::<DateTime<Utc>, _>("ts"),
                    "client_ip": row.get::<String, _>("client_ip"),
                    "qname": row.get::<String, _>("qname"),
                    "qtype": row.get::<i32, _>("qtype"),
                    "action": row.get::<String, _>("action"),
                    "answers": row.get::<Option<Value>, _>("answers"),
                    "upstream": row.get::<Option<String>, _>("upstream"),
                    "latency_us": row.get::<i32, _>("latency_us"),
                    "cache_hit": row.get::<bool, _>("cache_hit"),
                })
            })
            .collect())
    }
}

fn row_to_policy(row: &sqlx::postgres::PgRow) -> DnsPolicyRow {
    DnsPolicyRow {
        id: row.get("id"),
        name: row.get("name"),
        enabled: row.get("enabled"),
        priority: row.get("priority"),
        match_json: row.get("match"),
        action: row.get("action"),
        params: row.get("params"),
        audit: row.get("audit"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
