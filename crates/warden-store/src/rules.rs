use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone)]
pub struct RuleRow {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub phase: String,
    pub match_json: Value,
    pub actions_json: Value,
    pub stop: bool,
    pub audit: bool,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewRule {
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub phase: String,
    pub match_json: Value,
    pub actions_json: Value,
    pub stop: bool,
    pub audit: bool,
}

#[derive(Debug, Clone)]
pub struct RuleGroupRow {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub members: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesRevision {
    pub rule_count: i64,
    pub version_sum: i64,
    pub rules_updated_at: Option<DateTime<Utc>>,
    pub group_count: i64,
    pub groups_updated_at: Option<DateTime<Utc>>,
}

impl Store {
    pub async fn rules_revision(&self) -> anyhow::Result<RulesRevision> {
        let rule = sqlx::query(
            "SELECT count(*) AS count,
                    coalesce(sum(version), 0)::bigint AS version_sum,
                    max(updated_at) AS updated_at
             FROM rules",
        )
        .fetch_one(&self.pool)
        .await?;
        let group =
            sqlx::query("SELECT count(*) AS count, max(updated_at) AS updated_at FROM rule_groups")
                .fetch_one(&self.pool)
                .await?;
        Ok(RulesRevision {
            rule_count: rule.get("count"),
            version_sum: rule.get("version_sum"),
            rules_updated_at: rule.get("updated_at"),
            group_count: group.get("count"),
            groups_updated_at: group.get("updated_at"),
        })
    }

    pub async fn list_rules(&self) -> anyhow::Result<Vec<RuleRow>> {
        let rows = sqlx::query(
            "SELECT id, name, enabled, priority, phase, match, actions, stop, audit, version,
                    created_at, updated_at
             FROM rules
             ORDER BY priority, id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_rule).collect())
    }

    pub async fn upsert_rule(
        &self,
        id: Option<Uuid>,
        rule: &NewRule,
    ) -> anyhow::Result<Option<RuleRow>> {
        let row = match id {
            Some(id) => {
                sqlx::query(
                    "UPDATE rules SET
                        name = $2, enabled = $3, priority = $4, phase = $5,
                        match = $6, actions = $7, stop = $8, audit = $9,
                        version = version + 1, updated_at = now()
                     WHERE id = $1
                     RETURNING id, name, enabled, priority, phase, match, actions, stop,
                               audit, version, created_at, updated_at",
                )
                .bind(id)
                .bind(&rule.name)
                .bind(rule.enabled)
                .bind(rule.priority)
                .bind(&rule.phase)
                .bind(&rule.match_json)
                .bind(&rule.actions_json)
                .bind(rule.stop)
                .bind(rule.audit)
                .fetch_optional(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "INSERT INTO rules (
                        name, enabled, priority, phase, match, actions, stop, audit
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                     RETURNING id, name, enabled, priority, phase, match, actions, stop,
                               audit, version, created_at, updated_at",
                )
                .bind(&rule.name)
                .bind(rule.enabled)
                .bind(rule.priority)
                .bind(&rule.phase)
                .bind(&rule.match_json)
                .bind(&rule.actions_json)
                .bind(rule.stop)
                .bind(rule.audit)
                .fetch_optional(&self.pool)
                .await?
            }
        };
        Ok(row.as_ref().map(row_to_rule))
    }

    pub async fn set_rule_enabled(
        &self,
        id: Uuid,
        enabled: bool,
    ) -> anyhow::Result<Option<RuleRow>> {
        let row = sqlx::query(
            "UPDATE rules SET enabled = $2, updated_at = now()
             WHERE id = $1
             RETURNING id, name, enabled, priority, phase, match, actions, stop,
                       audit, version, created_at, updated_at",
        )
        .bind(id)
        .bind(enabled)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_rule))
    }

    pub async fn delete_rule(&self, id: Uuid) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM rules WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn list_rule_groups(&self) -> anyhow::Result<Vec<RuleGroupRow>> {
        let groups = sqlx::query(
            "SELECT g.id, g.name, g.kind, g.description, g.created_at, g.updated_at,
                    COALESCE(
                        array_agg(m.value ORDER BY m.value)
                            FILTER (WHERE m.value IS NOT NULL),
                        '{}'
                    ) AS members
             FROM rule_groups g
             LEFT JOIN group_members m ON m.group_id = g.id
             GROUP BY g.id
             ORDER BY g.kind, g.name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(groups
            .iter()
            .map(|group| RuleGroupRow {
                id: group.get("id"),
                name: group.get("name"),
                kind: group.get("kind"),
                description: group.get("description"),
                members: group.get("members"),
                created_at: group.get("created_at"),
                updated_at: group.get("updated_at"),
            })
            .collect())
    }

    pub async fn upsert_rule_group(
        &self,
        id: Option<Uuid>,
        name: &str,
        kind: &str,
        description: Option<&str>,
        members: &[String],
    ) -> anyhow::Result<Option<RuleGroupRow>> {
        let mut tx = self.pool.begin().await?;
        let group_id = match id {
            Some(id) => {
                let result = sqlx::query(
                    "UPDATE rule_groups SET
                        name = $2, kind = $3, description = $4, updated_at = now()
                     WHERE id = $1",
                )
                .bind(id)
                .bind(name)
                .bind(kind)
                .bind(description)
                .execute(&mut *tx)
                .await?;
                if result.rows_affected() == 0 {
                    tx.rollback().await?;
                    return Ok(None);
                }
                id
            }
            None => {
                let id: Uuid = sqlx::query_scalar(
                    "INSERT INTO rule_groups (name, kind, description)
                     VALUES ($1, $2, $3) RETURNING id",
                )
                .bind(name)
                .bind(kind)
                .bind(description)
                .fetch_one(&mut *tx)
                .await?;
                id
            }
        };

        sqlx::query("DELETE FROM group_members WHERE group_id = $1")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        if !members.is_empty() {
            let mut query =
                QueryBuilder::<Postgres>::new("INSERT INTO group_members (group_id, value) ");
            query.push_values(members, |mut row, member| {
                row.push_bind(group_id).push_bind(member);
            });
            query.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;

        let created_at: DateTime<Utc> =
            sqlx::query_scalar("SELECT created_at FROM rule_groups WHERE id = $1")
                .bind(group_id)
                .fetch_one(&self.pool)
                .await?;
        let updated_at: DateTime<Utc> =
            sqlx::query_scalar("SELECT updated_at FROM rule_groups WHERE id = $1")
                .bind(group_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(Some(RuleGroupRow {
            id: group_id,
            name: name.to_string(),
            kind: kind.to_string(),
            description: description.map(str::to_owned),
            members: members.to_vec(),
            created_at,
            updated_at,
        }))
    }

    pub async fn delete_rule_group(&self, id: Uuid) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM rule_groups WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn row_to_rule(row: &sqlx::postgres::PgRow) -> RuleRow {
    RuleRow {
        id: row.get("id"),
        name: row.get("name"),
        enabled: row.get("enabled"),
        priority: row.get("priority"),
        phase: row.get("phase"),
        match_json: row.get("match"),
        actions_json: row.get("actions"),
        stop: row.get("stop"),
        audit: row.get("audit"),
        version: row.get("version"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
