use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub expires_at: DateTime<Utc>,
    /// Hash of the token that authenticated this session, used to re-check
    /// revocation on long-lived WebSocket connections.
    pub session_hash: Vec<u8>,
}

impl Store {
    pub async fn user_count(&self) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        role: &str,
    ) -> anyhow::Result<UserRow> {
        let row = sqlx::query(
            "INSERT INTO users (username, password_hash, role)
             VALUES ($1, $2, $3)
             RETURNING id, username, password_hash, role, enabled, created_at, last_login_at",
        )
        .bind(username)
        .bind(password_hash)
        .bind(role)
        .fetch_one(&self.pool)
        .await?;
        Ok(row_to_user(&row))
    }

    pub async fn find_user_by_username(&self, username: &str) -> anyhow::Result<Option<UserRow>> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, role, enabled, created_at, last_login_at
             FROM users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_user))
    }

    pub async fn update_password_hash(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(user_id)
            .bind(password_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn revoke_user_sessions(&self, user_id: Uuid) -> anyhow::Result<()> {
        sqlx::query("UPDATE refresh_tokens SET revoked = true WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_last_login(&self, user_id: Uuid) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn insert_session(
        &self,
        user_id: Uuid,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
             VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(token_hash)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn find_session(&self, token_hash: &[u8]) -> anyhow::Result<Option<SessionUser>> {
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, rt.expires_at, rt.token_hash
             FROM refresh_tokens rt
             JOIN users u ON u.id = rt.user_id
             WHERE rt.token_hash = $1
               AND rt.revoked = false
               AND rt.expires_at > now()
               AND u.enabled = true",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| SessionUser {
            id: row.get("id"),
            username: row.get("username"),
            role: row.get("role"),
            expires_at: row.get("expires_at"),
            session_hash: row.get("token_hash"),
        }))
    }

    pub async fn revoke_session(&self, token_hash: &[u8]) -> anyhow::Result<()> {
        sqlx::query("UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn prune_sessions(&self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM refresh_tokens WHERE expires_at < now() - interval '7 days'")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_setting(&self, key: &str) -> anyhow::Result<Option<serde_json::Value>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_setting(&self, key: &str, value: &serde_json::Value) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn write_audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        detail: Option<&serde_json::Value>,
        client_ip: Option<std::net::IpAddr>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, detail, client_ip)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(detail)
        .bind(client_ip)
        .execute(&self.pool)
        .await?;
        Ok(())
    }


}

fn row_to_user(row: &sqlx::postgres::PgRow) -> UserRow {
    UserRow {
        id: row.get("id"),
        username: row.get("username"),
        password_hash: row.get("password_hash"),
        role: row.get("role"),
        enabled: row.get("enabled"),
        created_at: row.get("created_at"),
        last_login_at: row.get("last_login_at"),
    }
}
