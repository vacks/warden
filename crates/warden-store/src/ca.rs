use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone)]
pub struct CaRow {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub key_type: Option<String>,
    pub cert_pem: String,
    pub chain_pem: Option<String>,
    pub key_ciphertext: Option<Vec<u8>>,
    pub has_private_key: bool,
    pub is_active: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewCa {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub key_type: Option<String>,
    pub cert_pem: String,
    pub chain_pem: Option<String>,
    pub key_ciphertext: Option<Vec<u8>>,
    pub has_private_key: bool,
    pub is_active: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

impl Store {
    pub async fn insert_ca(&self, ca: &NewCa) -> anyhow::Result<CaRow> {
        let row = sqlx::query(
            "INSERT INTO ca (
                name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                has_private_key, is_active, not_before, not_after
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             RETURNING id, name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                       has_private_key, is_active, not_before, not_after, created_at",
        )
        .bind(&ca.name)
        .bind(&ca.kind)
        .bind(&ca.source)
        .bind(&ca.key_type)
        .bind(&ca.cert_pem)
        .bind(&ca.chain_pem)
        .bind(&ca.key_ciphertext)
        .bind(ca.has_private_key)
        .bind(ca.is_active)
        .bind(ca.not_before)
        .bind(ca.not_after)
        .fetch_one(&self.pool)
        .await?;

        Ok(row_to_ca(&row))
    }

    pub async fn list_cas(&self) -> anyhow::Result<Vec<CaRow>> {
        let rows = sqlx::query(
            "SELECT id, name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, is_active, not_before, not_after, created_at
             FROM ca
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_ca).collect())
    }

    pub async fn get_ca(&self, id: Uuid) -> anyhow::Result<Option<CaRow>> {
        let row = sqlx::query(
            "SELECT id, name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, is_active, not_before, not_after, created_at
             FROM ca
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.as_ref().map(row_to_ca))
    }

    pub async fn active_ca(&self) -> anyhow::Result<Option<CaRow>> {
        let row = sqlx::query(
            "SELECT id, name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, is_active, not_before, not_after, created_at
             FROM ca
             WHERE is_active
             LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.as_ref().map(row_to_ca))
    }

    pub async fn delete_ca(&self, id: Uuid) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM ca WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Activates a CA that has a private key. Deactivates every other CA atomically.
    pub async fn activate_ca(&self, id: Uuid) -> anyhow::Result<CaRow> {
        let mut tx = self.pool.begin().await?;

        let eligible = sqlx::query_scalar::<_, bool>(
            "SELECT has_private_key FROM ca WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        match eligible {
            None => anyhow::bail!("CA not found"),
            Some(false) => anyhow::bail!("CA has no private key and cannot sign certificates"),
            Some(true) => {}
        }

        sqlx::query("UPDATE ca SET is_active = false WHERE is_active")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE ca SET is_active = true WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        let row = sqlx::query(
            "SELECT id, name, kind, source, key_type, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, is_active, not_before, not_after, created_at
             FROM ca
             WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(row_to_ca(&row))
    }
}

fn row_to_ca(row: &sqlx::postgres::PgRow) -> CaRow {
    CaRow {
        id: row.get("id"),
        name: row.get("name"),
        kind: row.get("kind"),
        source: row.get("source"),
        key_type: row.get("key_type"),
        cert_pem: row.get("cert_pem"),
        chain_pem: row.get("chain_pem"),
        key_ciphertext: row.get("key_ciphertext"),
        has_private_key: row.get("has_private_key"),
        is_active: row.get("is_active"),
        not_before: row.get("not_before"),
        not_after: row.get("not_after"),
        created_at: row.get("created_at"),
    }
}
