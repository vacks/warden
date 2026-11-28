use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone)]
pub struct HostCertRow {
    pub id: Uuid,
    pub host: String,
    pub usage: String,
    pub name: String,
    pub cert_pem: String,
    pub chain_pem: Option<String>,
    pub key_ciphertext: Vec<u8>,
    pub has_private_key: bool,
    pub enabled: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewHostCert {
    pub host: String,
    pub usage: String,
    pub name: String,
    pub cert_pem: String,
    pub chain_pem: Option<String>,
    pub key_ciphertext: Vec<u8>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

impl Store {
    pub async fn upsert_host_cert(&self, cert: &NewHostCert) -> anyhow::Result<HostCertRow> {
        let row = sqlx::query(
            "INSERT INTO host_certificates (
                host, usage, name, cert_pem, chain_pem, key_ciphertext,
                has_private_key, enabled, not_before, not_after
             ) VALUES ($1, $2, $3, $4, $5, $6, true, true, $7, $8)
             ON CONFLICT (host, usage) DO UPDATE SET
                name = EXCLUDED.name,
                cert_pem = EXCLUDED.cert_pem,
                chain_pem = EXCLUDED.chain_pem,
                key_ciphertext = EXCLUDED.key_ciphertext,
                has_private_key = true,
                enabled = true,
                not_before = EXCLUDED.not_before,
                not_after = EXCLUDED.not_after,
                updated_at = now()
             RETURNING id, host, usage, name, cert_pem, chain_pem, key_ciphertext,
                       has_private_key, enabled, not_before, not_after, created_at, updated_at",
        )
        .bind(&cert.host)
        .bind(&cert.usage)
        .bind(&cert.name)
        .bind(&cert.cert_pem)
        .bind(&cert.chain_pem)
        .bind(&cert.key_ciphertext)
        .bind(cert.not_before)
        .bind(cert.not_after)
        .fetch_one(&self.pool)
        .await?;

        Ok(row_to_host_cert(&row))
    }

    pub async fn list_host_certs(&self) -> anyhow::Result<Vec<HostCertRow>> {
        let rows = sqlx::query(
            "SELECT id, host, usage, name, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, enabled, not_before, not_after, created_at, updated_at
             FROM host_certificates
             ORDER BY usage, host",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_host_cert).collect())
    }

    pub async fn get_host_cert(&self, id: Uuid) -> anyhow::Result<Option<HostCertRow>> {
        let row = sqlx::query(
            "SELECT id, host, usage, name, cert_pem, chain_pem, key_ciphertext,
                    has_private_key, enabled, not_before, not_after, created_at, updated_at
             FROM host_certificates
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_host_cert))
    }

    pub async fn delete_host_cert(&self, id: Uuid) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM host_certificates WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn set_host_cert_enabled(&self, id: Uuid, enabled: bool) -> anyhow::Result<bool> {
        let result = sqlx::query(
            "UPDATE host_certificates SET enabled = $2, updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn row_to_host_cert(row: &sqlx::postgres::PgRow) -> HostCertRow {
    HostCertRow {
        id: row.get("id"),
        host: row.get("host"),
        usage: row.get("usage"),
        name: row.get("name"),
        cert_pem: row.get("cert_pem"),
        chain_pem: row.get("chain_pem"),
        key_ciphertext: row.get("key_ciphertext"),
        has_private_key: row.get("has_private_key"),
        enabled: row.get("enabled"),
        not_before: row.get("not_before"),
        not_after: row.get("not_after"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
