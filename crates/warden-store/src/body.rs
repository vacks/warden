use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::Store;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewBody {
    pub ts: DateTime<Utc>,
    pub id: Uuid,
    pub transaction_id: Uuid,
    pub direction: i16,
    pub wire_size: i64,
    pub decoded_size: Option<i64>,
    pub content_type: Option<String>,
    pub detected_mime: Option<String>,
    pub charset: Option<String>,
    pub content_encoding: Option<String>,
    pub is_text: bool,
    pub sha256: Vec<u8>,
    pub object_key: Option<String>,
    pub preview: Option<String>,
    pub truncated: bool,
    pub omitted: bool,
    pub skip_reason: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct BodySummary {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub transaction_id: Uuid,
    pub direction: i16,
    pub wire_size: i64,
    pub decoded_size: Option<i64>,
    pub content_type: Option<String>,
    pub detected_mime: Option<String>,
    pub charset: Option<String>,
    pub content_encoding: Option<String>,
    pub is_text: bool,
    pub sha256_hex: String,
    pub object_key: Option<String>,
    pub preview: Option<String>,
    pub truncated: bool,
    pub omitted: bool,
    pub skip_reason: Option<String>,
    pub expires_at: DateTime<Utc>,
}

impl Store {
    pub async fn insert_body(&self, body: &NewBody) -> anyhow::Result<()> {
        self.insert_bodies(std::slice::from_ref(body)).await
    }

    pub async fn insert_bodies(&self, bodies: &[NewBody]) -> anyhow::Result<()> {
        self.insert_bodies_inner(bodies, false).await
    }

    /// Replay path: duplicate rows are ignored so a crash after commit and
    /// before WAL deletion cannot fail the whole batch.
    pub async fn insert_bodies_replay(&self, bodies: &[NewBody]) -> anyhow::Result<()> {
        self.insert_bodies_inner(bodies, true).await
    }

    async fn insert_bodies_inner(
        &self,
        bodies: &[NewBody],
        idempotent: bool,
    ) -> anyhow::Result<()> {
        if bodies.is_empty() {
            return Ok(());
        }
        // COPY has per-statement setup cost; for a small number of large-body
        // rows a plain multi-row INSERT is faster. COPY wins once the batch is
        // dominated by many small body rows.
        if !idempotent && bodies.len() >= 256 {
            return self.copy_bodies(bodies).await;
        }
        let mut query: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO bodies (
                ts, id, transaction_id, direction, wire_size, decoded_size,
                content_type, detected_mime, charset, content_encoding, is_text,
                sha256, object_key, preview, truncated, omitted, skip_reason, expires_at
             ) ",
        );
        query.push_values(bodies, |mut row, body| {
            row.push_bind(body.ts)
                .push_bind(body.id)
                .push_bind(body.transaction_id)
                .push_bind(body.direction)
                .push_bind(body.wire_size)
                .push_bind(body.decoded_size)
                .push_bind(body.content_type.clone())
                .push_bind(body.detected_mime.clone())
                .push_bind(body.charset.clone())
                .push_bind(body.content_encoding.clone())
                .push_bind(body.is_text)
                .push_bind(body.sha256.clone())
                .push_bind(body.object_key.clone())
                .push_bind(body.preview.clone())
                .push_bind(body.truncated)
                .push_bind(body.omitted)
                .push_bind(body.skip_reason.clone())
                .push_bind(body.expires_at);
        });
        if idempotent {
            query.push(" ON CONFLICT DO NOTHING");
        }
        query.build().execute(&self.pool).await?;
        Ok(())
    }

    async fn copy_bodies(&self, bodies: &[NewBody]) -> anyhow::Result<()> {
        use std::fmt::Write as _;

        let mut data = String::with_capacity(bodies.len() * 256);
        for body in bodies {
            writeln!(
                data,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                crate::copy::timestamp(body.ts),
                body.id,
                body.transaction_id,
                body.direction,
                body.wire_size,
                crate::copy::opt_i64(body.decoded_size),
                crate::copy::opt_string(body.content_type.as_ref()),
                crate::copy::opt_string(body.detected_mime.as_ref()),
                crate::copy::opt_string(body.charset.as_ref()),
                crate::copy::opt_string(body.content_encoding.as_ref()),
                crate::copy::boolean(body.is_text),
                crate::copy::bytea(&body.sha256),
                crate::copy::opt_string(body.object_key.as_ref()),
                crate::copy::opt_string(body.preview.as_ref()),
                crate::copy::boolean(body.truncated),
                crate::copy::boolean(body.omitted),
                crate::copy::opt_string(body.skip_reason.as_ref()),
                crate::copy::timestamp(body.expires_at),
            )?;
        }

        let mut tx = self.pool.begin().await?;
        let mut copy = tx
            .copy_in_raw(
                "COPY bodies (
                    ts, id, transaction_id, direction, wire_size, decoded_size,
                    content_type, detected_mime, charset, content_encoding, is_text,
                    sha256, object_key, preview, truncated, omitted, skip_reason, expires_at
                 ) FROM STDIN WITH (FORMAT text, NULL '\\N')",
            )
            .await?;
        copy.send(data.as_bytes()).await?;
        copy.finish().await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn body_object_keys(&self) -> anyhow::Result<Vec<String>> {
        let rows = sqlx::query_scalar::<_, String>(
            "SELECT object_key FROM bodies WHERE object_key IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn bodies_for_transaction(
        &self,
        transaction_id: Uuid,
        ts: DateTime<Utc>,
    ) -> anyhow::Result<Vec<BodySummary>> {
        let rows = sqlx::query(
            "SELECT id, ts, transaction_id, direction, wire_size, decoded_size,
                    content_type, detected_mime, charset, content_encoding, is_text,
                    sha256, object_key, preview, truncated, omitted, skip_reason, expires_at
             FROM bodies
             WHERE transaction_id = $1 AND ts = $2
             ORDER BY direction",
        )
        .bind(transaction_id)
        .bind(ts)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_summary).collect())
    }

    pub async fn get_body(
        &self,
        id: Uuid,
        ts: DateTime<Utc>,
    ) -> anyhow::Result<Option<BodySummary>> {
        let row = sqlx::query(
            "SELECT id, ts, transaction_id, direction, wire_size, decoded_size,
                    content_type, detected_mime, charset, content_encoding, is_text,
                    sha256, object_key, preview, truncated, omitted, skip_reason, expires_at
             FROM bodies
             WHERE ts = $1 AND id = $2",
        )
        .bind(ts)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_summary))
    }

    /// Deletes expired body rows and returns object keys that are no longer
    /// referenced by any remaining row. Content-addressed objects are shared
    /// by identical bodies, so deleting files for every expired row would
    /// destroy data still referenced by unexpired transactions.
    pub async fn delete_bodies_before(&self, cutoff: DateTime<Utc>) -> anyhow::Result<Vec<String>> {
        // Inline previews live in transaction_details and therefore follow the
        // metadata retention window by default. Clear them with the body
        // window so "body days" still controls how long body text is kept.
        let inline = sqlx::query(
            "UPDATE transaction_details
             SET inline_bodies = NULL
             WHERE ts < $1 AND inline_bodies IS NOT NULL",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if inline > 0 {
            tracing::info!(rows = inline, "inline body previews expired");
        }
        let rows = sqlx::query(
            "WITH deleted AS (
                 DELETE FROM bodies WHERE ts < $1 RETURNING object_key
             )
             SELECT DISTINCT object_key
             FROM deleted
             WHERE object_key IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM bodies b
                   WHERE b.object_key = deleted.object_key
                     AND b.ts >= $1
               )",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;
        let _ = self.drop_empty_old_partitions("bodies", cutoff).await;
        Ok(rows
            .iter()
            .filter_map(|row| row.get::<Option<String>, _>("object_key"))
            .collect())
    }
}

fn row_to_summary(row: &sqlx::postgres::PgRow) -> BodySummary {
    let sha256: Vec<u8> = row.get("sha256");
    BodySummary {
        id: row.get("id"),
        ts: row.get("ts"),
        transaction_id: row.get("transaction_id"),
        direction: row.get("direction"),
        wire_size: row.get("wire_size"),
        decoded_size: row.get("decoded_size"),
        content_type: row.get("content_type"),
        detected_mime: row.get("detected_mime"),
        charset: row.get("charset"),
        content_encoding: row.get("content_encoding"),
        is_text: row.get("is_text"),
        sha256_hex: hex::encode(sha256),
        object_key: row.get("object_key"),
        preview: row.get("preview"),
        truncated: row.get("truncated"),
        omitted: row.get("omitted"),
        skip_reason: row.get("skip_reason"),
        expires_at: row.get("expires_at"),
    }
}
