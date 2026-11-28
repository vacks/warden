use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use chrono::{Duration, Utc};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;
use warden_store::{
    CaptureBatch, CursorDirection, NewBody, NewTransaction, QueryCursor, Store, TrafficQuery,
};

/// The integration tests share one database and truncate the same tables, so
/// they must not run concurrently with each other.
static TEST_DB_LOCK: Mutex<()> = Mutex::const_new(());

async fn test_store() -> Option<(Store, MutexGuard<'static, ()>)> {
    let url = std::env::var("WARDEN_TEST_DATABASE_URL").ok()?;
    let guard = TEST_DB_LOCK.lock().await;
    let store = Store::connect(
        &url,
        4,
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("migrations"),
    )
    .await
    .expect("connect test database");
    store.migrate().await.expect("run migrations");
    store.ensure_partitions(2).await.expect("ensure partitions");
    Some((store, guard))
}

fn transaction(ts: chrono::DateTime<Utc>, host: &str) -> NewTransaction {
    NewTransaction {
        ts,
        id: Uuid::now_v7(),
        connection_id: None,
        client_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        scheme: "https".to_string(),
        host: host.to_string(),
        port: 443,
        method: "GET".to_string(),
        path: "/".to_string(),
        query: None,
        http_version: Some("HTTP/2.0".to_string()),
        status: Some(200),
        req_bytes: 10,
        resp_bytes: 20,
        duration_us: Some(1),
        ttfb_us: Some(1),
        rule_ids: None,
        action: Some("allow".to_string()),
        error: None,
        flags: 0,
    }
}

#[tokio::test]
async fn keyset_pagination_and_shared_body_retention() {
    let Some((store, _guard)) = test_store().await else {
        eprintln!("WARDEN_TEST_DATABASE_URL not set; skipping PostgreSQL integration test");
        return;
    };
    sqlx::query(
        "TRUNCATE TABLE stream_messages, streams, bodies, transaction_details,
         transactions, connections, dns_queries",
    )
    .execute(store.pool())
    .await
    .expect("clean capture tables");

    let now = Utc::now();
    let mut batch = CaptureBatch::default();
    for index in 0..40 {
        batch
            .transactions
            .push(transaction(now - Duration::seconds(index), "example.test"));
    }
    store
        .insert_capture_batch(&batch)
        .await
        .expect("insert transactions");

    let first = store
        .query_transactions(&TrafficQuery {
            limit: Some(15),
            ..TrafficQuery::default()
        })
        .await
        .expect("first page");
    assert_eq!(first.items.len(), 15);
    assert!(first.has_more_older);
    let last = first.items.last().expect("first page row");
    let second = store
        .query_transactions(&TrafficQuery {
            limit: Some(15),
            cursor: Some(QueryCursor {
                ts: last.ts,
                id: last.id,
                direction: CursorDirection::Older,
            }),
            ..TrafficQuery::default()
        })
        .await
        .expect("second page");
    assert_eq!(second.items.len(), 15);
    assert!(
        first
            .items
            .iter()
            .all(|row| second.items.iter().all(|other| other.id != row.id)),
        "cursor pages must not overlap"
    );

    // "Load newer" from row 30 must return rows 15..29 (newest-first),
    // including row 29, the row immediately adjacent to the cursor.
    let newer_cursor_row = &batch.transactions[30];
    let newer = store
        .query_transactions(&TrafficQuery {
            limit: Some(15),
            cursor: Some(QueryCursor {
                ts: newer_cursor_row.ts,
                id: newer_cursor_row.id,
                direction: CursorDirection::Newer,
            }),
            ..TrafficQuery::default()
        })
        .await
        .expect("newer page");
    assert_eq!(newer.items.len(), 15);
    assert_eq!(newer.items[0].id, batch.transactions[15].id);
    assert_eq!(newer.items[14].id, batch.transactions[29].id);
    assert!(newer.has_more_newer);

    let key = format!("aa/bb/{}", "ab".repeat(32));
    let old = NewBody {
        ts: now - Duration::hours(2),
        id: Uuid::now_v7(),
        transaction_id: batch.transactions[0].id,
        direction: 1,
        wire_size: 2,
        decoded_size: None,
        content_type: Some("text/plain".to_string()),
        detected_mime: Some("text/plain".to_string()),
        charset: None,
        content_encoding: None,
        is_text: true,
        sha256: vec![0xab; 32],
        object_key: Some(key.clone()),
        preview: Some("old".to_string()),
        truncated: false,
        omitted: false,
        skip_reason: None,
        expires_at: now - Duration::hours(1),
    };
    let mut fresh = old.clone();
    fresh.id = Uuid::now_v7();
    fresh.ts = now;
    fresh.expires_at = now + Duration::days(7);
    store.insert_body(&old).await.expect("insert old body");
    store.insert_body(&fresh).await.expect("insert fresh body");

    let keys = store
        .delete_bodies_before(now - Duration::hours(1))
        .await
        .expect("delete old bodies");
    assert!(
        keys.is_empty(),
        "a shared object must survive while a fresh row references it"
    );

    let mut omitted = old.clone();
    omitted.id = Uuid::now_v7();
    omitted.object_key = None;
    omitted.omitted = true;
    store
        .insert_body(&omitted)
        .await
        .expect("insert omitted body");

    let keys = store
        .delete_bodies_before(now + Duration::hours(1))
        .await
        .expect("delete remaining bodies");
    assert_eq!(keys, vec![key]);
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM bodies")
        .fetch_one(store.pool())
        .await
        .expect("count bodies");
    assert_eq!(remaining, 0, "rows without an object key must also expire");

    sqlx::query(
        "TRUNCATE TABLE stream_messages, streams, bodies, transaction_details,
         transactions, connections, dns_queries",
    )
    .execute(store.pool())
    .await
    .expect("clean capture tables");
}

#[tokio::test]
async fn capture_and_body_replay_are_idempotent() {
    let Some((store, _guard)) = test_store().await else {
        eprintln!("WARDEN_TEST_DATABASE_URL not set; skipping PostgreSQL integration test");
        return;
    };
    sqlx::query(
        "TRUNCATE TABLE stream_messages, streams, bodies, transaction_details,
         transactions, connections, dns_queries",
    )
    .execute(store.pool())
    .await
    .expect("clean capture tables");

    let now = Utc::now();
    let transaction = transaction(now, "idempotent.test");
    let mut batch = CaptureBatch::default();
    batch.transactions.push(transaction.clone());
    batch.details.push(warden_store::NewTransactionDetails {
        ts: transaction.ts,
        transaction_id: transaction.id,
        req_headers: None,
        resp_headers: None,
        trailers: None,
        tls: None,
        timings: None,
        inline_bodies: None,
    });
    store
        .insert_capture_batch(&batch)
        .await
        .expect("insert batch");
    store
        .insert_capture_batch_replay(&batch)
        .await
        .expect("replay batch");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM transactions WHERE id = $1")
        .bind(transaction.id)
        .fetch_one(store.pool())
        .await
        .expect("count transactions");
    assert_eq!(count, 1);

    let body = NewBody {
        ts: now,
        id: Uuid::now_v7(),
        transaction_id: transaction.id,
        direction: 2,
        wire_size: 1,
        decoded_size: Some(1),
        content_type: Some("text/plain".to_string()),
        detected_mime: Some("text/plain".to_string()),
        charset: None,
        content_encoding: None,
        is_text: true,
        sha256: vec![0; 32],
        object_key: None,
        preview: Some("x".to_string()),
        truncated: false,
        omitted: false,
        skip_reason: None,
        expires_at: now + Duration::days(1),
    };
    store
        .insert_bodies(std::slice::from_ref(&body))
        .await
        .expect("insert body");
    store
        .insert_bodies_replay(std::slice::from_ref(&body))
        .await
        .expect("replay body");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bodies WHERE id = $1")
        .bind(body.id)
        .fetch_one(store.pool())
        .await
        .expect("count bodies");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn body_copy_batch_and_replay_are_idempotent() {
    let Some((store, _guard)) = test_store().await else {
        eprintln!("WARDEN_TEST_DATABASE_URL not set; skipping PostgreSQL integration test");
        return;
    };
    sqlx::query("TRUNCATE TABLE bodies")
        .execute(store.pool())
        .await
        .expect("clean bodies");

    let now = Utc::now();
    let mut rows = Vec::new();
    for index in 0..300u32 {
        rows.push(NewBody {
            ts: now,
            id: Uuid::now_v7(),
            transaction_id: Uuid::now_v7(),
            direction: 2,
            wire_size: i64::from(index),
            decoded_size: Some(i64::from(index)),
            content_type: Some("application/octet-stream".to_string()),
            detected_mime: Some("application/octet-stream".to_string()),
            charset: None,
            content_encoding: None,
            is_text: false,
            sha256: vec![index as u8; 32],
            object_key: None,
            preview: None,
            truncated: false,
            omitted: false,
            skip_reason: None,
            expires_at: now + Duration::days(1),
        });
    }
    store.insert_bodies(&rows).await.expect("copy body rows");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bodies WHERE ts = $1")
        .bind(now)
        .fetch_one(store.pool())
        .await
        .expect("count copied bodies");
    assert_eq!(count, 300);

    store
        .insert_bodies_replay(&rows)
        .await
        .expect("replay body rows");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM bodies WHERE ts = $1")
        .bind(now)
        .fetch_one(store.pool())
        .await
        .expect("count replayed bodies");
    assert_eq!(count, 300);
}
