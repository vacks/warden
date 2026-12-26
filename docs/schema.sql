-- Warden PostgreSQL 18.6 schema reference
-- Status: superseded by crates/warden-store/migrations; kept for reference.
-- Always apply migrations, not this file.
-- Notes:
--   * Uses native RANGE partitioning; app creates/drops partitions.
--   * Uses built-in uuidv7() (PostgreSQL 18+).
--   * Requires the pg_trgm extension for audit substring indexes (migration 0004).
--   * Timestamps are stored in UTC.

-- ---------------------------------------------------------------------------
-- Configuration / control plane
-- ---------------------------------------------------------------------------

CREATE TABLE users (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    username        text NOT NULL UNIQUE,
    password_hash   text NOT NULL,              -- Argon2id
    role            text NOT NULL DEFAULT 'admin'
                    CHECK (role IN ('admin', 'auditor', 'viewer')),
    enabled         boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_login_at   timestamptz
);

-- Seeded by migration: admin / admin (Argon2id hash). No forced password change.

CREATE TABLE refresh_tokens (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      bytea NOT NULL UNIQUE,
    expires_at      timestamptz NOT NULL,
    revoked         boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE settings (
    key             text PRIMARY KEY,
    value           jsonb NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ca (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('root', 'intermediate')),
    source          text NOT NULL CHECK (source IN ('generated', 'uploaded')),
    key_type        text,                       -- ecdsa-p256 / rsa-2048 / ...
    cert_pem        text NOT NULL,
    chain_pem       text,                       -- optional intermediate chain
    key_ciphertext  bytea,                      -- encrypted; NULL for cert-only trust anchors
    has_private_key boolean NOT NULL DEFAULT false,
    is_active       boolean NOT NULL DEFAULT false,
    not_before      timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ca_active_requires_key CHECK (NOT is_active OR has_private_key)
);

-- Only one active CA at a time.
CREATE UNIQUE INDEX ca_one_active_idx ON ca (is_active) WHERE is_active;

-- Shared object groups (used by HTTP rules and DNS policies)
CREATE TABLE rule_groups (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL UNIQUE,
    kind            text NOT NULL CHECK (kind IN ('domain', 'ip')),
    description     text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_members (
    group_id        uuid NOT NULL REFERENCES rule_groups(id) ON DELETE CASCADE,
    value           text NOT NULL,
    PRIMARY KEY (group_id, value)
);

CREATE TABLE rules (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL,
    enabled         boolean NOT NULL DEFAULT true,
    priority        integer NOT NULL DEFAULT 1000,
    phase           text NOT NULL
                    CHECK (phase IN ('connect', 'request', 'response', 'stream')),
    match           jsonb NOT NULL,             -- compiled by app into RuleSet
    actions         jsonb NOT NULL,
    stop            boolean NOT NULL DEFAULT true,
    audit           boolean NOT NULL DEFAULT true,
    version         integer NOT NULL DEFAULT 1,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX rules_enabled_priority_idx
    ON rules (enabled, phase, priority, id);

CREATE TABLE rule_revisions (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    rule_id         uuid NOT NULL,
    version         integer NOT NULL,
    snapshot        jsonb NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (rule_id, version)
);

CREATE TABLE dns_policies (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL,
    enabled         boolean NOT NULL DEFAULT true,
    priority        integer NOT NULL DEFAULT 1000,
    match           jsonb NOT NULL,             -- domain pattern, client cidr, qtype, time, group
    action          text NOT NULL
                    CHECK (action IN ('proxy', 'direct', 'block', 'redirect', 'forward')),
    params          jsonb NOT NULL DEFAULT '{}'::jsonb,
    audit           boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX dns_policies_enabled_priority_idx
    ON dns_policies (enabled, priority, id);

CREATE TABLE retention_policies (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL,
    target          text NOT NULL
                    CHECK (target IN ('connections', 'transactions', 'details',
                                      'bodies', 'streams', 'dns_queries', 'audit_log')),
    condition       jsonb NOT NULL,             -- age, max_size, content_type, host_group...
    action          text NOT NULL
                    CHECK (action IN ('drop_partition', 'delete_rows', 'archive')),
    schedule        text NOT NULL,              -- cron expression
    enabled         boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Data plane records (partitioned by ts)
-- ---------------------------------------------------------------------------

CREATE TABLE connections (
    ts              timestamptz NOT NULL,
    id              uuid NOT NULL DEFAULT uuidv7(),
    client_ip       inet NOT NULL,
    client_port     integer NOT NULL,
    server_ip       inet,
    server_port     integer,
    sni             text,
    tls_version     text,
    alpn            text,
    started_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    bytes_up        bigint NOT NULL DEFAULT 0,
    bytes_down      bigint NOT NULL DEFAULT 0,
    close_reason    text,
    error_detail    text,
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX connections_client_ts_idx
    ON connections (client_ip, ts DESC);

CREATE INDEX connections_sni_ts_idx
    ON connections (sni, ts DESC);

-- Deep links should carry ts; this index helps id-only lookups
-- but the planner may still scan all partitions.
CREATE INDEX connections_id_idx
    ON connections (id);

CREATE TABLE transactions (
    ts              timestamptz NOT NULL,
    id              uuid NOT NULL DEFAULT uuidv7(),
    connection_id   uuid,
    client_ip       inet NOT NULL,
    scheme          text NOT NULL,
    host            text NOT NULL,
    port            integer NOT NULL,
    method          text NOT NULL,
    path            text NOT NULL,
    query           text,
    http_version    text,
    status          integer,
    req_bytes       bigint NOT NULL DEFAULT 0,
    resp_bytes      bigint NOT NULL DEFAULT 0,
    duration_us     bigint,
    ttfb_us         bigint,
    rule_ids        uuid[],
    action          text,
    error           text,
    flags           integer NOT NULL DEFAULT 0,  -- bit 30=request body captured, bit 29=response body captured
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX transactions_host_ts_idx
    ON transactions (host, ts DESC);

CREATE INDEX transactions_client_ts_idx
    ON transactions (client_ip, ts DESC);

CREATE INDEX transactions_status_ts_idx
    ON transactions (status, ts DESC);

CREATE INDEX transactions_brin_ts_idx
    ON transactions USING brin (ts);

CREATE INDEX transactions_id_idx
    ON transactions (id);

CREATE TABLE transaction_details (
    ts              timestamptz NOT NULL,
    transaction_id  uuid NOT NULL,
    req_headers     jsonb,
    resp_headers    jsonb,
    trailers        jsonb,                      -- gRPC / HTTP trailers
    tls             jsonb,
    timings         jsonb,
    inline_bodies   jsonb,                      -- small complete text bodies
    PRIMARY KEY (ts, transaction_id)
) PARTITION BY RANGE (ts);

CREATE INDEX transaction_details_transaction_idx
    ON transaction_details (transaction_id);

CREATE TABLE bodies (
    ts              timestamptz NOT NULL,
    id              uuid NOT NULL DEFAULT uuidv7(),
    transaction_id  uuid NOT NULL,
    direction       smallint NOT NULL CHECK (direction IN (1, 2)), -- 1=request, 2=response
    wire_size       bigint NOT NULL,
    decoded_size    bigint,
    content_type    text,
    detected_mime   text,
    charset         text,
    content_encoding text,
    is_text         boolean,
    sha256          bytea NOT NULL,
    object_key      text,                       -- NULL when omitted
    preview         text,                       -- first 64 KiB for text
    truncated       boolean NOT NULL DEFAULT false,
    omitted         boolean NOT NULL DEFAULT false,
    skip_reason     text,                       -- too_large, binary, stream, quota, ...
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX bodies_transaction_idx
    ON bodies (transaction_id);

-- sha256 is display-only; get_body() uses the (ts, id) primary key, and
-- retention deletes by ts. Extra indexes only add audit write amplification.

CREATE TABLE streams (
    ts              timestamptz NOT NULL,
    id              uuid NOT NULL DEFAULT uuidv7(),
    connection_id   uuid,
    transaction_id  uuid,
    protocol        text NOT NULL CHECK (protocol IN ('sse', 'websocket', 'grpc')),
    host            text,
    path            text,
    mode            text NOT NULL CHECK (mode IN ('tunnel', 'metadata', 'preview', 'full')),
    status          text,                       -- handshake / HTTP status
    error           text,
    grpc_status     text,
    trailers        jsonb,
    rule_ids        uuid[],
    started_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    messages_up     bigint NOT NULL DEFAULT 0,
    messages_down   bigint NOT NULL DEFAULT 0,
    bytes_up        bigint NOT NULL DEFAULT 0,
    bytes_down      bigint NOT NULL DEFAULT 0,
    close_code      text,
    truncated       boolean NOT NULL DEFAULT false,
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX streams_host_ts_idx
    ON streams (host, ts DESC);

CREATE INDEX streams_id_idx
    ON streams (id);

-- In metadata mode, do NOT insert one row per frame/event.
-- Only aggregate counts/bytes in `streams`; write stream_messages rows
-- for preview/full captured messages (capped/sampled).
CREATE TABLE stream_messages (
    ts              timestamptz NOT NULL,
    stream_id       uuid NOT NULL,
    seq             bigint NOT NULL,
    direction       smallint NOT NULL CHECK (direction IN (1, 2)),
    msg_type        text,                       -- text/binary/event/grpc...
    size            bigint NOT NULL,
    sha256          bytea,
    preview         text,
    object_key      text,
    truncated       boolean NOT NULL DEFAULT false,
    PRIMARY KEY (ts, stream_id, seq)
) PARTITION BY RANGE (ts);

CREATE INDEX stream_messages_stream_idx
    ON stream_messages (stream_id, seq);

CREATE TABLE dns_queries (
    ts              timestamptz NOT NULL,
    id              uuid NOT NULL DEFAULT uuidv7(),
    client_ip       inet NOT NULL,
    qname           text NOT NULL,
    qtype           integer NOT NULL,
    action          text NOT NULL,              -- proxy/direct/block/redirect/forward/fail
    answers         jsonb,
    upstream        text,
    latency_us      integer,
    cache_hit       boolean NOT NULL DEFAULT false,
    policy_id       uuid,
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX dns_queries_qname_ts_idx
    ON dns_queries (qname, ts DESC);

CREATE INDEX dns_queries_client_ts_idx
    ON dns_queries (client_ip, ts DESC);

CREATE INDEX dns_queries_brin_ts_idx
    ON dns_queries USING brin (ts);

CREATE INDEX dns_queries_id_idx
    ON dns_queries (id);

-- ---------------------------------------------------------------------------
-- Audit log (partitioned by ts)
-- ---------------------------------------------------------------------------

CREATE TABLE audit_log (
    ts              timestamptz NOT NULL DEFAULT now(),
    id              uuid NOT NULL DEFAULT uuidv7(),
    actor           text NOT NULL,
    action          text NOT NULL,
    target          text,
    detail          jsonb,
    client_ip       inet,
    PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);

CREATE INDEX audit_log_actor_ts_idx
    ON audit_log (actor, ts DESC);

CREATE INDEX audit_log_id_idx
    ON audit_log (id);

-- ---------------------------------------------------------------------------
-- Partition management
-- ---------------------------------------------------------------------------

-- The application creates daily (or hourly) partitions ahead of time, e.g.:
--
-- CREATE TABLE transactions_2026_11_05
--     PARTITION OF transactions
--     FOR VALUES FROM ('2026-11-05') TO ('2026-11-06');
--
-- Retention drops old partitions:
--
-- DROP TABLE IF EXISTS transactions_2026_10_01;
--
-- Default partition granularity: daily. Switch to hourly when a single day
-- exceeds ~50M rows or when index maintenance becomes costly.
--
-- Body files live outside PostgreSQL under:
--   <body_root>/<aa>/<bb>/<sha256>
-- The bodies table stores only metadata and the file key.

-- ---------------------------------------------------------------------------
-- Default retention (exposed in settings, enforced by app)
-- ---------------------------------------------------------------------------
-- transactions / connections: 30 days
-- transaction_details:       30 days
-- bodies:                     7 days
-- streams / stream_messages:  7 days
-- dns_queries:                7 days
-- audit_log:                 90 days
--
-- Body capture limits (app config):
--   capture_max_body_bytes    = 8 MiB
--   inspect_max_body_bytes    = 2 MiB
--   rewrite_max_body_bytes    = 2 MiB
--   stream_capture_max_bytes  = 8 MiB
--   preview_bytes             = 64 KiB
--   stream_preview_bytes      = 256 KiB
--   max_decoded_bytes         = 16 MiB
--   body_buffer_budget        = 256 MiB
--   body_daily_quota          = 20 GiB

-- ---------------------------------------------------------------------------
-- Migration 0002: per-domain certificates
-- ---------------------------------------------------------------------------

CREATE TABLE host_certificates (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    host            text NOT NULL,
    usage           text NOT NULL
                    CHECK (usage IN ('client_facing', 'upstream_client')),
    name            text NOT NULL,
    cert_pem        text NOT NULL,
    chain_pem       text,
    key_ciphertext  bytea NOT NULL,
    has_private_key boolean NOT NULL DEFAULT true,
    enabled         boolean NOT NULL DEFAULT true,
    not_before      timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (host, usage)
);

CREATE INDEX host_certificates_enabled_idx
    ON host_certificates (enabled, usage, host);
