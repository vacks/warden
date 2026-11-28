-- Warden UI seed data
--
-- Inserts a large, varied set of audit rows for manual UI testing:
-- traffic, bodies, sessions/streams, DNS, admin audit, rules, groups,
-- DNS policies and retention policies.
--
-- Seed traffic is identified by client_ip in TEST-NET ranges:
--   192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
-- Seed control-plane rows use names prefixed with "seed-".
-- Re-running this file replaces the previous seed set; it does not touch
-- ordinary rows outside those markers.
--
-- Usage:
--   docker exec -i warden-postgres-1 psql -U warden -d warden -v ON_ERROR_STOP=1 \
--     < tests/seed/ui_seed.sql
--
-- Cleanup:
--   see tests/seed/cleanup.sql

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. Partitions for the last 9 days and next 2 days
-- ---------------------------------------------------------------------------

DO $$
DECLARE
    table_name text;
    day date;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'connections', 'transactions', 'transaction_details', 'bodies',
        'streams', 'stream_messages', 'dns_queries', 'audit_log'
    ] LOOP
        FOR day IN SELECT generate_series(current_date - 9, current_date + 2, interval '1 day')::date LOOP
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                table_name || '_' || to_char(day, 'YYYY_MM_DD'),
                table_name,
                day,
                day + 1
            );
        END LOOP;
    END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- 2. Replace previous seed rows
-- ---------------------------------------------------------------------------

DELETE FROM stream_messages
 WHERE stream_id IN (
     SELECT id FROM streams
      WHERE connection_id IN (
          SELECT id FROM connections
           WHERE client_ip <<= '192.0.2.0/24'
              OR client_ip <<= '198.51.100.0/24'
              OR client_ip <<= '203.0.113.0/24'
      )
 );

DELETE FROM streams
 WHERE connection_id IN (
     SELECT id FROM connections
      WHERE client_ip <<= '192.0.2.0/24'
         OR client_ip <<= '198.51.100.0/24'
         OR client_ip <<= '203.0.113.0/24'
 );

DELETE FROM bodies
 WHERE transaction_id IN (
     SELECT id FROM transactions
      WHERE client_ip <<= '192.0.2.0/24'
         OR client_ip <<= '198.51.100.0/24'
         OR client_ip <<= '203.0.113.0/24'
 );

DELETE FROM transaction_details
 WHERE transaction_id IN (
     SELECT id FROM transactions
      WHERE client_ip <<= '192.0.2.0/24'
         OR client_ip <<= '198.51.100.0/24'
         OR client_ip <<= '203.0.113.0/24'
 );

DELETE FROM transactions
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

DELETE FROM connections
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

DELETE FROM dns_queries
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

DELETE FROM audit_log WHERE actor LIKE 'seed-%';
DELETE FROM rules WHERE name LIKE 'seed-%';
DELETE FROM rule_groups WHERE name LIKE 'seed-%';
DELETE FROM dns_policies WHERE name LIKE 'seed-%';
DELETE FROM retention_policies WHERE name LIKE 'seed-%';

-- ---------------------------------------------------------------------------
-- 3. Control plane: groups, rules, DNS policies, retention
-- ---------------------------------------------------------------------------

INSERT INTO rule_groups (name, kind, description) VALUES
    ('seed-domains-ads', 'domain', 'Advertising and tracking domains used by UI seed data'),
    ('seed-domains-streaming', 'domain', 'Streaming/media domains used by UI seed data'),
    ('seed-domains-cdn', 'domain', 'CDN endpoints used by UI seed data'),
    ('seed-ip-lan', 'ip', 'Private LAN ranges for client CIDR tests'),
    ('seed-ip-blocked', 'ip', 'Documentation ranges used as blocked targets');

INSERT INTO group_members (group_id, value)
SELECT g.id, v.value
  FROM rule_groups g
  CROSS JOIN LATERAL (
      VALUES
        ('doubleclick.net'),
        ('*.googlesyndication.com'),
        ('**.ads.seed.example'),
        ('tracker.seed.example'),
        ('analytics.google.com')
  ) AS v(value)
 WHERE g.name = 'seed-domains-ads';

INSERT INTO group_members (group_id, value)
SELECT g.id, v.value
  FROM rule_groups g
  CROSS JOIN LATERAL (
      VALUES
        ('*.netflix.com'),
        ('**.youtube.com'),
        ('*.spotify.com'),
        ('*.twitch.tv')
  ) AS v(value)
 WHERE g.name = 'seed-domains-streaming';

INSERT INTO group_members (group_id, value)
SELECT g.id, v.value
  FROM rule_groups g
  CROSS JOIN LATERAL (
      VALUES
        ('cdn.jsdelivr.net'),
        ('*.cloudflare.com'),
        ('*.amazonaws.com'),
        ('raw.githubusercontent.com')
  ) AS v(value)
 WHERE g.name = 'seed-domains-cdn';

INSERT INTO group_members (group_id, value)
SELECT g.id, v.value
  FROM rule_groups g
  CROSS JOIN LATERAL (
      VALUES
        ('192.168.0.0/16'),
        ('10.0.0.0/8'),
        ('172.16.0.0/12'),
        ('fc00::/7')
  ) AS v(value)
 WHERE g.name = 'seed-ip-lan';

INSERT INTO group_members (group_id, value)
SELECT g.id, v.value
  FROM rule_groups g
  CROSS JOIN LATERAL (
      VALUES
        ('203.0.113.0/24'),
        ('198.51.100.7/32'),
        ('2001:db8::/32')
  ) AS v(value)
 WHERE g.name = 'seed-ip-blocked';

INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
VALUES
    ('seed-allow-api', true, 100, 'request',
     '{"hosts":[{"op":"equals","value":"api.seed.example"}],"paths":[{"op":"prefix","value":"/v1"}]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-block-ads', true, 110, 'request',
     '{"hosts":[{"op":"equals","value":"ads.seed.example"},{"op":"equals","value":"tracker.seed.example"}]}'::jsonb,
     '{"type":"block","status":403,"body":"blocked by seed rule","content_type":"text/plain"}'::jsonb, true),
    ('seed-mock-json', true, 120, 'request',
     '{"hosts":[{"op":"equals","value":"mock.seed.example"}],"paths":[{"op":"prefix","value":"/api"}]}'::jsonb,
     '{"type":"mock","status":200,"body":"{\"seed\":true,\"items\":[1,2,3]}","content_type":"application/json"}'::jsonb, true),
    ('seed-redirect-portal', true, 130, 'request',
     '{"hosts":[{"op":"equals","value":"portal.seed.example"}]}'::jsonb,
     '{"type":"redirect","status":302,"location":"https://portal.seed.example/new"}'::jsonb, true),
    ('seed-rewrite-request', true, 140, 'request',
     '{"hosts":[{"op":"equals","value":"rewrite.seed.example"}],"paths":[{"op":"prefix","value":"/headers"}]}'::jsonb,
     '{"type":"rewrite","request_set":{"x-seed-source":"ui-test"},"request_remove":["x-remove-me"]}'::jsonb, false),
    ('seed-response-rewrite', true, 150, 'response',
     '{"hosts":[{"op":"equals","value":"rewrite.seed.example"}],"paths":[{"op":"prefix","value":"/api"}]}'::jsonb,
     '{"type":"rewrite","response_body":"{\"rewritten\":true,\"seed\":1}","response_content_type":"application/json"}'::jsonb, false),
    ('seed-response-block', true, 160, 'response',
     '{"hosts":[{"op":"equals","value":"errors.seed.example"}],"statuses":["5xx"]}'::jsonb,
     '{"type":"block","status":503,"body":"upstream error intercepted","content_type":"text/plain"}'::jsonb, true),
    ('seed-client-cidr', false, 170, 'request',
     '{"hosts":[{"op":"equals","value":"internal.seed.example"}],"client_cidrs":["192.168.1.0/24","10.0.0.0/8"]}'::jsonb,
     '{"type":"block","status":403,"body":"cidr blocked"}'::jsonb, true),
    ('seed-method-write', false, 180, 'request',
     '{"paths":[{"op":"prefix","value":"/admin"}],"methods":["POST","PUT","DELETE"]}'::jsonb,
     '{"type":"block","status":405,"body":"method not allowed"}'::jsonb, true),
    ('seed-content-type', false, 190, 'request',
     '{"content_types":[{"op":"contains","value":"application/json"}]}'::jsonb,
     '{"type":"rewrite","request_set":{"x-json-seen":"1"}}'::jsonb, false),
    ('seed-header-token', false, 200, 'request',
     '{"request_headers":[{"op":"equals","name":"x-seed-token","value":"1"}]}'::jsonb,
     '{"type":"block","status":403,"body":"header blocked"}'::jsonb, true),
    ('seed-query-token', false, 210, 'request',
     '{"paths":[{"op":"prefix","value":"/search"}],"query":[{"op":"exists","name":"token"}]}'::jsonb,
     '{"type":"block","status":403,"body":"query blocked"}'::jsonb, true),
    ('seed-port-alt', false, 220, 'request',
     '{"ports":[8443,1080]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-http2-only', false, 230, 'request',
     '{"http_versions":["HTTP/2"]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-domain-group', false, 240, 'request',
     '{"domain_groups":["seed-domains-ads"]}'::jsonb,
     '{"type":"block","status":403,"body":"group blocked"}'::jsonb, true),
    ('seed-connect-passthrough', false, 300, 'connect',
     '{"hosts":[{"op":"equals","value":"connect.seed.example"}],"ports":[443]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-stream-grpc', false, 310, 'stream',
     '{"hosts":[{"op":"equals","value":"grpc.seed.example"}]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-any-mode', false, 400, 'request',
     '{"hosts":[{"op":"equals","value":"none.invalid"}],"paths":[{"op":"prefix","value":"/any"}],"match_mode":"any"}'::jsonb,
     '{"type":"block","status":403,"body":"any matched"}'::jsonb, true),
    ('seed-invert-header', false, 410, 'request',
     '{"request_headers":[{"op":"equals","name":"x-mode","value":"blocked","invert":true}]}'::jsonb,
     '{"type":"block","status":403,"body":"inverted header"}'::jsonb, true),
    ('seed-wildcard-deep', false, 420, 'request',
     '{"hosts":[{"op":"wildcard","value":"**.seed-wild.example"}]}'::jsonb,
     '{"type":"allow"}'::jsonb, false),
    ('seed-regex-response', false, 430, 'response',
     '{"paths":[{"op":"prefix","value":"/regex"}]}'::jsonb,
     '{"type":"rewrite","response_body_replace":[{"regex":true,"pattern":"token=\\w+","replacement":"token=***"}]}'::jsonb, false),
    ('seed-body-rewrite', false, 440, 'request',
     '{"paths":[{"op":"prefix","value":"/body"}]}'::jsonb,
     '{"type":"rewrite","request_body":"replaced by seed rule"}'::jsonb, false);

INSERT INTO dns_policies (name, enabled, priority, match, action, params) VALUES
    ('seed-proxy-wildcard', true, 100,
     '{"domains":["**.seed-proxy.example"]}'::jsonb, 'proxy', '{}'::jsonb),
    ('seed-block-ads', true, 110,
     '{"domains":["ads.seed.example","tracker.seed.example"],"qtypes":[1,28,65]}'::jsonb, 'block', '{}'::jsonb),
    ('seed-direct-lan', false, 120,
     '{"domains":["*.lan.seed.example"],"client_cidrs":["192.168.1.0/24"]}'::jsonb, 'direct', '{}'::jsonb),
    ('seed-redirect-portal', false, 130,
     '{"domains":["portal.seed.example"],"qtypes":[1,28]}'::jsonb, 'redirect', '{"ip":"203.0.113.50"}'::jsonb),
    ('seed-forward-lab', false, 140,
     '{"domains":["*.lab.seed.example"]}'::jsonb, 'forward', '{}'::jsonb),
    ('seed-any-qtype', true, 150,
     '{"domains":["*.seed-any.example"],"qtypes":[1,28,65,255]}'::jsonb, 'proxy', '{}'::jsonb);

-- Retention UI reads /api/v1/settings/retention; retention_policies is not
-- consumed by the current UI, so no fake policy rows are inserted here.

-- ---------------------------------------------------------------------------
-- 4. Connections: 800 rows over the last ~6 days
-- ---------------------------------------------------------------------------

CREATE TEMP TABLE seed_conn AS
SELECT
    i AS rn,
    uuidv7() AS id,
    now() - (random() * interval '145 hours') AS started_at,
    (ARRAY['192.0.2.10','192.0.2.11','192.0.2.12','192.0.2.13',
           '192.0.2.20','198.51.100.21','198.51.100.22','198.51.100.23',
           '203.0.113.30','203.0.113.31','203.0.113.32','203.0.113.33'])[1 + (i % 12)]::inet AS client_ip,
    30000 + ((i * 37) % 30000) AS client_port,
    CASE WHEN i % 7 = 0 THEN NULL
         ELSE (ARRAY['93.184.216.34','140.82.112.4','151.101.1.69',
                      '142.250.72.14','104.16.85.20','185.199.108.133'])[1 + (i % 6)]::inet
    END AS server_ip,
    CASE WHEN i % 7 = 0 THEN NULL ELSE (ARRAY[443,80,8443,53,22])[1 + (i % 5)] END AS server_port,
    CASE WHEN i % 5 = 0 THEN NULL
         ELSE (ARRAY['www.google.com','github.com','api.github.com','cdn.jsdelivr.net',
                      'www.youtube.com','registry.npmjs.org','www.baidu.com','cn.bing.com',
                      'update.microsoft.com','discord.com','dropbox.com','s3.amazonaws.com',
                      'seed-portal.example','api.seed.example'])[1 + (i % 14)]
    END AS sni,
    CASE WHEN i % 5 = 0 THEN NULL ELSE (ARRAY['TLSv1.3','TLSv1.2'])[1 + (i % 2)] END AS tls_version,
    CASE WHEN i % 5 = 0 THEN NULL ELSE (ARRAY['h2','http/1.1'])[1 + (i % 2)] END AS alpn,
    CASE WHEN i % 11 = 0 THEN NULL
         ELSE (ARRAY['client_closed','http_closed','idle_timeout','read_error',
                      'tls_handshake_failed','rule_blocked','relay_connect_failed',
                      'mitm_error','shutdown'])[1 + (i % 9)]
    END AS close_reason,
    (i * 911) % 50000000 AS bytes_up,
    (i * 7919) % 900000000 AS bytes_down
FROM generate_series(1, 800) AS i;

INSERT INTO connections (
    ts, id, client_ip, client_port, server_ip, server_port, sni, tls_version,
    alpn, started_at, ended_at, bytes_up, bytes_down, close_reason
)
SELECT
    started_at,
    id,
    client_ip,
    client_port,
    server_ip,
    server_port,
    sni,
    tls_version,
    alpn,
    started_at,
    started_at + (random() * interval '25 minutes'),
    bytes_up,
    bytes_down,
    close_reason
FROM seed_conn;

-- ---------------------------------------------------------------------------
-- 5. Transactions: 12,000 rows over the last ~6 days
-- ---------------------------------------------------------------------------

CREATE TEMP TABLE seed_rule_pick AS
SELECT
    (SELECT id FROM rules ORDER BY id LIMIT 1) AS one,
    (SELECT array_agg(id ORDER BY id) FROM (SELECT id FROM rules ORDER BY id LIMIT 3) s) AS many;

CREATE TEMP TABLE seed_tx AS
SELECT
    i,
    CASE WHEN i % 20 = 0
         THEN now() - (random() * interval '50 minutes')
         ELSE now() - (random() * interval '145 hours')
    END AS ts,
    uuidv7() AS id,
    (ARRAY['192.0.2.10','192.0.2.11','192.0.2.12','192.0.2.13',
           '192.0.2.20','198.51.100.21','198.51.100.22','198.51.100.23',
           '203.0.113.30','203.0.113.31','203.0.113.32','203.0.113.33'])[1 + (i % 12)]::inet AS client_ip,
    CASE WHEN i % 5 = 0 THEN 'http' ELSE 'https' END AS scheme,
    (ARRAY['www.google.com','github.com','api.github.com','cdn.jsdelivr.net',
           'www.youtube.com','registry.npmjs.org','pypi.org','www.baidu.com',
           'cn.bing.com','update.microsoft.com','steamcommunity.com','discord.com',
           'dropbox.com','s3.amazonaws.com','raw.githubusercontent.com',
           'fonts.googleapis.com','analytics.google.com','doubleclick.net',
           'api.openai.com','mirrors.aliyun.com','seed-portal.example',
           'api.seed.example','files.seed.example','stream.seed.example',
           'grpc.seed.example','ads.seed.example','mock.seed.example',
           'rewrite.seed.example','errors.seed.example','portal.seed.example'])[1 + (i % 30)] AS host,
    CASE WHEN i % 5 = 0 THEN 80
         ELSE (ARRAY[443,443,443,8443])[1 + (i % 4)]
    END AS port,
    (ARRAY['GET','GET','GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS','CONNECT'])[1 + (i % 10)] AS method,
    (ARRAY['/','/index.html','/api/v1/users','/api/v1/orders/12345',
           '/api/v1/products','/static/app.js','/static/styles.css','/images/logo.png',
           '/images/banner.jpg','/download/file.zip','/download/report.pdf',
           '/search','/search/results','/graphql','/health','/login',
           '/logout','/checkout','/assets/avatar.png','/videos/sample.mp4',
           '/api/v2/metrics','/admin/settings','/favicon.ico','/events'])[1 + (i % 24)] AS path,
    CASE WHEN i % 4 = 0
         THEN (ARRAY['q=warden','page=2&sort=desc','token=abc123',
                      'utm_source=seed','q=nas&page=3'])[1 + (i % 5)]
         ELSE NULL
    END AS query,
    (ARRAY['HTTP/1.1','HTTP/2','HTTP/2'])[1 + (i % 3)] AS http_version,
    (ARRAY[200,200,200,201,204,301,302,304,400,401,403,404,
           429,500,502,503,504])[1 + (i % 17)] AS status,
    120 + ((i * 97) % 20000) AS req_bytes,
    512 + ((i * 7919) % 2000000) AS resp_bytes,
    200 + ((i * 53) % 1500000) + 1000 + ((i * 31) % 800000) AS duration_us,
    200 + ((i * 53) % 1500000) AS ttfb_us,
    CASE WHEN i % 5 = 0 THEN (SELECT many FROM seed_rule_pick)
         WHEN i % 5 = 1 THEN ARRAY[(SELECT one FROM seed_rule_pick)]
         ELSE NULL
    END AS rule_ids,
    (ARRAY['allow','allow','allow','block','reset','redirect',
           'rewrite','relay','mock'])[1 + (i % 9)] AS action,
    CASE WHEN i % 13 = 0 THEN 'upstream timeout'
         WHEN i % 17 = 0 THEN 'connection reset by peer'
         WHEN i % 19 = 0 THEN 'TLS handshake failed'
         WHEN i % 23 = 0 THEN 'DNS resolution failed'
         ELSE NULL
    END AS error,
    (ARRAY[0,0,0,1,2,4,8])[1 + (i % 7)] AS flags,
    1 + (i % 800) AS conn_rn
FROM generate_series(1, 12000) AS i;

INSERT INTO transactions (
    ts, id, connection_id, client_ip, scheme, host, port, method, path, query,
    http_version, status, req_bytes, resp_bytes, duration_us, ttfb_us,
    rule_ids, action, error, flags
)
SELECT
    t.ts, t.id, c.id, t.client_ip, t.scheme, t.host, t.port, t.method,
    t.path, t.query, t.http_version, t.status, t.req_bytes, t.resp_bytes,
    t.duration_us, t.ttfb_us, t.rule_ids, t.action, t.error, t.flags
FROM seed_tx t
JOIN seed_conn c ON c.rn = t.conn_rn;

-- ---------------------------------------------------------------------------
-- 6. Transaction details: headers, TLS, timings, inline bodies
-- ---------------------------------------------------------------------------

INSERT INTO transaction_details (
    ts, transaction_id, req_headers, resp_headers, trailers, tls, timings, inline_bodies
)
SELECT
    t.ts,
    t.id,
    jsonb_build_object(
        'host', jsonb_build_array(t.host),
        'user-agent', jsonb_build_array(
            (ARRAY['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0',
                   'curl/8.7.1',
                   'python-requests/2.32.3',
                   'Warden-UI-Test/1.0'])[1 + (t.i % 4)]
        ),
        'accept', jsonb_build_array(
            (ARRAY['text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                   'application/json, text/plain, */*',
                   '*/*'])[1 + (t.i % 3)]
        ),
        'accept-language', jsonb_build_array(
            (ARRAY['zh-CN,zh;q=0.9,en;q=0.8','en-US,en;q=0.9','ja-JP,ja;q=0.9'])[1 + (t.i % 3)]
        ),
        'accept-encoding', jsonb_build_array(
            (ARRAY['gzip, deflate, br','gzip, deflate','identity'])[1 + (t.i % 3)]
        ),
        'connection', jsonb_build_array('keep-alive'),
        'x-request-id', jsonb_build_array(md5(t.i::text)),
        'x-forwarded-for', jsonb_build_array(host(t.client_ip))
    )
    || CASE WHEN t.i % 7 = 0 THEN
           jsonb_build_object('authorization', jsonb_build_array('Bearer seed-token-' || (t.i % 17)))
       ELSE '{}'::jsonb END
    || CASE WHEN t.i % 9 = 0 THEN
           jsonb_build_object('cookie', jsonb_build_array('session=seed' || (t.i % 23) || '; theme=dark'))
       ELSE '{}'::jsonb END
    || CASE WHEN t.method IN ('POST','PUT','PATCH') THEN
           jsonb_build_object(
               'content-type', jsonb_build_array(
                   (ARRAY['application/json','application/x-www-form-urlencoded','multipart/form-data'])[1 + (t.i % 3)]
               ),
               'content-length', jsonb_build_array((120 + ((t.i * 97) % 20000))::text)
           )
       ELSE '{}'::jsonb END
    || CASE WHEN t.i % 11 = 0 THEN
           jsonb_build_object('referer', jsonb_build_array('https://' || t.host || '/previous'))
       ELSE '{}'::jsonb END AS req_headers,
    jsonb_build_object(
        'content-type', jsonb_build_array(
            CASE
                WHEN t.path LIKE '/api/%' OR t.path = '/graphql' THEN 'application/json; charset=utf-8'
                WHEN t.path LIKE '%.css' THEN 'text/css; charset=utf-8'
                WHEN t.path LIKE '%.js' THEN 'application/javascript; charset=utf-8'
                WHEN t.path LIKE '%.png' THEN 'image/png'
                WHEN t.path LIKE '%.jpg' OR t.path LIKE '%.jpeg' THEN 'image/jpeg'
                WHEN t.path LIKE '%.mp4' THEN 'video/mp4'
                WHEN t.path LIKE '%.zip' THEN 'application/zip'
                WHEN t.path LIKE '%.pdf' THEN 'application/pdf'
                ELSE 'text/html; charset=utf-8'
            END
        ),
        'content-length', jsonb_build_array(t.resp_bytes::text),
        'server', jsonb_build_array(
            (ARRAY['nginx/1.27.2','Caddy','cloudflare','gunicorn/23.0','Warden-Seed'])[1 + (t.i % 5)]
        ),
        'cache-control', jsonb_build_array(
            (ARRAY['no-store','max-age=300','public, max-age=86400','private, max-age=0'])[1 + (t.i % 4)]
        ),
        'etag', jsonb_build_array('"' || md5(t.host || t.path) || '"'),
        'x-cache', jsonb_build_array((ARRAY['HIT','MISS','BYPASS'])[1 + (t.i % 3)])
    )
    || CASE WHEN t.i % 9 = 0 THEN
           jsonb_build_object('set-cookie', jsonb_build_array('sid=seed' || (t.i % 31) || '; Path=/; HttpOnly; SameSite=Lax'))
       ELSE '{}'::jsonb END
    || CASE WHEN t.i % 7 = 0 THEN
           jsonb_build_object('alt-svc', jsonb_build_array('h3=":443"; ma=86400'))
       ELSE '{}'::jsonb END AS resp_headers,
    CASE WHEN t.host = 'grpc.seed.example' THEN
        jsonb_build_object('grpc-status', jsonb_build_array((ARRAY['0','7','13'])[1 + (t.i % 3)]),
                           'grpc-message', jsonb_build_array((ARRAY['OK','permission denied','internal'])[1 + (t.i % 3)]))
    ELSE NULL END AS trailers,
    CASE WHEN t.scheme = 'https' THEN
        jsonb_build_object(
            'version', (ARRAY['TLSv1.3','TLSv1.2'])[1 + (t.i % 2)],
            'cipher_suite', CASE WHEN t.i % 2 = 0
                THEN 'TLS_AES_256_GCM_SHA384' ELSE 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' END,
            'alpn', CASE WHEN t.http_version = 'HTTP/2' THEN 'h2' ELSE 'http/1.1' END,
            'sni', t.host,
            'server_name', t.host
        )
    ELSE NULL END AS tls,
    jsonb_build_object(
        'received_us', 0,
        'rules_us', 20 + ((t.i * 7) % 900),
        'upstream_start_us', 100 + ((t.i * 11) % 4000),
        'request_body_done_us', CASE WHEN t.method IN ('POST','PUT','PATCH')
            THEN 300 + ((t.i * 13) % 20000) ELSE NULL END,
        'ttfb_us', t.ttfb_us,
        'duration_us', t.duration_us
    ) AS timings,
    CASE
        WHEN t.i % 12 = 0 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 512, 'decoded_size', 512,
                'content_type', 'application/json; charset=utf-8',
                'detected_mime', 'application/json', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', jsonb_build_object(
                    'ok', true, 'seed', t.i,
                    'items', jsonb_build_array(
                        jsonb_build_object('id', 1, 'name', 'alpha'),
                        jsonb_build_object('id', 2, 'name', 'beta')
                    )
                )::text,
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 1 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 768, 'decoded_size', 768,
                'content_type', 'text/html; charset=utf-8',
                'detected_mime', 'text/html', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', '<!doctype html><html><head><title>Seed ' || t.i ||
                           '</title></head><body><h1>Warden UI seed</h1><p>HTML body ' ||
                           t.i || '</p></body></html>',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 2 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 68, 'decoded_size', 68,
                'content_type', 'image/png', 'detected_mime', 'image/png',
                'charset', NULL, 'content_encoding', NULL, 'is_text', false,
                'preview', NULL, 'truncated', false, 'omitted', false,
                'skip_reason', NULL, 'downloadable', true,
                'content_url', 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lK3Q6wAAAABJRU5ErkJggg=='
            )
        )
        WHEN t.i % 12 = 3 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 1, 'kind', 'request',
                'wire_size', 196, 'decoded_size', 196,
                'content_type', 'application/json; charset=utf-8',
                'detected_mime', 'application/json', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', jsonb_build_object('seed', t.i, 'action', 'create',
                    'payload', jsonb_build_object('name', 'sample-' || t.i, 'enabled', true))::text,
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            ),
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 128, 'decoded_size', 128,
                'content_type', 'application/json; charset=utf-8',
                'detected_mime', 'application/json', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', '{"created":true,"id":' || t.i || '}',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 4 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 256, 'decoded_size', 256,
                'content_type', 'text/css; charset=utf-8',
                'detected_mime', 'text/css', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', '.seed-' || t.i || ' { color: #0f766e; padding: 8px; }',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 5 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 320, 'decoded_size', 320,
                'content_type', 'application/javascript; charset=utf-8',
                'detected_mime', 'application/javascript', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', 'window.seed = { id: ' || t.i || ', ok: true };',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 6 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 2, 'kind', 'response',
                'wire_size', 280, 'decoded_size', 280,
                'content_type', 'application/xml; charset=utf-8',
                'detected_mime', 'application/xml', 'charset', 'utf-8',
                'content_encoding', NULL, 'is_text', true,
                'preview', '<root><seed id="' || t.i || '"/><ok>true</ok></root>',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        WHEN t.i % 12 = 7 THEN jsonb_build_array(
            jsonb_build_object(
                'transaction_id', t.id, 'direction', 1, 'kind', 'request',
                'wire_size', 96, 'decoded_size', 96,
                'content_type', 'application/x-www-form-urlencoded',
                'detected_mime', 'application/x-www-form-urlencoded',
                'charset', 'utf-8', 'content_encoding', NULL, 'is_text', true,
                'preview', 'username=seed' || t.i || '&remember=true&redirect=%2Fdashboard',
                'truncated', false, 'omitted', false, 'skip_reason', NULL,
                'downloadable', false
            )
        )
        ELSE NULL
    END AS inline_bodies
FROM seed_tx t;

-- ---------------------------------------------------------------------------
-- 7. Bodies: 6,000 metadata rows (preview / truncated / omitted variants)
-- ---------------------------------------------------------------------------

INSERT INTO bodies (
    ts, id, transaction_id, direction, wire_size, decoded_size, content_type,
    detected_mime, charset, content_encoding, is_text, sha256, object_key,
    preview, truncated, omitted, skip_reason, expires_at
)
SELECT
    t.ts,
    uuidv7(),
    t.id,
    CASE WHEN t.i % 3 = 0 THEN 1 ELSE 2 END,
    1024 + ((t.i * 37) % 500000),
    1024 + ((t.i * 37) % 500000),
    ct.content_type,
    split_part(ct.content_type, ';', 1),
    CASE WHEN ct.is_text THEN 'utf-8' ELSE NULL END,
    CASE WHEN t.i % 23 = 0 THEN 'gzip'
         WHEN t.i % 29 = 0 THEN 'br'
         ELSE NULL END,
    ct.is_text,
    decode(md5(t.i::text) || md5((t.i + 1)::text), 'hex'),
    NULL,
    CASE WHEN t.i % 19 = 0 THEN NULL
         WHEN NOT ct.is_text THEN NULL
         WHEN ct.content_type LIKE 'application/json%' THEN
             jsonb_build_object('seed', t.i, 'body', true,
                 'items', jsonb_build_array('alpha','beta','gamma'))::text
         WHEN ct.content_type LIKE 'text/html%' THEN
             '<html><body><h1>Seed body ' || t.i || '</h1><p>Body preview for UI testing.</p></body></html>'
         ELSE repeat('Warden seed body text ' || t.i || '. ', 1 + (t.i % 6))
    END,
    (t.i % 11 = 0 AND ct.is_text),
    (t.i % 19 = 0),
    CASE WHEN t.i % 19 = 0
         THEN (ARRAY['quota','binary','too_large','object_missing'])[1 + (t.i % 4)]
         ELSE NULL END,
    t.ts + interval '7 days'
FROM seed_tx t
CROSS JOIN LATERAL (
    SELECT c.content_type,
           (c.content_type LIKE 'text/%'
            OR c.content_type LIKE 'application/json%'
            OR c.content_type LIKE 'application/javascript%'
            OR c.content_type LIKE 'application/xml%') AS is_text
      FROM (
          SELECT (ARRAY[
              'application/json; charset=utf-8',
              'text/html; charset=utf-8',
              'text/css; charset=utf-8',
              'application/javascript; charset=utf-8',
              'text/plain; charset=utf-8',
              'image/png',
              'image/jpeg',
              'video/mp4',
              'application/zip',
              'application/octet-stream',
              'application/pdf'
          ])[1 + (t.i % 11)] AS content_type
      ) c
) ct
WHERE t.i % 2 = 0
  AND (t.i % 12) >= 8;

-- ---------------------------------------------------------------------------
-- 8. Streams: 600 rows and 3,600 messages
-- ---------------------------------------------------------------------------

CREATE TEMP TABLE seed_stream AS
SELECT
    s.i,
    uuidv7() AS id,
    c.started_at + (random() * interval '4 minutes') AS ts,
    c.id AS connection_id,
    t.id AS transaction_id,
    (ARRAY['sse','websocket','grpc'])[1 + (s.i % 3)] AS protocol,
    CASE
        WHEN s.i % 3 = 0 THEN 'sse.seed.example'
        WHEN s.i % 3 = 1 THEN 'ws.seed.example'
        ELSE 'grpc.seed.example'
    END AS host,
    CASE
        WHEN s.i % 3 = 0 THEN '/events'
        WHEN s.i % 3 = 1 THEN '/socket/' || (s.i % 17)
        ELSE '/seed.v1.Stream/Subscribe'
    END AS path,
    CASE
        WHEN s.i % 3 = 0 THEN (ARRAY['preview','full','metadata'])[1 + (s.i % 3)]
        WHEN s.i % 3 = 1 THEN (ARRAY['tunnel','metadata'])[1 + (s.i % 2)]
        ELSE (ARRAY['metadata','full'])[1 + (s.i % 2)]
    END AS mode,
    CASE
        WHEN s.i % 3 = 1 THEN '101'
        ELSE '200'
    END AS status,
    CASE WHEN s.i % 17 = 0 THEN 'stream timeout'
         WHEN s.i % 23 = 0 THEN 'upstream reset'
         ELSE NULL END AS error,
    CASE WHEN s.i % 3 = 2
         THEN (ARRAY['0','7','13','14'])[1 + (s.i % 4)]
         ELSE NULL END AS grpc_status,
    CASE WHEN s.i % 3 = 2
         THEN jsonb_build_object(
             'grpc-status', jsonb_build_array((ARRAY['0','7','13','14'])[1 + (s.i % 4)]),
             'grpc-message', jsonb_build_array((ARRAY['OK','permission denied','internal','unavailable'])[1 + (s.i % 4)])
         )
         ELSE NULL END AS trailers,
    (SELECT array_agg(id ORDER BY id) FROM (SELECT id FROM rules ORDER BY id LIMIT 2) r) AS rule_ids,
    c.started_at + (random() * interval '4 minutes') AS started_at,
    c.started_at + (random() * interval '4 minutes') + (interval '1 minute' * (1 + (s.i % 10))) AS ended_at,
    5 + (s.i * 13) % 500 AS messages_up,
    8 + (s.i * 17) % 900 AS messages_down,
    512 + (s.i * 31) % 200000 AS bytes_up,
    1024 + (s.i * 53) % 900000 AS bytes_down,
    CASE WHEN s.i % 3 = 1
         THEN (ARRAY['1000','1001','1006','1011'])[1 + (s.i % 4)]
         ELSE NULL END AS close_code,
    (s.i % 13 = 0) AS truncated
FROM generate_series(1, 600) AS s(i)
JOIN seed_conn c ON c.rn = 1 + (s.i % 800)
JOIN seed_tx t ON t.i = 1 + (s.i % 12000);

INSERT INTO streams (
    ts, id, connection_id, transaction_id, protocol, host, path, mode, status,
    error, grpc_status, trailers, rule_ids, started_at, ended_at,
    messages_up, messages_down, bytes_up, bytes_down, close_code, truncated
)
SELECT
    ts, id, connection_id, transaction_id, protocol, host, path, mode, status,
    error, grpc_status, trailers, rule_ids, started_at, ended_at,
    messages_up, messages_down, bytes_up, bytes_down, close_code, truncated
FROM seed_stream;

INSERT INTO stream_messages (
    ts, stream_id, seq, direction, msg_type, size, sha256, preview, object_key, truncated
)
SELECT
    s.ts + (n || ' seconds')::interval,
    s.id,
    n,
    CASE WHEN n % 2 = 0 THEN 2 ELSE 1 END,
    CASE
        WHEN s.protocol = 'grpc' THEN 'grpc'
        WHEN s.protocol = 'sse' THEN 'event'
        WHEN n % 5 = 0 THEN 'binary'
        ELSE 'text'
    END,
    64 + (n * 37),
    decode(md5(s.i::text || ':' || n::text) || md5((s.i + n)::text), 'hex'),
    CASE
        WHEN s.protocol = 'grpc' THEN NULL
        WHEN s.protocol = 'sse' THEN 'event: message' || chr(10) ||
            'data: {"seq":' || n || ',"stream":' || s.i || ',"ok":true}'
        WHEN n % 5 = 0 THEN NULL
        ELSE '{"seq":' || n || ',"stream":' || s.i || ',"kind":"ws"}'
    END,
    NULL,
    (n = 6 AND s.i % 7 = 0)
FROM seed_stream s
CROSS JOIN generate_series(1, 6) AS n;

-- ---------------------------------------------------------------------------
-- 9. DNS queries: 10,000 rows over the last ~6 days

CREATE TEMP TABLE seed_dns AS
SELECT
    i,
    CASE WHEN i % 15 = 0
         THEN now() - (random() * interval '55 minutes')
         ELSE now() - (random() * interval '145 hours')
    END AS ts,
    (ARRAY['192.0.2.10','192.0.2.11','192.0.2.12','192.0.2.20',
           '198.51.100.21','198.51.100.22','203.0.113.30','203.0.113.31',
           '203.0.113.32','203.0.113.33'])[1 + (i % 10)]::inet AS client_ip,
    (ARRAY['www.google.com','www.youtube.com','github.com','api.github.com',
           'registry.npmjs.org','pypi.org','cdn.jsdelivr.net','www.baidu.com',
           'cn.bing.com','update.microsoft.com','steamcommunity.com','discord.com',
           'dropbox.com','s3.amazonaws.com','raw.githubusercontent.com',
           'fonts.googleapis.com','analytics.google.com','doubleclick.net',
           'tracker.seed.example','ads.seed.example','portal.seed.example',
           'api.seed-proxy.example','one.seed-proxy.example','nas.lan.seed.example',
           'service.seed-any.example','mail.seed.example','vpn.seed.example',
           'dns.google','one.one.one.one','seed-unknown.example'])[1 + (i % 30)] AS qname,
    (ARRAY[1,28,65,5,16,15,33,255,6,12])[1 + (i % 10)] AS qtype,
    (ARRAY['proxy','proxy','direct','direct','block','block',
           'redirect','forward','fail'])[1 + (i % 9)] AS action
FROM generate_series(1, 10000) AS i;

INSERT INTO dns_queries (
    ts, id, client_ip, qname, qtype, action, answers, upstream,
    latency_us, cache_hit, policy_id
)
SELECT
    d.ts,
    uuidv7(),
    d.client_ip,
    d.qname,
    d.qtype,
    d.action,
    CASE
        WHEN d.action IN ('block','fail') THEN NULL
        WHEN d.action = 'redirect' AND d.qtype IN (1,28)
            THEN jsonb_build_array('203.0.113.50')
        WHEN d.action = 'proxy' AND d.qtype IN (28,65,255) THEN NULL
        WHEN d.qtype = 28
            THEN jsonb_build_array('2606:2800:220:1:248:1893:25c8:1946')
        WHEN d.qtype = 65
            THEN jsonb_build_array('1 . alpn="h2,h3"')
        WHEN d.qtype = 5
            THEN jsonb_build_array('edge.seed-cdn.example.')
        WHEN d.qtype = 16
            THEN jsonb_build_array('"v=spf1 include:_spf.seed.example ~all"')
        WHEN d.qtype = 15
            THEN jsonb_build_array('10 mail.seed.example.')
        WHEN d.qtype = 33
            THEN jsonb_build_array('0 5 443 service.seed.example.')
        WHEN d.qtype = 6
            THEN jsonb_build_array('ns1.seed.example. hostmaster.seed.example. 2026111201 3600 900 1209600 300')
        WHEN d.qtype = 12
            THEN jsonb_build_array('host-' || d.i || '.seed.example.')
        ELSE jsonb_build_array(
            (ARRAY['93.184.216.34','140.82.112.4','151.101.1.69',
                   '142.250.72.14','104.16.85.20','185.199.108.133'])[1 + (d.i % 6)]
        )
    END,
    CASE
        WHEN d.action IN ('block','fail') THEN NULL
        ELSE (ARRAY['1.1.1.1:53','223.5.5.5:53','https://dns.alidns.com/dns-query',
                    'tls://dns.google:853','8.8.8.8:53'])[1 + (d.i % 5)]
    END,
    80 + ((d.i * 97) % 60000),
    (d.i % 3 = 0),
    CASE
        WHEN d.action = 'proxy'
            THEN (SELECT id FROM dns_policies WHERE name = 'seed-proxy-wildcard' LIMIT 1)
        WHEN d.action = 'block'
            THEN (SELECT id FROM dns_policies WHERE name = 'seed-block-ads' LIMIT 1)
        WHEN d.action = 'redirect'
            THEN (SELECT id FROM dns_policies WHERE name = 'seed-redirect-portal' LIMIT 1)
        ELSE NULL
    END
FROM seed_dns d;

-- 10. Admin audit log: 800 rows
-- ---------------------------------------------------------------------------

INSERT INTO audit_log (ts, actor, action, target, detail, client_ip)
SELECT
    now() - (random() * interval '145 hours'),
    (ARRAY['seed-admin','seed-admin','seed-auditor','seed-system'])[1 + (i % 4)],
    (ARRAY['auth.login','auth.login_failed','auth.password_changed','rule.create','rule.update',
           'rule.delete','rule.enabled','group.create','group.update','group.delete',
           'dns_policy.create','dns_policy.update','dns_policy.delete','dns.settings.update',
           'retention.update','ca.generate','ca.upload','ca.activate','ca.delete',
           'host_cert.upload','host_cert.delete','host_cert.enabled',
           'escape.set','system.settings.update'])[1 + (i % 24)],
    (ARRAY['rule/seed-allow-api','rule/seed-block-ads','group/seed-domains-ads',
           'dns/seed-proxy-wildcard','settings/system','retention/seed-retention-bodies',
           'ca/root','host_cert/www.seed.example'])[1 + (i % 8)],
    jsonb_build_object(
        'seed', i,
        'source', 'ui-seed',
        'changes', jsonb_build_object(
            'field', (ARRAY['enabled','priority','match','action','value'])[1 + (i % 5)],
            'from', (ARRAY['false','100','allow',''])[1 + (i % 4)],
            'to', (ARRAY['true','200','block','updated'])[1 + (i % 4)]
        )
    ),
    (ARRAY['192.0.2.10','192.0.2.11','198.51.100.21','203.0.113.30'])[1 + (i % 4)]::inet
FROM generate_series(1, 800) AS i;

ANALYZE connections;
ANALYZE transactions;
ANALYZE transaction_details;
ANALYZE bodies;
ANALYZE streams;
ANALYZE stream_messages;
ANALYZE dns_queries;
ANALYZE audit_log;
ANALYZE rules;
ANALYZE rule_groups;
ANALYZE dns_policies;
ANALYZE retention_policies;

COMMIT;

-- Summary
SELECT 'transactions' AS table_name, count(*) FROM transactions WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24'
UNION ALL SELECT 'connections', count(*) FROM connections WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24'
UNION ALL SELECT 'details', count(*) FROM transaction_details WHERE transaction_id IN (SELECT id FROM transactions WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24')
UNION ALL SELECT 'bodies', count(*) FROM bodies WHERE transaction_id IN (SELECT id FROM transactions WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24')
UNION ALL SELECT 'streams', count(*) FROM streams WHERE connection_id IN (SELECT id FROM connections WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24')
UNION ALL SELECT 'stream_messages', count(*) FROM stream_messages WHERE stream_id IN (SELECT id FROM streams WHERE connection_id IN (SELECT id FROM connections WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24'))
UNION ALL SELECT 'dns_queries', count(*) FROM dns_queries WHERE client_ip <<= '192.0.2.0/24' OR client_ip <<= '198.51.100.0/24' OR client_ip <<= '203.0.113.0/24'
UNION ALL SELECT 'audit_log', count(*) FROM audit_log WHERE actor LIKE 'seed-%'
ORDER BY table_name;
