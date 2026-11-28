-- Warden 10k-rule performance corpus.
-- The corpus is intentionally a mix of host-indexed, same-host, global,
-- header/method/status, any-mode and object-group rules.
-- All rules use action "allow" and do not match the benchmark host/path.
-- Usage:
--   docker exec -i <postgres> psql -U warden -d warden < tests/perf/rules.sql

DELETE FROM rules WHERE name LIKE 'perf10k-%';
DELETE FROM rule_groups WHERE name LIKE 'perf10k-%';

INSERT INTO rule_groups (name, kind, description)
VALUES ('perf10k-domain', 'domain', 'performance test domain group'),
       ('perf10k-ip', 'ip', 'performance test ip group');

INSERT INTO group_members (group_id, value)
SELECT g.id, 'perf10k-group-' || i || '.example.test'
FROM rule_groups g, generate_series(1, 1000) i
WHERE g.name = 'perf10k-domain';

INSERT INTO group_members (group_id, value)
SELECT g.id, '198.51.100.' || i
FROM rule_groups g, generate_series(1, 100) i
WHERE g.name = 'perf10k-ip';

-- 3900 exact host rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-exact-' || i, true, 1000 + i, 'request',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','perf10k-' || i || '.example.test'))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 3900) i;

-- 2000 wildcard host rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-wild-' || i, true, 1000 + i, 'request',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','*.perf10k-wild-' || i || '.example.test'))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 2000) i;

-- 1500 rules in the benchmark host bucket, with non-matching paths.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-path-' || i, true, 1000 + i, 'request',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','static')),
                          'paths', jsonb_build_array(jsonb_build_object('op','prefix','value','/perf10k-path-' || i))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 1500) i;

-- 1000 global path rules (no host index).
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-global-path-' || i, true, 1000 + i, 'request',
       jsonb_build_object('paths', jsonb_build_array(jsonb_build_object('op','prefix','value','/perf10k-global-' || i))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 1000) i;

-- 500 rules in the benchmark host bucket keyed by a missing header.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-header-' || i, true, 1000 + i, 'request',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','static')),
                          'request_headers', jsonb_build_array(jsonb_build_object('name','x-perf10k','op','equals','value','v' || i))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 500) i;

-- 300 method rules in the benchmark host bucket.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-method-' || i, true, 1000 + i, 'request',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','static')),
                          'methods', jsonb_build_array('POST')),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 300) i;

-- 300 response-phase status rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-response-' || i, true, 1000 + i, 'response',
       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('op','equals','value','static')),
                          'statuses', jsonb_build_array('599')),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 300) i;

-- 200 any-mode rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-any-' || i, true, 1000 + i, 'request',
       jsonb_build_object('match_mode','any',
                          'hosts', jsonb_build_array(jsonb_build_object('op','equals','value','perf10k-any-' || i || '.example.test')),
                          'paths', jsonb_build_array(jsonb_build_object('op','prefix','value','/perf10k-any-' || i))),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 200) i;

-- 100 domain-group and 100 IP-group rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-domain-group-' || i, true, 1000 + i, 'request',
       jsonb_build_object('domain_groups', jsonb_build_array('perf10k-domain')),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 100) i;

INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-ip-group-' || i, true, 1000 + i, 'request',
       jsonb_build_object('ip_groups', jsonb_build_array('perf10k-ip')),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 100) i;

-- 100 port rules.
INSERT INTO rules (name, enabled, priority, phase, match, actions, stop)
SELECT 'perf10k-port-' || i, true, 1000 + i, 'request',
       jsonb_build_object('ports', jsonb_build_array(8080)),
       '{"type":"allow"}'::jsonb, false
FROM generate_series(1, 100) i;

SELECT count(*) AS perf_rules FROM rules WHERE name LIKE 'perf10k-%';
