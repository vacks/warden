-- Remove all data created by tests/seed/ui_seed.sql and certs.sh.
-- Ordinary rows outside TEST-NET client ranges and seed-* names are untouched.

BEGIN;

CREATE TEMP TABLE seed_conn_ids AS
SELECT id FROM connections
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

CREATE TEMP TABLE seed_tx_ids AS
SELECT id FROM transactions
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

DELETE FROM stream_messages
 WHERE stream_id IN (SELECT id FROM streams WHERE connection_id IN (SELECT id FROM seed_conn_ids));

DELETE FROM streams WHERE connection_id IN (SELECT id FROM seed_conn_ids);
DELETE FROM bodies WHERE transaction_id IN (SELECT id FROM seed_tx_ids);
DELETE FROM transaction_details WHERE transaction_id IN (SELECT id FROM seed_tx_ids);
DELETE FROM transactions WHERE id IN (SELECT id FROM seed_tx_ids);
DELETE FROM connections WHERE id IN (SELECT id FROM seed_conn_ids);

DELETE FROM dns_queries
 WHERE client_ip <<= '192.0.2.0/24'
    OR client_ip <<= '198.51.100.0/24'
    OR client_ip <<= '203.0.113.0/24';

DELETE FROM audit_log
 WHERE actor LIKE 'seed-%'
    OR (action = 'host_cert.upload' AND detail->>'host' LIKE '%.seed.example')
    OR (action = 'ca.generate' AND detail->>'name' LIKE 'Seed %');

DELETE FROM rules WHERE name LIKE 'seed-%';
DELETE FROM rule_groups WHERE name LIKE 'seed-%';
DELETE FROM dns_policies WHERE name LIKE 'seed-%';
DELETE FROM retention_policies WHERE name LIKE 'seed-%';
DELETE FROM host_certificates WHERE name LIKE 'Seed %' AND host LIKE '%.seed.example';
DELETE FROM ca WHERE name LIKE 'Seed %' AND is_active = false;

COMMIT;
