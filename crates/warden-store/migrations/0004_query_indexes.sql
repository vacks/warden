-- Partial-match filters and retention lookups introduced with the audit UI.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS bodies_object_key_idx
    ON bodies (object_key)
    WHERE object_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS streams_connection_id_idx
    ON streams (connection_id, ts DESC);

CREATE INDEX IF NOT EXISTS transactions_host_trgm_idx
    ON transactions USING gin (host gin_trgm_ops);
CREATE INDEX IF NOT EXISTS transactions_path_trgm_idx
    ON transactions USING gin (path gin_trgm_ops);

CREATE INDEX IF NOT EXISTS connections_sni_trgm_idx
    ON connections USING gin (sni gin_trgm_ops);
CREATE INDEX IF NOT EXISTS connections_client_ip_trgm_idx
    ON connections USING gin ((host(client_ip)) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS connections_server_ip_trgm_idx
    ON connections USING gin ((host(server_ip)) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS dns_queries_qname_trgm_idx
    ON dns_queries USING gin (qname gin_trgm_ops);
CREATE INDEX IF NOT EXISTS dns_queries_client_ip_trgm_idx
    ON dns_queries USING gin ((host(client_ip)) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS streams_host_trgm_idx
    ON streams USING gin (host gin_trgm_ops);

CREATE INDEX IF NOT EXISTS streams_transaction_id_idx
    ON streams (transaction_id);
