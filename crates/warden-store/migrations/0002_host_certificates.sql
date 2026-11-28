-- Per-domain certificates used for MITM leaf overrides (SSL pinning) or
-- upstream mTLS client authentication.

CREATE TABLE host_certificates (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    host            text NOT NULL,              -- exact host or *.example.com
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
