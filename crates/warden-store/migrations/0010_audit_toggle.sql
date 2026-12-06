-- Per-rule and per-DNS-policy audit toggle. Enabled by default so existing
-- records keep their current behaviour.
ALTER TABLE rules ADD COLUMN audit boolean NOT NULL DEFAULT true;
ALTER TABLE dns_policies ADD COLUMN audit boolean NOT NULL DEFAULT true;
