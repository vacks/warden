-- Add a DNS policy action that blocks without writing a query audit row.
ALTER TABLE dns_policies DROP CONSTRAINT IF EXISTS dns_policies_action_check;
ALTER TABLE dns_policies ADD CONSTRAINT dns_policies_action_check
    CHECK (action IN ('proxy', 'direct', 'block', 'block_silent', 'redirect', 'forward'));
