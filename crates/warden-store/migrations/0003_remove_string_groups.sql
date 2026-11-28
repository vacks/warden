-- String groups were never referenced by the rule engine; remove the unused
-- group type and keep domain/IP groups only.
DELETE FROM rule_groups WHERE kind = 'string';

ALTER TABLE rule_groups DROP CONSTRAINT IF EXISTS rule_groups_kind_check;
ALTER TABLE rule_groups
    ADD CONSTRAINT rule_groups_kind_check CHECK (kind IN ('domain', 'ip'));
