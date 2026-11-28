DELETE FROM rules WHERE name LIKE 'perf10k-%';
DELETE FROM rule_groups WHERE name LIKE 'perf10k-%';
SELECT count(*) AS remaining_rules FROM rules;
