-- Rename persisted deployment modes to the on-demand / unified-egress terms.
--
-- The previous names were direct_allowed / single_egress. Only the persisted
-- system settings document contains the deployed mode value; file and env
-- configuration are upgraded alongside the application.

UPDATE settings
SET value = jsonb_set(
        value,
        '{deployment_mode}',
        to_jsonb(
            CASE value->>'deployment_mode'
                WHEN 'direct_allowed' THEN 'on_demand_proxy'
                WHEN 'single_egress' THEN 'unified_egress'
                ELSE value->>'deployment_mode'
            END
        )
    ),
    updated_at = now()
WHERE key = 'system'
  AND value->>'deployment_mode' IN ('direct_allowed', 'single_egress');
