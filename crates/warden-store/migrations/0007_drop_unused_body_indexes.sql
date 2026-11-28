-- Audit inserts dominate body write cost. These three indexes are not used by
-- any query path:
--   * sha256 is stored for display only (no WHERE clause uses it);
--   * get_body() always binds (ts, id), which the primary key covers;
--   * retention deletes by ts, not expires_at.
DROP INDEX IF EXISTS bodies_sha256_idx;
DROP INDEX IF EXISTS bodies_id_idx;
DROP INDEX IF EXISTS bodies_expires_at_idx;
