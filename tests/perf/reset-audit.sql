-- Remove audit rows produced by the HTTP/body benchmark only.
BEGIN;
CREATE TEMP TABLE perf_tx ON COMMIT DROP AS
  SELECT id FROM transactions
  WHERE path IN ('/perf', '/perf.txt', '/json', '/gzip', '/large', '/ws');
DELETE FROM bodies WHERE transaction_id IN (SELECT id FROM perf_tx);
DELETE FROM transaction_details WHERE transaction_id IN (SELECT id FROM perf_tx);
DELETE FROM streams WHERE transaction_id IN (SELECT id FROM perf_tx) OR path = '/perf';
DELETE FROM transactions WHERE id IN (SELECT id FROM perf_tx);
-- Body metadata is written asynchronously; a queued body may land after its
-- transaction row was removed. Drop rows that no longer have a transaction.
DELETE FROM bodies b
WHERE NOT EXISTS (SELECT 1 FROM transactions t WHERE t.id = b.transaction_id);
COMMIT;
VACUUM (ANALYZE) transactions;
VACUUM (ANALYZE) transaction_details;
VACUUM (ANALYZE) bodies;
