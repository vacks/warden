CREATE INDEX transaction_details_inline_bodies_ts_idx
    ON transaction_details (ts)
    WHERE inline_bodies IS NOT NULL;
