-- Store the underlying HTTP/TLS connection error text so the sessions page can
-- explain why an intercepted connection closed with an error reason.
ALTER TABLE connections ADD COLUMN error_detail text;
