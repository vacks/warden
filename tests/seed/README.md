# UI seed data

Large, varied test data for manually exercising the Warden UI: traffic,
bodies, sessions/streams, DNS audit, admin audit, rules, groups, DNS policies
and host certificates.

Everything is additive and identifiable:

- audit traffic uses client IPs from TEST-NET ranges:
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`;
- control-plane rows use names starting with `seed-`;
- host certificates use hosts ending in `.seed.example` and names starting
  with `Seed `.

## Load

```bash
docker exec -i warden-postgres-1 psql -U warden -d warden -v ON_ERROR_STOP=1 \
  < tests/seed/ui_seed.sql

# Optional: four self-signed host certificates (needs openssl)
tests/seed/certs.sh
```

`ui_seed.sql` is idempotent: it first deletes the previous seed rows, then
re-inserts them. It does not touch ordinary rows outside the markers above.

The SQL creates daily partitions around the current date, then seeds data
spread over the last ~6 days (with extra rows in the last hour and the last
24 hours so dashboard/date-range views are populated).

## What gets generated

| Table / feature | Rows | Notes |
|---|---:|---|
| `connections` | 800 | TLS/TCP, SNI, ALPN, close reasons, byte counts |
| `transactions` | 12,000 | 30 hosts, 24 paths, 10 methods, 17 statuses, 8 actions, HTTP/1.1 + HTTP/2 |
| `transaction_details` | 12,000 | request/response headers, TLS info, timings, trailers, inline bodies |
| `bodies` | 2,000 | text previews, truncated/omitted rows, 6 real object files for download tests |
| `streams` | 600 | SSE, WebSocket, gRPC; metadata/preview/full/tunnel modes |
| `stream_messages` | 3,600 | 6 messages per stream, text/event/binary previews |
| `dns_queries` | 10,000 | 30 qnames, 10 qtypes, all DNS actions, cache hits, upstreams, policy links |
| `audit_log` | 800 | login/rule/group/DNS/settings/CA/host-cert actions |
| `rules` | +22 | request/response/connect/stream, enabled/disabled, block/mock/redirect/rewrite/allow |
| `rule_groups` | +5 | domain and IP groups |
| `dns_policies` | +6 | proxy/block/direct/redirect/forward, enabled/disabled |
| host certificates | +4 | 3 client-facing, 1 upstream mTLS (via `certs.sh`) |
| `ca` | +1 | inactive `Seed test CA` (generated through the API) |

## Useful UI checks

- **Traffic**: set the date range to the last 7 days; search `github`,
  `seed`, `/api/`; filter by client IP `192.0.2.`; filter status `404`,
  method `GET`, action `block`; page through 12k rows (page size 50 → 240
  pages); open details for header/body/timeline tabs.
- **Sessions**: connections tab (transport TLS/TCP, host, client IP); streams
  tab with protocol `grpc` / `websocket` / `sse` and status filters.
- **DNS audit**: search `seed`, filter action `block`/`redirect`/`fail`,
  qtype A/AAAA/HTTPS/TXT, client IP `203.0.113.`.
- **Rules**: 49 total; seed rules cover request/response/connect/stream,
  `match_mode=any`, invert, groups, headers, query, ports, HTTP version.
- **DNS policies**: 6 seed policies with proxy/block/direct/redirect/forward.
- **Certificates**: two CAs (one active, one inactive `Seed test CA`) plus
  four host certificates.
- **Audit**: latest 300 entries include seed actor/action diversity.

## Cleanup

```bash
docker exec -i warden-postgres-1 psql -U warden -d warden -v ON_ERROR_STOP=1 \
  < tests/seed/cleanup.sql
```

Cleanup removes only TEST-NET audit rows, `seed-*` control rows, `Seed *`
host certificates, the inactive `Seed test CA`, and the corresponding
certificate audit entries. The six object-backed body files are left for the
normal orphan GC to remove after their DB rows disappear.

## Notes

- Data is for UI testing only; do not load it into production.
- The running Warden reloads rules/groups/DNS policies automatically within a
  few seconds. Host certificates are uploaded through the API and are live
  immediately.
- `retention_policies` is not consumed by the current UI (the Retention page
  uses `/api/v1/settings/retention`), so the seed does not insert fake policy
  rows there.
