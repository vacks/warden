# Warden performance harness

Reusable load generator and rule corpus for measuring Warden's forwarding and
audit pipeline.

## Prerequisites

- `docker compose up -d`
- `docker compose -f tests/e2e/docker-compose.yml up -d`
- Admin credentials are `admin/admin` unless changed; set `WARDEN_API` if the
  API is not on `http://localhost:8443`.

## Run

```bash
# Direct, transparent, explicit, then repeat with 10,000 rules
tests/perf/run.sh

# 200k requests, 100 concurrency, 5 rounds
N=200000 C=100 ROUNDS=5 tests/perf/run.sh

# Baseline only
MODE=baseline tests/perf/run.sh

# Apply rules and measure only the rule scenarios (cleanup is automatic)
MODE=rules tests/perf/run.sh

# Keep the generated rules for manual inspection
KEEP_RULES=1 MODE=rules tests/perf/run.sh
```

The loader uses Go's HTTP client with keep-alive, per-worker latency samples,
and median-of-rounds reporting, so it does not become the bottleneck at
hundreds of thousands of requests per second. Tune `N`, `C`, `ROUNDS`, and
`WARMUP` to model a specific deployment.

## What the rule corpus covers

`rules.sql` creates 10,000 enabled rules plus two object groups:

- exact and wildcard host rules
- many rules in one host bucket
- global path rules
- header, method, and response-status rules
- `match_mode=any` rules
- domain-group and IP-group rules
- port rules

All rules are `allow`, `stop=false`, and do not match `/perf`, so they add
matching cost without changing the response.

## Metrics

After every scenario the runner diffs these counters from `/metrics`:

- `warden_capture_rows_total`
- `warden_capture_dropped_total`
- `warden_capture_write_errors_total`
- `warden_body_stored_total`
- `warden_body_dropped_total`

A high drop count means the proxy returned responses but the audit writer could
not keep up. Use that column when comparing throughput numbers.

## Cleanup

`cleanup.sql` deletes every rule/group prefixed `perf10k-`. The runner calls it
on exit unless `KEEP_RULES=1`.

## Controlled A/B results

Archived 2026-11-11/12 measurements and raw logs live in
`tests/perf/results/2026-11-12/`. They cover:

- pre-optimization image vs current code;
- `pool20` / `batch2000` / `queue512` config variants;
- 3 B, text inline, 1 MiB unique and 8 MiB unique bodies;
- normal vs PostgreSQL-degraded (WAL-only) throughput;
- `buffer_budget_bytes` 256 vs 512 MiB.

Read `tests/perf/results/2026-11-12/README.md` before comparing numbers.
Absolute throughput depends heavily on object-directory state: either clear
`/var/lib/warden/bodies/*` and `audit-wal/*` before every variant, or keep the
disk state identical. Leaving previous unique-body objects behind can reduce
measured throughput by 20%–40%.
