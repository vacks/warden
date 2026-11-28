#!/usr/bin/env bash
# Reusable Warden HTTP performance benchmark.
#
# Requires the development stack and the E2E origin/static containers:
#   docker compose up -d
#   docker compose -f tests/e2e/docker-compose.yml up -d
#
# Usage:
#   tests/perf/run.sh                 # baseline + 10k-rule scenarios
#   MODE=baseline tests/perf/run.sh   # baseline only
#   MODE=rules tests/perf/run.sh      # apply 10k rules and measure
#   N=200000 C=100 ROUNDS=5 tests/perf/run.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NETWORK="${NETWORK:-warden_warden_net}"
POSTGRES="${POSTGRES_CONTAINER:-warden-postgres-1}"
API="${WARDEN_API:-http://localhost:8443}"
MODE="${MODE:-all}"
N="${N:-100000}"
C="${C:-50}"
ROUNDS="${ROUNDS:-3}"
WARMUP="${WARMUP:-2000}"
RULE_WAIT_TIMEOUT="${RULE_WAIT_TIMEOUT:-180}"
WARDEN_CONTAINER="${WARDEN_CONTAINER:-warden-warden-1}"
LOADGEN_DIR="$ROOT/tests/perf/loadgen"
COOKIE="$(mktemp /tmp/warden-perf-cookies.XXXXXX)"
COOKIE_READY=0

wait_for_rules() {
  local expected="$1" start
  start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for _ in $(seq 1 "$RULE_WAIT_TIMEOUT"); do
    if docker logs --since "$start" "$WARDEN_CONTAINER" 2>&1       | sed -E $'s/\x1B\\[[0-9;]*[mK]//g'       | grep -q "rule set loaded.*rules=$expected"; then
      return 0
    fi
    sleep 1
  done
  echo "warning: rule reload to $expected rules not observed within ${RULE_WAIT_TIMEOUT}s" >&2
  return 1
}

cleanup() {
  rm -f "$COOKIE"
  if [[ "${KEEP_RULES:-0}" != "1" ]]; then
    docker exec -i "$POSTGRES" psql -U warden -d warden -q < "$ROOT/tests/perf/cleanup.sql" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

run_load() {
  local name="$1"; shift
  local before after
  if [[ "${RESET_AUDIT_EACH:-0}" == "1" ]]; then
    docker exec -i "$POSTGRES" psql -U warden -d warden -q < "$ROOT/tests/perf/reset-audit.sql" >/dev/null
  fi
  before="$(metrics_snapshot)"
  echo
  echo "### $name"
  docker run --rm --network "$NETWORK" \
    -v "$LOADGEN_DIR:/bench" -w /bench golang:1.27 \
    go run main.go -n "$N" -c "$C" -rounds "$ROUNDS" -warmup "$WARMUP" "$@"
  sleep 2
  after="$(metrics_snapshot)"
  metrics_delta "$before" "$after"
}

metrics_snapshot() {
  if [[ "$COOKIE_READY" != "1" ]]; then
    if curl -fsS -c "$COOKIE" -X POST "$API/api/v1/auth/login" \
      -H 'Content-Type: application/json' \
      -d '{"username":"admin","password":"admin"}' >/dev/null 2>&1; then
      COOKIE_READY=1
    else
      return 0
    fi
  fi
  curl -fsS -b "$COOKIE" "$API/metrics" 2>/dev/null || true
}

metrics_delta() {
  local before="$1" after="$2"
  [[ -n "$before" && -n "$after" ]] || return 0
  python3 - "$before" "$after" <<'PY'
import re, sys
names = [
    "warden_capture_rows_total",
    "warden_capture_dropped_total",
    "warden_capture_write_errors_total",
    "warden_body_stored_total",
    "warden_body_dropped_total",
]
def parse(text):
    out = {}
    for name in names:
        matches = re.findall(rf"^{re.escape(name)}(?:\{{[^}}]*\}})?\s+([0-9.eE+-]+)$", text, re.M)
        out[name] = sum(float(value) for value in matches)
    return out
a, b = parse(sys.argv[1]), parse(sys.argv[2])
print("audit:", ", ".join(f"{name}={b[name]-a[name]:.0f}" for name in names))
PY
}

echo "Warden performance benchmark"
echo "network=$NETWORK n=$N c=$C rounds=$ROUNDS warmup=$WARMUP mode=$MODE"
echo "static=$API/api/v1/../static (via warden network)"

if [[ "${RESET_AUDIT:-0}" == "1" ]]; then
  echo
  echo "== removing previous benchmark audit rows =="
  docker exec -i "$POSTGRES" psql -U warden -d warden -q < "$ROOT/tests/perf/reset-audit.sql" >/dev/null
fi

if [[ "$MODE" == "baseline" || "$MODE" == "all" ]]; then
  echo
  echo "== removing performance rules for baseline =="
  docker exec -i "$POSTGRES" psql -U warden -d warden -q < "$ROOT/tests/perf/cleanup.sql" >/dev/null
  wait_for_rules 27 || true
  run_load "direct (nginx)" -url http://static:80/perf
  run_load "transparent proxy" -url http://warden:80/perf -host static
  run_load "explicit proxy" -url http://static:80/perf -proxy http://warden:8080
fi

if [[ "$MODE" == "rules" || "$MODE" == "all" ]]; then
  echo
  echo "== applying 10k-rule corpus =="
  docker exec -i "$POSTGRES" psql -U warden -d warden -q < "$ROOT/tests/perf/rules.sql" >/dev/null
  wait_for_rules 10027 || true
  run_load "transparent proxy + 10k mixed rules" -url http://warden:80/perf -host static
  run_load "explicit proxy + 10k mixed rules" -url http://static:80/perf -proxy http://warden:8080
fi
