#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

COOKIES=/tmp/warden-e2e.cookies
SYSTEM_JSON=/tmp/warden-e2e-system.json
SYSTEM_PAYLOAD=/tmp/warden-e2e-system-payload.json
RESULTS="$ROOT/tests/e2e/results"

if [[ "${RESET:-0}" == "1" ]]; then
  echo "== resetting development data =="
  docker compose -f tests/e2e/docker-compose.yml down -v --remove-orphans 2>/dev/null || true
  docker compose down -v
fi

echo "== starting warden =="
docker compose up -d

for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8443/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS http://localhost:8443/healthz >/dev/null

echo "== configuring test proxy answer IP =="
curl -fsS -c "$COOKIES" -X POST http://localhost:8443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin"}' >/dev/null
curl -fsS -b "$COOKIES" http://localhost:8443/api/v1/settings/system > "$SYSTEM_JSON"
python3 - "$SYSTEM_JSON" "$SYSTEM_PAYLOAD" <<'PY'
import json, sys
source, target = sys.argv[1], sys.argv[2]
payload = json.load(open(source))["settings"]
payload["proxy_answer_ip"] = "203.0.113.20"
json.dump(payload, open(target, "w"))
PY
curl -fsS -b "$COOKIES" -X PUT http://localhost:8443/api/v1/settings/system \
  -H 'Content-Type: application/json' \
  --data-binary "@$SYSTEM_PAYLOAD" >/dev/null

echo "== restarting warden to apply test settings =="
docker compose restart warden >/dev/null
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8443/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS http://localhost:8443/healthz >/dev/null

echo "== building test client/origin =="
docker compose -f tests/e2e/docker-compose.yml build

echo "== starting test clients =="
docker compose -f tests/e2e/docker-compose.yml up -d

mkdir -p "$RESULTS"
rm -f "$RESULTS"/report.md "$RESULTS"/results.json "$RESULTS"/docker-stats.log
(
  while true; do
    docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}} net={{.NetIO}}' \
      warden-warden-1 warden-postgres-1 >> "$RESULTS/docker-stats.log" 2>/dev/null || true
    sleep 2
  done
) &
STATS_PID=$!
trap 'kill "$STATS_PID" 2>/dev/null || true' EXIT

echo "== running suite =="
set +e
docker compose -f tests/e2e/docker-compose.yml exec -T client \
  python /tests/suite.py --results /results
STATUS=$?
set -e

kill "$STATS_PID" 2>/dev/null || true
trap - EXIT

if [[ -f "$RESULTS/report.md" ]]; then
  cp "$RESULTS/report.md" "$ROOT/docs/e2e-test-report.md"
fi

echo "== suite exit code: $STATUS =="
echo "report: $RESULTS/report.md"
echo "raw: $RESULTS/results.json"
echo "stats: $RESULTS/docker-stats.log"
echo "test stack left running: origin + client"
exit "$STATUS"
