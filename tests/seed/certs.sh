#!/usr/bin/env bash
# Upload a few self-signed host certificates for manual UI testing.
# Requires openssl and a running Warden API (admin/admin by default).
set -euo pipefail

API="${WARDEN_API:-http://localhost:8443}"
USER="${WARDEN_USER:-admin}"
PASS="${WARDEN_PASS:-admin}"
COOKIE="$(mktemp)"
TMP="$(mktemp -d)"
trap 'rm -f "$COOKIE"; rm -rf "$TMP"' EXIT

curl -fsS -c "$COOKIE" -H 'content-type: application/json' \
    -d "{\"username\":\"$USER\",\"password\":\"$PASS\"}" \
    "$API/api/v1/auth/login" >/dev/null

curl -fsS -b "$COOKIE" "$API/api/v1/host-certs" > "$TMP/existing.json"

while IFS=: read -r host usage name; do
    if python3 - "$TMP/existing.json" "$host" "$usage" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
sys.exit(0 if any(r["host"] == sys.argv[2] and r["usage"] == sys.argv[3] for r in rows) else 1)
PY
    then
        echo "skip existing $host ($usage)"
        continue
    fi
    mkdir -p "$TMP/$host"
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$TMP/$host/key.pem" -out "$TMP/$host/cert.pem" \
        -days 365 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
        >/dev/null 2>&1
    python3 - "$TMP/$host" "$host" "$usage" "$name" "$TMP/payload.json" <<'PY'
import json, pathlib, sys
folder, host, usage, name, out = sys.argv[1:]
folder = pathlib.Path(folder)
json.dump({
    "name": name,
    "host": host,
    "usage": usage,
    "cert_pem": (folder / "cert.pem").read_text(),
    "key_pem": (folder / "key.pem").read_text(),
}, open(out, "w"))
PY
    curl -fsS -b "$COOKIE" -H 'content-type: application/json' \
        --data-binary "@$TMP/payload.json" \
        "$API/api/v1/host-certs" >/dev/null
    echo "uploaded $host ($usage)"
done <<'HOSTS'
www.seed.example:client_facing:Seed client-facing cert
api.seed.example:client_facing:Seed API client-facing cert
portal.seed.example:client_facing:Seed portal client-facing cert
upstream.seed.example:upstream_client:Seed upstream mTLS cert
HOSTS

# One inactive CA so the CA list has more than the active deployment CA.
curl -fsS -b "$COOKIE" "$API/api/v1/ca" > "$TMP/cas.json"
if python3 - "$TMP/cas.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
sys.exit(0 if any(r["name"] == "Seed test CA" for r in rows) else 1)
PY
then
    echo "skip existing Seed test CA"
else
    curl -fsS -b "$COOKIE" -H 'content-type: application/json' \
        -d '{"name":"Seed test CA","common_name":"Seed Test Root CA","organization":"Warden UI Seed","key_type":"ecdsa-p256","validity_days":365,"activate":false}' \
        "$API/api/v1/ca/generate" >/dev/null
    echo "generated inactive Seed test CA"
fi
