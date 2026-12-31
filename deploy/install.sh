#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

HEALTH_PORT="${TRUESIGHT_PORT:-8890}"
HEALTH_URL="${TRUESIGHT_HEALTH_URL:-http://127.0.0.1:${HEALTH_PORT}/health}"
HEALTH_RETRIES="${TRUESIGHT_HEALTH_RETRIES:-15}"
HEALTH_INTERVAL="${TRUESIGHT_HEALTH_INTERVAL:-2}"

echo "[TrueSight] Installing in ROOT_DIR=$ROOT_DIR ..."
if [ ! -f "$ROOT_DIR/.env" ]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  TOKEN="ts_$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(24))')"
  python3 - "$ROOT_DIR/.env" "$TOKEN" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text(encoding="utf-8").replace("replace-with-random-secret-token", sys.argv[2]), encoding="utf-8")
PY
  echo "[TrueSight] Generated .env with fresh random TRUESIGHT_MASTER_TOKEN"
fi

if [ ! -f "$ROOT_DIR/config/searxng/settings.yml" ]; then
  cp "$ROOT_DIR/config/searxng/settings.yml.example" "$ROOT_DIR/config/searxng/settings.yml"
  SECRET="$(openssl rand -hex 32 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(32))')"
  python3 - "$ROOT_DIR/config/searxng/settings.yml" "$SECRET" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text(encoding="utf-8").replace("REPLACE_WITH_64_HEX_RANDOM_SECRET", sys.argv[2]), encoding="utf-8")
PY
  echo "[TrueSight] Generated config/searxng/settings.yml"
fi

echo "[TrueSight] Starting Docker Compose stack..."
docker compose up -d --build

echo "[TrueSight] Probing health endpoint: $HEALTH_URL (retries=$HEALTH_RETRIES)"
HEALTH_OK=0
for i in $(seq 1 "$HEALTH_RETRIES"); do
  if curl -fsS --max-time 4 "$HEALTH_URL" | grep -q '"ok"[[:space:]]*:[[:space:]]*true'; then
    HEALTH_OK=1
    break
  fi
  sleep "$HEALTH_INTERVAL"
done

if [ "$HEALTH_OK" -ne 1 ]; then
  echo "[TrueSight] ERROR: health probe failed at $HEALTH_URL after $HEALTH_RETRIES attempts" >&2
  exit 1
fi

echo "[TrueSight] Healthy and ready at http://127.0.0.1:${HEALTH_PORT} (MCP: /mcp, App: /app, Console: /)"
