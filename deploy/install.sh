#!/usr/bin/env bash
set -euo pipefail

echo "[TrueSight] Preparing local configuration..."
if [ ! -f .env ]; then
  cp .env.example .env
  TOKEN="ts_$(openssl rand -hex 24)"
  sed -i "s/replace-with-random-secret-token/${TOKEN}/" .env
  echo "[TrueSight] Generated .env with fresh random TRUESIGHT_MASTER_TOKEN"
fi

if [ ! -f config/searxng/settings.yml ]; then
  cp config/searxng/settings.yml.example config/searxng/settings.yml
  SECRET="$(openssl rand -hex 32)"
  sed -i "s/REPLACE_WITH_64_HEX_RANDOM_SECRET/${SECRET}/" config/searxng/settings.yml
  echo "[TrueSight] Generated config/searxng/settings.yml"
fi

echo "[TrueSight] Starting Docker Compose stack..."
docker compose up -d --build
echo "[TrueSight] Ready at http://127.0.0.1:8890 (MCP endpoint: /mcp, Web Console: /)"
