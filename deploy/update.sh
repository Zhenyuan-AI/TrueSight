#!/usr/bin/env bash
set -euo pipefail

# TrueSight one-click upgrade script
# Usage:
#   bash deploy/update.sh                      # upgrade from git origin/main (or latest tag)
#   bash deploy/update.sh /path/to/pkg.tar.gz  # upgrade from verified release archive

ARCHIVE_PATH="${1:-}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "[TrueSight] Starting safe upgrade in $ROOT_DIR (preserving .env, data/, searxng/settings.yml)..."

if [ -n "$ARCHIVE_PATH" ]; then
  if [ ! -f "$ARCHIVE_PATH" ]; then
    echo "[TrueSight] ERROR: archive not found: $ARCHIVE_PATH" >&2
    exit 1
  fi
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  tar -xzf "$ARCHIVE_PATH" -C "$TMP_DIR"
  SRC_DIR="$(find "$TMP_DIR" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  if [ -z "$SRC_DIR" ]; then
    SRC_DIR="$TMP_DIR"
  fi
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --exclude='.env' --exclude='.mcp_token' --exclude='data/' \
      --exclude='config/searxng/settings.yml' --exclude='.git/' \
      "$SRC_DIR/" "$ROOT_DIR/"
  else
    cp -a "$SRC_DIR/truesight" "$ROOT_DIR/"
    cp -a "$SRC_DIR/deploy" "$ROOT_DIR/"
    cp -a "$SRC_DIR/tests" "$ROOT_DIR/"
    cp -a "$SRC_DIR/scripts" "$ROOT_DIR/"
    cp -f "$SRC_DIR/pyproject.toml" "$SRC_DIR/Dockerfile" "$SRC_DIR/docker-compose.yml" \
          "$SRC_DIR/README.md" "$SRC_DIR/release_manifest.json" "$ROOT_DIR/"
  fi
  echo "[TrueSight] Overlay applied from $ARCHIVE_PATH"
elif [ -d "$ROOT_DIR/.git" ]; then
  git fetch --tags origin
  git pull --ff-only origin main
  echo "[TrueSight] Git fast-forward pull completed"
else
  echo "[TrueSight] ERROR: pass a .tar.gz archive path or run inside a git clone" >&2
  exit 1
fi

echo "[TrueSight] Running self-check unit tests..."
PY_BIN="${PYTHON_BIN:-python3}"
if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PY_BIN="$ROOT_DIR/.venv/bin/python"
fi
"$PY_BIN" -m unittest discover -s tests -v

if [ -f "$ROOT_DIR/docker-compose.yml" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "[TrueSight] Rebuilding and restarting Docker Compose stack..."
  docker compose up -d --build
elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q "truemem-search-mcp.service"; then
  echo "[TrueSight] Restarting systemd service truemem-search-mcp.service..."
  sudo systemctl restart truemem-search-mcp.service
else
  echo "[TrueSight] Code updated and verified. Start gateway with: $PY_BIN -m truesight.mcp_server"
fi

echo "[TrueSight] Upgrade complete."
