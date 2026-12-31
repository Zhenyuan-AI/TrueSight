#!/usr/bin/env bash
set -euo pipefail

# TrueSight one-click upgrade script with mandatory archive SHA-256 verification
# Usage:
#   bash deploy/update.sh                                       # git pull upgrade
#   bash deploy/update.sh /path/to/pkg.tar.gz                   # verifies sibling .sha256 or _LATEST_RELEASE
#   bash deploy/update.sh /path/to/pkg.tar.gz --sha256 <hex>    # verifies explicit SHA-256

ARCHIVE_PATH=""
EXPECTED_SHA256=""
SKIP_RESTART="${TRUESIGHT_SKIP_RESTART:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --sha256) EXPECTED_SHA256="${2:-}"; shift 2 ;;
    --skip-restart) SKIP_RESTART=1; shift ;;
    -*) echo "[TrueSight] Unknown flag: $1" >&2; exit 2 ;;
    *)
      if [ -z "$ARCHIVE_PATH" ]; then
        ARCHIVE_PATH="$1"
      else
        echo "[TrueSight] Unexpected argument: $1" >&2; exit 2
      fi
      shift
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

calc_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print $1}'
  else
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$target"
  fi
}

resolve_expected_sha256() {
  local arch="$1"
  if [ -n "$EXPECTED_SHA256" ]; then
    echo "$EXPECTED_SHA256"
    return 0
  fi
  if [ -f "${arch}.sha256" ]; then
    awk '{print $1}' "${arch}.sha256" | head -n 1 | tr -d '\r\n '
    return 0
  fi
  local arch_dir
  arch_dir="$(cd "$(dirname "$arch")" && pwd)"
  if [ -f "${arch_dir}/_LATEST_RELEASE" ]; then
    python3 - "${arch_dir}/_LATEST_RELEASE" <<'PY' 2>/dev/null || true
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(str(d.get("sha256") or (d.get("release") or {}).get("sha256") or "").strip())
PY
    return 0
  fi
  echo ""
}

echo "[TrueSight] Starting safe upgrade in $ROOT_DIR (preserving .env, data/, searxng/settings.yml)..."

if [ -n "$ARCHIVE_PATH" ]; then
  if [ ! -f "$ARCHIVE_PATH" ]; then
    echo "[TrueSight] ERROR: archive not found: $ARCHIVE_PATH" >&2
    exit 1
  fi
  EXP_SHA="$(resolve_expected_sha256 "$ARCHIVE_PATH" | tr '[:upper:]' '[:lower:]')"
  if [ -z "$EXP_SHA" ]; then
    echo "[TrueSight] ERROR: missing expected SHA-256 (provide --sha256 <hex>, ${ARCHIVE_PATH}.sha256, or _LATEST_RELEASE)" >&2
    exit 1
  fi
  ACT_SHA="$(calc_sha256 "$ARCHIVE_PATH" | tr '[:upper:]' '[:lower:]')"
  if [ "$ACT_SHA" != "$EXP_SHA" ]; then
    echo "[TrueSight] ERROR: SHA-256 mismatch! expected=$EXP_SHA actual=$ACT_SHA" >&2
    exit 1
  fi
  echo "[TrueSight] SHA-256 verified OK: $ACT_SHA"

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
    for f in pyproject.toml Dockerfile docker-compose.yml README.md release_manifest.json .release_receipt.json; do
      if [ -f "$SRC_DIR/$f" ]; then
        cp -f "$SRC_DIR/$f" "$ROOT_DIR/"
      fi
    done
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

if [ "$SKIP_RESTART" = "1" ]; then
  echo "[TrueSight] Upgrade verified (restart skipped)."
  exit 0
fi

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
