#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <vault-path> [server-url]"
  exit 1
fi

VAULT_PATH="$1"
SERVER_URL="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/plugin/dist"
TARGET_DIR="${VAULT_PATH}/.obsidian/plugins/self-devices-sync"

if [ ! -f "${DIST_DIR}/main.js" ]; then
  echo "Plugin not built yet. Run: cd plugin && npm install && npm run build"
  exit 1
fi

mkdir -p "${TARGET_DIR}"
cp "${DIST_DIR}/main.js" "${DIST_DIR}/manifest.json" "${DIST_DIR}/styles.css" "${TARGET_DIR}/"
echo "Installed self-devices-sync plugin to: ${TARGET_DIR}"

ENV_FILE="${REPO_ROOT}/.env"
AUTH_TOKEN=""
if [ -f "${ENV_FILE}" ]; then
  AUTH_TOKEN="$(grep -E '^SYNC_AUTH_TOKEN=' "${ENV_FILE}" | head -n1 | cut -d= -f2- | tr -d '\r')"
  if [ -z "${SERVER_URL}" ]; then
    SERVER_URL="$(grep -E '^SYNC_SERVER_URL=' "${ENV_FILE}" | head -n1 | cut -d= -f2- | tr -d '\r' || true)"
  fi
fi

if [ -z "${SERVER_URL}" ] && command -v docker >/dev/null 2>&1; then
  SERVER_URL="$(docker exec obsidian-sync-tailscale tailscale serve status 2>/dev/null | grep -Eo 'https://[a-zA-Z0-9.-]+\.ts\.net' | head -n1 || true)"
fi

DATA_JSON="${TARGET_DIR}/data.json"
if [ ! -f "${DATA_JSON}" ] && [ -n "${AUTH_TOKEN}" ]; then
  RAND="$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 4 || echo "unix")"
  OS_PREFIX="linux"
  if [ "$(uname -s)" = "Darwin" ]; then
    OS_PREFIX="mac"
  fi
  cat > "${DATA_JSON}" <<EOF
{
  "settings": {
    "serverUrl": "${SERVER_URL}",
    "authToken": "${AUTH_TOKEN}",
    "vaultId": "",
    "deviceId": "${OS_PREFIX}-${RAND}",
    "encryptionMode": "none",
    "syncNonTextFiles": false,
    "maxNonTextMB": 20,
    "syncObsidianConfig": false,
    "customIgnorePatterns": [],
    "autoSyncOnEdit": true,
    "debounceSeconds": 3,
    "pollIntervalSeconds": 30
  },
  "state": {
    "baseRev": 0,
    "baseManifest": {},
    "hashCache": {},
    "lastSyncAt": ""
  }
}
EOF
  echo "Created prefilled data.json (Server URL: ${SERVER_URL:-'(not detected)'})."
else
  echo "Preserved existing data.json (or skipped prefill because .env token was not found)."
fi

echo "Next: Open Obsidian -> Settings -> Community plugins -> Enable 'Self Devices Sync'"
