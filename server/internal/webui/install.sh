#!/usr/bin/env bash
set -euo pipefail

VAULT_PATH="${1:-${SDS_VAULT:-}}"
CODE="${2:-${SDS_CODE:-}}"
SERVER_URL="${3:-${SDS_URL:-}}"

if [ -z "${VAULT_PATH}" ] || [ -z "${CODE}" ] || [ -z "${SERVER_URL}" ]; then
  echo "Usage: curl -fsSL https://<server>/install.sh | bash -s -- <vault-path> <6-digit-code> <server-url>"
  exit 1
fi

# Expand leading ~
VAULT_PATH="${VAULT_PATH/#\~/$HOME}"
SERVER_URL="${SERVER_URL%/}"
CODE="$(echo "${CODE}" | tr -cd '0-9')"

if [ "${#CODE}" -ne 6 ]; then
  echo "Error: pairing code must be 6 digits."
  exit 1
fi

TARGET_DIR="${VAULT_PATH}/.obsidian/plugins/self-devices-sync"
mkdir -p "${TARGET_DIR}"

echo "1/3 Downloading Self Devices Sync plugin from ${SERVER_URL}..."
for f in main.js manifest.json styles.css; do
  curl -fsSL "${SERVER_URL}/plugin/${f}" -o "${TARGET_DIR}/${f}"
done

PLATFORM="linux"
if [ "$(uname -s)" = "Darwin" ]; then
  PLATFORM="mac"
fi
HOST_NAME="$(hostname -s 2>/dev/null || echo "${PLATFORM}-device")"

echo "2/3 Registering device with 6-digit pairing code..."
CLAIM_JSON="$(curl -fsSL -X POST "${SERVER_URL}/api/pair/claim" \
  -H "Content-Type: application/json" \
  -d "{\"code\":\"${CODE}\",\"device_name\":\"${HOST_NAME}\",\"platform\":\"${PLATFORM}\"}")"

DATA_JSON="${TARGET_DIR}/data.json"
echo "3/3 Writing device credentials to ${DATA_JSON}..."

if command -v python3 >/dev/null 2>&1; then
  python3 - "${DATA_JSON}" "${SERVER_URL}" "${CLAIM_JSON}" <<'PY'
import json, os, sys

data_path, server_url, claim_raw = sys.argv[1], sys.argv[2], sys.argv[3]
claimed = json.loads(claim_raw)
auth_token = claimed["auth_token"]
device_id = claimed["device"]["id"]

if os.path.exists(data_path):
    with open(data_path, "r", encoding="utf-8") as f:
        data = json.load(f)
else:
    data = {
        "settings": {
            "serverUrl": "",
            "authToken": "",
            "vaultId": "",
            "deviceId": "",
            "encryptionMode": "none",
            "syncNonTextFiles": False,
            "maxNonTextMB": 20,
            "syncObsidianConfig": False,
            "customIgnorePatterns": [],
            "autoSyncOnEdit": True,
            "debounceSeconds": 3,
            "pollIntervalSeconds": 30,
        },
        "state": {
            "baseRev": 0,
            "baseManifest": {},
            "hashCache": {},
            "lastSyncAt": "",
        },
    }

data.setdefault("settings", {})
data["settings"]["serverUrl"] = server_url
data["settings"]["authToken"] = auth_token
data["settings"]["deviceId"] = device_id

with open(data_path, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)

print(f"SUCCESS! Installed & registered device '{claimed['device']['name']}' ({device_id}).")
PY
else
  echo "Warning: python3 not found; please paste the token manually from:"
  echo "${CLAIM_JSON}"
  exit 1
fi

echo "Next: Open Obsidian -> Settings -> Community plugins -> Enable 'Self Devices Sync' -> Pick a Vault from the Server list!"
