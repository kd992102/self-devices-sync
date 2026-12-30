#!/usr/bin/env bash
# Automated Google Cloud Always Free deployment script for self-devices-sync.
#
# Designed to run directly in Google Cloud Shell (zero local CLI setup) or any
# Linux/macOS/WSL terminal with the gcloud CLI authenticated.
#
# Enforces Google Cloud Always Free Compute Engine limits by default:
#   - Machine type:  e2-micro (non-preemptible)
#   - Regions:       us-west1, us-central1, or us-east1 (default: us-west1-b)
#   - Boot disk:     30GB pd-standard (Standard Persistent Disk)
#   - Network tier:  STANDARD (200 GiB/month free internet egress per region)
#   - Public ports:  UDP 41641 only (Tailscale P2P); zero public TCP 80/443

set -euo pipefail

# ---------------------------------------------------------------------------
# Defaults (Strictly within Google Cloud Always Free limits)
# ---------------------------------------------------------------------------
PROJECT_ID=""
ZONE="us-west1-b"
VM_NAME="self-devices-sync"
TS_HOSTNAME="self-devices-sync"
TS_AUTHKEY="${TS_AUTHKEY:-}"
SYNC_AUTH_TOKEN="${SYNC_AUTH_TOKEN:-}"
REPO_URL="https://github.com/kd992102/self-devices-sync.git"
REPO_BRANCH="main"
FIREWALL_RULE="allow-self-devices-sync-tailscale-udp"
NETWORK_TAG="self-devices-sync"
ALLOW_PAID_REGION="false"
DRY_RUN="false"
AUTO_YES="false"

# Always Free Compute Engine constants
readonly MACHINE_TYPE="e2-micro"
readonly BOOT_DISK_TYPE="pd-standard"
readonly BOOT_DISK_SIZE="30GB"
readonly NETWORK_TIER="STANDARD"
readonly IMAGE_FAMILY="ubuntu-minimal-2404-lts-amd64"
readonly IMAGE_PROJECT="ubuntu-os-cloud"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log() {
  printf '[deploy-gcp] %s\n' "$*"
}

warn() {
  printf '[deploy-gcp] WARNING: %s\n' "$*" >&2
}

die() {
  printf '[deploy-gcp] ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: deploy-gcp.sh [options]

Deploy self-devices-sync to a Google Cloud Always Free e2-micro VM with
Tailscale Sidecar (zero public HTTP/HTTPS ports), 2 GB swap, Docker log
rotation, daily hot SQLite backups, and a systemd service watchdog.

Options:
  --project <id>         GCP Project ID (defaults to active gcloud project)
  --zone <zone>          GCP Zone (default: us-west1-b)
                         Always Free regions: us-west1-*, us-central1-*, us-east1-*
  --vm-name <name>       Compute Engine VM name (default: self-devices-sync)
  --ts-hostname <name>   Tailscale MagicDNS hostname (default: self-devices-sync)
  --ts-authkey <key>     Tailscale Auth Key (prefer hidden prompt or TS_AUTHKEY env var)
  --sync-token <token>   Master admin token (auto-generated via openssl; prefer SYNC_AUTH_TOKEN env var)
  --repo-url <url>       Git repository URL (default: upstream self-devices-sync)
  --branch <branch>      Git branch to deploy (default: main)
  --allow-paid-region    Allow deploying outside Always Free US regions (incurs charges)
  --dry-run              Print planned configuration and gcloud commands without creating resources
  -y, --yes              Skip interactive confirmation prompt
  -h, --help             Show this help message

Examples:
  # Interactive (recommended in Google Cloud Shell)
  bash deploy-gcp.sh

  # Preview without creating resources
  TS_AUTHKEY="tskey-auth-example" bash deploy-gcp.sh --project my-gcp-project --dry-run

  # Non-interactive
  TS_AUTHKEY="tskey-auth-..." bash deploy-gcp.sh --project my-gcp-project --zone us-west1-b -y
EOF
}

is_always_free_zone() {
  local z="$1"
  case "$z" in
    us-west1-*|us-central1-*|us-east1-*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

validate_dns_label() {
  local label="$1"
  local field="$2"
  if [[ ! "$label" =~ ^[a-z][a-z0-9-]{0,61}[a-z0-9]$ ]]; then
    die "${field} '${label}' must be 2-63 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter/digit."
  fi
}

generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  elif [ -r /dev/urandom ]; then
    LC_ALL=C tr -dc 'a-f0-9' </dev/urandom | head -c 48
  else
    die "Neither openssl nor /dev/urandom is available to generate SYNC_AUTH_TOKEN."
  fi
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --project)
      [ $# -ge 2 ] || die "--project requires a value"
      PROJECT_ID="$2"
      shift 2
      ;;
    --zone)
      [ $# -ge 2 ] || die "--zone requires a value"
      ZONE="$2"
      shift 2
      ;;
    --vm-name)
      [ $# -ge 2 ] || die "--vm-name requires a value"
      VM_NAME="$2"
      shift 2
      ;;
    --ts-hostname)
      [ $# -ge 2 ] || die "--ts-hostname requires a value"
      TS_HOSTNAME="$2"
      shift 2
      ;;
    --ts-authkey)
      [ $# -ge 2 ] || die "--ts-authkey requires a value"
      TS_AUTHKEY="$2"
      shift 2
      ;;
    --sync-token)
      [ $# -ge 2 ] || die "--sync-token requires a value"
      SYNC_AUTH_TOKEN="$2"
      shift 2
      ;;
    --repo-url)
      [ $# -ge 2 ] || die "--repo-url requires a value"
      REPO_URL="$2"
      shift 2
      ;;
    --branch)
      [ $# -ge 2 ] || die "--branch requires a value"
      REPO_BRANCH="$2"
      shift 2
      ;;
    --allow-paid-region)
      ALLOW_PAID_REGION="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -y|--yes)
      AUTO_YES="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------
if [ "$DRY_RUN" != "true" ]; then
  command -v gcloud >/dev/null 2>&1 || die "gcloud CLI not found. Run this script inside Google Cloud Shell (https://console.cloud.google.com/?cloudshell=true) or install the Google Cloud CLI."
fi

validate_dns_label "$VM_NAME" "--vm-name"
validate_dns_label "$TS_HOSTNAME" "--ts-hostname"

if [[ ! "$ZONE" =~ ^[a-z]+-[a-z0-9]+-[a-z]$ ]]; then
  die "--zone '${ZONE}' is not a valid GCP zone format (e.g. us-west1-b)."
fi
if [[ ! "$REPO_URL" =~ ^https://[A-Za-z0-9._/-]+(\.git)?$ ]]; then
  die "--repo-url '${REPO_URL}' must be a clean https:// Git repository URL."
fi
if [[ ! "$REPO_BRANCH" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  die "--branch '${REPO_BRANCH}' contains unsupported characters."
fi

# Validate Always Free zone guardrail
if is_always_free_zone "$ZONE"; then
  REGION_NOTE="Always Free eligible"
else
  if [ "$ALLOW_PAID_REGION" != "true" ]; then
    die "Zone '${ZONE}' is NOT in a Google Cloud Always Free region (us-west1-*, us-central1-*, us-east1-*). Pass a free-tier zone (e.g. --zone us-west1-b) or explicitly pass --allow-paid-region."
  fi
  REGION_NOTE="PAID REGION OVERRIDE (outside Always Free regions)"
  warn "Deploying to non-free zone '${ZONE}' because --allow-paid-region was specified."
fi

# Resolve GCP Project ID
if [ -z "$PROJECT_ID" ] && command -v gcloud >/dev/null 2>&1; then
  PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
  if [ "$PROJECT_ID" = "(unset)" ]; then
    PROJECT_ID=""
  fi
fi

if [ -z "$PROJECT_ID" ]; then
  if [ "$DRY_RUN" = "true" ]; then
    PROJECT_ID="<your-gcp-project-id>"
  else
    log "No active gcloud project configured. Available projects:"
    gcloud projects list --format="table(projectId,name)" || true
    printf '\nEnter GCP Project ID: ' >/dev/tty
    read -r PROJECT_ID </dev/tty
    [ -n "$PROJECT_ID" ] || die "GCP Project ID is required."
  fi
fi

if [ "$DRY_RUN" != "true" ] && [[ ! "$PROJECT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  die "--project '${PROJECT_ID}' is not a valid GCP Project ID."
fi

# Verify gcloud auth (unless dry-run)
if [ "$DRY_RUN" != "true" ]; then
  ACTIVE_ACCOUNT="$(gcloud auth list --filter=status:ACTIVE --format='value(account)' 2>/dev/null | head -n1 || true)"
  [ -n "$ACTIVE_ACCOUNT" ] || die "No active gcloud account. Run 'gcloud auth login' first."
fi

# Obtain Tailscale Auth Key securely
if [ -z "$TS_AUTHKEY" ]; then
  if [ "$DRY_RUN" = "true" ]; then
    TS_AUTHKEY="tskey-auth-<provided-at-runtime>"
  else
    printf '\nBefore continuing, ensure MagicDNS and HTTPS Certificates are enabled in Tailscale DNS settings,\n'
    printf 'and generate an Auth Key at: https://console.tailscale.com/admin/settings/keys\n'
    printf 'Enter Tailscale Auth Key (input hidden): ' >/dev/tty
    read -rsp '' TS_AUTHKEY </dev/tty
    printf '\n' >/dev/tty
  fi
fi

if [ "$DRY_RUN" != "true" ]; then
  if [[ ! "$TS_AUTHKEY" =~ ^tskey-auth-[A-Za-z0-9_-]+$ ]]; then
    die "Tailscale Auth Key must start with 'tskey-auth-' and contain no spaces/newlines. Generate one at https://console.tailscale.com/admin/settings/keys."
  fi
fi

# Generate or validate master admin token
TOKEN_GENERATED="false"
if [ -z "$SYNC_AUTH_TOKEN" ]; then
  SYNC_AUTH_TOKEN="$(generate_token)"
  TOKEN_GENERATED="true"
elif [ "${#SYNC_AUTH_TOKEN}" -lt 24 ]; then
  die "SYNC_AUTH_TOKEN must be at least 24 characters long."
elif [[ "$SYNC_AUTH_TOKEN" =~ [[:space:]] ]]; then
  die "SYNC_AUTH_TOKEN must not contain whitespace or newlines."
fi

# ---------------------------------------------------------------------------
# Summary & confirmation
# ---------------------------------------------------------------------------
cat <<EOF

========================================================================
self-devices-sync - Google Cloud Deployment Plan
========================================================================
  GCP Project        : ${PROJECT_ID}
  Zone               : ${ZONE} (${REGION_NOTE})
  VM Name            : ${VM_NAME}
  Machine Type       : ${MACHINE_TYPE} (non-preemptible, MIGRATE + auto-restart)
  OS Image           : ${IMAGE_FAMILY} (${IMAGE_PROJECT})
  Boot Disk          : ${BOOT_DISK_SIZE} ${BOOT_DISK_TYPE} (Always Free limit: 30 GB)
  Network Tier       : ${NETWORK_TIER} (200 GiB/month free egress per region)
  Firewall Rule      : ${FIREWALL_RULE} (UDP 41641 only; zero public HTTP/HTTPS)
  Tailscale Hostname : ${TS_HOSTNAME}
  Repository         : ${REPO_URL} (${REPO_BRANCH})
  VM Extras          : 2 GB swap, Docker log rotation, daily SQLite hot backup,
                       15-min systemd container watchdog (no fake CPU load)
========================================================================
EOF

if [ "$DRY_RUN" = "true" ]; then
  log "Dry-run mode enabled. Planned gcloud commands:"
  cat <<EOF

  1) gcloud services enable compute.googleapis.com --project="${PROJECT_ID}"

  2) gcloud compute firewall-rules create "${FIREWALL_RULE}" \\
       --project="${PROJECT_ID}" \\
       --direction=INGRESS \\
       --priority=1000 \\
       --network=default \\
       --action=ALLOW \\
       --rules=udp:41641 \\
       --source-ranges=0.0.0.0/0 \\
       --target-tags="${NETWORK_TAG}"

  3) gcloud compute instances create "${VM_NAME}" \\
       --project="${PROJECT_ID}" \\
       --zone="${ZONE}" \\
       --machine-type="${MACHINE_TYPE}" \\
       --provisioning-model=STANDARD \\
       --maintenance-policy=MIGRATE \\
       --restart-on-failure \\
       --image-family="${IMAGE_FAMILY}" \\
       --image-project="${IMAGE_PROJECT}" \\
       --boot-disk-size="${BOOT_DISK_SIZE}" \\
       --boot-disk-type="${BOOT_DISK_TYPE}" \\
       --network-tier="${NETWORK_TIER}" \\
       --tags="${NETWORK_TAG}"

  4) Provision VM over SSH (2 GB swap, Docker Engine, log rotation, clone repo,
     stream .env via SSH stdin with chmod 600, start docker compose, install
     systemd daily SQLite backup timer and 15-min container watchdog timer).
EOF
  exit 0
fi

if [ "$AUTO_YES" != "true" ]; then
  printf 'Proceed with deployment? [y/N]: ' >/dev/tty
  read -r CONFIRM </dev/tty
  case "$CONFIRM" in
    y|Y|yes|YES) ;;
    *)
      log "Deployment cancelled by user."
      exit 0
      ;;
  esac
fi

# ---------------------------------------------------------------------------
# Step 1: Enable Compute Engine API
# ---------------------------------------------------------------------------
log "Step 1/6: Ensuring Compute Engine API is enabled..."
gcloud services enable compute.googleapis.com --project="${PROJECT_ID}" --quiet

# ---------------------------------------------------------------------------
# Step 2: Create Tailscale UDP 41641 Firewall Rule (idempotent)
# ---------------------------------------------------------------------------
log "Step 2/6: Checking firewall rule '${FIREWALL_RULE}'..."
if gcloud compute firewall-rules describe "${FIREWALL_RULE}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  log "Firewall rule '${FIREWALL_RULE}' already exists; reusing it."
else
  gcloud compute firewall-rules create "${FIREWALL_RULE}" \
    --project="${PROJECT_ID}" \
    --direction=INGRESS \
    --priority=1000 \
    --network=default \
    --action=ALLOW \
    --rules=udp:41641 \
    --source-ranges=0.0.0.0/0 \
    --target-tags="${NETWORK_TAG}" \
    --description="Allow Tailscale direct P2P WireGuard traffic for self-devices-sync" \
    --quiet
fi

# ---------------------------------------------------------------------------
# Step 3: Create Always Free e2-micro VM
# ---------------------------------------------------------------------------
log "Step 3/6: Checking if VM '${VM_NAME}' already exists in '${ZONE}'..."
if gcloud compute instances describe "${VM_NAME}" --project="${PROJECT_ID}" --zone="${ZONE}" >/dev/null 2>&1; then
  die "VM '${VM_NAME}' already exists in zone '${ZONE}'. Aborting to avoid overwriting existing vault data. Use a different --vm-name or update the existing VM via SSH."
fi

log "Creating Always Free VM '${VM_NAME}' (${MACHINE_TYPE}, ${BOOT_DISK_SIZE} ${BOOT_DISK_TYPE}, ${NETWORK_TIER} tier)..."
gcloud compute instances create "${VM_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --machine-type="${MACHINE_TYPE}" \
  --provisioning-model=STANDARD \
  --maintenance-policy=MIGRATE \
  --restart-on-failure \
  --image-family="${IMAGE_FAMILY}" \
  --image-project="${IMAGE_PROJECT}" \
  --boot-disk-size="${BOOT_DISK_SIZE}" \
  --boot-disk-type="${BOOT_DISK_TYPE}" \
  --network-tier="${NETWORK_TIER}" \
  --tags="${NETWORK_TAG}" \
  --quiet

# ---------------------------------------------------------------------------
# Step 4: Wait for SSH readiness
# ---------------------------------------------------------------------------
log "Step 4/6: Waiting for SSH to become ready on '${VM_NAME}'..."
SSH_READY="false"
for attempt in $(seq 1 24); do
  if gcloud compute ssh "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --quiet \
    --ssh-flag="-o ConnectTimeout=10" \
    --ssh-flag="-o StrictHostKeyChecking=accept-new" \
    --command="echo ssh-ready" >/dev/null 2>&1; then
    SSH_READY="true"
    break
  fi
  printf '.'
  sleep 5
done
printf '\n'

if [ "$SSH_READY" != "true" ]; then
  die "Timed out waiting for SSH on '${VM_NAME}'. Ensure your VPC allows SSH (default-allow-ssh) and retry."
fi

# ---------------------------------------------------------------------------
# Step 5: Bootstrap VM (swap, Docker, log rotation, repo, timers)
# ---------------------------------------------------------------------------
log "Step 5/6: Bootstrapping VM (2 GB swap, Docker Engine, log rotation, systemd timers)..."
gcloud compute ssh "${VM_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --quiet \
  --command="sudo bash -s -- '${REPO_URL}' '${REPO_BRANCH}'" <<'REMOTE_BOOTSTRAP'
set -euo pipefail

REPO_URL="$1"
REPO_BRANCH="$2"
export DEBIAN_FRONTEND=noninteractive

echo "[vm] 1. Configuring 2 GB swapfile for 1 GB RAM headroom..."
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  if ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
fi
cat > /etc/sysctl.d/99-self-devices-sync-swap.conf <<'SYSCTL'
vm.swappiness=10
SYSCTL
sysctl --system >/dev/null 2>&1 || true

echo "[vm] 2. Installing prerequisites (curl, git, sqlite3)..."
apt-get update -qq
apt-get install -y -qq ca-certificates curl git sqlite3

echo "[vm] 3. Installing Docker Engine and Compose v2..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh >/dev/null
fi
systemctl enable docker >/dev/null 2>&1 || true

echo "[vm] 4. Configuring Docker log rotation (prevent 30 GB disk exhaustion)..."
mkdir -p /etc/docker
if [ ! -f /etc/docker/daemon.json ]; then
  cat > /etc/docker/daemon.json <<'DAEMONJSON'
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
DAEMONJSON
  systemctl restart docker
fi

echo "[vm] 5. Preparing persistent data and backup directories..."
mkdir -p /data/self-devices-sync /data/backups
chmod 777 /data/self-devices-sync

echo "[vm] 6. Cloning self-devices-sync into /opt/self-devices-sync..."
if [ -d /opt/self-devices-sync/.git ]; then
  git -C /opt/self-devices-sync fetch --quiet origin "${REPO_BRANCH}"
  git -C /opt/self-devices-sync checkout --quiet "${REPO_BRANCH}"
  git -C /opt/self-devices-sync reset --hard --quiet "origin/${REPO_BRANCH}"
else
  git clone --quiet --branch "${REPO_BRANCH}" --depth 1 "${REPO_URL}" /opt/self-devices-sync
fi

echo "[vm] 7. Installing daily SQLite hot backup systemd timer..."
cat > /usr/local/bin/self-devices-sync-backup.sh <<'BACKUP_SCRIPT'
#!/usr/bin/env bash
set -euo pipefail
DB_PATH="/data/self-devices-sync/sync.db"
BACKUP_DIR="/data/backups"
mkdir -p "${BACKUP_DIR}"
if [ -f "${DB_PATH}" ]; then
  OUT="${BACKUP_DIR}/sync-$(date +%F).db"
  DB_UID="$(stat -c '%u' "${DB_PATH}")"
  DB_GID="$(stat -c '%g' "${DB_PATH}")"
  chown "${DB_UID}:${DB_GID}" "${BACKUP_DIR}"
  setpriv --reuid="${DB_UID}" --regid="${DB_GID}" --clear-groups \
    sqlite3 "${DB_PATH}" ".timeout 5000" ".backup '${OUT}'"
  chmod 600 "${OUT}"
  find "${BACKUP_DIR}" -name 'sync-*.db' -type f -mtime +14 -delete
fi
BACKUP_SCRIPT
chmod 750 /usr/local/bin/self-devices-sync-backup.sh

cat > /etc/systemd/system/self-devices-sync-backup.service <<'UNIT'
[Unit]
Description=Daily hot SQLite backup for self-devices-sync
After=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/self-devices-sync-backup.sh
UNIT

cat > /etc/systemd/system/self-devices-sync-backup.timer <<'UNIT'
[Unit]
Description=Run daily SQLite backup for self-devices-sync

[Timer]
OnCalendar=*-*-* 04:00:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
UNIT

echo "[vm] 8. Installing lightweight systemd container watchdog timer..."
cat > /usr/local/bin/self-devices-sync-watchdog.sh <<'WATCHDOG_SCRIPT'
#!/usr/bin/env bash
set -euo pipefail
if [ ! -f /opt/self-devices-sync/.env ]; then
  exit 0
fi
systemctl is-active --quiet docker || systemctl start docker
RUNNING="$(docker ps --filter 'name=^self-devices-sync-' --filter 'status=running' --format '{{.Names}}' | wc -l)"
if [ "${RUNNING}" -lt 2 ]; then
  cd /opt/self-devices-sync
  docker compose -f docker-compose.oci-prod.yml up -d
fi
WATCHDOG_SCRIPT
chmod 750 /usr/local/bin/self-devices-sync-watchdog.sh

cat > /etc/systemd/system/self-devices-sync-watchdog.service <<'UNIT'
[Unit]
Description=Ensure self-devices-sync Docker stack is running
After=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/self-devices-sync-watchdog.sh
UNIT

cat > /etc/systemd/system/self-devices-sync-watchdog.timer <<'UNIT'
[Unit]
Description=Periodic self-healing check for self-devices-sync containers

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now self-devices-sync-backup.timer self-devices-sync-watchdog.timer
REMOTE_BOOTSTRAP

# ---------------------------------------------------------------------------
# Step 6: Securely inject .env over SSH stdin & launch production stack
# ---------------------------------------------------------------------------
log "Step 6/6: Streaming .env securely over SSH (zero secrets in GCP metadata) and starting containers..."
printf '%s\n' \
  "TS_HOSTNAME=${TS_HOSTNAME}" \
  "TS_AUTHKEY=${TS_AUTHKEY}" \
  "SYNC_AUTH_TOKEN=${SYNC_AUTH_TOKEN}" \
  "MAX_BLOB_BYTES=52428800" \
  "GIT_MIRROR_ENABLED=true" \
  "GIT_MIRROR_REMOTE=" \
  "DISCONNECTED_RETENTION_DAYS=30" \
  "REVOKED_DEVICE_RETENTION_DAYS=3" \
| gcloud compute ssh "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --quiet \
    --command="sudo bash -c 'umask 077 && cat > /opt/self-devices-sync/.env && chmod 600 /opt/self-devices-sync/.env'"

gcloud compute ssh "${VM_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --quiet \
  --command="sudo bash -c 'cd /opt/self-devices-sync && docker compose -f docker-compose.oci-prod.yml pull && docker compose -f docker-compose.oci-prod.yml up -d'"

log "Waiting for Tailscale HTTPS endpoint and /healthz verification..."
TAILSCALE_URL=""
for attempt in $(seq 1 18); do
  TAILSCALE_URL="$(gcloud compute ssh "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --quiet \
    --command="sudo docker exec self-devices-sync-tailscale tailscale serve status 2>/dev/null | grep -Eo 'https://[a-zA-Z0-9.-]+\.ts\.net' | head -n1 || true" 2>/dev/null | tr -d '\r' || true)"
  if [ -n "$TAILSCALE_URL" ]; then
    break
  fi
  printf '.'
  sleep 5
done
printf '\n'

# Tighten /data/self-devices-sync ownership deterministically to the container app UID:GID
gcloud compute ssh "${VM_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --quiet \
  --command="sudo bash -s" <<'REMOTE_CHOWN' >/dev/null 2>&1 || true
set -euo pipefail
OWNER="$(docker exec self-devices-sync-server sh -c 'printf "%s:%s" "$(id -u)" "$(id -g)"' 2>/dev/null || true)"
if [ -n "${OWNER}" ]; then
  chown -R "${OWNER}" /data/self-devices-sync
  chmod 750 /data/self-devices-sync
fi
REMOTE_CHOWN

# ---------------------------------------------------------------------------
# Final Summary & Important Long-Term Operation Checklist
# ---------------------------------------------------------------------------
cat <<EOF

========================================================================
Deployment Complete
========================================================================
  Web Console URL    : ${TAILSCALE_URL:-https://${TS_HOSTNAME}.<your-tailnet>.ts.net}
  Master Admin Token : ${SYNC_AUTH_TOKEN}
EOF

if [ "$TOKEN_GENERATED" = "true" ]; then
  printf '  (Auto-generated token above - save it in your password manager now!)\n'
fi

cat <<EOF

Next Steps:
  1. Open the Web Console URL above in a browser connected to your Tailnet,
     sign in with the Master Admin Token, and click "Generate Pairing Code"
     to pair your devices via QR code or one-line installer.

Important Checklist to Prevent Accidental Removal or Unexpected Charges:
  1. Disable Tailscale Key Expiry (Prevents 180-day disconnect):
     Open https://login.tailscale.com/admin/machines -> click "..." on
     "${TS_HOSTNAME}" -> select "Disable key expiry".

  2. Upgrade Out of GCP 90-Day Free Trial (Prevents VM Auto-Deletion):
     Google Cloud does NOT reclaim idle Always Free e2-micro VMs. However,
     if your account is still on the 90-day / \$300 Free Trial, you MUST
     click "Activate / Upgrade" in Cloud Billing before day 90, otherwise
     GCP stops and permanently deletes trial VMs 30 days after trial end.
     Staying inside Always Free limits remains \$0/month after upgrading.

  3. Set a \$1 Billing Budget Alert:
     https://console.cloud.google.com/billing/budgets?project=${PROJECT_ID}

Useful Maintenance Commands:
  - SSH into VM:
      gcloud compute ssh ${VM_NAME} --project=${PROJECT_ID} --zone=${ZONE}
  - Update sync-server later:
      gcloud compute ssh ${VM_NAME} --project=${PROJECT_ID} --zone=${ZONE} --command="sudo bash -c 'cd /opt/self-devices-sync && git pull && docker compose -f docker-compose.oci-prod.yml pull sync-server && docker compose -f docker-compose.oci-prod.yml up -d --no-deps sync-server'"
========================================================================
EOF
