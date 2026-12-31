# Deploying `self-devices-sync` on Oracle Cloud Always Free Tier

This guide walks through deploying `self-devices-sync` on an **Oracle Cloud Infrastructure (OCI) Always Free** Ubuntu VM with **Tailscale Sidecar** (zero open public HTTP/HTTPS ports, automatic Let's Encrypt TLS inside your private tailnet).

---

## 1. Create the OCI Compute Instance

1. **Recommended Shape (Always Free)**:
   - **Primary**: `VM.Standard.A1.Flex` (Ampere ARM64) — allocate **2 OCPU + 12 GB RAM** (Always Free quota is 4 OCPU + 24 GB RAM total).
   - **Fallback**: `VM.Standard.E2.1.Micro` (x86_64, 1 vCPU + 1 GB RAM) — add a 2 GB swap file if using this shape.
   - *Tip*: If `A1.Flex` reports `Out of host capacity`, upgrading the OCI account to Pay-As-You-Go (while staying strictly inside Always Free limits, plus setting a \$1 Budget Alert) unlocks capacity and prevents free-tier idle reclamation.
2. **OS Image**: `Canonical Ubuntu 24.04 Minimal` (`aarch64` for A1.Flex, or `x86_64` for E2.1.Micro).
3. **Storage (Always Free total: 200 GB Block Volume)**:
   - Keep **Boot Volume** at **50 GB**.
   - Create a separate **100–150 GB Block Volume** and attach it to the VM (iSCSI or Paravirtualized) so vault data survives OS reinstalls.
4. **Network / VCN Security List**:
   - **Do NOT open ports `80` or `443` publicly.**
   - Keep `TCP 22` (SSH) restricted to your IP during setup (you can close public 22 later if you enable Tailscale SSH on the host).
   - Add an Ingress Rule for **`UDP 41641`** (`0.0.0.0/0`) so Tailscale establishes fast direct P2P WireGuard connections instead of relaying through DERP.

---

## 2. Mount the Dedicated Data Disk & Install Docker

SSH into your new Ubuntu VM and run:

```bash
# 0. (Recommended on 1 GB RAM E2.1.Micro) Add a 2 GB swap file for extra headroom
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

# 1. Update OS and install Docker Engine + Compose v2
sudo apt-get update && sudo apt-get upgrade -y
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
newgrp docker

# 2. Allow UDP 41641 in Ubuntu iptables/ufw for Tailscale direct P2P
sudo iptables -I INPUT -p udp --dport 41641 -j ACCEPT

# 3. Format and mount your attached Block Volume (check exact device name with `lsblk`, e.g. /dev/sdb)
lsblk
# Only run mkfs.ext4 on a brand-new unformatted disk!
sudo mkfs.ext4 /dev/sdb
sudo mkdir -p /data
echo "/dev/sdb /data ext4 defaults,nofail 0 2" | sudo tee -a /etc/fstab
sudo mount -a

# 4. Prepare data directory owned by container UID 100 (Alpine 'app' user) or writable by container
sudo mkdir -p /data/self-devices-sync
sudo chmod 777 /data/self-devices-sync
```

> *Note*: Once `sync-server` starts and initializes `/data/self-devices-sync`, you can inspect its UID (`stat -c '%u:%g' /data/self-devices-sync/sync.db`) and tighten permissions to `sudo chown -R <uid>:<gid> /data/self-devices-sync && sudo chmod 750 /data/self-devices-sync`.

---

## 3. Clone & Start `self-devices-sync` (Production Mode)

```bash
git clone https://github.com/kd992102/self-devices-sync.git
cd self-devices-sync
cp .env.example .env
```

Generate a strong master admin token and edit `.env`:

```bash
openssl rand -hex 24
nano .env
```

Set these fields in `.env`:
- `TS_HOSTNAME=self-devices-sync` (becomes `https://self-devices-sync.<your-tailnet>.ts.net`)
- `TS_AUTHKEY=tskey-auth-...` (create in [Tailscale Admin Console > Keys](https://console.tailscale.com/admin/settings/keys); ensure **MagicDNS** and **HTTPS Certificates** are enabled under DNS settings)
- `SYNC_AUTH_TOKEN=<the 48-char hex string from openssl>`
- `DISCONNECTED_RETENTION_DAYS=30`
- `REVOKED_DEVICE_RETENTION_DAYS=3`

Start the production stack (pulls the prebuilt multi-arch image from GHCR — zero compilation RAM needed):

```bash
docker compose -f docker-compose.oci-prod.yml up -d
```

Verify both containers and Tailscale HTTPS:

```bash
docker compose -f docker-compose.oci-prod.yml ps
docker exec self-devices-sync-tailscale tailscale serve status
```

Wait ~20 seconds for first-time Let's Encrypt certificate issuance, then open:
- `https://self-devices-sync.<your-tailnet>.ts.net/` (Admin Web Console)
- `https://self-devices-sync.<your-tailnet>.ts.net/healthz`

---

## 4. Recommended Off-Site Cold Backup (Daily Cron)

Add a daily cron job to take a hot-consistent SQLite backup (never copy raw live `.db-wal` files):

```bash
sudo apt-get install -y sqlite3
mkdir -p /data/backups
```

Add to `crontab -e`:

```cron
0 4 * * * sqlite3 /data/self-devices-sync/sync.db ".backup '/data/backups/sync-$(date +\%F).db'" && find /data/backups -name 'sync-*.db' -mtime +14 -delete
```

Optionally configure `GIT_MIRROR_REMOTE` in `.env` (or mirror `/data/backups` and `/data/self-devices-sync/blobs` to OCI's Always Free 20 GB Object Storage via `rclone` / OCI CLI).

---

To restore a backup, follow [Restore from a Daily SQLite Backup](GCP_DEPLOY.md#restore-from-a-daily-sqlite-backup), using your own clone directory in place of `/opt/self-devices-sync`.

---

## 5. Updating Later

Read [Upgrading](UPGRADING.md) first.

```bash
cd ~/self-devices-sync
git pull
docker compose -f docker-compose.oci-prod.yml pull sync-server
docker compose -f docker-compose.oci-prod.yml up -d --no-deps sync-server
```

Because `sync-server` uses `--no-deps`, Tailscale stays continuously connected without dropping your TLS session.
