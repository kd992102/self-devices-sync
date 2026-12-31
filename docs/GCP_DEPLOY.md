# Deploying `self-devices-sync` on Google Cloud Always Free Tier

This guide explains how to deploy `self-devices-sync` on a **Google Cloud Always Free (`e2-micro`)** Ubuntu VM with **Tailscale Sidecar** (zero public HTTP/HTTPS ports, automatic Let's Encrypt TLS inside your private Tailnet).

---

## 1. Prerequisites

1. A **Google Cloud** account with an active Cloud Billing account linked (required even for Always Free usage).
2. A **Tailscale** account with:
   - **MagicDNS** enabled ([Tailscale Admin Console > DNS](https://login.tailscale.com/admin/dns)).
   - **HTTPS Certificates** enabled on the same DNS page.
   - An **Auth Key** (`tskey-auth-...`) generated from [Tailscale Admin Console > Keys](https://login.tailscale.com/admin/settings/keys).

---

## 2. One-Command Automated Deployment (Recommended)

Open [Google Cloud Shell](https://console.cloud.google.com/?cloudshell=true) directly in your browser (no local `gcloud` CLI installation required), then run:

```bash
curl -fsSL https://raw.githubusercontent.com/kd992102/self-devices-sync/main/scripts/deploy-gcp.sh -o deploy-gcp.sh
bash deploy-gcp.sh
```

The script automatically:
- Enforces **Google Cloud Always Free** parameters by default (and blocks non-free regions unless `--allow-paid-region` is explicitly passed):
  - **Machine Type**: `e2-micro` (non-preemptible, `--maintenance-policy=MIGRATE`, `--restart-on-failure`)
  - **Zone**: `us-west1-b` (Oregon; supports `us-west1-*`, `us-central1-*`, `us-east1-*`)
  - **Boot Disk**: `30GB` Standard Persistent Disk (`pd-standard`, never paid Balanced/SSD)
  - **Network Tier**: `STANDARD` (includes **200 GiB/month** free internet egress per region, instead of Premium Tier's 1 GB/month free egress limit)
  - **Firewall**: Opens `UDP 41641` only for Tailscale direct P2P WireGuard; exposes **zero** public TCP `80`/`443` ports
- Provisions the VM over SSH with **2 GB swap**, **Docker Engine + Compose v2**, and **Docker JSON log rotation** (`max-size: 10m`, `max-file: 3`).
- Streams `.env` directly over SSH stdin with `chmod 600` (secrets are **never** stored in GCP instance metadata or startup scripts).
- Installs two clean `systemd` timers:
  - `self-devices-sync-backup.timer`: Daily 04:00 UTC hot-consistent SQLite backup (`sqlite3 .backup`) to `/data/backups` with 14-day retention.
  - `self-devices-sync-watchdog.timer`: Lightweight 15-minute container health check to ensure the Docker stack stays running after host maintenance or restarts.
- Pulls the prebuilt multi-arch image (`ghcr.io/kd992102/self-devices-sync-server:latest`) — zero compilation RAM needed on the `e2-micro`.

### Preview Mode (`--dry-run`) and Custom Flags

To inspect the exact `gcloud` commands before creating any cloud resources:

```bash
bash deploy-gcp.sh --project <your-gcp-project-id> --zone us-west1-b --dry-run
```

Run `bash deploy-gcp.sh --help` to see all supported flags (`--project`, `--zone`, `--vm-name`, `--ts-hostname`, `--ts-authkey`, `--sync-token`, `-y`).

---

## 3. Preventing Accidental VM Removal or Unexpected Charges

### Does Google Cloud reclaim idle Always Free VMs?

**No.** Unlike Oracle Cloud Always Free (which reclaims instances with low CPU/memory/network utilization), **Google Cloud does not reclaim or delete an Always Free `e2-micro` VM simply because it is idle.**

> Do **not** install fake CPU-burn or synthetic traffic scripts on your VM. They are unnecessary on GCP and risk violating Google Cloud's Acceptable Use Policy.

### What CAN cause a GCP Always Free VM to stop, disconnect, or incur charges?

1. **90-Day Free Trial Expiration (Most Common Cause of Deletion)**
   - New GCP accounts receive a 90-day / \$300 Free Trial.
   - If you do **not** click **Activate / Upgrade** in Cloud Billing before day 90, GCP automatically stops all VMs when the trial ends and **permanently deletes them after 30 days**.
   - Upgrading to a standard billing account keeps your `e2-micro` at **\$0/month** as long as you stay within Always Free limits.
2. **Tailscale 180-Day Key Expiry (Silent Disconnect)**
   - Nodes registered with a standard Tailscale Auth Key expire after 180 days by default.
   - Right after deployment, go to [Tailscale Admin Console > Machines](https://login.tailscale.com/admin/machines), click `...` on your `self-devices-sync` node, and select **Disable key expiry**.
3. **Always Free Configuration Traps (Prevented by `deploy-gcp.sh`)**
   - Selecting `pd-balanced` or `pd-ssd` instead of `pd-standard` incurs disk fees.
   - Selecting a region outside `us-west1`, `us-central1`, or `us-east1` incurs full compute fees.
   - Reserving a **static** external IP incurs hourly fees if unattached. Keep the default ephemeral external IP used by `deploy-gcp.sh`.
   - Using Premium Network Tier limits free egress to 1 GB/month (vs. 200 GiB/month on `STANDARD` tier).
4. **Set a \$1 Budget Alert**
   - Visit [Cloud Billing Budgets](https://console.cloud.google.com/billing/budgets) and create a \$1/month alert so you receive immediate email notifications if any quota is ever exceeded.

---

## 4. Maintenance & Updates

### Update `sync-server` without dropping Tailscale

```bash
gcloud compute ssh self-devices-sync --zone=us-west1-b --command="sudo bash -c 'cd /opt/self-devices-sync && git pull && docker compose -f docker-compose.oci-prod.yml pull sync-server && docker compose -f docker-compose.oci-prod.yml up -d --no-deps sync-server'"
```

### Inspect Container Logs & Timers

```bash
gcloud compute ssh self-devices-sync --zone=us-west1-b --command="sudo docker compose -f /opt/self-devices-sync/docker-compose.oci-prod.yml logs --tail=50"
gcloud compute ssh self-devices-sync --zone=us-west1-b --command="systemctl list-timers 'self-devices-sync-*'"
```

### Inspect Server-Side Git Mirror History

```bash
gcloud compute ssh self-devices-sync --zone=us-west1-b --command="sudo docker exec self-devices-sync-server git -C /data/git-mirror/<vault-id> log -n 10 --oneline"
```

### Restore from a Daily SQLite Backup

Daily backups are saved under `/data/backups/sync-YYYY-MM-DD.db`. To restore safely:

1. Stop `sync-server` so no writes happen during restore:
   ```bash
   sudo docker compose -f /opt/self-devices-sync/docker-compose.oci-prod.yml stop sync-server
   ```
2. Replace `sync.db` (and remove stale WAL/SHM files) while preserving permissions:
   ```bash
   sudo cp /data/self-devices-sync/sync.db /data/self-devices-sync/sync.db.before-restore
   sudo rm -f /data/self-devices-sync/sync.db-wal /data/self-devices-sync/sync.db-shm
   sudo cp /data/backups/sync-<YYYY-MM-DD>.db /data/self-devices-sync/sync.db
   ```
3. Start `sync-server` again:
   ```bash
   sudo docker compose -f /opt/self-devices-sync/docker-compose.oci-prod.yml start sync-server
   ```
4. **Client Rollback Protection**: Connected Obsidian clients automatically detect when the server's revision moved backward (or diverged from their `base_rev`) and halt sync without deleting or reverting local notes. Then, under **Settings -> Self Devices Sync**:
   - On the device with your newest notes, click **Keep This Device's Version** first. Notes changed since the backup are uploaded again, and nothing is deleted.
   - On every other device, click **Merge With Server** afterwards. Identical notes converge; diverging notes keep the server version and save yours as a conflict copy.
   - Notes you deleted after the backup was taken come back and need to be deleted again.

### Teardown (Delete All Cloud Resources)

```bash
gcloud compute instances delete self-devices-sync --zone=us-west1-b
gcloud compute firewall-rules delete allow-self-devices-sync-tailscale-udp
```
