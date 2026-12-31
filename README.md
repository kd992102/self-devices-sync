# self-devices-sync

A lightweight, self-hosted cross-device differential sync and Git-mirrored backup microservice for Obsidian — built for users who want full ownership of their notes across **Windows, macOS, Linux, iOS, and Android** on a small VPS, **Google Cloud Always Free (`e2-micro`)**, or **Oracle Cloud Always Free Tier**.

---

## Comparison

| Feature | `self-devices-sync` | Self-hosted LiveSync | Obsidian Git | Remotely Save |
|---|---|---|---|---|
| **Server Stack** | Single Go binary + SQLite (~25 MB RAM) | CouchDB (~200+ MB RAM) | Git host | S3 / WebDAV / Cloud |
| **iOS / Android Support** | Native lightweight HTTP (`isDesktopOnly: false`) | Yes | Fragile (`isomorphic-git` memory/lock issues) | Yes |
| **Line-Level Git Diff & History** | Yes (server-side plain-text Git mirror) | No | Yes | No |
| **Deduplicated Binary Blobs** | Yes (CAS + gzip) | Chunked in CouchDB | Bloats `.git` | Object overwrite |
| **Zero Public Ports (Tailscale)** | Built-in Tailscale sidecar + automatic HTTPS | Manual setup | Manual setup | Public cloud |
| **Device Onboarding & Revocation** | Embedded Web Console, 6-digit codes, QR, per-device tokens | Shared credentials | Manual per device | Manual per device |

---

## Architecture

```mermaid
flowchart LR
    subgraph Devices["Client Devices (Windows / macOS / Linux / iOS / Android)"]
        P["Obsidian Plugin: Self Devices Sync"]
    end

    subgraph Server["Self-Hosted Server (Docker / OCI Always Free)"]
        TS["Tailscale Sidecar (or Caddy / Cloudflare Tunnel)"]
        API["Go Server (Sync API + Embedded Web Console + /join)"]
        SQL["SQLite WAL (Differential Snapshots, Devices, 409 Lock)"]
        CAS["CAS Blob Store (SHA-256 + gzip)"]
        GIT["Optional Git Mirror (Plain-Text Auto-Commit / Push)"]
    end

    P -->|"HTTPS (Tailnet / TLS)"| TS --> API
    API --> SQL
    API --> CAS
    API -.->|"Async plain-text hook"| GIT
```

### Key Features
- **Zero-Knowledge Client-Side E2EE (`aes-256-gcm`)**: Optional (or server-enforced via `REQUIRE_E2EE=true`) client-side encryption using PBKDF2-HMAC-SHA256 + HKDF-SHA256 + AES-256-GCM that encrypts **both file contents and filenames** (`enc:<HMAC>` + encrypted metadata) before upload — even the server administrator cannot read notes or filenames.
- **Multi-User Isolation with Cloudflare Access (Google OAuth)**: Run in single-user Tailscale mode (`AUTH_MODE=token`) or isolated multi-user mode (`AUTH_MODE=cloudflare-access`) with RS256 JWKS JWT verification, per-user vault/device/blob isolation, allowlist management, and per-user storage quotas.
- **3-Way Safe Sync Planner**: Never silently overwrites concurrent edits. Divergent changes preserve both versions using `<name> (conflict-<device>-<timestamp>).<ext>`; edit-vs-delete conflicts always preserve the edit.
- **Embedded Web Console (`https://<server>/`)**: Single-binary admin interface to issue **3-minute, single-use 6-digit pairing codes and QR onboarding links** (`/join`), manage **per-device revocable tokens** (`sds_dev_...`), inspect vaults, and run orphan blob garbage collection.
- **Smart Device Onboarding (`/join` & Deep Links)**:
  - **Desktop (Windows / macOS / Linux)**: One-line PowerShell or shell command downloads the plugin directly from your server, claims the 6-digit code, and writes `data.json`.
  - **Mobile (iOS / Android)**: Scan the QR code to open `/join`, install the plugin via BRAT (or download assets), and tap **Open in Obsidian and Register Device** (`obsidian://self-devices-sync-pair`) to register automatically.
- **Server-Centric Remote Vault List**: Open Plugin Settings on any paired device to view all remote vaults on the server (file count, revision, last device) and connect, register a new vault, or delete old vaults.
- **Text-First by Default, Toggleable Scope**: Syncs plain-text files by default (`.md`, `.canvas`, `.txt`, etc.) and excludes `.obsidian/`. Optional toggles allow syncing non-text attachments (images/PDFs) and `.obsidian/` configuration (always excluding `workspace*.json` and the plugin's own state file).
- **Hybrid Versioning**: Fast CAS + SQLite snapshots for in-app single-file history preview and restore, paired with an independent server-side **Git Mirror** (`/data/git-mirror/<vault>`) for standard `git log` / `git diff` and optional off-site `git push`.

---

## Quick Start

### 1. Configure Environment
```bash
cp .env.example .env
```
Edit `.env`:
- Set `SYNC_AUTH_TOKEN` to a strong random secret (e.g. `openssl rand -hex 24`).
- For Tailscale mode, set `TS_AUTHKEY` from [Tailscale Admin Console > Keys](https://console.tailscale.com/admin/settings/keys) and enable **MagicDNS** and **HTTPS Certificates** in Tailscale DNS settings.

### 2. Start the Server
- **Google Cloud Always Free (one-command automated deployment via Cloud Shell)**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/kd992102/self-devices-sync/main/scripts/deploy-gcp.sh -o deploy-gcp.sh
  bash deploy-gcp.sh
  ```
  See the [Google Cloud Always Free Deployment Guide](docs/GCP_DEPLOY.md) for details, `--dry-run` preview, and billing/key-expiry checklist.
- **Tailscale Sidecar mode (recommended for local/VPS, zero public ports)**:
  ```bash
  docker compose up -d --build
  ```
- **Standalone mode (behind Caddy, Nginx, or Cloudflare Tunnel)**:
  ```bash
  docker compose -f docker-compose.standalone.yml up -d --build
  ```
- **Oracle Cloud Always Free Production mode (ARM64/AMD64 + `/data/self-devices-sync`)**:
  ```bash
  docker compose -f docker-compose.oci-prod.yml up -d
  ```

### 3. Onboard Your Devices
1. Open `https://<your-server>/` in a browser and sign in with `SYNC_AUTH_TOKEN`.
2. Click **Generate Pairing Code** to obtain a 6-digit code, QR code, and `/join` link.
3. Scan the QR code on mobile (or open the `/join` link on desktop) to install the plugin and claim a per-device token.
4. Open Obsidian, enable **Self Devices Sync**, and select or register your vault from the **Remote Vaults** list.

---

## Maintenance & Testing

- **Inspect server-side Git diff**:
  ```bash
  docker exec self-devices-sync-server git -C /data/git-mirror/<vault-id> log -p -n 3
  ```
- **Reclaim unreferenced orphan blobs (GC)**:
  Use **Run Blob GC** in the Web Console, or call:
  ```bash
  curl -X POST -H "Authorization: Bearer $SYNC_AUTH_TOKEN" \
    "https://<your-server>/api/admin/gc"
  ```
- **Run test suites**:
  - Server: `cd server && go test -race -v ./...`
  - Plugin: `cd plugin && npm test && npm run build`

---

## Documentation & Roadmap

- [Multi-User Zero-Knowledge Cloudflare Access Guide](docs/CLOUDFLARE_MULTIUSER_DEPLOY.md) (`docker-compose.cf-prod.yml`)
- [Google Cloud Always Free Deployment Guide](docs/GCP_DEPLOY.md) (with automated [`scripts/deploy-gcp.sh`](scripts/deploy-gcp.sh))
- [Oracle Cloud Always Free Deployment Guide](docs/OCI_DEPLOY.md)
- [Upgrading](docs/UPGRADING.md)
- [Sync Protocol Specification](docs/SYNC_PROTOCOL.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Security Policy](SECURITY.md)
- **Roadmap**:
  - Incremental manifest queries (`?since={rev}`) for very large vaults
  - Web Console revision history & diff viewer for plain-text vaults
  - Scheduled automatic orphan blob GC

## License

[MIT](LICENSE)
