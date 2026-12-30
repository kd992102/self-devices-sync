# Multi-User Zero-Knowledge Deployment Guide (Cloudflare Tunnel + Cloudflare Access)

This guide explains how to host a **shared, strictly isolated multi-user sync server** (for example, 5 friends or family members on a single Google Cloud Always Free `e2-micro` VM) where:

- Each user signs in with **Google** via **Cloudflare Access** (Free up to 50 users).
- Each user's vaults, devices, pairing codes, and blobs are **completely isolated** with per-user storage quotas (default 3 GiB per user).
- **Zero-Knowledge E2EE (`REQUIRE_E2EE=true`)** encrypts both file contents and filenames locally on each user's devices with **AES-256-GCM** before upload — even the server administrator cannot read any note or filename.
- **Zero open HTTP/HTTPS ports** on the cloud VM: all traffic flows through an outbound **Cloudflare Tunnel (`cloudflared`)** protected by Cloudflare WAF rules scoped strictly to a dedicated subdomain (e.g. `sync.example.com`), leaving any existing root website (`example.com`) completely untouched.

---

## 1. Create a Dedicated Subdomain Tunnel in Cloudflare Zero Trust

1. Open [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) -> **Networks** -> **Tunnels** -> **Create a tunnel**.
2. Choose **Cloudflared**, name it `self-devices-sync`, and copy the **`TUNNEL_TOKEN`** (`eyJ...`).
3. Under **Public Hostname**, add a dedicated subdomain (do not use your root domain if you already host a website there):
   - **Subdomain**: `sync` (e.g. `sync.example.com`)
   - **Service Type**: `HTTP`
   - **URL**: `sync-server:8080`

---

## 2. Configure Cloudflare Access (Google OAuth + 5-Email Allowlist)

1. In Cloudflare Zero Trust -> **Settings** -> **Authentication** -> **Login methods**, add **Google** (or use Cloudflare's built-in One-Time PIN if you prefer zero OAuth setup).
2. Go to **Access** -> **Applications** -> **Add an application** -> **Self-hosted**.
3. Create **Application 1 (Protected Web Console & Account API)**:
   - **Application name**: `Self Devices Sync Console`
   - **Application domain**: `sync.example.com` (Path left blank — covers `/`, `/join`, `/api/me/*`, `/api/admin/*`)
   - **Policy**: Action = **Allow**, Include = **Emails** -> enter the exact Gmail addresses of your 5 users.
   - Save and copy the **Application Audience (AUD) Tag** (`CF_ACCESS_AUD`) and your **Team Domain** (`<your-team>.cloudflareaccess.com`, shown under Settings -> Custom Pages / General).
4. Create **Application 2 (Bypass for Device Sync API & Pairing Claim)** so Obsidian Desktop/Mobile apps can sync using their revocable Bearer tokens (`sds_dev_...`) without interactive browser cookies:
   - **Application name**: `Self Devices Sync API Bypass`
   - **Application domains (add four paths on `sync.example.com`)**:
     - `sync.example.com/api/vaults`
     - `sync.example.com/api/vaults/*`
     - `sync.example.com/api/ping`
     - `sync.example.com/api/pair/claim`
   - **Policy**: Action = **Bypass**, Include = **Everyone**.
   - *(These 3 paths are still protected by Cloudflare WAF rules below and by the Go server's 256-bit device token + rate-limited 8-character pairing verification.)*

---

## 3. Configure Free Cloudflare WAF Rules (Scoped Strictly to `sync.example.com`)

In Cloudflare Dashboard -> your domain -> **Security** -> **WAF** -> **Custom rules**, add these rules so automated scanners and bots are dropped at Cloudflare Edge (consuming **zero** GCP egress and **zero** VM CPU):

> **Important**: Every rule below includes `(http.host eq "sync.example.com")` so your existing root website is completely unaffected.

1. **Rule 1 — Geo-Allowlist (Block Foreign Scanners)**:
   - Expression: `(http.host eq "sync.example.com") and not (ip.geoip.country in {"TW"})` *(adjust ISO country codes to where your users reside)*
   - Action: **Block**
2. **Rule 2 — Path Allowlist (Drop WordPress / `.env` / Scanner Probes)**:
   - Expression: `(http.host eq "sync.example.com") and not (http.request.uri.path eq "/" or http.request.uri.path eq "/join" or starts_with(http.request.uri.path, "/api/") or starts_with(http.request.uri.path, "/cdn-cgi/"))`
   - Action: **Block**
3. **Rule 3 — Sync API Bearer Prefix Guard (Drop Unauthenticated API Traffic at Edge)**:
   - Expression: `(http.host eq "sync.example.com") and (starts_with(http.request.uri.path, "/api/vaults") or http.request.uri.path eq "/api/ping") and not starts_with(http.request.headers["authorization"][0], "Bearer sds_dev_")`
   - Action: **Block**
4. **Rate Limiting Rule — Pairing Claim Endpoint**:
   - Expression: `(http.host eq "sync.example.com") and (http.request.uri.path eq "/api/pair/claim")`
   - Threshold: 10 requests per 1 minute per IP -> **Block**.

---

## 4. Deploy or Switch Your Server to Multi-User Mode

### Option A: Fresh GCP Always Free Deployment (Automated)

Run in [Google Cloud Shell](https://console.cloud.google.com/?cloudshell=true):

```bash
curl -fsSL https://raw.githubusercontent.com/kd992102/self-devices-sync/main/scripts/deploy-gcp.sh -o deploy-gcp.sh
bash deploy-gcp.sh --mode cloudflare
```

### Option B: Migrate an Existing Single-User GCP VM

1. Back up `/data/self-devices-sync/sync.db` (the server also automatically creates `sync.db.pre-v2.bak` before schema v2 migration).
2. Edit `/opt/self-devices-sync/.env` (or `~/self-devices-sync/.env`):
   ```env
   AUTH_MODE=cloudflare-access
   CLOUDFLARE_TUNNEL_TOKEN=eyJ...
   CF_TEAM_DOMAIN=your-team.cloudflareaccess.com
   CF_ACCESS_AUD=your-64-char-cloudflare-access-aud-tag
   ADMIN_EMAILS=you@gmail.com
   ALLOWED_EMAILS=friend1@gmail.com,friend2@gmail.com,friend3@gmail.com,friend4@gmail.com
   MIGRATE_DEFAULT_OWNER_EMAIL=you@gmail.com
   REQUIRE_E2EE=true
   DEFAULT_USER_QUOTA_MB=3072
   GIT_MIRROR_ENABLED=false
   ```
3. Stop the Tailscale stack and start the Cloudflare Tunnel stack:
   ```bash
   docker compose -f docker-compose.oci-prod.yml down
   docker compose -f docker-compose.cf-prod.yml pull
   docker compose -f docker-compose.cf-prod.yml up -d
   ```

---

## 5. How Your 5 Users Onboard (Zero Server Setup Needed)

> **Checklist when adding a new user**: Make sure the user's Gmail address is added in all three places: (1) **Cloudflare Access** `Allow` policy, (2) **GCP OAuth Consent Screen -> Test users** (if your Google OAuth app is in Testing mode), and (3) **Web Console -> Allowed Users & Quotas** (or `ALLOWED_EMAILS` in `.env`).

1. Friend opens `https://sync.example.com/` in their browser and signs in with their allowed **Google account** (via Cloudflare Access).
2. In the Web Console, they see only **their own quota, devices, and vaults**. They click **Generate Pairing Code** (issues a single-use 8-character code + QR link valid for 3 minutes).
3. In Obsidian (Windows / macOS / Linux / iOS / Android), they install **Self Devices Sync** (v0.2.0+) from GitHub Releases or BRAT, scan the QR / tap the deep link (or paste the 8-character code in Settings).
4. Under **Zero-Knowledge Encryption (E2EE)** in Plugin Settings, they set their own **Encryption Passphrase** (minimum 8 characters; never leaves their devices).
5. They click **Add & Upload** on their first device, and enter the same passphrase on their other devices to connect and sync.

---

## 6. Security Properties Summary

| Threat | Defense |
|---|---|
| Direct origin IP attack / port scan | Zero inbound HTTP/HTTPS ports on GCP (`cloudflared` outbound tunnel only) |
| DDoS / GCP egress billing attack | Cloudflare Edge + Geo/Path/Header WAF rules drop bad traffic before GCP |
| Forged `Cf-Access-Authenticated-User-Email` header | Go server cryptographically verifies RS256 `Cf-Access-Jwt-Assertion` against Cloudflare JWKS + `iss` + `aud` + `exp` + SQLite allowlist |
| Server admin / VM compromise reading notes | Client-side AES-256-GCM encrypts both file contents and filenames (`enc:<HMAC>` + encrypted `enc_meta`); server never receives passphrases or keys |
| Wrong passphrase on a second device | Verified immediately via `key_check` HMAC before any file is decrypted or synced |
| One user filling the shared 30 GB disk | Per-user blob directory isolation + hard quota enforcement (`507 Insufficient Storage`) |
| Lost phone / stolen device | User signs in with Google -> clicks **Revoke** on that single device; token dies immediately |
