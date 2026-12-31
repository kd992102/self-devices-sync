# Self Devices Sync Protocol

This document is the authoritative contract between `self-devices-sync-server` (Go) and the `self-devices-sync` Obsidian plugin (TypeScript). Both server and client implementations and test suites follow this specification.

## 1. General Conventions

### Authentication Modes (`AUTH_MODE`)
- **`token` (Single-User Default)**:
  - `GET /healthz` and `POST /api/pair/claim` are public (rate-limited).
  - `/api/ping` and `/api/vaults/*` accept either a per-device bearer token (`Authorization: Bearer sds_dev_<64-hex>`) or the master `SYNC_AUTH_TOKEN`.
  - `/api/me/*` and `/api/admin/*` require the master `SYNC_AUTH_TOKEN`.
- **`cloudflare-access` (Multi-User Zero-Knowledge Mode)**:
  - `/api/me/*` and `/api/admin/*` cryptographically verify Cloudflare Access's `Cf-Access-Jwt-Assertion` RS256 JWT (`iss`, `aud`, `exp`, `nbf`, `email`) against Cloudflare's JWKS endpoint and enforce the server's SQLite user allowlist and role (`admin` vs `member`).
  - `/api/ping` and `/api/vaults/*` authenticate via per-device bearer tokens (`Authorization: Bearer sds_dev_<64-hex>`) and strictly scope all data to the owning `user_id`.
  - Unauthenticated local plugin installers (`/plugin/*`, `/install.ps1`, `/install.sh`) are disabled (`404 Not Found`), and `/healthz` omits version metadata.

### Identifiers, Paths, and Hashes
- **Vault ID (`{vault}`)**: Human-friendly vault folder name (supports Unicode and spaces; max 100 runes; forbids `/`, `\`, leading `.`, `..`, leading/trailing whitespace, and control characters). Scoped per user `(owner_user_id, vault_id)`.
- **Vault UID (`vault_uid`)**: Server-generated 128-bit random hex identifier rotated whenever a vault is disconnected and re-registered, preventing stale clients from silently re-syncing against a recreated vault.
- **File Paths**: POSIX relative paths using `/`, UTF-8 NFC normalized, max 1024 bytes, forbidding leading/trailing `/`, `\`, `\0`, `.`, `..`, and any case-insensitive `.git` segment.
- **Content Hash (`hash`)**: 64-char lowercase hex SHA-256 of the exact wire payload stored in the per-user content-addressed store (plaintext SHA-256 when `encryption: "none"`, ciphertext SHA-256 when `encryption: "aes-256-gcm"`).
- **Conflict Copy Naming (Client-Side)**:
  - With extension: `<dir>/<name> (conflict-<device>-<YYYYMMDD-HHmmss>).<ext>`
  - Without extension: `<dir>/<name> (conflict-<device>-<YYYYMMDD-HHmmss>)`

### Zero-Knowledge End-to-End Encryption (`aes-256-gcm`)
- **Key Derivation (Client-Only)**:
  - New vaults (`v0.3.0+`): `kdf_salt` uses the versioned format `v2:pbkdf2-sha256:600000:<base64-32-byte-salt>` (OWASP 600,000 iterations via async WebCrypto PBKDF2-HMAC-SHA256 with yielding pure-JS fallback).
  - Legacy vaults (`v0.2.0`): plain base64 32-byte `kdf_salt` defaults to 210,000 iterations for seamless backward compatibility.
  - Clients enforce minimum iteration floors (`600,000` for `v2`, `210,000` for legacy) and pin `encryption_mode`, `kdf_salt`, and `key_check` locally on first sync to reject server-initiated downgrade or parameter substitution attacks.
  - Subkeys are derived with `HKDF-SHA256` (`contentKey`, `pathKey`, `metaKey`, `checkKey`).
- **Key Verification**: `key_check = hex(HMAC-SHA256(checkKey, "self-devices-sync-key-check-v1"))`.
- **Wire Blob Framing**: `[0x01][12-byte random IV][AES-256-GCM ciphertext + 16-byte tag]` (29-byte overhead).
- **Opaque Paths & Encrypted Metadata**:
  - Server stores `path = "enc:" + hex(HMAC-SHA256(pathKey, normalizedPlainPath))`.
  - `enc_meta` is base64-encoded AES-256-GCM framed JSON `{"p": "<plainPath>", "h": "<plaintextSha256>"}` (encrypted with `metaKey`).
  - Clients verify `encryptPathId(meta.p) === entry.path` and re-compute `SHA-256(decryptedPlaintext) === meta.h` before writing any file to disk.
- **Git Mirror Interaction**: Server-side Git Mirror automatically skips all `aes-256-gcm` entries and binary files.

---

## 2. REST API Endpoints

### 2.1 Health, Connectivity & Pairing
- `GET /healthz` (unauthenticated)
  - `token` mode: `{ "status": "ok", "version": "0.3.0", "time": "..." }`
  - `cloudflare-access` mode: `{ "status": "ok" }`
- `POST /api/pair/claim` (unauthenticated, rate-limited)
  - Request: `{ "code": "482915", "device_name": "Work Laptop", "platform": "win" }` (6 digits in `token` mode; 8-char Crockford-like uppercase code in `cloudflare-access` mode)
  - `200 OK`: `{ "device": { ... }, "auth_token": "sds_dev_...", "server_version": "0.3.0", "require_e2ee": true }`
- `GET /api/ping`
  - `200 OK`: `{ "ok": true, "message": "pong", "version": "0.3.0", "server_time": "...", "git_mirror_enabled": false, "require_e2ee": true, "max_blob_bytes": 52428800, "auth_mode": "cloudflare-access", "user_email": "user@example.com" }`

### 2.2 Vault Discovery & Registration
- `GET /api/vaults`
  - `200 OK`: `{ "vaults": [ { "vault_id": "MyNotes", "vault_uid": "...", "status": "active", "encryption_mode": "aes-256-gcm", "kdf_salt": "...", "key_check": "...", "latest_rev": 3, "file_count": 42, "last_device_id": "win-ab12", "updated_at": "..." } ], "require_e2ee": true }`
- `POST /api/vaults`
  - Request: `{ "vault_id": "MyNotes", "encryption_mode": "aes-256-gcm", "kdf_salt": "v2:pbkdf2-sha256:600000:...", "key_check": "..." }`
  - `200 OK`: `{ "vault": { ... }, "resumed_git_archive": false }`
  - `400 Bad Request`: Invalid vault ID, missing `kdf_salt`/`key_check`, or `REQUIRE_E2EE=true` violated.
- `DELETE /api/vaults/{vault}`
  - Marks the vault `disconnected` (sync stops with `410 Gone`; archive retained for `DISCONNECTED_RETENTION_DAYS`, default 30 days).

### 2.3 Manifest & Rollback Detection
- `GET /api/vaults/{vault}/manifest?base_rev={N}&known_rev={N}`
  - `200 OK`:
```json
{
  "vault": "MyNotes",
  "vault_uid": "a1b2c3d4e5f6...",
  "encryption_mode": "aes-256-gcm",
  "kdf_salt": "v2:pbkdf2-sha256:600000:...",
  "key_check": "9f86d081...",
  "rev": 3,
  "updated_at": "2026-12-31T00:00:00Z",
  "base_rev_created_at": "2026-12-30T23:55:00Z",
  "max_blob_bytes": 52428800,
  "files": [
    {
      "path": "enc:...",
      "hash": "e3b0c442...",
      "size": 1263,
      "mtime_ms": 1735438800000,
      "deleted": false,
      "encryption": "aes-256-gcm",
      "enc_meta": "AQ...",
      "is_text": false,
      "updated_rev": 3
    }
  ]
}
```
  - `known_rev` (optional): when it equals the vault's current `rev`, the reply is still `200 OK` with all metadata above, but adds `"unchanged": true` and sends `"files": []`. Clients must not plan a sync against that empty list. Send it only for idle polls with no local changes; missing, invalid, or outdated values return the full list. Servers up to 0.3.1 ignore the parameter and always return the full list.
  - `404 Not Found`: Vault does not exist.
  - `410 Gone`: Vault was disconnected on the server (`{"error": "vault_disconnected"}`).
  - Clients halt sync with a rollback warning if `manifest.rev < local.baseRev` or `base_rev_created_at` diverges from the locally recorded timestamp. The user then chooses:
    - **Keep This Device's Version**: diverging files are uploaded from this device; files that only exist on the server are downloaded. Nothing is deleted.
    - **Merge With Server**: diverging files keep the server version, and the local version is saved as a conflict copy.
  - On a first connection (no pins yet), a client that has an encryption passphrase or E2EE mode configured refuses a plaintext vault until the user explicitly confirms it.

### 2.4 Waiting for Changes (Long Polling)
- `GET /api/vaults/{vault}/changes?known_rev={N}&wait={seconds}`
  - Replies as soon as the vault's revision differs from `known_rev`, or after `wait` seconds (default and maximum 25).
  - `200 OK`: `{ "rev": 4, "changed": true }`. The reply carries no file data; the client then runs a normal sync.
  - `400 Bad Request`: missing or invalid `known_rev` / `wait`. `404` / `410`: same meaning as for the manifest. `503 Service Unavailable`: the server is shutting down; retry later.
  - Servers that support it send `"long_poll_seconds": 25` in the manifest. Clients must not call the endpoint without it.
  - Clients keep at most one request open, space the syncs it triggers by at least 15 seconds, and back off when requests fail or a sync does not advance their revision. A regular manifest poll still runs at least every 5 minutes, because only the manifest carries the data for rollback and encryption checks.
  - Reverse proxies in front of the server must allow a response to take more than 25 seconds (the defaults of nginx, Caddy, Cloudflare, and Tailscale Serve do).

### 2.5 Blobs (Per-User Isolated CAS)
- `POST /api/vaults/{vault}/blobs/missing`
  - Request: `{ "hashes": ["<sha256>", ...] }`
  - `200 OK`: `{ "missing": ["<sha256>", ...] }` (existing hits refresh blob `mtime` for GC grace-period safety).
- `PUT /api/vaults/{vault}/blobs/{hash}`
  - Request Body: Raw bytes (limit `MAX_BLOB_BYTES`, default 50 MiB). Server verifies SHA-256 and stores gzip-compressed under the owning user's isolated directory.
  - `200 OK`: `{ "hash": "<sha256>", "size": 1263, "existed": false }`
  - `400 Bad Request`: Invalid hash or SHA-256 mismatch.
  - `413 Payload Too Large`: Exceeds `MAX_BLOB_BYTES`.
  - `507 Insufficient Storage`: Exceeds the user's configured storage quota (`quota_bytes`).
- `GET /api/vaults/{vault}/blobs/{hash}`
  - `200 OK`: Raw bytes (`Content-Type: application/octet-stream`, `Cache-Control: private, max-age=31536000, immutable`, `ETag: "<hash>"`).
  - `404 Not Found`: Blob missing or belongs to another user.

### 2.6 Optimistic-Lock Commit
- `POST /api/vaults/{vault}/commit`
  - Request:
```json
{
  "base_rev": 3,
  "device_id": "win-ab12",
  "message": "+1 upsert, -1 delete",
  "changes": [
    {
      "path": "Notes/hello.md",
      "op": "upsert",
      "hash": "<sha256>",
      "size": 1250,
      "mtime_ms": 1735438900000,
      "encryption": "none",
      "is_text": true
    },
    {
      "path": "Notes/old.md",
      "op": "delete",
      "mtime_ms": 1735438901000,
      "encryption": "none",
      "is_text": true
    }
  ]
}
```
  - `200 OK`: `{ "vault": "MyNotes", "rev": 4, "created_at": "...", "applied": 2 }`
  - `409 Conflict`: `{ "error": "revision conflict", "latest_rev": 4, "base_rev": 3 }`
  - `410 Gone`: Vault is disconnected.
  - `400 Bad Request`: Invalid path (including `.git` segments), missing blob, duplicate path, empty changes, or E2EE policy violation.

### 2.7 Revision History
- `GET /api/vaults/{vault}/revisions?limit=50&offset=0`
- `GET /api/vaults/{vault}/revisions/{rev}`
- `GET /api/vaults/{vault}/history?path=<url-encoded-wire-path>&limit=50` (for E2EE vaults, clients pass `encryptPathId(plainPath)` after checking the pinned encryption parameters, and verify each downloaded version against its `enc_meta`).

### 2.8 Self-Service (`/api/me/*`) & Admin (`/api/admin/*`) Management
- Self-service: `GET /api/me/profile`, `POST /api/me/pairing-codes`, `GET /api/me/devices`, `DELETE /api/me/devices/{id}`, `GET /api/me/vaults`, `POST /api/me/vaults/{vault}/disconnect`, `DELETE /api/me/vaults/{vault}/purge`, `GET /api/me/storage`.
- Admin-only: `GET /api/admin/storage` (includes `git_mirror_push_status`), `POST /api/admin/gc[?dry_run=true][&force=true]` (respects 24-hour grace period unless `force=true`), `GET/POST /api/admin/users`, `PATCH/DELETE /api/admin/users/{id}`, and admin device/vault management endpoints.

---

## 3. Client Filter Rules

- **Always Excluded**:
  - Any path containing a `.git` segment (case-insensitive)
  - `.trash/**`
  - `.DS_Store`, `Thumbs.db`, `desktop.ini`
  - `<configDir>/workspace.json`, `<configDir>/workspace-mobile.json` (plus default `.obsidian/workspace*.json`)
  - `<configDir>/plugins/<pluginId>/data.json` and any `.../plugins/self-devices-sync/data.json` (protects device token and E2EE passphrase even with custom Obsidian config folders)
  - Any other hidden path (a segment starting with `.`) outside this device's own `<configDir>`. Obsidian does not index such paths, so accepting them from the server would make them look deleted locally. Devices with different config folder names therefore do not exchange settings.
- **Oversized Remote Files**: A remote file above this device's `maxNonTextMB` is neither downloaded, deleted, nor overwritten by an older local copy. Raising the limit downloads it.
- **Server Size Limit**: Any file (text or binary) whose wire size would exceed `max_blob_bytes` is skipped without triggering deletions on either side.
- **Default Plain-Text Allowlist (when `syncNonTextFiles` is `false`)**:
  - `.md`, `.markdown`, `.txt`, `.canvas`, `.json`, `.yaml`, `.yml`, `.css`, `.csv`, `.tsv`, `.xml`, `.html`, `.htm`, `.svg`, `.ini`, `.toml`, `.js`, `.ts`, `.py`, `.sh`, `.sql`, `.syncignore`
- **Optional Settings**:
  - `syncNonTextFiles` (default `false`): Enables syncing binary attachments up to `maxNonTextMB` (default 20 MB; oversized files are skipped without deletion).
  - `syncObsidianConfig` (default `false`): Syncs `<configDir>/` while still excluding `workspace*.json` and this plugin's `data.json`.

---

## 4. Git Mirror Remote Branching (`GIT_MIRROR_REMOTE`)

- `GIT_MIRROR_BRANCH_MODE=per-vault` (default): Pushes each plain-text vault to `refs/heads/vaults/<owner>-<slug>-<sha8>` so multiple vaults and users can share one remote repository without non-fast-forward conflicts.
- `GIT_MIRROR_BRANCH_MODE=main`: Legacy single-vault mode pushing directly to `main`. Existing single-vault deployments that already pushed to `main` can either set `GIT_MIRROR_BRANCH_MODE=main` or switch to `per-vault` to isolate multiple vaults on dedicated branches.
