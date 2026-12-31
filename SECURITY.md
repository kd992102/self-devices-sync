# Security Policy

## Threat Model & Recommendations

- **Zero Inbound Ports**:
  - **Single-User Mode (`AUTH_MODE=token`)**: Uses **Tailscale Serve** (WireGuard + automatic Let's Encrypt TLS inside your private tailnet) with zero public HTTP/HTTPS ports exposed.
  - **Multi-User Mode (`AUTH_MODE=cloudflare-access`)**: Uses **Cloudflare Tunnel (`cloudflared`)** with zero inbound ports on the host VM, **Cloudflare Access** (Google OAuth / OIDC) on the Web Console, and Cloudflare WAF rules (geo-filtering, path allowlist, and `Authorization: Bearer sds_dev_` edge header guard).
- **Cryptographic Identity Verification**: In `cloudflare-access` mode, the Go server never trusts raw user headers. Every Web Console and management request verifies the RS256 signature of `Cf-Access-Jwt-Assertion` against Cloudflare's JWKS endpoint, validates `iss`, `aud`, and `exp`, and checks the user's email against the server's SQLite allowlist.
- **Zero-Knowledge End-to-End Encryption (E2EE)**:
  - Enabling `aes-256-gcm` (or enforcing `REQUIRE_E2EE=true` server-wide) derives per-vault keys exclusively on the client via async WebCrypto `PBKDF2-HMAC-SHA256` (600,000 iterations for new vaults, with automatic backward compatibility for legacy 210,000-iteration v0.2.0 vaults) + `HKDF-SHA256`.
  - Both file bytes (AES-256-GCM with random 96-bit IV) and file paths (deterministic opaque `enc:<HMAC-SHA256>` IDs + AES-256-GCM encrypted `enc_meta`) are encrypted before leaving the device.
  - Passphrases never leave client devices; a non-reversible `key_check` HMAC detects wrong passphrases immediately before decryption.
  - Clients pin each vault's encryption mode, `kdf_salt`, and `key_check` on first sync to block server-initiated plaintext downgrade attacks, reject mixed plaintext entries in encrypted vaults, and verify decrypted plaintext SHA-256 hashes against `enc_meta` before writing to disk to prevent blob substitution.
  - Pins are cleared when a vault is re-registered (`vault_uid` changes). A device configured for E2EE therefore refuses to connect to a plaintext vault until the user explicitly confirms it, and version history enforces the same pins and integrity checks as regular sync.
  - **Threat Model Limitations**: Without signed server manifests, a fully compromised server can still attempt a whole-vault rollback to an earlier legitimately encrypted snapshot (detected when `rev` regresses or `base_rev` diverges) or withhold newly uploaded files from other devices (freshness / equivocation attacks).
- **Git Mirror Hardening**: When `GIT_MIRROR_ENABLED=true`, both the Sync API (`ValidatePath`) and the Git Mirror layer reject any `.git` path segment (case-insensitive) and invoke `git` with `-c core.fsmonitor=false -c core.hooksPath=/dev/null`.
- **Multi-Tenant Isolation & Quotas**: Each user's vaults, devices, pairing codes, and CAS blob directories (`/data/blobs/users/<user_id>/...`) are strictly isolated with hard per-user disk quotas (`507 Insufficient Storage`).
- **Bearer Tokens & Rate Limiting**: Per-device tokens carry 256 bits of random entropy (`sds_dev_...`), are stored only as SHA-256 hashes, and can be revoked individually. Failed authentication and pairing attempts are rate-limited (`429 Too Many Requests`). In `cloudflare-access` mode, rate limiting keys on `CF-Connecting-IP`; in `token` mode, forwarding headers are ignored by default unless `TRUST_PROXY_HEADERS=true` is explicitly enabled behind a trusted reverse proxy.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue.
