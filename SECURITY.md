# Security Policy

## Threat Model & Recommendations

- **Zero Inbound Ports**:
  - **Single-User Mode (`AUTH_MODE=token`)**: Uses **Tailscale Serve** (WireGuard + automatic Let's Encrypt TLS inside your private tailnet) with zero public HTTP/HTTPS ports exposed.
  - **Multi-User Mode (`AUTH_MODE=cloudflare-access`)**: Uses **Cloudflare Tunnel (`cloudflared`)** with zero inbound ports on the host VM, **Cloudflare Access** (Google OAuth / OIDC) on the Web Console, and Cloudflare WAF rules (geo-filtering, path allowlist, and `Authorization: Bearer sds_dev_` edge header guard).
- **Cryptographic Identity Verification**: In `cloudflare-access` mode, the Go server never trusts raw user headers. Every Web Console and management request verifies the RS256 signature of `Cf-Access-Jwt-Assertion` against Cloudflare's JWKS endpoint, validates `iss`, `aud`, and `exp`, and checks the user's email against the server's SQLite allowlist.
- **Zero-Knowledge End-to-End Encryption (E2EE)**:
  - Enabling `aes-256-gcm` (or enforcing `REQUIRE_E2EE=true` server-wide) derives per-vault keys exclusively on the client via `PBKDF2-HMAC-SHA256` (210,000 iterations) + `HKDF-SHA256`.
  - Both file bytes (AES-256-GCM with random 96-bit IV) and file paths (deterministic opaque `enc:<HMAC-SHA256>` IDs + AES-256-GCM encrypted `enc_meta`) are encrypted before leaving the device.
  - Passphrases never leave client devices; a non-reversible `key_check` HMAC detects wrong passphrases immediately before decryption.
- **Multi-Tenant Isolation & Quotas**: Each user's vaults, devices, pairing codes, and CAS blob directories (`/data/blobs/users/<user_id>/...`) are strictly isolated with hard per-user disk quotas (`507 Insufficient Storage`).
- **Bearer Tokens & Rate Limiting**: Per-device tokens carry 256 bits of random entropy (`sds_dev_...`), are stored only as SHA-256 hashes, and can be revoked individually. Failed authentication and pairing attempts are rate-limited (`429 Too Many Requests`).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue.
