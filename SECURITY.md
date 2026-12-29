# Security Policy

## Threat Model & Recommendations

- **Transport Security**: Always access the sync server over HTTPS. The recommended setup uses **Tailscale Serve** (WireGuard + automatic Let's Encrypt TLS inside your private tailnet) with zero public ports exposed.
- **Bearer Token**: Generate at least 192 bits of entropy for `SYNC_AUTH_TOKEN`. The server compares tokens in constant time and applies per-IP rate limiting on repeated failed auth attempts (`429 Too Many Requests`).
- **Pairing Codes (`obsync://v1/...`)**: Pairing codes contain your server URL and `SYNC_AUTH_TOKEN` for convenience when onboarding your own devices. Never share a pairing code publicly or commit `.env` to Git.
- **E2EE**: v1 relies on transport encryption (Tailscale WireGuard / TLS) and server isolation. The protocol and `BlobCodec` interface reserve `encryption: "aes-256-gcm"` for client-side E2EE in a future release.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue.
