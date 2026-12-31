# Upgrading

## From 0.2.x to 0.3.x

1. **Admin token length**: the server refuses to start if `SYNC_AUTH_TOKEN` is shorter than 24 characters or a known placeholder. Generate a new one with `openssl rand -hex 32` before upgrading. Device tokens are not affected.
2. **Git Mirror branch**: with `GIT_MIRROR_REMOTE` set, each vault is now pushed to its own `vaults/<owner>-<vault>-<hash8>` branch and the remote `main` is no longer updated. For a single vault, set `GIT_MIRROR_BRANCH_MODE=main` to keep the old behaviour.
3. **Upgrade every device**: encrypted vaults created with 0.3.x use a new key-derivation format that 0.2.x plugins cannot open. Existing encrypted vaults keep working on both.
4. **Compose files**: update your `docker-compose*.yml` as well. Older copies do not pass `GIT_MIRROR_BRANCH_MODE` and `TRUST_PROXY_HEADERS` from `.env` to the server.
