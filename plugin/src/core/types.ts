export type EncryptionMode = "none" | "aes-256-gcm";

export interface RemoteFileEntry {
  path: string;
  hash: string;
  size: number;
  mtime_ms: number;
  deleted: boolean;
  encryption: EncryptionMode;
  enc_meta?: string;
  is_text: boolean;
  updated_rev: number;
}

export interface RemoteManifest {
  owner_user_id?: string;
  vault: string;
  vault_uid?: string;
  encryption_mode?: EncryptionMode;
  kdf_salt?: string;
  key_check?: string;
  rev: number;
  updated_at: string;
  base_rev_created_at?: string;
  max_blob_bytes?: number;
  /** Longest wait the server's /changes endpoint accepts; missing on servers without long polling. */
  long_poll_seconds?: number;
  /** Set when rev equals the requested known_rev; files is then empty and must not be planned against. */
  unchanged?: boolean;
  files: RemoteFileEntry[];
}

export interface CommitChange {
  path: string;
  op: "upsert" | "delete";
  hash?: string;
  size?: number;
  mtime_ms: number;
  encryption?: EncryptionMode;
  enc_meta?: string;
  is_text: boolean;
}

export interface CommitRequest {
  base_rev: number;
  device_id: string;
  message: string;
  changes: CommitChange[];
}

export interface CommitResponse {
  vault: string;
  rev: number;
  created_at: string;
  applied: number;
}

export interface PingResponse {
  ok: boolean;
  message: string;
  version: string;
  server_time: string;
  git_mirror_enabled: boolean;
  require_e2ee?: boolean;
  max_blob_bytes?: number;
  auth_mode?: string;
  user_email?: string;
}

export interface VaultSummary {
  owner_user_id?: string;
  owner_email?: string;
  vault_id: string;
  vault_uid?: string;
  status?: "active" | "disconnected";
  encryption_mode?: EncryptionMode;
  kdf_salt?: string;
  key_check?: string;
  latest_rev: number;
  file_count: number;
  last_device_id: string;
  updated_at: string;
}

export interface RegisterVaultOptions {
  encryption_mode?: EncryptionMode;
  kdf_salt?: string;
  key_check?: string;
}

export interface RegisterVaultResponse {
  vault: VaultSummary;
  resumed_git_archive: boolean;
}

export interface VaultListResponse {
  vaults: VaultSummary[];
  require_e2ee?: boolean;
}

export interface ClaimPairingResponse {
  device: {
    id: string;
    owner_user_id?: string;
    name: string;
    platform: string;
    created_at: string;
    last_seen_at: string;
    revoked: boolean;
  };
  auth_token: string;
  server_version: string;
  require_e2ee?: boolean;
}

export interface GCReport {
  dry_run: boolean;
  scanned: number;
  referenced: number;
  deleted: number;
  skipped_recent?: number;
  freed_bytes: number;
}

export interface FileHistoryEntry {
  rev: number;
  op: "upsert" | "delete";
  hash: string;
  size: number;
  mtime_ms: number;
  encryption: EncryptionMode;
  enc_meta?: string;
  is_text: boolean;
  device_id: string;
  message: string;
  created_at: string;
}

export interface FileHistoryResponse {
  vault: string;
  path: string;
  entries: FileHistoryEntry[];
}

export interface LocalFileSnapshot {
  path: string;
  hash: string;
  size: number;
  mtimeMs: number;
  isText: boolean;
}

export interface BaseFileRecord {
  path: string;
  hash: string;
  size: number;
  mtimeMs: number;
  isText: boolean;
  encryption: EncryptionMode;
}

export interface SyncFilterOptions {
  syncNonTextFiles: boolean;
  syncObsidianConfig: boolean;
  maxNonTextBytes: number;
  maxBlobBytes?: number;
  customIgnorePatterns: string[];
  textExtensions?: string[];
  pluginId?: string;
  configDir?: string;
}

export interface PluginSettings {
  serverUrl: string;
  authToken: string;
  vaultId: string;
  deviceId: string;
  encryptionMode: EncryptionMode;
  encryptionPassphrase: string;
  syncNonTextFiles: boolean;
  maxNonTextMB: number;
  syncObsidianConfig: boolean;
  customIgnorePatterns: string[];
  autoSyncOnEdit: boolean;
  debounceSeconds: number;
  pollIntervalSeconds: number;
  /** Keep a request open so changes from other devices arrive within seconds. */
  instantUpdates: boolean;
}

export interface HashCacheEntry {
  mtimeMs: number;
  size: number;
  hash: string;
}

export interface SyncState {
  vaultUid?: string;
  pinnedEncryptionMode?: EncryptionMode;
  pinnedKdfSalt?: string;
  pinnedKeyCheck?: string;
  /** The user explicitly accepted syncing this vault unencrypted although E2EE is configured. */
  allowPlaintext?: boolean;
  /** Pending recovery after a server restore; survives restarts until one sync succeeds. */
  recoveryMode?: "prefer-local";
  baseRev: number;
  baseRevCreatedAt?: string;
  baseManifest: Record<string, BaseFileRecord>;
  hashCache: Record<string, HashCacheEntry>;
  lastSyncAt: string;
}

export interface PersistedPluginData {
  settings: PluginSettings;
  state: SyncState;
}
