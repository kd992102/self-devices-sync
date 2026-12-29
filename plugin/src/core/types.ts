export type EncryptionMode = "none" | "aes-256-gcm";

export interface RemoteFileEntry {
  path: string;
  hash: string;
  size: number;
  mtime_ms: number;
  deleted: boolean;
  encryption: EncryptionMode;
  is_text: boolean;
  updated_rev: number;
}

export interface RemoteManifest {
  vault: string;
  vault_uid?: string;
  rev: number;
  updated_at: string;
  files: RemoteFileEntry[];
}

export interface CommitChange {
  path: string;
  op: "upsert" | "delete";
  hash?: string;
  size?: number;
  mtime_ms: number;
  encryption?: EncryptionMode;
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
}

export interface VaultSummary {
  vault_id: string;
  vault_uid?: string;
  status?: "active" | "disconnected";
  latest_rev: number;
  file_count: number;
  last_device_id: string;
  updated_at: string;
}

export interface RegisterVaultResponse {
  vault: VaultSummary;
  resumed_git_archive: boolean;
}

export interface VaultListResponse {
  vaults: VaultSummary[];
}

export interface ClaimPairingResponse {
  device: {
    id: string;
    name: string;
    platform: string;
    created_at: string;
    last_seen_at: string;
    revoked: boolean;
  };
  auth_token: string;
  server_version: string;
}

export interface GCReport {
  dry_run: boolean;
  scanned: number;
  referenced: number;
  deleted: number;
  freed_bytes: number;
}

export interface FileHistoryEntry {
  rev: number;
  op: "upsert" | "delete";
  hash: string;
  size: number;
  mtime_ms: number;
  encryption: EncryptionMode;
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
  customIgnorePatterns: string[];
  textExtensions?: string[];
  pluginId?: string;
}

export interface PluginSettings {
  serverUrl: string;
  authToken: string;
  vaultId: string;
  deviceId: string;
  encryptionMode: EncryptionMode;
  syncNonTextFiles: boolean;
  maxNonTextMB: number;
  syncObsidianConfig: boolean;
  customIgnorePatterns: string[];
  autoSyncOnEdit: boolean;
  debounceSeconds: number;
  pollIntervalSeconds: number;
}

export interface HashCacheEntry {
  mtimeMs: number;
  size: number;
  hash: string;
}

export interface SyncState {
  vaultUid?: string;
  baseRev: number;
  baseManifest: Record<string, BaseFileRecord>;
  hashCache: Record<string, HashCacheEntry>;
  lastSyncAt: string;
}

export interface PersistedPluginData {
  settings: PluginSettings;
  state: SyncState;
}
