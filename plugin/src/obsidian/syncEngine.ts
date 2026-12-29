import { App, DataAdapter, requestUrl, TFile } from "obsidian";
import {
  HttpRequestOptions,
  HttpResponse,
  RevisionConflictError,
  runWithConcurrency,
  SyncApiClient,
  VaultDisconnectedError
} from "../core/client";
import { createBlobCodec } from "../core/codec";
import { evaluateSyncFilter, normalizePath } from "../core/filter";
import { planSync } from "../core/planner";
import {
  BaseFileRecord,
  CommitChange,
  LocalFileSnapshot,
  PluginSettings,
  RemoteFileEntry,
  SyncFilterOptions,
  SyncState
} from "../core/types";

export interface SyncRunSummary {
  rev: number;
  localScanned: number;
  localSkipped: number;
  remoteActive: number;
  uploaded: number;
  downloaded: number;
  deletedLocal: number;
  deletedRemote: number;
  conflicts: number;
  noop: boolean;
}

export function createObsidianTransport() {
  return async (req: HttpRequestOptions): Promise<HttpResponse> => {
    const res = await requestUrl({
      url: req.url,
      method: req.method,
      headers: req.headers,
      body: req.body,
      contentType: req.contentType,
      throw: false
    });
    let parsedJson: unknown = undefined;
    try {
      if (res.text && res.text.trim().startsWith("{")) {
        parsedJson = res.json;
      }
    } catch {
      parsedJson = undefined;
    }
    return {
      status: res.status,
      json: parsedJson,
      arrayBuffer: res.arrayBuffer,
      text: res.text
    };
  };
}

export class ObsidianSyncEngine {
  private syncing = false;
  private applyingRemote = false;
  private recentlyApplied = new Map<string, number>();
  private localDirty = true;

  public lastSummary: SyncRunSummary | null = null;
  public lastError = "";

  constructor(
    private readonly app: App,
    private readonly pluginId: string,
    private readonly getSettings: () => PluginSettings,
    private readonly getState: () => SyncState,
    private readonly persist: () => Promise<void>
  ) {}

  isSyncing(): boolean {
    return this.syncing;
  }

  markLocalDirty(): void {
    this.localDirty = true;
  }

  shouldIgnoreVaultEvent(rawPath: string): boolean {
    if (this.applyingRemote) {
      return true;
    }
    const path = normalizePath(rawPath);
    const ts = this.recentlyApplied.get(path);
    if (ts && Date.now() - ts < 2500) {
      return true;
    }
    const settings = this.getSettings();
    const decision = evaluateSyncFilter(path, undefined, this.buildFilterOptions(settings));
    return !decision.include;
  }

  buildClient(): SyncApiClient {
    const s = this.getSettings();
    if (!s.serverUrl.trim()) {
      throw new Error("Server URL is not configured");
    }
    if (!s.authToken.trim()) {
      throw new Error("Auth token is not configured");
    }
    return new SyncApiClient(
      s.serverUrl.trim(),
      s.authToken.trim(),
      s.vaultId.trim() || "default",
      createObsidianTransport()
    );
  }

  private buildFilterOptions(s: PluginSettings): SyncFilterOptions {
    return {
      syncNonTextFiles: s.syncNonTextFiles,
      syncObsidianConfig: s.syncObsidianConfig,
      maxNonTextBytes: Math.max(1, s.maxNonTextMB) * 1024 * 1024,
      customIgnorePatterns: s.customIgnorePatterns,
      pluginId: this.pluginId
    };
  }

  private markRecentlyApplied(path: string): void {
    this.recentlyApplied.set(normalizePath(path), Date.now());
  }

  private async ensureParentDirs(adapter: DataAdapter, filePath: string): Promise<void> {
    const parts = normalizePath(filePath).split("/");
    if (parts.length <= 1) return;
    let current = "";
    for (let i = 0; i < parts.length - 1; i++) {
      current = current ? `${current}/${parts[i]}` : parts[i];
      if (!(await adapter.exists(current))) {
        await adapter.mkdir(current);
      }
    }
  }

  async writeVaultFile(filePath: string, bytes: Uint8Array): Promise<void> {
    const norm = normalizePath(filePath);
    const adapter = this.app.vault.adapter;
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);

    await this.ensureParentDirs(adapter, norm);
    this.markRecentlyApplied(norm);

    const isDotPath = norm.startsWith(".") || norm.includes("/.");
    if (!isDotPath) {
      const existing = this.app.vault.getAbstractFileByPath(norm);
      if (existing instanceof TFile) {
        await this.app.vault.modifyBinary(existing, copy.buffer);
        return;
      }
      await this.app.vault.createBinary(norm, copy.buffer);
      return;
    }
    await adapter.writeBinary(norm, copy.buffer);
  }

  private async deleteVaultFile(filePath: string): Promise<void> {
    const norm = normalizePath(filePath);
    this.markRecentlyApplied(norm);
    const existing = this.app.vault.getAbstractFileByPath(norm);
    if (existing instanceof TFile) {
      await this.app.vault.delete(existing);
      return;
    }
    if (await this.app.vault.adapter.exists(norm)) {
      await this.app.vault.adapter.remove(norm);
    }
  }

  /**
   * Uses Obsidian's native vault.getFiles() for all standard vault files (reliable & fast on
   * Windows/macOS/Linux/iOS/Android), and only walks .obsidian/ via adapter when enabled.
   */
  private async scanLocalFiles(
    settings: PluginSettings,
    state: SyncState
  ): Promise<{
    snapshots: Record<string, LocalFileSnapshot>;
    bytesByPath: Map<string, Uint8Array>;
    skippedCount: number;
    cacheUpdated: boolean;
  }> {
    const adapter = this.app.vault.adapter;
    const filterOpts = this.buildFilterOptions(settings);
    const codec = createBlobCodec(settings.encryptionMode);
    const snapshots: Record<string, LocalFileSnapshot> = {};
    const bytesByPath = new Map<string, Uint8Array>();
    let skippedCount = 0;
    let cacheUpdated = false;

    const recordFile = async (
      rawPath: string,
      size: number,
      mtimeMs: number,
      readBytes: () => Promise<ArrayBuffer>
    ): Promise<void> => {
      const path = normalizePath(rawPath);
      const decision = evaluateSyncFilter(path, size, filterOpts);
      if (!decision.include) {
        skippedCount++;
        return;
      }

      const cached = state.hashCache[path];
      let hash: string;
      if (cached && cached.mtimeMs === mtimeMs && cached.size === size) {
        hash = cached.hash;
      } else {
        const buf = await readBytes();
        const encoded = await codec.encode(new Uint8Array(buf));
        hash = encoded.hash;
        bytesByPath.set(path, encoded.bytes);
        state.hashCache[path] = { mtimeMs, size, hash };
        cacheUpdated = true;
      }

      snapshots[path] = {
        path,
        hash,
        size,
        mtimeMs,
        isText: decision.isText
      };
    };

    // 1. All regular vault files via Obsidian Vault API
    for (const file of this.app.vault.getFiles()) {
      await recordFile(file.path, file.stat.size, file.stat.mtime, () =>
        this.app.vault.readBinary(file)
      );
    }

    // 2. Optional .obsidian/ config folder scan
    if (settings.syncObsidianConfig) {
      const configDir = normalizePath(this.app.vault.configDir || ".obsidian");
      const walkConfig = async (dir: string): Promise<void> => {
        if (!(await adapter.exists(dir))) return;
        const listed = await adapter.list(dir);
        for (const rawFile of listed.files) {
          const path = normalizePath(rawFile);
          const quick = evaluateSyncFilter(path, undefined, filterOpts);
          if (!quick.include) {
            skippedCount++;
            continue;
          }
          const stat = await adapter.stat(path);
          if (!stat) continue;
          await recordFile(path, stat.size, stat.mtime, () => adapter.readBinary(path));
        }
        for (const sub of listed.folders) {
          await walkConfig(normalizePath(sub));
        }
      };
      await walkConfig(configDir);
    }

    return { snapshots, bytesByPath, skippedCount, cacheUpdated };
  }

  private async loadEncodedBytes(
    path: string,
    bytesByPath: Map<string, Uint8Array>,
    settings: PluginSettings
  ): Promise<Uint8Array> {
    const cached = bytesByPath.get(path);
    if (cached) return cached;
    const codec = createBlobCodec(settings.encryptionMode);
    const existing = this.app.vault.getAbstractFileByPath(path);
    const buf = existing instanceof TFile
      ? await this.app.vault.readBinary(existing)
      : await this.app.vault.adapter.readBinary(path);
    const encoded = await codec.encode(new Uint8Array(buf));
    bytesByPath.set(path, encoded.bytes);
    return encoded.bytes;
  }

  async syncNow(forceFullScan = true): Promise<SyncRunSummary> {
    if (this.syncing) {
      throw new Error("Sync is already in progress");
    }
    this.syncing = true;
    try {
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const summary = await this.syncOnce(forceFullScan);
          this.lastSummary = summary;
          this.lastError = "";
          return summary;
        } catch (err) {
          if (err instanceof RevisionConflictError && attempt < 3) {
            continue;
          }
          if (err instanceof VaultDisconnectedError) {
            // Auto-disconnect locally without ever touching local files
            const s = this.getSettings();
            const st = this.getState();
            s.vaultId = "";
            st.vaultUid = "";
            st.baseRev = 0;
            st.baseManifest = {};
            st.hashCache = {};
            st.lastSyncAt = "";
            this.localDirty = true;
            await this.persist();
            this.lastError = err.message;
            throw err;
          }
          this.lastError = err instanceof Error ? err.message : String(err);
          throw err;
        }
      }
      throw new Error("Exceeded maximum conflict retries");
    } finally {
      this.syncing = false;
    }
  }

  private async syncOnce(forceFullScan: boolean): Promise<SyncRunSummary> {
    const settings = this.getSettings();
    const state = this.getState();
    const client = this.buildClient();
    const codec = createBlobCodec(settings.encryptionMode);
    const filterOpts = this.buildFilterOptions(settings);

    const remoteManifest = await client.getManifest();
    // Guard against stale local baseline colliding with a recreated same-name vault
    if (state.vaultUid && remoteManifest.vault_uid && state.vaultUid !== remoteManifest.vault_uid) {
      throw new VaultDisconnectedError(settings.vaultId, "vault_recreated");
    }
    // Belt-and-suspenders guard: never interpret an empty rev-0 server as deleting existing synced files
    if (remoteManifest.rev === 0 && state.baseRev > 0) {
      throw new VaultDisconnectedError(settings.vaultId, "server_reset");
    }

    // Zero-disk-I/O fast path for idle background polls:
    // If no local vault events occurred and server rev is unchanged, skip disk scan and skip writing data.json.
    if (
      !forceFullScan &&
      !this.localDirty &&
      state.baseRev > 0 &&
      remoteManifest.rev === state.baseRev
    ) {
      const trackedCount = Object.keys(state.baseManifest).length;
      return {
        rev: state.baseRev,
        localScanned: trackedCount,
        localSkipped: this.lastSummary?.localSkipped ?? 0,
        remoteActive: trackedCount,
        uploaded: 0,
        downloaded: 0,
        deletedLocal: 0,
        deletedRemote: 0,
        conflicts: 0,
        noop: true
      };
    }

    const remoteMap: Record<string, RemoteFileEntry> = {};
    let remoteActive = 0;
    for (const f of remoteManifest.files) {
      const path = normalizePath(f.path);
      const decision = evaluateSyncFilter(path, f.deleted ? 0 : f.size, filterOpts);
      if (!decision.include) {
        continue;
      }
      remoteMap[path] = { ...f, path };
      if (!f.deleted) remoteActive++;
    }

    const { snapshots: localMap, bytesByPath, skippedCount, cacheUpdated } = await this.scanLocalFiles(settings, state);
    const plan = planSync(state.baseManifest, localMap, remoteMap, settings.deviceId);

    const conflictUploads: LocalFileSnapshot[] = [];

    // 1. Apply remote changes locally (downloads, conflicts, local deletes)
    this.applyingRemote = true;
    try {
      for (const c of plan.conflicts) {
        const existing = this.app.vault.getAbstractFileByPath(c.path);
        const localRaw = new Uint8Array(
          existing instanceof TFile
            ? await this.app.vault.readBinary(existing)
            : await this.app.vault.adapter.readBinary(c.path)
        );
        await this.writeVaultFile(c.conflictCopyPath, localRaw);

        const encodedConflict = await codec.encode(localRaw);
        bytesByPath.set(c.conflictCopyPath, encodedConflict.bytes);
        const nowMs = Date.now();
        state.hashCache[c.conflictCopyPath] = {
          mtimeMs: nowMs,
          size: localRaw.byteLength,
          hash: encodedConflict.hash
        };
        conflictUploads.push({
          path: c.conflictCopyPath,
          hash: encodedConflict.hash,
          size: localRaw.byteLength,
          mtimeMs: nowMs,
          isText: c.local.isText
        });

        const remotePayload = await client.downloadBlob(c.remote.hash);
        const plainRemote = await codec.decode(remotePayload, c.remote.encryption);
        await this.writeVaultFile(c.path, plainRemote);
        const newStat = await this.app.vault.adapter.stat(c.path);
        state.hashCache[c.path] = {
          mtimeMs: newStat?.mtime ?? Date.now(),
          size: newStat?.size ?? plainRemote.byteLength,
          hash: c.remote.hash
        };
      }

      await runWithConcurrency(plan.downloads, 4, async (entry) => {
        const payload = await client.downloadBlob(entry.hash);
        const plain = await codec.decode(payload, entry.encryption);
        await this.writeVaultFile(entry.path, plain);
        const newStat = await this.app.vault.adapter.stat(entry.path);
        state.hashCache[entry.path] = {
          mtimeMs: newStat?.mtime ?? Date.now(),
          size: newStat?.size ?? plain.byteLength,
          hash: entry.hash
        };
      });

      for (const delPath of plan.deleteLocal) {
        await this.deleteVaultFile(delPath);
        delete state.hashCache[delPath];
      }
    } finally {
      this.applyingRemote = false;
    }

    // 2. Upload & commit local changes
    const allUploads = [...plan.uploads, ...conflictUploads];
    let finalRev = remoteManifest.rev;

    if (allUploads.length > 0 || plan.deleteRemote.length > 0) {
      const uniqueHashes = Array.from(new Set(allUploads.map((u) => u.hash)));
      const missingHashes = await client.findMissingBlobs(uniqueHashes);
      const missingSet = new Set(missingHashes);

      const uploadByHash = new Map<string, LocalFileSnapshot>();
      for (const u of allUploads) {
        if (missingSet.has(u.hash) && !uploadByHash.has(u.hash)) {
          uploadByHash.set(u.hash, u);
        }
      }

      await runWithConcurrency(Array.from(uploadByHash.values()), 4, async (item) => {
        const payload = await this.loadEncodedBytes(item.path, bytesByPath, settings);
        await client.uploadBlob(item.hash, payload);
      });

      const changes: CommitChange[] = [];
      for (const u of allUploads) {
        changes.push({
          path: u.path,
          op: "upsert",
          hash: u.hash,
          size: u.size,
          mtime_ms: Math.round(u.mtimeMs),
          encryption: settings.encryptionMode,
          is_text: u.isText
        });
      }
      for (const delPath of plan.deleteRemote) {
        const prev = state.baseManifest[delPath];
        changes.push({
          path: delPath,
          op: "delete",
          mtime_ms: Date.now(),
          is_text: prev ? prev.isText : true
        });
      }

      const msgParts: string[] = [];
      if (allUploads.length > 0) msgParts.push(`+${allUploads.length} upsert`);
      if (plan.deleteRemote.length > 0) msgParts.push(`-${plan.deleteRemote.length} delete`);
      if (plan.conflicts.length > 0) msgParts.push(`${plan.conflicts.length} conflict copy`);

      const commitRes = await client.commit({
        base_rev: remoteManifest.rev,
        device_id: settings.deviceId,
        message: msgParts.join(", "),
        changes
      });
      finalRev = commitRes.rev;
    }

    // 3. Recompute converged baseManifest and persist
    const nextBase: Record<string, BaseFileRecord> = {};
    for (const [path, r] of Object.entries(remoteMap)) {
      if (!r.deleted) {
        nextBase[path] = {
          path,
          hash: r.hash,
          size: r.size,
          mtimeMs: r.mtime_ms,
          isText: r.is_text,
          encryption: r.encryption
        };
      }
    }
    for (const delPath of plan.deleteRemote) {
      delete nextBase[delPath];
    }
    for (const delPath of plan.deleteLocal) {
      delete nextBase[delPath];
    }
    for (const u of allUploads) {
      nextBase[u.path] = {
        path: u.path,
        hash: u.hash,
        size: u.size,
        mtimeMs: u.mtimeMs,
        isText: u.isText,
        encryption: settings.encryptionMode
      };
    }

    let prunedCache = false;
    for (const cachedPath of Object.keys(state.hashCache)) {
      if (!nextBase[cachedPath]) {
        delete state.hashCache[cachedPath];
        prunedCache = true;
      }
    }

    const noop =
      allUploads.length === 0 &&
      plan.downloads.length === 0 &&
      plan.deleteLocal.length === 0 &&
      plan.deleteRemote.length === 0 &&
      plan.conflicts.length === 0;

    const nextVaultUid = remoteManifest.vault_uid ?? state.vaultUid ?? "";
    const stateChanged =
      !noop ||
      plan.converged.length > 0 ||
      cacheUpdated ||
      prunedCache ||
      state.baseRev !== finalRev ||
      (state.vaultUid ?? "") !== nextVaultUid;

    if (stateChanged) {
      state.vaultUid = nextVaultUid;
      state.baseRev = finalRev;
      state.baseManifest = nextBase;
      state.lastSyncAt = new Date().toISOString();
      await this.persist();
    }

    this.localDirty = false;

    return {
      rev: finalRev,
      localScanned: Object.keys(localMap).length,
      localSkipped: skippedCount,
      remoteActive,
      uploaded: allUploads.length,
      downloaded: plan.downloads.length + plan.conflicts.length,
      deletedLocal: plan.deleteLocal.length,
      deletedRemote: plan.deleteRemote.length,
      conflicts: plan.conflicts.length,
      noop
    };
  }

  async restoreFileVersion(path: string, hash: string, encryption: "none" | "aes-256-gcm"): Promise<void> {
    const settings = this.getSettings();
    const client = this.buildClient();
    const codec = createBlobCodec(settings.encryptionMode);
    const payload = await client.downloadBlob(hash);
    const plain = await codec.decode(payload, encryption);

    this.applyingRemote = true;
    try {
      await this.writeVaultFile(path, plain);
    } finally {
      this.applyingRemote = false;
    }

    await this.syncNow();
  }
}
