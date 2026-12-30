import { App, DataAdapter, requestUrl, TFile } from "obsidian";
import {
  HttpRequestOptions,
  HttpResponse,
  RevisionConflictError,
  runWithConcurrency,
  SyncApiClient,
  VaultDisconnectedError
} from "../core/client";
import { PlainBlobCodec } from "../core/codec";
import { VaultCryptoSession, WrongPassphraseError } from "../core/crypto";
import { evaluateSyncFilter, normalizePath } from "../core/filter";
import { planSync } from "../core/planner";
import {
  BaseFileRecord,
  CommitChange,
  EncryptionMode,
  FileHistoryResponse,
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
  private cryptoCache: { cacheKey: string; session: VaultCryptoSession } | null = null;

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

  clearCryptoCache(): void {
    this.cryptoCache = null;
  }

  private unlockVaultSession(kdfSalt: string, keyCheck: string): VaultCryptoSession {
    const passphrase = this.getSettings().encryptionPassphrase;
    if (!passphrase) {
      throw new WrongPassphraseError(
        "This vault is end-to-end encrypted. Enter your encryption passphrase in Self Devices Sync settings."
      );
    }
    if (!kdfSalt || !keyCheck) {
      throw new Error("Encrypted vault is missing kdf_salt or key_check metadata from server.");
    }
    const cacheKey = `${kdfSalt}::${passphrase}`;
    let session: VaultCryptoSession;
    if (this.cryptoCache && this.cryptoCache.cacheKey === cacheKey) {
      session = this.cryptoCache.session;
    } else {
      session = new VaultCryptoSession(passphrase, kdfSalt);
      this.cryptoCache = { cacheKey, session };
    }
    session.assertKeyCheck(keyCheck);
    return session;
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

  private async readPlainBytes(path: string, plainCache: Map<string, Uint8Array>): Promise<Uint8Array> {
    const cached = plainCache.get(path);
    if (cached) return cached;
    const existing = this.app.vault.getAbstractFileByPath(path);
    const buf = existing instanceof TFile
      ? await this.app.vault.readBinary(existing)
      : await this.app.vault.adapter.readBinary(path);
    const bytes = new Uint8Array(buf);
    plainCache.set(path, bytes);
    return bytes;
  }

  /**
   * Scans local files and always hashes plaintext bytes (cached by mtime+size in state.hashCache)
   * so the 3-way planner works identically for both plain and AES-256-GCM zero-knowledge vaults.
   */
  private async scanLocalFiles(
    settings: PluginSettings,
    state: SyncState
  ): Promise<{
    snapshots: Record<string, LocalFileSnapshot>;
    plainBytesByPath: Map<string, Uint8Array>;
    skippedCount: number;
    cacheUpdated: boolean;
  }> {
    const adapter = this.app.vault.adapter;
    const filterOpts = this.buildFilterOptions(settings);
    const plainCodec = new PlainBlobCodec();
    const snapshots: Record<string, LocalFileSnapshot> = {};
    const plainBytesByPath = new Map<string, Uint8Array>();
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
        const raw = new Uint8Array(buf);
        hash = await plainCodec.hashBytes(raw);
        plainBytesByPath.set(path, raw);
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

    for (const file of this.app.vault.getFiles()) {
      await recordFile(file.path, file.stat.size, file.stat.mtime, () =>
        this.app.vault.readBinary(file)
      );
    }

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

    return { snapshots, plainBytesByPath, skippedCount, cacheUpdated };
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
            const s = this.getSettings();
            const st = this.getState();
            s.vaultId = "";
            st.vaultUid = "";
            st.baseRev = 0;
            st.baseManifest = {};
            st.hashCache = {};
            st.lastSyncAt = "";
            this.localDirty = true;
            this.clearCryptoCache();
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
    const plainCodec = new PlainBlobCodec();
    const filterOpts = this.buildFilterOptions(settings);

    const remoteManifest = await client.getManifest();
    if (state.vaultUid && remoteManifest.vault_uid && state.vaultUid !== remoteManifest.vault_uid) {
      throw new VaultDisconnectedError(settings.vaultId, "vault_recreated");
    }
    if (remoteManifest.rev === 0 && state.baseRev > 0) {
      throw new VaultDisconnectedError(settings.vaultId, "server_reset");
    }

    const vaultEncMode: EncryptionMode =
      remoteManifest.encryption_mode === "aes-256-gcm" ? "aes-256-gcm" : "none";
    const cryptoSession =
      vaultEncMode === "aes-256-gcm"
        ? this.unlockVaultSession(remoteManifest.kdf_salt ?? "", remoteManifest.key_check ?? "")
        : null;

    // Zero-disk-I/O fast path for idle background polls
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

    // Unpack remote manifest into plaintext-keyed entries for 3-way planner
    const remoteMap: Record<string, RemoteFileEntry> = {};
    const remoteWireHashByPath = new Map<string, string>();
    let remoteActive = 0;

    for (const f of remoteManifest.files) {
      let plainPath: string;
      let compareHash: string;

      if (cryptoSession && f.enc_meta) {
        const meta = cryptoSession.decryptMeta(f.enc_meta);
        plainPath = meta.p;
        compareHash = meta.h;
      } else {
        plainPath = normalizePath(f.path);
        compareHash = f.hash;
      }

      const decision = evaluateSyncFilter(plainPath, f.deleted ? 0 : f.size, filterOpts);
      if (!decision.include) {
        continue;
      }
      remoteWireHashByPath.set(plainPath, f.hash);
      remoteMap[plainPath] = {
        ...f,
        path: plainPath,
        hash: compareHash
      };
      if (!f.deleted) remoteActive++;
    }

    const { snapshots: localMap, plainBytesByPath, skippedCount, cacheUpdated } =
      await this.scanLocalFiles(settings, state);
    const plan = planSync(state.baseManifest, localMap, remoteMap, settings.deviceId);

    const conflictUploads: LocalFileSnapshot[] = [];

    // 1. Apply remote changes locally (downloads, conflicts, local deletes)
    this.applyingRemote = true;
    try {
      for (const c of plan.conflicts) {
        const localRaw = await this.readPlainBytes(c.path, plainBytesByPath);
        await this.writeVaultFile(c.conflictCopyPath, localRaw);

        const conflictPlainHash = await plainCodec.hashBytes(localRaw);
        plainBytesByPath.set(c.conflictCopyPath, localRaw);
        const nowMs = Date.now();
        state.hashCache[c.conflictCopyPath] = {
          mtimeMs: nowMs,
          size: localRaw.byteLength,
          hash: conflictPlainHash
        };
        conflictUploads.push({
          path: c.conflictCopyPath,
          hash: conflictPlainHash,
          size: localRaw.byteLength,
          mtimeMs: nowMs,
          isText: c.local.isText
        });

        const wireHash = remoteWireHashByPath.get(c.path) ?? c.remote.hash;
        const remotePayload = await client.downloadBlob(wireHash);
        const plainRemote =
          c.remote.encryption === "aes-256-gcm" && cryptoSession
            ? cryptoSession.decryptBlob(remotePayload)
            : await plainCodec.decode(remotePayload, c.remote.encryption);
        await this.writeVaultFile(c.path, plainRemote);
        const newStat = await this.app.vault.adapter.stat(c.path);
        const remotePlainHash = c.remote.hash || (await plainCodec.hashBytes(plainRemote));
        state.hashCache[c.path] = {
          mtimeMs: newStat?.mtime ?? Date.now(),
          size: newStat?.size ?? plainRemote.byteLength,
          hash: remotePlainHash
        };
      }

      await runWithConcurrency(plan.downloads, 4, async (entry) => {
        const wireHash = remoteWireHashByPath.get(entry.path) ?? entry.hash;
        const payload = await client.downloadBlob(wireHash);
        const plain =
          entry.encryption === "aes-256-gcm" && cryptoSession
            ? cryptoSession.decryptBlob(payload)
            : await plainCodec.decode(payload, entry.encryption);
        await this.writeVaultFile(entry.path, plain);
        const newStat = await this.app.vault.adapter.stat(entry.path);
        const plainHash = entry.hash || (await plainCodec.hashBytes(plain));
        state.hashCache[entry.path] = {
          mtimeMs: newStat?.mtime ?? Date.now(),
          size: newStat?.size ?? plain.byteLength,
          hash: plainHash
        };
      });

      for (const delPath of plan.deleteLocal) {
        await this.deleteVaultFile(delPath);
        delete state.hashCache[delPath];
      }
    } finally {
      this.applyingRemote = false;
    }

    // 2. Prepare wire blobs (encrypting locally if E2EE vault) & commit
    const allUploads = [...plan.uploads, ...conflictUploads];
    let finalRev = remoteManifest.rev;

    if (allUploads.length > 0 || plan.deleteRemote.length > 0) {
      interface PreparedUpload {
        snapshot: LocalFileSnapshot;
        wirePath: string;
        wireHash: string;
        wireBytes: Uint8Array;
        encMeta?: string;
      }

      const prepared: PreparedUpload[] = [];
      for (const u of allUploads) {
        const plainBytes = await this.readPlainBytes(u.path, plainBytesByPath);
        if (cryptoSession) {
          const { cipherBytes, cipherHash } = cryptoSession.encryptBlob(plainBytes);
          prepared.push({
            snapshot: u,
            wirePath: cryptoSession.encryptPathId(u.path),
            wireHash: cipherHash,
            wireBytes: cipherBytes,
            encMeta: cryptoSession.encryptMeta({ p: u.path, h: u.hash })
          });
        } else {
          prepared.push({
            snapshot: u,
            wirePath: u.path,
            wireHash: u.hash,
            wireBytes: plainBytes
          });
        }
      }

      const uniqueWireHashes = Array.from(new Set(prepared.map((p) => p.wireHash)));
      const missingHashes = await client.findMissingBlobs(uniqueWireHashes);
      const missingSet = new Set(missingHashes);

      const uploadByWireHash = new Map<string, PreparedUpload>();
      for (const item of prepared) {
        if (missingSet.has(item.wireHash) && !uploadByWireHash.has(item.wireHash)) {
          uploadByWireHash.set(item.wireHash, item);
        }
      }

      await runWithConcurrency(Array.from(uploadByWireHash.values()), 4, async (item) => {
        await client.uploadBlob(item.wireHash, item.wireBytes);
      });

      const changes: CommitChange[] = [];
      for (const item of prepared) {
        changes.push({
          path: item.wirePath,
          op: "upsert",
          hash: item.wireHash,
          size: item.wireBytes.byteLength,
          mtime_ms: Math.round(item.snapshot.mtimeMs),
          encryption: vaultEncMode,
          ...(item.encMeta ? { enc_meta: item.encMeta } : {}),
          is_text: cryptoSession ? false : item.snapshot.isText
        });
      }
      for (const delPath of plan.deleteRemote) {
        const prev = state.baseManifest[delPath];
        if (cryptoSession) {
          changes.push({
            path: cryptoSession.encryptPathId(delPath),
            op: "delete",
            mtime_ms: Date.now(),
            encryption: "aes-256-gcm",
            enc_meta: cryptoSession.encryptMeta({ p: delPath, h: "" }),
            is_text: false
          });
        } else {
          changes.push({
            path: delPath,
            op: "delete",
            mtime_ms: Date.now(),
            encryption: "none",
            is_text: prev ? prev.isText : true
          });
        }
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

    // 3. Recompute converged baseManifest (always keyed by plaintext path & plaintext hash)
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
        encryption: vaultEncMode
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

  /**
   * Resolves the wire path (plaintext or encrypted HMAC path ID) and fetches version history.
   */
  async getFileHistoryForPath(plainPath: string, limit = 30): Promise<FileHistoryResponse> {
    const client = this.buildClient();
    const manifest = await client.getManifest();
    let queryPath = normalizePath(plainPath);
    if (manifest.encryption_mode === "aes-256-gcm") {
      const session = this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      queryPath = session.encryptPathId(plainPath);
    }
    return client.getFileHistory(queryPath, limit);
  }

  async downloadAndDecryptBlob(hash: string, encryption: EncryptionMode): Promise<Uint8Array> {
    const client = this.buildClient();
    const raw = await client.downloadBlob(hash);
    if (encryption === "aes-256-gcm") {
      const manifest = await client.getManifest();
      const session = this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      return session.decryptBlob(raw);
    }
    return new PlainBlobCodec().decode(raw, encryption);
  }

  async restoreFileVersion(path: string, hash: string, encryption: EncryptionMode): Promise<void> {
    const plain = await this.downloadAndDecryptBlob(hash, encryption);

    this.applyingRemote = true;
    try {
      await this.writeVaultFile(path, plain);
    } finally {
      this.applyingRemote = false;
    }

    await this.syncNow();
  }
}
