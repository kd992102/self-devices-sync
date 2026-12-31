import { App, DataAdapter, requestUrl, TFile } from "obsidian";
import {
  HttpRequestOptions,
  HttpResponse,
  HttpTransport,
  RevisionConflictError,
  runWithConcurrency,
  ServerRollbackError,
  SyncApiClient,
  SyncSecurityError,
  VaultDisconnectedError
} from "../core/client";
import { PlainBlobCodec } from "../core/codec";
import { BLOB_OVERHEAD_BYTES, VaultCryptoSession, WrongPassphraseError } from "../core/crypto";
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
  oversizedFiles: string[];
  serverMaxBlobBytes?: number;
  remoteActive: number;
  uploaded: number;
  downloaded: number;
  deletedLocal: number;
  deletedRemote: number;
  conflicts: number;
  deferredLocalEdits: number;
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
  private applyingPaths = new Set<string>();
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
    private readonly persist: () => Promise<void>,
    private readonly transportFactory: () => HttpTransport = createObsidianTransport
  ) {}

  isSyncing(): boolean {
    return this.syncing;
  }

  isLocalDirty(): boolean {
    return this.localDirty;
  }

  markLocalDirty(): void {
    this.localDirty = true;
  }

  clearCryptoCache(): void {
    this.cryptoCache = null;
  }

  private async unlockVaultSession(kdfSalt: string, keyCheck: string): Promise<VaultCryptoSession> {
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
      session = await VaultCryptoSession.create(passphrase, kdfSalt);
      this.cryptoCache = { cacheKey, session };
    }
    session.assertKeyCheck(keyCheck);
    return session;
  }

  shouldIgnoreVaultEvent(rawPath: string): boolean {
    const path = normalizePath(rawPath);
    if (this.applyingPaths.has(path)) {
      return true;
    }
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
      this.transportFactory()
    );
  }

  private buildFilterOptions(s: PluginSettings, maxBlobBytes?: number): SyncFilterOptions {
    return {
      syncNonTextFiles: s.syncNonTextFiles,
      syncObsidianConfig: s.syncObsidianConfig,
      maxNonTextBytes: Math.max(1, s.maxNonTextMB) * 1024 * 1024,
      maxBlobBytes,
      customIgnorePatterns: s.customIgnorePatterns,
      pluginId: this.pluginId,
      configDir: normalizePath(this.app.vault.configDir || ".obsidian")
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
    this.applyingPaths.add(norm);
    this.markRecentlyApplied(norm);
    try {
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
    } finally {
      this.applyingPaths.delete(norm);
      this.markRecentlyApplied(norm);
    }
  }

  private async deleteVaultFile(filePath: string): Promise<void> {
    const norm = normalizePath(filePath);
    this.applyingPaths.add(norm);
    this.markRecentlyApplied(norm);
    try {
      const existing = this.app.vault.getAbstractFileByPath(norm);
      if (existing instanceof TFile) {
        const fm = this.app.fileManager as unknown as {
          trashFile?: (file: TFile) => Promise<void>;
        };
        if (typeof fm?.trashFile === "function") {
          await fm.trashFile(existing);
        } else {
          await this.app.vault.trash(existing, false);
        }
        return;
      }
      if (await this.app.vault.adapter.exists(norm)) {
        await this.app.vault.adapter.remove(norm);
      }
    } finally {
      this.applyingPaths.delete(norm);
      this.markRecentlyApplied(norm);
    }
  }

  private async hasLocalFileChangedSinceScan(
    path: string,
    scanned: LocalFileSnapshot | undefined
  ): Promise<boolean> {
    const stat = await this.app.vault.adapter.stat(path);
    if (!scanned) {
      return Boolean(stat);
    }
    return !stat || stat.mtime !== scanned.mtimeMs || stat.size !== scanned.size;
  }

  private async readFreshPlainBytes(path: string): Promise<Uint8Array> {
    const existing = this.app.vault.getAbstractFileByPath(path);
    const buf = existing instanceof TFile
      ? await this.app.vault.readBinary(existing)
      : await this.app.vault.adapter.readBinary(path);
    return new Uint8Array(buf);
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
    state: SyncState,
    effectiveMaxBlobBytes?: number
  ): Promise<{
    snapshots: Record<string, LocalFileSnapshot>;
    plainBytesByPath: Map<string, Uint8Array>;
    excludedLocalPaths: Set<string>;
    oversizedFiles: string[];
    skippedCount: number;
    cacheUpdated: boolean;
  }> {
    const adapter = this.app.vault.adapter;
    const filterOpts = this.buildFilterOptions(settings, effectiveMaxBlobBytes);
    const plainCodec = new PlainBlobCodec();
    const snapshots: Record<string, LocalFileSnapshot> = {};
    const plainBytesByPath = new Map<string, Uint8Array>();
    const excludedLocalPaths = new Set<string>();
    const oversizedFiles: string[] = [];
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
        if (decision.reason === "non-text-too-large" || decision.reason === "exceeds-server-limit") {
          excludedLocalPaths.add(path);
          oversizedFiles.push(path);
        }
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

    return { snapshots, plainBytesByPath, excludedLocalPaths, oversizedFiles, skippedCount, cacheUpdated };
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
            st.pinnedEncryptionMode = undefined;
            st.pinnedKdfSalt = undefined;
            st.pinnedKeyCheck = undefined;
            st.baseRev = 0;
            st.baseRevCreatedAt = undefined;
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

    const remoteManifest = await client.getManifest(state.baseRev);
    if (state.vaultUid && remoteManifest.vault_uid && state.vaultUid !== remoteManifest.vault_uid) {
      throw new VaultDisconnectedError(settings.vaultId, "vault_recreated");
    }
    if (state.baseRev > 0 && remoteManifest.rev < state.baseRev) {
      throw new ServerRollbackError(settings.vaultId, state.baseRev, remoteManifest.rev);
    }
    if (
      state.baseRev > 0 &&
      state.baseRevCreatedAt &&
      remoteManifest.base_rev_created_at &&
      remoteManifest.base_rev_created_at !== state.baseRevCreatedAt
    ) {
      throw new ServerRollbackError(
        settings.vaultId,
        state.baseRev,
        remoteManifest.rev,
        `Server history diverged at rev ${state.baseRev} (likely after a backup restore). Sync halted to protect local notes.`
      );
    }

    const vaultEncMode: EncryptionMode =
      remoteManifest.encryption_mode === "aes-256-gcm" ? "aes-256-gcm" : "none";

    // S2: Prevent server-initiated plaintext downgrade or salt/key_check substitution
    const wasPreviouslyEncrypted =
      state.pinnedEncryptionMode === "aes-256-gcm" ||
      (state.baseRev > 0 &&
        Object.values(state.baseManifest).some((rec) => rec.encryption === "aes-256-gcm"));
    if (wasPreviouslyEncrypted && vaultEncMode !== "aes-256-gcm") {
      throw new SyncSecurityError(
        `Security alert: Server attempted to downgrade encrypted vault "${settings.vaultId}" to plaintext ("${vaultEncMode}"). Sync aborted; local files are untouched.`
      );
    }
    if (vaultEncMode === "aes-256-gcm") {
      if (state.pinnedKdfSalt && remoteManifest.kdf_salt !== state.pinnedKdfSalt) {
        throw new SyncSecurityError(
          `Security alert: Server changed kdf_salt for encrypted vault "${settings.vaultId}". Sync aborted to protect your notes.`
        );
      }
      if (state.pinnedKeyCheck && remoteManifest.key_check !== state.pinnedKeyCheck) {
        throw new SyncSecurityError(
          `Security alert: Server changed key_check for encrypted vault "${settings.vaultId}". Sync aborted to protect your notes.`
        );
      }
    }

    const cryptoSession =
      vaultEncMode === "aes-256-gcm"
        ? await this.unlockVaultSession(remoteManifest.kdf_salt ?? "", remoteManifest.key_check ?? "")
        : null;

    const serverMaxBlobBytes =
      remoteManifest.max_blob_bytes && remoteManifest.max_blob_bytes > 0
        ? remoteManifest.max_blob_bytes
        : undefined;
    const effectiveMaxBlobBytes =
      serverMaxBlobBytes !== undefined
        ? cryptoSession
          ? Math.max(1, serverMaxBlobBytes - BLOB_OVERHEAD_BYTES)
          : serverMaxBlobBytes
        : undefined;
    const activeFilterOpts = this.buildFilterOptions(settings, effectiveMaxBlobBytes);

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
        oversizedFiles: this.lastSummary?.oversizedFiles ?? [],
        serverMaxBlobBytes,
        remoteActive: trackedCount,
        uploaded: 0,
        downloaded: 0,
        deletedLocal: 0,
        deletedRemote: 0,
        conflicts: 0,
        deferredLocalEdits: 0,
        noop: true
      };
    }

    // Clear localDirty BEFORE scanning so any user edit that arrives while this sync
    // is in flight re-sets localDirty=true and is picked up on the next pass.
    this.localDirty = false;

    try {
    // Unpack remote manifest into plaintext-keyed entries for 3-way planner
    const remoteMap: Record<string, RemoteFileEntry> = {};
    const remoteWireHashByPath = new Map<string, string>();
    let remoteActive = 0;

    for (const f of remoteManifest.files) {
      let plainPath: string;
      let compareHash: string;

      if (cryptoSession) {
        if (f.encryption !== "aes-256-gcm" || !f.enc_meta) {
          throw new SyncSecurityError(
            `Security alert: Encrypted vault "${settings.vaultId}" received unencrypted or missing metadata for "${f.path}". Sync aborted.`
          );
        }
        const meta = cryptoSession.decryptMeta(f.enc_meta);
        if (cryptoSession.encryptPathId(meta.p) !== f.path) {
          throw new SyncSecurityError(
            `Security alert: Encrypted metadata path mismatch for "${meta.p}". Sync aborted.`
          );
        }
        plainPath = meta.p;
        compareHash = meta.h;
      } else {
        plainPath = normalizePath(f.path);
        compareHash = f.hash;
      }

      // Compare plaintext size against maxNonTextBytes so E2EE's 29-byte envelope
      // never causes boundary files to be excluded on the remote side only.
      const effectiveSize = f.deleted
        ? 0
        : cryptoSession
          ? Math.max(0, f.size - BLOB_OVERHEAD_BYTES)
          : f.size;

      const decision = evaluateSyncFilter(plainPath, effectiveSize, activeFilterOpts);
      if (!decision.include) {
        continue;
      }
      remoteWireHashByPath.set(plainPath, f.hash);
      remoteMap[plainPath] = {
        ...f,
        path: plainPath,
        hash: compareHash,
        size: effectiveSize
      };
      if (!f.deleted) remoteActive++;
    }

    const {
      snapshots: localMap,
      plainBytesByPath,
      excludedLocalPaths,
      oversizedFiles,
      skippedCount,
      cacheUpdated
    } = await this.scanLocalFiles(settings, state, effectiveMaxBlobBytes);
    const plan = planSync(
      state.baseManifest,
      localMap,
      remoteMap,
      settings.deviceId,
      new Date(),
      excludedLocalPaths
    );

    const conflictUploads: LocalFileSnapshot[] = [];
    const deferredPaths = new Set<string>();
    let appliedDownloads = 0;
    let appliedDeletes = 0;
    let appliedConflicts = 0;

    const decodeAndVerifyRemoteBlob = async (
      entry: RemoteFileEntry,
      payload: Uint8Array
    ): Promise<{ plain: Uint8Array; plainHash: string }> => {
      if (cryptoSession) {
        if (entry.encryption !== "aes-256-gcm") {
          throw new SyncSecurityError(
            `Security alert: Refusing to accept unencrypted blob for "${entry.path}" in an E2EE vault.`
          );
        }
      }
      const plain =
        cryptoSession && entry.encryption === "aes-256-gcm"
          ? cryptoSession.decryptBlob(payload)
          : await plainCodec.decode(payload, entry.encryption);
      const actualPlainHash = await plainCodec.hashBytes(plain);
      if (entry.hash && actualPlainHash !== entry.hash.toLowerCase()) {
        throw new SyncSecurityError(
          `Integrity check failed for "${entry.path}": content hash mismatch (possible blob substitution or corruption). Local file untouched.`
        );
      }
      return { plain, plainHash: actualPlainHash };
    };

    // 1. Apply remote changes locally (downloads, conflicts, local deletes)
    // Per-path suppression is handled strictly inside writeVaultFile/deleteVaultFile so
    // concurrent edits to unrelated notes are never ignored during network downloads.
    for (const c of plan.conflicts) {
      // Download and verify remote payload FIRST so the local TOCTOU window is minimal.
      const wireHash = remoteWireHashByPath.get(c.path) ?? c.remote.hash;
      const remotePayload = await client.downloadBlob(wireHash);
      const { plain: plainRemote, plainHash: remotePlainHash } =
        await decodeAndVerifyRemoteBlob(c.remote, remotePayload);

      if (await this.hasLocalFileChangedSinceScan(c.path, c.local)) {
        deferredPaths.add(c.path);
        continue;
      }

      const localRaw = await this.readFreshPlainBytes(c.path);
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

      await this.writeVaultFile(c.path, plainRemote);
      const newStat = await this.app.vault.adapter.stat(c.path);
      state.hashCache[c.path] = {
        mtimeMs: newStat?.mtime ?? Date.now(),
        size: newStat?.size ?? plainRemote.byteLength,
        hash: remotePlainHash
      };
      appliedConflicts++;
      appliedDownloads++;
    }

    await runWithConcurrency(plan.downloads, 4, async (entry) => {
      const wireHash = remoteWireHashByPath.get(entry.path) ?? entry.hash;
      const payload = await client.downloadBlob(wireHash);
      const { plain, plainHash } = await decodeAndVerifyRemoteBlob(entry, payload);

      // Re-check local stat right before writing to avoid overwriting concurrent local edits.
      if (await this.hasLocalFileChangedSinceScan(entry.path, localMap[entry.path])) {
        deferredPaths.add(entry.path);
        return;
      }

      await this.writeVaultFile(entry.path, plain);
      const newStat = await this.app.vault.adapter.stat(entry.path);
      state.hashCache[entry.path] = {
        mtimeMs: newStat?.mtime ?? Date.now(),
        size: newStat?.size ?? plain.byteLength,
        hash: plainHash
      };
      appliedDownloads++;
    });

    for (const delPath of plan.deleteLocal) {
      if (await this.hasLocalFileChangedSinceScan(delPath, localMap[delPath])) {
        deferredPaths.add(delPath);
        continue;
      }
      await this.deleteVaultFile(delPath);
      delete state.hashCache[delPath];
      appliedDeletes++;
    }

    // 2. Prepare wire blobs (encrypting locally if E2EE vault) & commit
    const allUploads = [...plan.uploads, ...conflictUploads];
    let finalRev = remoteManifest.rev;
    let finalRevCreatedAt =
      finalRev > 0 ? remoteManifest.updated_at || state.baseRevCreatedAt : undefined;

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
      if (appliedConflicts > 0) msgParts.push(`${appliedConflicts} conflict copy`);

      const commitRes = await client.commit({
        base_rev: remoteManifest.rev,
        device_id: settings.deviceId,
        message: msgParts.join(", "),
        changes
      });
      finalRev = commitRes.rev;
      finalRevCreatedAt = commitRes.created_at;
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
      if (!deferredPaths.has(delPath)) {
        delete nextBase[delPath];
      }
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

    // Preserve previous baseline for excluded (oversized) and deferred (concurrently edited) paths
    for (const preservedPath of new Set([...excludedLocalPaths, ...deferredPaths])) {
      const prev = state.baseManifest[preservedPath];
      if (prev) {
        nextBase[preservedPath] = prev;
      } else {
        delete nextBase[preservedPath];
      }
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
      appliedDownloads === 0 &&
      appliedDeletes === 0 &&
      plan.deleteRemote.length === 0 &&
      appliedConflicts === 0 &&
      deferredPaths.size === 0;

    const nextVaultUid = remoteManifest.vault_uid ?? state.vaultUid ?? "";
    const pinChanged =
      state.pinnedEncryptionMode !== vaultEncMode ||
      (vaultEncMode === "aes-256-gcm" &&
        (state.pinnedKdfSalt !== remoteManifest.kdf_salt ||
          state.pinnedKeyCheck !== remoteManifest.key_check));

    const stateChanged =
      !noop ||
      plan.converged.length > 0 ||
      cacheUpdated ||
      prunedCache ||
      pinChanged ||
      state.baseRev !== finalRev ||
      (finalRevCreatedAt && state.baseRevCreatedAt !== finalRevCreatedAt) ||
      (state.vaultUid ?? "") !== nextVaultUid;

    if (stateChanged) {
      state.vaultUid = nextVaultUid;
      state.pinnedEncryptionMode = vaultEncMode;
      if (vaultEncMode === "aes-256-gcm") {
        state.pinnedKdfSalt = remoteManifest.kdf_salt;
        state.pinnedKeyCheck = remoteManifest.key_check;
      } else {
        state.pinnedKdfSalt = undefined;
        state.pinnedKeyCheck = undefined;
      }
      state.baseRev = finalRev;
      if (finalRevCreatedAt) {
        state.baseRevCreatedAt = finalRevCreatedAt;
      }
      state.baseManifest = nextBase;
      state.lastSyncAt = new Date().toISOString();
      await this.persist();
    }

    if (deferredPaths.size > 0) {
      this.localDirty = true;
    }

    return {
      rev: finalRev,
      localScanned: Object.keys(localMap).length,
      localSkipped: skippedCount,
      oversizedFiles,
      serverMaxBlobBytes,
      remoteActive,
      uploaded: allUploads.length,
      downloaded: appliedDownloads,
      deletedLocal: appliedDeletes,
      deletedRemote: plan.deleteRemote.length,
      conflicts: appliedConflicts,
      deferredLocalEdits: deferredPaths.size,
      noop
    };
    } catch (err) {
      this.localDirty = true;
      throw err;
    }
  }

  /**
   * Resolves the wire path (plaintext or encrypted HMAC path ID) and fetches version history.
   */
  async getFileHistoryForPath(plainPath: string, limit = 30): Promise<FileHistoryResponse> {
    const client = this.buildClient();
    const manifest = await client.getManifest();
    let queryPath = normalizePath(plainPath);
    if (manifest.encryption_mode === "aes-256-gcm") {
      const session = await this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      queryPath = session.encryptPathId(plainPath);
    }
    return client.getFileHistory(queryPath, limit);
  }

  async downloadAndDecryptBlob(hash: string, encryption: EncryptionMode): Promise<Uint8Array> {
    const client = this.buildClient();
    const plainCodec = new PlainBlobCodec();
    const raw = await client.downloadBlob(hash);
    const actualWireHash = await plainCodec.hashBytes(raw);
    if (hash && actualWireHash !== hash.toLowerCase()) {
      throw new SyncSecurityError(
        `Integrity check failed for downloaded blob ${hash.slice(0, 12)}: hash mismatch.`
      );
    }
    if (encryption === "aes-256-gcm") {
      const manifest = await client.getManifest();
      const session = await this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      return session.decryptBlob(raw);
    }
    return plainCodec.decode(raw, encryption);
  }

  async restoreFileVersion(path: string, hash: string, encryption: EncryptionMode): Promise<void> {
    const plain = await this.downloadAndDecryptBlob(hash, encryption);
    await this.writeVaultFile(path, plain);
    this.markLocalDirty();
    await this.syncNow();
  }
}
