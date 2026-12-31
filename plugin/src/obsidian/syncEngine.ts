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
  FileHistoryEntry,
  FileHistoryResponse,
  LocalFileSnapshot,
  PluginSettings,
  RemoteFileEntry,
  RemoteManifest,
  SyncFilterOptions,
  SyncState
} from "../core/types";

export interface SyncRunSummary {
  rev: number;
  localScanned: number;
  localSkipped: number;
  oversizedFiles: string[];
  /** Remote files left alone because they exceed this device's size limits. */
  oversizedRemoteFiles: string[];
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

function isOversizedReason(reason: string | undefined): boolean {
  return reason === "non-text-too-large" || reason === "exceeds-server-limit";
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
  /** Exact on-disk state this engine last wrote per path (null = deleted by the engine). */
  private recentlyApplied = new Map<string, { mtime: number; size: number } | null>();
  private localDirty = true;
  private cryptoCache: { cacheKey: string; session: VaultCryptoSession } | null = null;

  public lastSummary: SyncRunSummary | null = null;
  public lastError = "";
  /** Set when the last sync stopped because a plaintext vault needs explicit confirmation. */
  public needsPlaintextConfirmation = false;

  /** Advertised by the server's last manifest; 0 means it does not support waiting for changes. */
  public longPollSeconds = 0;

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

  currentTargetKey(): string {
    const s = this.getSettings();
    return `${s.serverUrl.trim().replace(/\/+$/, "")}::${s.vaultId.trim()}`;
  }

  /** Long-polls the server. Independent of syncNow, so it never blocks or delays a sync. */
  async waitForRemoteRev(knownRev: number, seconds: number): Promise<number | null> {
    const serverBefore = this.getSettings().serverUrl.trim().replace(/\/+$/, "");
    const rev = await this.buildClient().waitForChange(knownRev, seconds);
    const serverAfter = this.getSettings().serverUrl.trim().replace(/\/+$/, "");
    if (rev === null && serverBefore === serverAfter) {
      this.longPollSeconds = 0;
    }
    return rev;
  }

  clearCryptoCache(): void {
    this.cryptoCache = null;
  }

  /**
   * Leaves the "server rollback" halt. By default local and remote are merged (diverging files keep
   * the server version plus a conflict copy). With preferLocal, this device's version of diverging
   * files wins and is uploaded; files that only exist on the server are still downloaded.
   */
  resetBaseline(preferLocal: boolean): void {
    const state = this.getState();
    state.baseRev = 0;
    state.baseRevCreatedAt = undefined;
    state.baseManifest = {};
    state.recoveryMode = preferLocal ? "prefer-local" : undefined;
    this.localDirty = true;
  }

  /** Rejects plaintext downgrades and kdf_salt/key_check substitution before trusting a manifest. */
  private assertPinnedSecurity(manifest: RemoteManifest): EncryptionMode {
    const { vaultId } = this.getSettings();
    const state = this.getState();
    const mode: EncryptionMode = manifest.encryption_mode === "aes-256-gcm" ? "aes-256-gcm" : "none";
    const wasPreviouslyEncrypted =
      state.pinnedEncryptionMode === "aes-256-gcm" ||
      (state.baseRev > 0 &&
        Object.values(state.baseManifest).some((rec) => rec.encryption === "aes-256-gcm"));
    if (wasPreviouslyEncrypted && mode !== "aes-256-gcm") {
      throw new SyncSecurityError(
        `Security alert: Server attempted to downgrade encrypted vault "${vaultId}" to plaintext ("${mode}"). Sync aborted; local files are untouched.`
      );
    }
    if (mode === "aes-256-gcm") {
      if (state.pinnedKdfSalt && manifest.kdf_salt !== state.pinnedKdfSalt) {
        throw new SyncSecurityError(
          `Security alert: Server changed kdf_salt for encrypted vault "${vaultId}". Sync aborted to protect your notes.`
        );
      }
      if (state.pinnedKeyCheck && manifest.key_check !== state.pinnedKeyCheck) {
        throw new SyncSecurityError(
          `Security alert: Server changed key_check for encrypted vault "${vaultId}". Sync aborted to protect your notes.`
        );
      }
    }
    return mode;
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
    // Ignore the echo of our own write only while the file is still exactly what we wrote, so an
    // edit made right after a download is never mistaken for it.
    const applied = this.recentlyApplied.get(path);
    if (applied !== undefined) {
      const current = this.app.vault.getAbstractFileByPath(path);
      const stat = current instanceof TFile ? current.stat : null;
      const isOwnEcho =
        applied === null
          ? stat === null
          : stat !== null && stat.mtime === applied.mtime && stat.size === applied.size;
      if (isOwnEcho) return true;
      this.recentlyApplied.delete(path);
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

  private async recordApplied(path: string): Promise<void> {
    const stat = await this.app.vault.adapter.stat(path);
    this.recentlyApplied.set(path, stat ? { mtime: stat.mtime, size: stat.size } : null);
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
    try {
      const isDotPath = norm.startsWith(".") || norm.includes("/.");
      const existing = isDotPath ? null : this.app.vault.getAbstractFileByPath(norm);
      if (isDotPath) {
        await adapter.writeBinary(norm, copy.buffer);
      } else if (existing instanceof TFile) {
        await this.app.vault.modifyBinary(existing, copy.buffer);
      } else {
        await this.app.vault.createBinary(norm, copy.buffer);
      }
      await this.recordApplied(norm);
    } finally {
      this.applyingPaths.delete(norm);
    }
  }

  private async deleteVaultFile(filePath: string): Promise<void> {
    const norm = normalizePath(filePath);
    this.applyingPaths.add(norm);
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
      } else if (await this.app.vault.adapter.exists(norm)) {
        await this.app.vault.adapter.remove(norm);
      }
      await this.recordApplied(norm);
    } finally {
      this.applyingPaths.delete(norm);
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
        if (isOversizedReason(decision.reason)) {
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
    this.needsPlaintextConfirmation = false;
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
            st.allowPlaintext = undefined;
            st.recoveryMode = undefined;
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

    // Idle polls only need to know whether the revision moved, not the whole file list.
    const knownRev = !forceFullScan && !this.localDirty && state.baseRev > 0 ? state.baseRev : 0;
    const remoteManifest = await client.getManifest(state.baseRev, knownRev);
    this.longPollSeconds = Math.min(60, Math.max(0, Number(remoteManifest.long_poll_seconds) || 0));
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

    // S2: Prevent server-initiated plaintext downgrade or salt/key_check substitution
    const vaultEncMode = this.assertPinnedSecurity(remoteManifest);

    // Pins are gone on a first connection, including one the server forced by rotating vault_uid.
    // If this device is set up for E2EE, never fall back to plaintext without explicit consent.
    if (
      vaultEncMode === "none" &&
      state.baseRev === 0 &&
      !state.pinnedEncryptionMode &&
      !state.allowPlaintext &&
      (settings.encryptionPassphrase !== "" || settings.encryptionMode === "aes-256-gcm")
    ) {
      this.needsPlaintextConfirmation = true;
      throw new SyncSecurityError(
        `Vault "${settings.vaultId}" is NOT encrypted on the server, but this device is set up for end-to-end encryption. Nothing was uploaded. Open Self Devices Sync settings to confirm plaintext sync, or disconnect.`
      );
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

    // An unchanged reply carries no file list. Planning against it would look like every remote file
    // had vanished, so refuse one that does not match what was asked.
    if (remoteManifest.unchanged && (knownRev === 0 || remoteManifest.rev !== knownRev)) {
      throw new Error("Server sent an unexpected 'unchanged' manifest. Sync stopped to protect local notes.");
    }

    // Zero-disk-I/O fast path for idle background polls. An edit made while the poll was in flight
    // leaves localDirty set, so the follow-up sync picks it up with a full manifest.
    if (
      remoteManifest.unchanged ||
      (knownRev > 0 && !this.localDirty && remoteManifest.rev === knownRev)
    ) {
      const trackedCount = Object.keys(state.baseManifest).length;
      return {
        rev: state.baseRev,
        localScanned: trackedCount,
        localSkipped: this.lastSummary?.localSkipped ?? 0,
        oversizedFiles: this.lastSummary?.oversizedFiles ?? [],
        oversizedRemoteFiles: this.lastSummary?.oversizedRemoteFiles ?? [],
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
    const oversizedRemoteFiles: string[] = [];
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
        if (!f.deleted && isOversizedReason(decision.reason)) {
          oversizedRemoteFiles.push(plainPath);
        }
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

    // Recovery with "keep this device's version": treat the restored server state as the common
    // ancestor of every diverging file so the local version uploads instead of conflicting.
    let planBase = state.baseManifest;
    if (state.recoveryMode === "prefer-local") {
      planBase = { ...state.baseManifest };
      for (const path of Object.keys(localMap)) {
        const r = remoteMap[path];
        if (r && !r.deleted) {
          planBase[path] = {
            path,
            hash: r.hash,
            size: r.size,
            mtimeMs: r.mtime_ms,
            isText: r.is_text,
            encryption: r.encryption
          };
        }
      }
    }

    const plan = planSync(
      planBase,
      localMap,
      remoteMap,
      settings.deviceId,
      new Date(),
      new Set([...excludedLocalPaths, ...oversizedRemoteFiles])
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
    const allUploads: LocalFileSnapshot[] = [];
    const uploadCandidates = [...plan.uploads, ...conflictUploads];
    let finalRev = remoteManifest.rev;
    let finalRevCreatedAt =
      finalRev > 0 ? remoteManifest.updated_at || state.baseRevCreatedAt : undefined;

    if (uploadCandidates.length > 0 || plan.deleteRemote.length > 0) {
      interface PreparedUpload {
        snapshot: LocalFileSnapshot;
        wirePath: string;
        wireHash: string;
        wireBytes: Uint8Array;
        encMeta?: string;
      }

      const prepared: PreparedUpload[] = [];
      for (const candidate of uploadCandidates) {
        const readDuringScan = plainBytesByPath.has(candidate.path);
        const plainBytes = await this.readPlainBytes(candidate.path, plainBytesByPath);
        let u = candidate;
        if (!readDuringScan) {
          // The scan used a cached hash, so the file may have been edited before this read. Always
          // describe the bytes actually uploaded, or other devices reject them as tampered.
          const hash = await plainCodec.hashBytes(plainBytes);
          if (hash !== candidate.hash) {
            u = { ...candidate, hash, size: plainBytes.byteLength };
          }
        }
        allUploads.push(u);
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

    // Preserve previous baseline for excluded (oversized) and deferred (concurrently edited) paths.
    // Remote-only oversized files keep no baseline, so raising the limit downloads them again
    // instead of deleting them from the server.
    const oversizedRemoteWithLocalCopy = oversizedRemoteFiles.filter((p) => localMap[p]);
    for (const preservedPath of new Set([
      ...excludedLocalPaths,
      ...deferredPaths,
      ...oversizedRemoteWithLocalCopy
    ])) {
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
      state.recoveryMode !== undefined ||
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
      state.recoveryMode = undefined;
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
      oversizedRemoteFiles,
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
    // Check pins first: a downgraded manifest must not trick us into sending the plaintext path.
    if (this.assertPinnedSecurity(manifest) === "aes-256-gcm") {
      const session = await this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      queryPath = session.encryptPathId(queryPath);
    }
    return client.getFileHistory(queryPath, limit);
  }

  /** Downloads one history revision of plainPath, verifying it belongs to that path and is intact. */
  async downloadHistoryVersion(
    plainPath: string,
    entry: Pick<FileHistoryEntry, "hash" | "encryption" | "enc_meta">
  ): Promise<Uint8Array> {
    const { hash, encryption } = entry;
    const client = this.buildClient();
    const plainCodec = new PlainBlobCodec();
    const manifest = await client.getManifest();
    const vaultEncMode = this.assertPinnedSecurity(manifest);
    if (vaultEncMode === "aes-256-gcm" && (encryption !== "aes-256-gcm" || !entry.enc_meta)) {
      throw new SyncSecurityError(
        `Security alert: Refusing unencrypted history entry for "${plainPath}" in an E2EE vault.`
      );
    }
    const raw = await client.downloadBlob(hash);
    const actualWireHash = await plainCodec.hashBytes(raw);
    if (hash && actualWireHash !== hash.toLowerCase()) {
      throw new SyncSecurityError(
        `Integrity check failed for downloaded blob ${hash.slice(0, 12)}: hash mismatch.`
      );
    }
    if (vaultEncMode === "aes-256-gcm") {
      const session = await this.unlockVaultSession(manifest.kdf_salt ?? "", manifest.key_check ?? "");
      const meta = session.decryptMeta(entry.enc_meta ?? "");
      const plain = session.decryptBlob(raw);
      if (meta.p !== normalizePath(plainPath) || (await plainCodec.hashBytes(plain)) !== meta.h) {
        throw new SyncSecurityError(
          `Integrity check failed for a history version of "${plainPath}" (possible blob substitution or corruption).`
        );
      }
      return plain;
    }
    return plainCodec.decode(raw, encryption);
  }

  async restoreFileVersion(
    path: string,
    entry: Pick<FileHistoryEntry, "hash" | "encryption" | "enc_meta">
  ): Promise<void> {
    const plain = await this.downloadHistoryVersion(path, entry);
    await this.writeVaultFile(path, plain);
    this.markLocalDirty();
    await this.syncNow();
  }
}
