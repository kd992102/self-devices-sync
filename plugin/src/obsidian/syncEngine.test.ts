import { describe, expect, it } from "vitest";
import { TFile } from "obsidian";
import { HttpRequestOptions, HttpResponse, ServerRollbackError, SyncApiClient, SyncSecurityError } from "../core/client";
import { PlainBlobCodec } from "../core/codec";
import { BLOB_OVERHEAD_BYTES, createNewVaultCryptoParams } from "../core/crypto";
import { PluginSettings, RemoteFileEntry, RemoteManifest, SyncState } from "../core/types";
import { ObsidianSyncEngine } from "./syncEngine";

interface MemFile {
  bytes: Uint8Array;
  mtime: number;
}

class FakeObsidianApp {
  public files = new Map<string, MemFile>();
  public trashedPaths: string[] = [];
  public deletedPaths: string[] = [];
  public configDir = ".obsidian";
  private clock = 1000;

  putFile(path: string, content: string | Uint8Array, mtime?: number): void {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : new Uint8Array(content);
    this.files.set(path, { bytes, mtime: mtime ?? ++this.clock });
  }

  getText(path: string): string | undefined {
    const f = this.files.get(path);
    return f ? new TextDecoder().decode(f.bytes) : undefined;
  }

  asApp(): any {
    const self = this;
    const toTFile = (path: string, f: MemFile) =>
      new (TFile as any)(path, { size: f.bytes.byteLength, mtime: f.mtime });

    const adapter = {
      exists: async (p: string) =>
        self.files.has(p) || Array.from(self.files.keys()).some((k) => k.startsWith(p + "/")),
      mkdir: async (_p: string) => {},
      stat: async (p: string) => {
        const f = self.files.get(p);
        return f ? { size: f.bytes.byteLength, mtime: f.mtime } : null;
      },
      readBinary: async (p: string) => {
        const f = self.files.get(p);
        if (!f) throw new Error(`ENOENT: ${p}`);
        return f.bytes.slice().buffer;
      },
      writeBinary: async (p: string, buf: ArrayBuffer) => {
        self.files.set(p, { bytes: new Uint8Array(buf.slice(0)), mtime: ++self.clock });
      },
      remove: async (p: string) => {
        self.files.delete(p);
        self.deletedPaths.push(p);
      },
      list: async (dir: string) => {
        const prefix = dir.endsWith("/") ? dir : dir + "/";
        const files: string[] = [];
        const folderSet = new Set<string>();
        for (const p of self.files.keys()) {
          if (!p.startsWith(prefix)) continue;
          const rest = p.slice(prefix.length);
          const slash = rest.indexOf("/");
          if (slash === -1) files.push(p);
          else folderSet.add(prefix + rest.slice(0, slash));
        }
        return { files, folders: Array.from(folderSet) };
      }
    };

    return {
      vault: {
        configDir: self.configDir,
        adapter,
        getFiles: () =>
          Array.from(self.files.entries())
            .filter(([p]) => !p.startsWith("."))
            .map(([p, f]) => toTFile(p, f)),
        getAbstractFileByPath: (p: string) => {
          const f = self.files.get(p);
          return f ? toTFile(p, f) : null;
        },
        readBinary: async (file: any) => {
          const f = self.files.get(file.path);
          if (!f) throw new Error(`ENOENT: ${file.path}`);
          return f.bytes.slice().buffer;
        },
        modifyBinary: async (file: any, buf: ArrayBuffer) => {
          self.files.set(file.path, { bytes: new Uint8Array(buf.slice(0)), mtime: ++self.clock });
        },
        createBinary: async (p: string, buf: ArrayBuffer) => {
          self.files.set(p, { bytes: new Uint8Array(buf.slice(0)), mtime: ++self.clock });
        },
        trash: async (file: any, _system: boolean) => {
          self.files.delete(file.path);
          self.trashedPaths.push(file.path);
        },
        delete: async (file: any) => {
          self.files.delete(file.path);
          self.deletedPaths.push(file.path);
        }
      },
      fileManager: {
        trashFile: async (file: any) => {
          self.files.delete(file.path);
          self.trashedPaths.push(file.path);
        }
      }
    };
  }
}

class FakeSyncServer {
  public vaultUid = "uid-1";
  public encryptionMode: "none" | "aes-256-gcm" = "none";
  public kdfSalt = "";
  public keyCheck = "";
  public rev = 0;
  public maxBlobBytes = 50 * 1024 * 1024;
  public revCreatedAt = new Map<number, string>();
  public files = new Map<string, RemoteFileEntry>();
  public blobs = new Map<string, Uint8Array>();
  public historyQueries: string[] = [];
  /** false simulates a server older than the known_rev parameter. */
  public supportsKnownRev = true;
  public manifestLog: Array<{ knownRev: number; filesSent: number }> = [];
  public onBeforeManifest?: () => void;
  /** undefined simulates a server without the /changes endpoint. */
  public longPollSeconds: number | undefined = undefined;
  public changesQueries: string[] = [];
  public holdChanges?: Promise<void>;
  public onBeforeDownload?: (hash: string) => Promise<void> | void;
  public onBeforeUpload?: (hash: string, bytes: Uint8Array) => Promise<void> | void;
  public onBeforeCommit?: (baseRev: number) => Promise<void> | void;

  transport = async (req: HttpRequestOptions): Promise<HttpResponse> => {
    const url = new URL(req.url);
    const path = url.pathname;

    const jsonRes = (status: number, body: unknown): HttpResponse => ({
      status,
      json: body,
      arrayBuffer: new ArrayBuffer(0),
      text: JSON.stringify(body)
    });

    if (req.method === "GET" && path.endsWith("/manifest")) {
      this.onBeforeManifest?.();
      const baseRevParam = Number(url.searchParams.get("base_rev") || "0");
      const knownRev = Number(url.searchParams.get("known_rev") || "0");
      const unchanged = this.supportsKnownRev && knownRev > 0 && knownRev === this.rev;
      const manifest: RemoteManifest = {
        vault: "Notes",
        vault_uid: this.vaultUid,
        encryption_mode: this.encryptionMode,
        kdf_salt: this.kdfSalt || undefined,
        key_check: this.keyCheck || undefined,
        rev: this.rev,
        updated_at: this.revCreatedAt.get(this.rev) ?? "2026-12-30T00:00:00Z",
        base_rev_created_at: baseRevParam > 0 ? this.revCreatedAt.get(baseRevParam) : undefined,
        max_blob_bytes: this.maxBlobBytes,
        ...(this.longPollSeconds ? { long_poll_seconds: this.longPollSeconds } : {}),
        ...(unchanged ? { unchanged: true } : {}),
        files: unchanged ? [] : Array.from(this.files.values())
      };
      this.manifestLog.push({ knownRev, filesSent: manifest.files.length });
      return jsonRes(200, manifest);
    }

    if (req.method === "GET" && path.endsWith("/changes") && this.longPollSeconds) {
      this.changesQueries.push(url.search);
      await this.holdChanges;
      const known = Number(url.searchParams.get("known_rev"));
      return jsonRes(200, { rev: this.rev, changed: this.rev !== known });
    }

    if (req.method === "GET" && path.endsWith("/history")) {
      this.historyQueries.push(url.searchParams.get("path") ?? "");
      return jsonRes(200, { vault: "Notes", path: url.searchParams.get("path"), entries: [] });
    }

    if (req.method === "POST" && path.endsWith("/blobs/missing")) {
      const body = JSON.parse(String(req.body)) as { hashes: string[] };
      const missing = body.hashes.filter((h) => !this.blobs.has(h));
      return jsonRes(200, { missing });
    }

    const blobMatch = path.match(/\/blobs\/([0-9a-f]{64})$/);
    if (blobMatch) {
      const hash = blobMatch[1];
      if (req.method === "PUT") {
        const bytes = new Uint8Array((req.body as ArrayBuffer).slice(0));
        if (this.onBeforeUpload) {
          await this.onBeforeUpload(hash, bytes);
        }
        if (bytes.byteLength > this.maxBlobBytes) {
          return jsonRes(413, { error: "blob exceeds maximum allowed size" });
        }
        this.blobs.set(hash, bytes);
        return jsonRes(200, { hash, size: bytes.byteLength, existed: false });
      }
      if (req.method === "GET") {
        if (this.onBeforeDownload) {
          await this.onBeforeDownload(hash);
        }
        const bytes = this.blobs.get(hash);
        if (!bytes) return jsonRes(404, { error: "not found" });
        return {
          status: 200,
          json: undefined,
          arrayBuffer: bytes.slice().buffer,
          text: ""
        };
      }
    }

    if (req.method === "POST" && path.endsWith("/commit")) {
      const body = JSON.parse(String(req.body)) as {
        base_rev: number;
        changes: Array<{
          path: string;
          op: "upsert" | "delete";
          hash?: string;
          size?: number;
          mtime_ms: number;
          encryption?: "none" | "aes-256-gcm";
          enc_meta?: string;
          is_text: boolean;
        }>;
      };
      if (this.onBeforeCommit) {
        await this.onBeforeCommit(body.base_rev);
      }
      if (body.base_rev !== this.rev) {
        return jsonRes(409, { error: "revision conflict", latest_rev: this.rev, base_rev: body.base_rev });
      }
      this.rev++;
      const createdAt = `2026-12-30T00:00:${String(this.rev).padStart(2, "0")}Z`;
      this.revCreatedAt.set(this.rev, createdAt);
      for (const ch of body.changes) {
        if (ch.op === "delete") {
          this.files.set(ch.path, {
            path: ch.path,
            hash: "",
            size: 0,
            mtime_ms: ch.mtime_ms,
            deleted: true,
            encryption: ch.encryption ?? "none",
            enc_meta: ch.enc_meta,
            is_text: ch.is_text,
            updated_rev: this.rev
          });
        } else {
          this.files.set(ch.path, {
            path: ch.path,
            hash: ch.hash ?? "",
            size: ch.size ?? 0,
            mtime_ms: ch.mtime_ms,
            deleted: false,
            encryption: ch.encryption ?? "none",
            enc_meta: ch.enc_meta,
            is_text: ch.is_text,
            updated_rev: this.rev
          });
        }
      }
      return jsonRes(200, { vault: "Notes", rev: this.rev, created_at: createdAt, applied: body.changes.length });
    }

    return jsonRes(404, { error: `unhandled ${req.method} ${path}` });
  };
}

function makeHarness(overrides?: Partial<PluginSettings>, configDir = ".obsidian") {
  const fakeApp = new FakeObsidianApp();
  fakeApp.configDir = configDir;
  const server = new FakeSyncServer();
  const settings: PluginSettings = {
    serverUrl: "https://sync.example.com",
    authToken: "sds_dev_test",
    vaultId: "Notes",
    deviceId: "dev-a",
    encryptionMode: "none",
    encryptionPassphrase: "",
    syncNonTextFiles: false,
    maxNonTextMB: 1,
    syncObsidianConfig: false,
    customIgnorePatterns: [],
    autoSyncOnEdit: true,
    debounceSeconds: 3,
    pollIntervalSeconds: 30,
    instantUpdates: true,
    ...(overrides ?? {})
  };
  const state: SyncState = {
    baseRev: 0,
    baseManifest: {},
    hashCache: {},
    lastSyncAt: ""
  };
  const engine = new ObsidianSyncEngine(
    fakeApp.asApp(),
    "self-devices-sync",
    () => settings,
    () => state,
    async () => {},
    () => server.transport
  );
  return { fakeApp, server, settings, state, engine };
}

describe("ObsidianSyncEngine Batch 1 security & P0 data safety", () => {
  it("S2: blocks server-initiated E2EE downgrade to plaintext and mixed plaintext entries", async () => {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const { fakeApp, server, engine } = makeHarness({
      encryptionMode: "aes-256-gcm",
      encryptionPassphrase: passphrase
    });
    server.encryptionMode = "aes-256-gcm";
    server.kdfSalt = params.kdf_salt;
    server.keyCheck = params.key_check;

    fakeApp.putFile("secret.md", "top secret note");
    await engine.syncNow(true);
    expect(server.rev).toBe(1);

    // Attack 1: Compromised server tries to downgrade vault to encryption_mode="none"
    server.encryptionMode = "none";
    fakeApp.putFile("secret.md", "edited secret note");
    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(SyncSecurityError);
    // Local file untouched and nothing uploaded in plaintext
    expect(fakeApp.getText("secret.md")).toBe("edited secret note");
    expect(server.rev).toBe(1);

    // Attack 2: Restore encryption_mode but inject an unencrypted file entry
    server.encryptionMode = "aes-256-gcm";
    server.files.set("injected.md", {
      path: "injected.md",
      hash: await new PlainBlobCodec().hashBytes(new TextEncoder().encode("evil")),
      size: 4,
      mtime_ms: 9999,
      deleted: false,
      encryption: "none",
      is_text: true,
      updated_rev: 2
    });
    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(SyncSecurityError);
    expect(fakeApp.files.has("injected.md")).toBe(false);
  });

  it("S6: rejects substituted blob when decrypted plaintext hash mismatches enc_meta", async () => {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const { fakeApp, server, engine } = makeHarness({
      encryptionMode: "aes-256-gcm",
      encryptionPassphrase: passphrase
    });
    server.encryptionMode = "aes-256-gcm";
    server.kdfSalt = params.kdf_salt;
    server.keyCheck = params.key_check;

    // Upload file A and file B legitimately via crypto session
    const plainA = new TextEncoder().encode("contents of A");
    const plainB = new TextEncoder().encode("contents of B");
    const hashA = await new PlainBlobCodec().hashBytes(plainA);
    const encA = params.session.encryptBlob(plainA);
    const encB = params.session.encryptBlob(plainB);

    // Server serves B's ciphertext under A's wire hash & enc_meta (blob substitution attack!)
    server.blobs.set(encA.cipherHash, encB.cipherBytes);
    server.rev = 1;
    server.revCreatedAt.set(1, "2026-12-30T00:00:01Z");
    server.files.set(params.session.encryptPathId("a.md"), {
      path: params.session.encryptPathId("a.md"),
      hash: encA.cipherHash,
      size: encA.cipherBytes.byteLength,
      mtime_ms: 1000,
      deleted: false,
      encryption: "aes-256-gcm",
      enc_meta: params.session.encryptMeta({ p: "a.md", h: hashA }),
      is_text: false,
      updated_rev: 1
    });

    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(SyncSecurityError);
    expect(fakeApp.files.has("a.md")).toBe(false);
  });

  it("Issue #1: halts without touching local files on server DB rollback and divergence, and uses Trash for real deletes", async () => {
    const { fakeApp, server, engine } = makeHarness();

    fakeApp.putFile("old.md", "v1");
    await engine.syncNow(true);
    const rev1SnapshotFiles = new Map(server.files);
    const rev1Timestamp = server.revCreatedAt.get(1)!;

    fakeApp.putFile("new.md", "created after backup");
    fakeApp.putFile("old.md", "v2");
    await engine.syncNow(true);
    expect(server.rev).toBe(2);

    // Simulate restoring server DB back to rev 1
    server.rev = 1;
    server.files = new Map(rev1SnapshotFiles);
    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(ServerRollbackError);
    expect(fakeApp.getText("new.md")).toBe("created after backup");
    expect(fakeApp.getText("old.md")).toBe("v2");

    // Simulate another device pushing a divergent rev 2 after restore to rev 1
    server.rev = 2;
    server.revCreatedAt.set(2, "2026-12-30T09:59:59Z");
    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(ServerRollbackError);
    expect(fakeApp.getText("new.md")).toBe("created after backup");

    // Restore real rev 2 and issue a legitimate remote delete tombstone -> moves to Trash (not vault.delete)
    server.rev = 3;
    server.revCreatedAt.set(2, "2026-12-30T00:00:02Z");
    server.revCreatedAt.set(3, "2026-12-30T00:00:03Z");
    server.files.set("new.md", {
      path: "new.md",
      hash: "",
      size: 0,
      mtime_ms: 5000,
      deleted: true,
      encryption: "none",
      is_text: true,
      updated_rev: 3
    });
    server.files.set("old.md", {
      path: "old.md",
      hash: await new PlainBlobCodec().hashBytes(new TextEncoder().encode("v2")),
      size: 2,
      mtime_ms: 2000,
      deleted: false,
      encryption: "none",
      is_text: true,
      updated_rev: 2
    });
    expect(rev1Timestamp).toBeTruthy();

    await engine.syncNow(true);
    expect(fakeApp.files.has("new.md")).toBe(false);
    expect(fakeApp.trashedPaths).toContain("new.md");
    expect(fakeApp.deletedPaths).not.toContain("new.md");
  });

  it("Issue #2: oversized attachment is skipped without deleting remote or local, including E2EE 29-byte boundary", async () => {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const { fakeApp, server, engine } = makeHarness({
      syncNonTextFiles: true,
      maxNonTextMB: 1,
      encryptionMode: "aes-256-gcm",
      encryptionPassphrase: passphrase
    });
    server.encryptionMode = "aes-256-gcm";
    server.kdfSalt = params.kdf_salt;
    server.keyCheck = params.key_check;

    // Boundary file: exactly 1 MiB - 10 bytes plaintext -> ciphertext exceeds 1 MiB by 19 bytes!
    const boundaryBytes = new Uint8Array(1024 * 1024 - 10);
    boundaryBytes.fill(0x42);
    fakeApp.putFile("Assets/edge.bin", boundaryBytes);

    const first = await engine.syncNow(true);
    expect(first.uploaded).toBe(1);
    expect(server.rev).toBe(1);

    // Second sync must NOT delete the local file despite remote ciphertext size > 1 MiB!
    const second = await engine.syncNow(true);
    expect(second.deletedLocal).toBe(0);
    expect(second.deletedRemote).toBe(0);
    expect(fakeApp.files.has("Assets/edge.bin")).toBe(true);
    expect(BLOB_OVERHEAD_BYTES).toBe(29);

    // Now grow the file above 1 MiB -> must be skipped locally and NOT deleted on server!
    const oversizedBytes = new Uint8Array(1024 * 1024 + 512);
    oversizedBytes.fill(0x55);
    fakeApp.putFile("Assets/edge.bin", oversizedBytes);

    const third = await engine.syncNow(true);
    expect(third.deletedRemote).toBe(0);
    expect(third.deletedLocal).toBe(0);
    expect(third.oversizedFiles).toEqual(["Assets/edge.bin"]);
    expect(server.rev).toBe(1);
    const wireId = params.session.encryptPathId("Assets/edge.bin");
    expect(server.files.get(wireId)?.deleted).toBe(false);
  });

  it("Issue #3: does not overwrite a local edit made while a remote blob is downloading", async () => {
    const { fakeApp, server, engine } = makeHarness();

    // Baseline rev 1 with note.md = "v1"
    fakeApp.putFile("note.md", "v1");
    await engine.syncNow(true);

    // Remote device updates note.md to "remote-v2"
    const remoteBytes = new TextEncoder().encode("remote-v2");
    const remoteHash = await new PlainBlobCodec().hashBytes(remoteBytes);
    server.blobs.set(remoteHash, remoteBytes);
    server.rev = 2;
    server.revCreatedAt.set(2, "2026-12-30T00:00:02Z");
    server.files.set("note.md", {
      path: "note.md",
      hash: remoteHash,
      size: remoteBytes.byteLength,
      mtime_ms: 5000,
      deleted: false,
      encryption: "none",
      is_text: true,
      updated_rev: 2
    });

    // While downloading remote-v2, user edits note.md locally to "local-edit-during-download"
    server.onBeforeDownload = () => {
      fakeApp.putFile("note.md", "local-edit-during-download");
    };

    const res1 = await engine.syncNow(true);
    expect(res1.deferredLocalEdits).toBe(1);
    expect(fakeApp.getText("note.md")).toBe("local-edit-during-download");

    // Next sync cleanly resolves it as a conflict copy without losing the user's edit!
    server.onBeforeDownload = undefined;
    const res2 = await engine.syncNow(false);
    expect(res2.conflicts).toBe(1);
    expect(fakeApp.getText("note.md")).toBe("remote-v2");
    const conflictFile = Array.from(fakeApp.files.keys()).find((p) => p.includes("(conflict-dev-a-"));
    expect(conflictFile).toBeTruthy();
    expect(fakeApp.getText(conflictFile!)).toBe("local-edit-during-download");
  });

  it("Issue #4: preserves localDirty for unrelated edits made during sync and uploads on next pass", async () => {
    const { fakeApp, server, engine } = makeHarness();

    fakeApp.putFile("a.md", "a-v1");
    fakeApp.putFile("b.md", "b-v1");
    await engine.syncNow(true);
    expect(engine.isLocalDirty()).toBe(false);

    // Remote device modifies a.md
    const remoteA = new TextEncoder().encode("a-remote-v2");
    const hashA = await new PlainBlobCodec().hashBytes(remoteA);
    server.blobs.set(hashA, remoteA);
    server.rev = 2;
    server.revCreatedAt.set(2, "2026-12-30T00:00:02Z");
    server.files.set("a.md", {
      path: "a.md",
      hash: hashA,
      size: remoteA.byteLength,
      mtime_ms: 5000,
      deleted: false,
      encryption: "none",
      is_text: true,
      updated_rev: 2
    });

    // While downloading a.md, user edits UNRELATED file b.md -> shouldIgnoreVaultEvent must NOT swallow it!
    server.onBeforeDownload = () => {
      expect(engine.shouldIgnoreVaultEvent("b.md")).toBe(false);
      fakeApp.putFile("b.md", "b-edited-during-sync");
      engine.markLocalDirty();
    };

    await engine.syncNow(false);
    expect(fakeApp.getText("a.md")).toBe("a-remote-v2");
    // localDirty must remain true because b.md was edited after scan started
    expect(engine.isLocalDirty()).toBe(true);

    // Next background sync (forceFullScan=false) must NOT hit fast-path noop; it uploads b.md!
    server.onBeforeDownload = undefined;
    const res2 = await engine.syncNow(false);
    expect(res2.noop).toBe(false);
    expect(res2.uploaded).toBe(1);
    expect(engine.isLocalDirty()).toBe(false);
    expect(server.rev).toBe(3);
  });

  it("Issue #5: recovers cleanly from mid-upload and mid-commit network failures without duplicates or conflicts", async () => {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const { fakeApp, server, engine } = makeHarness({
      encryptionMode: "aes-256-gcm",
      encryptionPassphrase: passphrase
    });
    server.encryptionMode = "aes-256-gcm";
    server.kdfSalt = params.kdf_salt;
    server.keyCheck = params.key_check;

    fakeApp.putFile("journal.md", "day 1");
    await engine.syncNow(true);
    expect(server.rev).toBe(1);

    // Disconnect mid-upload
    fakeApp.putFile("journal.md", "day 1 + day 2");
    engine.markLocalDirty();
    let failUploadOnce = true;
    server.onBeforeUpload = () => {
      if (failUploadOnce) {
        failUploadOnce = false;
        throw new Error("network connection reset");
      }
    };
    await expect(engine.syncNow(false)).rejects.toThrow("network connection reset");
    expect(engine.isLocalDirty()).toBe(true);

    // Disconnect mid-commit on next attempt
    server.onBeforeUpload = undefined;
    let failCommitOnce = true;
    server.onBeforeCommit = () => {
      if (failCommitOnce) {
        failCommitOnce = false;
        throw new Error("gateway timeout");
      }
    };
    await expect(engine.syncNow(false)).rejects.toThrow("gateway timeout");
    expect(engine.isLocalDirty()).toBe(true);

    // Third attempt succeeds cleanly with zero conflict copies
    server.onBeforeCommit = undefined;
    const res = await engine.syncNow(false);
    expect(res.uploaded).toBe(1);
    expect(res.conflicts).toBe(0);
    expect(server.rev).toBe(2);
    expect(Array.from(fakeApp.files.keys())).toEqual(["journal.md"]);
  });

  it("Issue #5: retries automatically on 409 revision conflict and converges", async () => {
    const { fakeApp, server, engine } = makeHarness();

    fakeApp.putFile("mine.md", "local-note");
    await engine.syncNow(true);
    expect(server.rev).toBe(1);

    fakeApp.putFile("mine.md", "local-note-v2");
    let injectedPeerCommit = false;
    server.onBeforeCommit = async () => {
      if (injectedPeerCommit) return;
      injectedPeerCommit = true;
      // Another device commits peer.md right before our commit -> triggers 409!
      const peerBytes = new TextEncoder().encode("peer-note");
      const peerHash = await new PlainBlobCodec().hashBytes(peerBytes);
      server.blobs.set(peerHash, peerBytes);
      server.rev = 2;
      server.revCreatedAt.set(2, "2026-12-30T00:00:02Z");
      server.files.set("peer.md", {
        path: "peer.md",
        hash: peerHash,
        size: peerBytes.byteLength,
        mtime_ms: 4000,
        deleted: false,
        encryption: "none",
        is_text: true,
        updated_rev: 2
      });
    };

    const res = await engine.syncNow(true);
    expect(res.rev).toBe(3);
    expect(res.uploaded).toBe(1);
    expect(res.downloaded).toBe(1);
    expect(res.conflicts).toBe(0);
    expect(fakeApp.getText("peer.md")).toBe("peer-note");
    expect(fakeApp.getText("mine.md")).toBe("local-note-v2");
  });

  it("Issue #9: skips a single oversized text file exceeding server max_blob_bytes without blocking the vault", async () => {
    const { fakeApp, server, engine } = makeHarness();
    server.maxBlobBytes = 1024; // 1 KB server limit

    fakeApp.putFile("normal.md", "small note");
    fakeApp.putFile("huge.csv", "x".repeat(2048)); // exceeds 1 KB server limit

    const res = await engine.syncNow(true);
    expect(res.uploaded).toBe(1);
    expect(res.oversizedFiles).toEqual(["huge.csv"]);
    expect(res.serverMaxBlobBytes).toBe(1024);
    expect(server.rev).toBe(1);
    expect(server.files.has("normal.md")).toBe(true);
    expect(server.files.has("huge.csv")).toBe(false);
    // Local oversized file remains untouched
    expect(fakeApp.files.has("huge.csv")).toBe(true);
  });
});

async function putRemoteFile(
  server: FakeSyncServer,
  path: string,
  bytes: Uint8Array,
  isText = true
): Promise<string> {
  const hash = await new PlainBlobCodec().hashBytes(bytes);
  server.blobs.set(hash, bytes);
  server.rev++;
  server.revCreatedAt.set(server.rev, `2026-12-31T00:00:${String(server.rev).padStart(2, "0")}Z`);
  server.files.set(path, {
    path,
    hash,
    size: bytes.byteLength,
    mtime_ms: 9000,
    deleted: false,
    encryption: "none",
    is_text: isText,
    updated_rev: server.rev
  });
  return hash;
}

describe("ObsidianSyncEngine follow-up fixes after v0.3.0", () => {
  it("never overwrites a newer remote attachment that only exceeds THIS device's size limit", async () => {
    const { fakeApp, server, settings, engine } = makeHarness({ syncNonTextFiles: true, maxNonTextMB: 1 });
    fakeApp.putFile("Assets/design.psd", new Uint8Array(600 * 1024).fill(1));
    await engine.syncNow(true);
    expect(server.rev).toBe(1);

    // Another device with a higher limit grows the attachment to 2 MB.
    const newer = new Uint8Array(2 * 1024 * 1024).fill(2);
    const newerHash = await putRemoteFile(server, "Assets/design.psd", newer, false);

    const res = await engine.syncNow(true);
    expect(res.uploaded).toBe(0);
    expect(res.deletedLocal).toBe(0);
    expect(server.rev).toBe(2);
    expect(server.files.get("Assets/design.psd")?.hash).toBe(newerHash);
    expect(fakeApp.files.get("Assets/design.psd")?.bytes.byteLength).toBe(600 * 1024);

    // Raising the limit later downloads the newer version without a conflict copy.
    settings.maxNonTextMB = 5;
    const raised = await engine.syncNow(true);
    expect(raised.downloaded).toBe(1);
    expect(raised.conflicts).toBe(0);
    expect(fakeApp.files.get("Assets/design.psd")?.bytes.byteLength).toBe(newer.byteLength);
  });

  it("does not delete an over-limit remote attachment after this device removed its own copy", async () => {
    const { fakeApp, server, settings, engine } = makeHarness({ syncNonTextFiles: true, maxNonTextMB: 2 });
    fakeApp.putFile("Assets/video.bin", new Uint8Array(1536 * 1024).fill(3));
    await engine.syncNow(true);

    settings.maxNonTextMB = 1;
    fakeApp.files.delete("Assets/video.bin");
    await engine.syncNow(true);
    settings.maxNonTextMB = 2;
    const res = await engine.syncNow(true);

    expect(res.deletedRemote).toBe(0);
    expect(server.files.get("Assets/video.bin")?.deleted).toBe(false);
    expect(fakeApp.files.has("Assets/video.bin")).toBe(true);
  });

  it("ignores another device's config folder instead of deleting it from the server", async () => {
    const { fakeApp, server, engine } = makeHarness({ syncObsidianConfig: true }, ".obsidian-mobile");
    fakeApp.putFile(".obsidian-mobile/app.json", "{}");
    await putRemoteFile(server, ".obsidian/app.json", new TextEncoder().encode('{"theme":"desktop"}'));

    await engine.syncNow(true);
    const second = await engine.syncNow(true);
    expect(second.deletedRemote).toBe(0);
    expect(server.files.get(".obsidian/app.json")?.deleted).toBe(false);
    expect(server.files.get(".obsidian-mobile/app.json")?.deleted).toBe(false);
    expect(fakeApp.files.has(".obsidian/app.json")).toBe(false);
  });

  it("does not defer forever when a leftover foreign config folder exists on disk", async () => {
    const { fakeApp, server, engine } = makeHarness({ syncObsidianConfig: true }, ".obsidian-mobile");
    fakeApp.putFile(".obsidian/app.json", "leftover");
    await putRemoteFile(server, ".obsidian/app.json", new TextEncoder().encode('{"theme":"desktop"}'));

    const res = await engine.syncNow(true);
    expect(res.deferredLocalEdits).toBe(0);
    expect(engine.isLocalDirty()).toBe(false);
  });

  it("keeps E2EE metadata in step with content edited between the scan and the upload retry", async () => {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const e2ee = { encryptionMode: "aes-256-gcm" as const, encryptionPassphrase: passphrase };
    const { fakeApp, server, engine } = makeHarness(e2ee);
    server.encryptionMode = "aes-256-gcm";
    server.kdfSalt = params.kdf_salt;
    server.keyCheck = params.key_check;

    // First attempt fails after the scan, so the hash cache is warm for the next one.
    fakeApp.putFile("note.md", "v1");
    server.onBeforeUpload = () => {
      throw new Error("network down");
    };
    await expect(engine.syncNow(true)).rejects.toThrow("network down");
    server.onBeforeUpload = undefined;

    // The user edits the note after the second scan but before its bytes are read.
    const realTransport = server.transport;
    const app = (engine as any).app;
    const realRead = app.vault.readBinary;
    app.vault.readBinary = async (file: any) => {
      if (file.path === "note.md") fakeApp.putFile("note.md", "v2 edited");
      return realRead(file);
    };
    await engine.syncNow(true);
    app.vault.readBinary = realRead;
    expect(server.transport).toBe(realTransport);

    const entry = server.files.get(params.session.encryptPathId("note.md"))!;
    const plain = params.session.decryptBlob(server.blobs.get(entry.hash)!);
    expect(new TextDecoder().decode(plain)).toBe("v2 edited");
    expect(params.session.decryptMeta(entry.enc_meta!).h).toBe(await new PlainBlobCodec().hashBytes(plain));
  });

  it("notices a user edit made right after a download, but still ignores its own write events", async () => {
    const { fakeApp, server, engine } = makeHarness();
    await putRemoteFile(server, "note.md", new TextEncoder().encode("remote"));
    await engine.syncNow(true);

    expect(engine.shouldIgnoreVaultEvent("note.md")).toBe(true);
    fakeApp.putFile("note.md", "typed right after download");
    expect(engine.shouldIgnoreVaultEvent("note.md")).toBe(false);
  });
});

describe("Recovery after a server restore", () => {
  async function restoredHarness() {
    const h = makeHarness();
    h.fakeApp.putFile("note.md", "v1");
    h.fakeApp.putFile("deleted-later.md", "x");
    await h.engine.syncNow(true);
    const backup = new Map(h.server.files);
    h.fakeApp.putFile("note.md", "v2 newest");
    h.fakeApp.putFile("new.md", "created after backup");
    h.fakeApp.files.delete("deleted-later.md");
    await h.engine.syncNow(true);
    h.server.rev = 1;
    h.server.files = backup;
    await expect(h.engine.syncNow(true)).rejects.toBeInstanceOf(ServerRollbackError);
    return h;
  }

  it("keeps this device's newest notes without conflict copies or deletions", async () => {
    const { fakeApp, server, engine, state } = await restoredHarness();
    engine.resetBaseline(true);
    let failOnce = true;
    server.onBeforeCommit = () => {
      if (failOnce) {
        failOnce = false;
        throw new Error("network down");
      }
    };
    await expect(engine.syncNow(true)).rejects.toThrow("network down");
    expect(state.recoveryMode).toBe("prefer-local");

    const res = await engine.syncNow(true);
    expect(res.conflicts).toBe(0);
    expect(res.deletedRemote).toBe(0);
    expect(fakeApp.getText("note.md")).toBe("v2 newest");
    expect(new TextDecoder().decode(server.blobs.get(server.files.get("note.md")!.hash)!)).toBe("v2 newest");
    expect(server.files.has("new.md")).toBe(true);
    expect(fakeApp.files.has("deleted-later.md")).toBe(true);
    expect(state.recoveryMode).toBeUndefined();
  });

  it("merge mode keeps the server version and preserves the local one as a conflict copy", async () => {
    const { fakeApp, engine } = await restoredHarness();
    engine.resetBaseline(false);
    const res = await engine.syncNow(true);
    expect(res.conflicts).toBe(1);
    expect(fakeApp.getText("note.md")).toBe("v1");
    const copy = Array.from(fakeApp.files.keys()).find((p) => p.includes("(conflict-dev-a-"));
    expect(fakeApp.getText(copy!)).toBe("v2 newest");
  });
});

describe("E2EE downgrade protection outside regular sync", () => {
  async function encryptedHarness() {
    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const h = makeHarness({ encryptionMode: "aes-256-gcm", encryptionPassphrase: passphrase });
    h.server.encryptionMode = "aes-256-gcm";
    h.server.kdfSalt = params.kdf_salt;
    h.server.keyCheck = params.key_check;
    h.fakeApp.putFile("secret.md", "top secret");
    await h.engine.syncNow(true);
    return { ...h, session: params.session };
  }

  it("does not upload plaintext when the server rotates vault_uid to shed the pins", async () => {
    const { server, engine, settings, state } = await encryptedHarness();
    server.vaultUid = "uid-2";
    server.encryptionMode = "none";
    server.files.clear();
    server.blobs.clear();
    server.rev = 0;
    await expect(engine.syncNow(true)).rejects.toThrow();

    settings.vaultId = "Notes"; // user reconnects
    await expect(engine.syncNow(true)).rejects.toBeInstanceOf(SyncSecurityError);
    expect(engine.needsPlaintextConfirmation).toBe(true);
    expect(server.blobs.size).toBe(0);

    state.allowPlaintext = true; // explicit consent in the settings dialog
    const res = await engine.syncNow(true);
    expect(res.uploaded).toBe(1);
    expect(engine.needsPlaintextConfirmation).toBe(false);
  });

  it("never sends the plaintext path to a downgraded server when opening history", async () => {
    const { server, engine, session } = await encryptedHarness();
    await engine.getFileHistoryForPath("secret.md");
    expect(server.historyQueries).toEqual([session.encryptPathId("secret.md")]);

    server.encryptionMode = "none";
    await expect(engine.getFileHistoryForPath("secret.md")).rejects.toBeInstanceOf(SyncSecurityError);
    expect(server.historyQueries).toHaveLength(1);
  });

  it("verifies history versions against their encrypted metadata", async () => {
    const { server, engine, session } = await encryptedHarness();
    const entry = server.files.get(session.encryptPathId("secret.md"))!;
    const plain = await engine.downloadHistoryVersion("secret.md", entry);
    expect(new TextDecoder().decode(plain)).toBe("top secret");

    await expect(engine.downloadHistoryVersion("other.md", entry)).rejects.toBeInstanceOf(SyncSecurityError);
    const wrongHash = { ...entry, enc_meta: session.encryptMeta({ p: "secret.md", h: "0".repeat(64) }) };
    await expect(engine.downloadHistoryVersion("secret.md", wrongHash)).rejects.toBeInstanceOf(SyncSecurityError);
    await expect(
      engine.downloadHistoryVersion("secret.md", { hash: entry.hash, encryption: "none" })
    ).rejects.toBeInstanceOf(SyncSecurityError);
  });
});

describe("Lightweight background polling (known_rev)", () => {
  async function syncedHarness(overrides?: Partial<PluginSettings>) {
    const h = makeHarness(overrides);
    h.fakeApp.putFile("a.md", "a-v1");
    h.fakeApp.putFile("b.md", "b-v1");
    await h.engine.syncNow(true);
    h.server.manifestLog = [];
    return h;
  }

  it("does not transfer the file list when an idle poll finds nothing new", async () => {
    const { server, engine, state } = await syncedHarness();
    const res = await engine.syncNow(false);
    expect(res.noop).toBe(true);
    expect(res.remoteActive).toBe(2);
    expect(server.manifestLog).toEqual([{ knownRev: 1, filesSent: 0 }]);
    expect(Object.keys(state.baseManifest).sort()).toEqual(["a.md", "b.md"]);
  });

  it("receives the full list and downloads as soon as the server has a new revision", async () => {
    const { fakeApp, server, engine } = await syncedHarness();
    await putRemoteFile(server, "c.md", new TextEncoder().encode("from another device"));
    const res = await engine.syncNow(false);
    expect(server.manifestLog).toEqual([{ knownRev: 1, filesSent: 3 }]);
    expect(res.downloaded).toBe(1);
    expect(fakeApp.getText("c.md")).toBe("from another device");
  });

  it("requests the full list for manual syncs and when there are local edits", async () => {
    const { fakeApp, server, engine } = await syncedHarness();
    await engine.syncNow(true);
    fakeApp.putFile("a.md", "a-v2");
    engine.markLocalDirty();
    const res = await engine.syncNow(false);
    expect(res.uploaded).toBe(1);
    expect(server.manifestLog).toEqual([
      { knownRev: 0, filesSent: 2 },
      { knownRev: 0, filesSent: 2 }
    ]);
  });

  it("neither loses nor mis-plans an edit made while an unchanged poll is in flight", async () => {
    const { fakeApp, server, engine } = await syncedHarness();
    server.onBeforeManifest = () => {
      fakeApp.putFile("a.md", "typed during poll");
      engine.markLocalDirty();
    };
    const poll = await engine.syncNow(false);
    expect(poll.noop).toBe(true);
    expect(server.rev).toBe(1);
    expect(engine.isLocalDirty()).toBe(true);

    server.onBeforeManifest = undefined;
    const next = await engine.syncNow(false);
    expect(next.uploaded).toBe(1);
    expect(next.conflicts).toBe(0);
    expect(server.rev).toBe(2);
  });

  it("keeps working with servers that ignore known_rev", async () => {
    const { server, engine } = await syncedHarness();
    server.supportsKnownRev = false;
    const res = await engine.syncNow(false);
    expect(res.noop).toBe(true);
    expect(server.manifestLog).toEqual([{ knownRev: 1, filesSent: 2 }]);
  });

  it("still detects diverged history and E2EE downgrades on unchanged polls", async () => {
    const plain = await syncedHarness();
    plain.server.revCreatedAt.set(1, "2026-12-30T09:59:59Z");
    await expect(plain.engine.syncNow(false)).rejects.toBeInstanceOf(ServerRollbackError);

    const passphrase = "correct-horse-battery-staple";
    const params = createNewVaultCryptoParams(passphrase);
    const enc = makeHarness({ encryptionMode: "aes-256-gcm", encryptionPassphrase: passphrase });
    enc.server.encryptionMode = "aes-256-gcm";
    enc.server.kdfSalt = params.kdf_salt;
    enc.server.keyCheck = params.key_check;
    enc.fakeApp.putFile("secret.md", "secret");
    await enc.engine.syncNow(true);
    enc.server.encryptionMode = "none";
    await expect(enc.engine.syncNow(false)).rejects.toBeInstanceOf(SyncSecurityError);
  });

  it("rejects an 'unchanged' reply that was not asked for or names another revision", async () => {
    const { fakeApp, server, engine } = await syncedHarness();
    const transport = server.transport;
    server.transport = async (req) => {
      const res = await transport(req);
      if (!req.url.includes("/manifest")) return res;
      return { ...res, json: { ...(res.json as object), unchanged: true, files: [] } };
    };
    const rebuilt = new ObsidianSyncEngine(
      (engine as any).app,
      "self-devices-sync",
      (engine as any).getSettings,
      (engine as any).getState,
      async () => {},
      () => server.transport
    );
    await expect(rebuilt.syncNow(true)).rejects.toThrow(/unchanged/i);
    expect(server.rev).toBe(1);

    await rebuilt.syncNow(true).catch(() => undefined);
    (rebuilt as any).localDirty = false;
    server.rev = 2;
    server.revCreatedAt.set(2, "2026-12-31T00:00:02Z");
    await expect(rebuilt.syncNow(false)).rejects.toThrow(/unchanged/i);
    expect(fakeApp.files.size).toBe(2);
  });
});

describe("Waiting for remote changes (long polling)", () => {
  it("learns support from the manifest and asks with the known revision", async () => {
    const { fakeApp, server, engine } = makeHarness();
    fakeApp.putFile("a.md", "a-v1");
    expect(engine.longPollSeconds).toBe(0);
    await engine.syncNow(true);
    expect(engine.longPollSeconds).toBe(0);

    server.longPollSeconds = 25;
    await engine.syncNow(false);
    expect(engine.longPollSeconds).toBe(25);
    expect(await engine.waitForRemoteRev(1, 25)).toBe(1);
    expect(server.changesQueries).toEqual(["?known_rev=1&wait=25"]);
  });

  it("does not block uploading a local edit while a request is waiting", async () => {
    const { fakeApp, server, engine } = makeHarness();
    server.longPollSeconds = 25;
    fakeApp.putFile("a.md", "a-v1");
    await engine.syncNow(true);
    let release = () => {};
    server.holdChanges = new Promise((resolve) => (release = resolve));
    const waiting = engine.waitForRemoteRev(1, 25);
    expect(engine.isSyncing()).toBe(false);

    fakeApp.putFile("a.md", "a-v2");
    engine.markLocalDirty();
    expect((await engine.syncNow(false)).uploaded).toBe(1);
    release();
    expect(await waiting).toBe(2);
  });

  it("tells a missing endpoint, a missing vault and a failure apart", async () => {
    const reply = (status: number, json: unknown) => {
      const client = new SyncApiClient("https://sync.example.com", "t", "Notes", async () => ({
        status,
        json,
        arrayBuffer: new ArrayBuffer(0),
        text: ""
      }));
      return client.waitForChange(1, 25);
    };
    await expect(reply(404, undefined)).resolves.toBeNull();
    await expect(reply(404, { error: "vault_not_found" })).resolves.toBe(-1);
    await expect(reply(410, { error: "vault_disconnected" })).resolves.toBe(-1);
    await expect(reply(503, { error: "server is shutting down" })).rejects.toThrow(/503/);
    await expect(reply(200, undefined)).rejects.toThrow(/invalid JSON/);
    await expect(reply(200, {})).rejects.toThrow(/no revision/);
  });
});
