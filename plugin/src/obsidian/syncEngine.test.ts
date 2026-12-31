import { describe, expect, it } from "vitest";
import { TFile } from "obsidian";
import { HttpRequestOptions, HttpResponse, ServerRollbackError, SyncSecurityError } from "../core/client";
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
      exists: async (p: string) => self.files.has(p),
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
      const baseRevParam = Number(url.searchParams.get("base_rev") || "0");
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
        files: Array.from(this.files.values())
      };
      return jsonRes(200, manifest);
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

function makeHarness(overrides?: Partial<PluginSettings>) {
  const fakeApp = new FakeObsidianApp();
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
