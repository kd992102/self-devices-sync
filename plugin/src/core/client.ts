import {
  ClaimPairingResponse,
  CommitRequest,
  CommitResponse,
  FileHistoryResponse,
  GCReport,
  PingResponse,
  RegisterVaultOptions,
  RegisterVaultResponse,
  RemoteManifest,
  VaultListResponse,
  VaultSummary
} from "./types";

export interface HttpRequestOptions {
  url: string;
  method: "GET" | "POST" | "PUT" | "DELETE";
  headers?: Record<string, string>;
  body?: string | ArrayBuffer;
  contentType?: string;
}

export interface HttpResponse {
  status: number;
  json: unknown;
  arrayBuffer: ArrayBuffer;
  text: string;
}

export type HttpTransport = (req: HttpRequestOptions) => Promise<HttpResponse>;

export class RevisionConflictError extends Error {
  constructor(
    public readonly latestRev: number,
    public readonly baseRev: number
  ) {
    super(`Revision conflict: base_rev=${baseRev}, latest_rev=${latestRev}`);
    this.name = "RevisionConflictError";
  }
}

export class VaultDisconnectedError extends Error {
  constructor(
    public readonly vaultId: string,
    public readonly reason: string
  ) {
    super(`Vault "${vaultId}" is disconnected on server (${reason})`);
    this.name = "VaultDisconnectedError";
  }
}

export class QuotaExceededError extends Error {
  constructor(message = "User storage quota exceeded on server") {
    super(message);
    this.name = "QuotaExceededError";
  }
}

export class SyncSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SyncSecurityError";
  }
}

export class ServerRollbackError extends Error {
  constructor(
    public readonly vaultId: string,
    public readonly localBaseRev: number,
    public readonly remoteRev: number,
    message?: string
  ) {
    super(
      message ??
        `Server revision rollback detected for "${vaultId}" (local base rev ${localBaseRev}, server rev ${remoteRev}). Sync halted to protect local notes.`
    );
    this.name = "ServerRollbackError";
  }
}

export class SyncApiClient {
  private readonly baseUrl: string;

  constructor(
    serverUrl: string,
    private readonly authToken: string,
    private readonly vaultId: string,
    private readonly transport: HttpTransport
  ) {
    this.baseUrl = serverUrl.replace(/\/+$/, "");
  }

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      Authorization: `Bearer ${this.authToken}`,
      ...(extra ?? {})
    };
  }

  private vaultBase(): string {
    return `${this.baseUrl}/api/vaults/${encodeURIComponent(this.vaultId)}`;
  }

  private requireJson<T>(res: HttpResponse, action: string): T {
    if (res.json === undefined || res.json === null || typeof res.json !== "object") {
      const snippet = (res.text || "").trim().slice(0, 120);
      const hint = snippet.startsWith("<")
        ? " (received HTML instead of JSON — if using Cloudflare Access, ensure /api/vaults, /api/vaults/*, /api/ping, and /api/pair/claim are in your Bypass application)"
        : "";
      throw new Error(`${action} failed: invalid JSON response (HTTP ${res.status})${hint}`);
    }
    return res.json as T;
  }

  async ping(): Promise<PingResponse> {
    const res = await this.transport({
      url: `${this.baseUrl}/api/ping`,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`Ping failed (HTTP ${res.status}): ${res.text}`);
    }
    return this.requireJson<PingResponse>(res, "Ping");
  }

  async listVaults(): Promise<VaultSummary[]> {
    const res = await this.listVaultsWithPolicy();
    return res.vaults;
  }

  async listVaultsWithPolicy(): Promise<{ vaults: VaultSummary[]; requireE2EE: boolean }> {
    const res = await this.transport({
      url: `${this.baseUrl}/api/vaults`,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`List vaults failed (HTTP ${res.status}): ${res.text}`);
    }
    const data = this.requireJson<VaultListResponse>(res, "List vaults");
    return {
      vaults: data.vaults ?? [],
      requireE2EE: Boolean(data.require_e2ee)
    };
  }

  async registerVault(vaultId: string, opts?: RegisterVaultOptions): Promise<RegisterVaultResponse> {
    const res = await this.transport({
      url: `${this.baseUrl}/api/vaults`,
      method: "POST",
      headers: this.authHeaders(),
      contentType: "application/json",
      body: JSON.stringify({
        vault_id: vaultId,
        ...(opts ?? {})
      })
    });
    if (res.status !== 200) {
      throw new Error(`Register vault failed (HTTP ${res.status}): ${res.text}`);
    }
    return this.requireJson<RegisterVaultResponse>(res, "Register vault");
  }

  async disconnectVault(vaultId: string): Promise<void> {
    const res = await this.transport({
      url: `${this.baseUrl}/api/vaults/${encodeURIComponent(vaultId)}`,
      method: "DELETE",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`Disconnect vault failed (HTTP ${res.status}): ${res.text}`);
    }
  }

  async runGC(dryRun = false): Promise<GCReport> {
    const res = await this.transport({
      url: `${this.baseUrl}/api/admin/gc${dryRun ? "?dry_run=true" : ""}`,
      method: "POST",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`GC failed (HTTP ${res.status}): ${res.text}`);
    }
    return res.json as GCReport;
  }

  /**
   * Waits up to waitSeconds for the vault's revision to differ from knownRev and returns the current
   * one. Returns null when the server has no such endpoint, and -1 when the vault is gone (a normal
   * sync then reports why).
   */
  async waitForChange(knownRev: number, waitSeconds: number): Promise<number | null> {
    const res = await this.transport({
      url: `${this.vaultBase()}/changes?known_rev=${encodeURIComponent(String(knownRev))}&wait=${encodeURIComponent(String(waitSeconds))}`,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status === 200) {
      const { rev } = this.requireJson<{ rev?: unknown }>(res, "Wait for changes");
      if (typeof rev !== "number") {
        throw new Error("Wait for changes failed: reply has no revision");
      }
      return rev;
    }
    const vaultMissing = (res.json as { error?: string } | undefined)?.error === "vault_not_found";
    if (res.status === 410 || (res.status === 404 && vaultMissing)) return -1;
    if (res.status === 404) return null;
    throw new Error(`Wait for changes failed (HTTP ${res.status}): ${res.text}`);
  }

  /**
   * knownRev lets the server leave out the file list when the vault is still at that revision
   * (the reply then has unchanged: true). Pass it only when an empty list is acceptable.
   */
  async getManifest(baseRev?: number, knownRev?: number): Promise<RemoteManifest> {
    const params: string[] = [];
    if (baseRev && baseRev > 0) params.push(`base_rev=${encodeURIComponent(String(baseRev))}`);
    if (knownRev && knownRev > 0) params.push(`known_rev=${encodeURIComponent(String(knownRev))}`);
    const query = params.length > 0 ? `?${params.join("&")}` : "";
    const res = await this.transport({
      url: `${this.vaultBase()}/manifest${query}`,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status === 410 || res.status === 404) {
      throw new VaultDisconnectedError(this.vaultId, res.status === 410 ? "disconnected" : "not_found");
    }
    if (res.status !== 200) {
      throw new Error(`Get manifest failed (HTTP ${res.status}): ${res.text}`);
    }
    return this.requireJson<RemoteManifest>(res, "Get manifest");
  }

  async findMissingBlobs(hashes: string[]): Promise<string[]> {
    if (hashes.length === 0) return [];
    const res = await this.transport({
      url: `${this.vaultBase()}/blobs/missing`,
      method: "POST",
      headers: this.authHeaders(),
      contentType: "application/json",
      body: JSON.stringify({ hashes })
    });
    if (res.status !== 200) {
      throw new Error(`Find missing blobs failed (HTTP ${res.status}): ${res.text}`);
    }
    const data = res.json as { missing?: string[] };
    return data.missing ?? [];
  }

  async uploadBlob(hash: string, bytes: Uint8Array): Promise<void> {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const res = await this.transport({
      url: `${this.vaultBase()}/blobs/${encodeURIComponent(hash)}`,
      method: "PUT",
      headers: this.authHeaders(),
      contentType: "application/octet-stream",
      body: copy.buffer
    });
    if (res.status === 507) {
      throw new QuotaExceededError(
        "Storage quota exceeded on server. Disconnect unused vaults or ask the administrator to increase your quota."
      );
    }
    if (res.status !== 200) {
      throw new Error(`Upload blob ${hash.slice(0, 8)} failed (HTTP ${res.status}): ${res.text}`);
    }
  }

  async downloadBlob(hash: string): Promise<Uint8Array> {
    const res = await this.transport({
      url: `${this.vaultBase()}/blobs/${encodeURIComponent(hash)}`,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`Download blob ${hash.slice(0, 8)} failed (HTTP ${res.status}): ${res.text}`);
    }
    return new Uint8Array(res.arrayBuffer);
  }

  async commit(req: CommitRequest): Promise<CommitResponse> {
    const res = await this.transport({
      url: `${this.vaultBase()}/commit`,
      method: "POST",
      headers: this.authHeaders(),
      contentType: "application/json",
      body: JSON.stringify(req)
    });
    if (res.status === 410 || res.status === 404) {
      throw new VaultDisconnectedError(this.vaultId, res.status === 410 ? "disconnected" : "not_found");
    }
    if (res.status === 409) {
      const body = (res.json ?? {}) as { latest_rev?: number; base_rev?: number };
      throw new RevisionConflictError(body.latest_rev ?? 0, body.base_rev ?? req.base_rev);
    }
    if (res.status !== 200) {
      throw new Error(`Commit failed (HTTP ${res.status}): ${res.text}`);
    }
    return this.requireJson<CommitResponse>(res, "Commit");
  }

  async getFileHistory(path: string, limit = 30): Promise<FileHistoryResponse> {
    const url = `${this.vaultBase()}/history?path=${encodeURIComponent(path)}&limit=${limit}`;
    const res = await this.transport({
      url,
      method: "GET",
      headers: this.authHeaders()
    });
    if (res.status !== 200) {
      throw new Error(`Get history failed (HTTP ${res.status}): ${res.text}`);
    }
    return res.json as FileHistoryResponse;
  }
}

export async function claimPairingCode(
  serverUrl: string,
  code: string,
  deviceName: string,
  platform: string,
  transport: HttpTransport
): Promise<ClaimPairingResponse> {
  const baseUrl = serverUrl.replace(/\/+$/, "");
  const res = await transport({
    url: `${baseUrl}/api/pair/claim`,
    method: "POST",
    contentType: "application/json",
    body: JSON.stringify({
      code,
      device_name: deviceName,
      platform
    })
  });
  if (res.status !== 200) {
    const errBody = (res.json ?? {}) as { error?: string };
    throw new Error(errBody.error || `Registration failed (HTTP ${res.status}): ${res.text}`);
  }
  return res.json as ClaimPairingResponse;
}

export async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  const max = Math.max(1, Math.min(limit, items.length));
  let idx = 0;
  const runners: Promise<void>[] = [];
  for (let i = 0; i < max; i++) {
    runners.push(
      (async () => {
        while (idx < items.length) {
          const current = items[idx++];
          await worker(current);
        }
      })()
    );
  }
  await Promise.all(runners);
}
