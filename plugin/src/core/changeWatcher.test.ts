import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ChangeWatcher, ChangeWatcherHost, WATCH_MIN_SYNC_GAP_MS, WATCH_SAFETY_POLL_MS } from "./changeWatcher";

/** Simulates a server that holds requests, plus the plugin state the watcher looks at. */
class FakeHost implements ChangeWatcherHost {
  seconds = 25;
  base = 1;
  serverRev = 1;
  target = "https://sync.example.com::VaultA";
  syncing = false;
  syncWorks = true;
  waits: number[] = [];
  waitTargets: string[] = [];
  syncs: number[] = [];
  mode: "normal" | "offline" | "hang" | "unsupported" | "instant" = "normal";
  private pending: Array<{ target: string; resolve: (rev: number | null) => void; timer: ReturnType<typeof setTimeout> }> = [];

  waitSeconds = () => this.seconds;
  baseRev = () => this.base;
  isSyncing = () => this.syncing;
  targetKey = () => this.target;

  waitForRev(knownRev: number, seconds: number): Promise<number | null> {
    const reqTarget = this.target;
    this.waits.push(Date.now());
    this.waitTargets.push(reqTarget);
    if (this.mode === "offline") return Promise.reject(new Error("offline"));
    if (this.mode === "hang") return new Promise(() => undefined);
    if (this.mode === "unsupported") return Promise.resolve(null);
    if (this.mode === "instant" || this.serverRev !== knownRev) return Promise.resolve(this.serverRev);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending = this.pending.filter((p) => p.timer !== timer);
        resolve(this.serverRev);
      }, seconds * 1000);
      this.pending.push({ target: reqTarget, resolve, timer });
    });
  }

  async sync(): Promise<void> {
    this.syncs.push(Date.now());
    if (this.syncWorks) this.base = this.serverRev;
  }

  commit(): void {
    this.serverRev++;
    this.resolvePendingFor(this.target, this.serverRev);
  }

  resolvePendingFor(target: string, rev: number | null): void {
    const matching = this.pending.filter((p) => p.target === target);
    this.pending = this.pending.filter((p) => p.target !== target);
    for (const p of matching) {
      clearTimeout(p.timer);
      p.resolve(rev);
    }
  }
}

describe("ChangeWatcher", () => {
  let host: FakeHost;
  let watcher: ChangeWatcher;

  beforeEach(() => {
    vi.useFakeTimers();
    host = new FakeHost();
    watcher = new ChangeWatcher(host);
  });

  afterEach(() => {
    watcher.stop();
    vi.useRealTimers();
  });

  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);

  it("keeps exactly one request open and does not sync while nothing changes", async () => {
    watcher.kick();
    watcher.kick();
    await advance(100_000);
    expect(host.waits.length).toBe(5);
    expect(host.syncs).toEqual([]);
  });

  it("syncs right after a remote change", async () => {
    watcher.kick();
    await advance(10_000);
    const changedAt = Date.now();
    host.commit();
    await advance(10);
    expect(host.syncs.length).toBe(1);
    expect(host.syncs[0] - changedAt).toBeLessThanOrEqual(10);
  });

  it("merges a burst of remote commits into spaced syncs", async () => {
    watcher.kick();
    await advance(100);
    for (let i = 0; i < 30; i++) {
      host.commit();
      await advance(1_000);
    }
    await advance(WATCH_MIN_SYNC_GAP_MS);
    expect(host.base).toBe(31);
    expect(host.syncs.length).toBeLessThanOrEqual(4);
    for (let i = 1; i < host.syncs.length; i++) {
      expect(host.syncs[i] - host.syncs[i - 1]).toBeGreaterThanOrEqual(WATCH_MIN_SYNC_GAP_MS);
    }
  });

  it("does not sync again for this device's own commit", async () => {
    watcher.kick();
    await advance(1_000);
    host.syncing = true;
    host.commit();
    await advance(2_000);
    host.base = host.serverRev;
    host.syncing = false;
    await advance(5_000);
    expect(host.syncs).toEqual([]);
    expect(host.waits.length).toBe(2);
  });

  it("backs off while a halted sync cannot move the base revision", async () => {
    host.syncWorks = false;
    host.serverRev = 5;
    watcher.kick();
    await advance(10 * 60_000);
    expect(host.syncs.length).toBeGreaterThan(3);
    expect(host.syncs.length).toBeLessThan(20);
    expect(watcher.coversPoll(Date.now())).toBe(false);
  });

  it("backs off when offline and recovers by itself", async () => {
    host.mode = "offline";
    watcher.kick();
    await advance(5 * 60_000);
    expect(host.waits.length).toBeLessThan(15);
    expect(watcher.coversPoll(Date.now())).toBe(false);

    host.mode = "normal";
    host.commit();
    await advance(60_000);
    expect(host.syncs.length).toBe(1);
  });

  it("does not hammer a server or proxy that answers 'unchanged' immediately", async () => {
    host.mode = "instant";
    watcher.kick();
    await advance(5 * 60_000);
    expect(host.waits.length).toBeLessThan(15);
  });

  it("gives up on a request that never settles", async () => {
    host.mode = "hang";
    watcher.kick();
    await advance(1_000);
    host.mode = "normal";
    host.commit();
    await advance(45_000);
    expect(host.syncs.length).toBe(1);
  });

  it("stops for unsupported servers, when paused, and for good after stop()", async () => {
    host.mode = "unsupported";
    watcher.kick();
    await advance(60_000);
    expect(host.waits.length).toBe(1);

    host.mode = "normal";
    host.seconds = 0;
    watcher.kick();
    await advance(60_000);
    expect(host.waits.length).toBe(1);

    host.seconds = 25;
    watcher.kick();
    await advance(1_000);
    expect(host.waits.length).toBe(2);
    watcher.stop();
    host.commit();
    await advance(60_000);
    watcher.kick();
    await advance(60_000);
    expect(host.waits.length).toBe(2);
    expect(host.syncs).toEqual([]);
  });

  it("replaces the regular poll only while healthy, and never for longer than the safety interval", async () => {
    expect(watcher.coversPoll(Date.now())).toBe(false);
    watcher.kick();
    await advance(1_000);
    expect(watcher.coversPoll(Date.now())).toBe(false); // no reply yet
    await advance(30_000);
    expect(watcher.coversPoll(Date.now())).toBe(true);
    expect(watcher.coversPoll(Date.now() - WATCH_SAFETY_POLL_MS)).toBe(false);
    host.mode = "hang";
    await advance(80_000);
    expect(watcher.coversPoll(Date.now())).toBe(false);
  });

  it("isolates vault switches: starts watching the new vault immediately and ignores stale replies from the old vault", async () => {
    watcher.kick();
    await advance(1_000);
    expect(host.waitTargets).toEqual(["https://sync.example.com::VaultA"]);

    // Switch to VaultB (which happens to share the same baseRev = 1!)
    host.target = "https://sync.example.com::VaultB";
    host.base = 1;
    host.serverRev = 1;
    watcher.restart();
    await advance(10);
    expect(host.waitTargets).toEqual([
      "https://sync.example.com::VaultA",
      "https://sync.example.com::VaultB"
    ]);

    // Stale VaultA reply arrives with a higher rev -> must NOT trigger a sync or backoff on VaultB!
    host.resolvePendingFor("https://sync.example.com::VaultA", 9);
    await advance(100);
    expect(host.syncs).toEqual([]);

    // Real commit on VaultB triggers sync immediately
    host.commit();
    await advance(10);
    expect(host.syncs.length).toBe(1);
    expect(host.base).toBe(2);
  });

  it("wakes immediately out of a long offline backoff when wake() is called after recovery", async () => {
    host.mode = "offline";
    watcher.kick();
    // Advance until backoff has climbed to 60s
    await advance(180_000);
    const waitsBeforeRecovery = host.waits.length;

    // Network comes back and a manual sync succeeds -> wake() resumes watching immediately
    host.mode = "normal";
    watcher.wake();
    await advance(100);
    expect(host.waits.length).toBe(waitsBeforeRecovery + 1);

    host.commit();
    await advance(10);
    expect(host.syncs.length).toBe(1);
  });
});
