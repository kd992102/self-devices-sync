/** Shortest time between two syncs started by the watcher, so a burst of remote commits is merged. */
export const WATCH_MIN_SYNC_GAP_MS = 15_000;
/** Even while the watcher is healthy, a regular poll still runs this often (rollback and pin checks). */
export const WATCH_SAFETY_POLL_MS = 5 * 60_000;
const BUSY_CHECK_MS = 500;
const REPLY_GRACE_MS = 15_000;
const BACKOFF_BASE_MS = 1_000;
const BACKOFF_MAX_MS = 60_000;

export interface ChangeWatcherHost {
  /** How long the server may hold a request, or 0 when watching is off, unsupported or pointless now. */
  waitSeconds(): number;
  baseRev(): number;
  isSyncing(): boolean;
  /** Optional identifier for the current (server, vault) pair so stale responses are ignored on switch. */
  targetKey?(): string;
  /** Resolves with the server's revision, or null when the server does not support waiting. */
  waitForRev(knownRev: number, seconds: number): Promise<number | null>;
  /** Runs a normal background sync. Failures are reported there, not thrown. */
  sync(): Promise<void>;
}

/**
 * Keeps one long-poll request open and starts a sync when the server's revision moves.
 *
 * It runs beside the sync engine and never holds the engine's sync lock: Obsidian's requestUrl
 * cannot be aborted, so a waiting request must not be able to delay the upload of a local edit.
 */
export class ChangeWatcher {
  private generation = 0;
  private activeGen = 0;
  private stopped = false;
  private healthyUntil = 0;
  private lastSyncAt = Number.NEGATIVE_INFINITY;
  private inBackoff = false;
  private wakeCurrentSleep: (() => void) | null = null;

  constructor(private readonly host: ChangeWatcherHost) {}

  /** Starts watching if it is possible right now and not already running. Cheap to call often. */
  kick(): void {
    if (this.activeGen !== 0 || this.stopped || this.host.waitSeconds() <= 0) return;
    const myGen = ++this.generation;
    this.activeGen = myGen;
    void this.run(myGen).finally(() => {
      if (this.activeGen === myGen) {
        this.activeGen = 0;
        this.healthyUntil = 0;
      }
    });
  }

  /**
   * Discards any in-flight wait (e.g. after switching vaults, changing servers, or toggling settings)
   * and immediately starts a fresh loop if watching is enabled.
   */
  restart(): void {
    if (this.stopped) return;
    this.generation++;
    this.activeGen = 0;
    this.healthyUntil = 0;
    this.inBackoff = false;
    this.wakeSleep();
    this.kick();
  }

  /** Wakes out of an offline backoff sleep after a successful sync, or starts if idle. */
  wake(): void {
    if (this.stopped) return;
    if (this.inBackoff) {
      this.wakeSleep();
    }
    this.kick();
  }

  stop(): void {
    this.stopped = true;
    this.generation++;
    this.activeGen = 0;
    this.healthyUntil = 0;
    this.inBackoff = false;
    this.wakeSleep();
  }

  /** True when the regular poll can be skipped because the watcher would already have noticed a change. */
  coversPoll(lastSuccessfulSyncAt: number): boolean {
    const now = Date.now();
    return (
      this.activeGen !== 0 &&
      !this.stopped &&
      now < this.healthyUntil &&
      now - lastSuccessfulSyncAt < WATCH_SAFETY_POLL_MS
    );
  }

  private wakeSleep(): void {
    const wake = this.wakeCurrentSleep;
    this.wakeCurrentSleep = null;
    wake?.();
  }

  private sleepInterruptible(ms: number): Promise<void> {
    if (ms <= 0) return Promise.resolve();
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        if (this.wakeCurrentSleep === finish) {
          this.wakeCurrentSleep = null;
        }
        resolve();
      };
      const timer = setTimeout(finish, ms);
      this.wakeCurrentSleep = finish;
    });
  }

  private async run(myGen: number): Promise<void> {
    let failures = 0;
    const isCurrent = () => !this.stopped && this.activeGen === myGen;

    const backOff = async () => {
      if (!isCurrent()) return;
      this.healthyUntil = 0;
      const delay = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.min(failures, 10));
      failures++;
      this.inBackoff = true;
      const started = Date.now();
      await this.sleepInterruptible(delay);
      if (isCurrent()) {
        this.inBackoff = false;
        // If woken early by a successful manual sync, reset failure count so recovery is instant.
        if (Date.now() - started < delay) {
          failures = 0;
        }
      }
    };

    while (isCurrent()) {
      const seconds = this.host.waitSeconds();
      if (seconds <= 0) return;
      if (this.host.isSyncing()) {
        await this.sleepInterruptible(BUSY_CHECK_MS);
        continue;
      }

      const targetBefore = this.host.targetKey?.() ?? "";
      const knownRev = this.host.baseRev();
      const startedAt = Date.now();
      let rev: number | null;
      try {
        rev = await withTimeout(this.host.waitForRev(knownRev, seconds), seconds * 1000 + REPLY_GRACE_MS);
      } catch {
        if (!isCurrent() || (this.host.targetKey?.() ?? "") !== targetBefore) return;
        await backOff();
        continue;
      }

      // Discard stale replies if the watcher was stopped, restarted, or switched to another vault/server.
      if (!isCurrent()) return;
      if ((this.host.targetKey?.() ?? "") !== targetBefore) {
        this.healthyUntil = 0;
        failures = 0;
        continue;
      }

      if (rev === null) return;
      this.healthyUntil = Date.now() + seconds * 1000 + REPLY_GRACE_MS;

      if (rev === knownRev) {
        // A proxy that answers for the server would otherwise turn this into a tight loop.
        if (Date.now() - startedAt < seconds * 500) await backOff();
        else failures = 0;
        continue;
      }

      const gap = this.lastSyncAt + WATCH_MIN_SYNC_GAP_MS - Date.now();
      if (gap > 0) await this.sleepInterruptible(gap);
      while (this.host.isSyncing() && isCurrent()) await this.sleepInterruptible(BUSY_CHECK_MS);
      if (!isCurrent() || this.host.waitSeconds() <= 0) return;
      if ((this.host.targetKey?.() ?? "") !== targetBefore) {
        this.healthyUntil = 0;
        failures = 0;
        continue;
      }
      // This device's own commit, or a sync that finished meanwhile, already moved past knownRev.
      if (this.host.baseRev() !== knownRev) continue;

      this.lastSyncAt = Date.now();
      try {
        await this.host.sync();
      } catch {
        // Reported by the host; the unchanged base revision below triggers the backoff.
      }
      if (!isCurrent()) return;
      if (this.host.waitSeconds() <= 0) return;
      // Halted or failing syncs leave the base revision behind, and the next wait would return at once.
      if (this.host.baseRev() === knownRev) await backOff();
      else failures = 0;
    }
  }
}

/** requestUrl has no timeout: after sleep or a network switch, a dead request might never settle. */
function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for the server")), ms);
    promise.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}
