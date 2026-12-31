import { Notice, Platform, Plugin, TAbstractFile } from "obsidian";
import {
  claimPairingCode,
  QuotaExceededError,
  ServerRollbackError,
  SyncSecurityError,
  VaultDisconnectedError
} from "./core/client";
import { followUpDelayMs } from "./core/backoff";
import { ChangeWatcher } from "./core/changeWatcher";
import { WrongPassphraseError } from "./core/crypto";
import { decodePairTicket, isValidPairingCode, normalizePairingCode, PAIR_TICKET_PREFIX } from "./core/pairing";
import { PersistedPluginData, PluginSettings, SyncState } from "./core/types";
import { createObsidianTransport, ObsidianSyncEngine } from "./obsidian/syncEngine";
import { FileHistoryModal } from "./ui/historyModal";
import { SelfSyncSettingTab } from "./ui/settingsTab";

function defaultDeviceId(): string {
  const os = Platform.isIosApp
    ? "ios"
    : Platform.isAndroidApp
      ? "android"
      : Platform.isWin
        ? "win"
        : Platform.isMacOS
          ? "mac"
          : "linux";
  const rand = Math.random().toString(36).slice(2, 6);
  return `${os}-${rand}`;
}

const DEFAULT_SETTINGS: PluginSettings = {
  serverUrl: "",
  authToken: "",
  vaultId: "",
  deviceId: "",
  encryptionMode: "none",
  encryptionPassphrase: "",
  syncNonTextFiles: false,
  maxNonTextMB: 20,
  syncObsidianConfig: false,
  customIgnorePatterns: [],
  autoSyncOnEdit: true,
  debounceSeconds: 3,
  pollIntervalSeconds: 30,
  instantUpdates: true
};

const DEFAULT_STATE: SyncState = {
  baseRev: 0,
  baseManifest: {},
  hashCache: {},
  lastSyncAt: ""
};

export default class SelfHostedSyncPlugin extends Plugin {
  data!: PersistedPluginData;
  engine!: ObsidianSyncEngine;

  private statusBarEl: HTMLElement | null = null;
  private debounceTimer: number | null = null;
  private followUpTimer: number | null = null;
  private pollTimer: number | null = null;
  private watcher!: ChangeWatcher;
  private lastResumeSyncAt = 0;
  private lastSuccessfulSyncAt = 0;
  private pendingBackgroundSync = false;
  private syncHalted = false;
  private consecutiveDeferredSyncs = 0;
  private consecutiveBgFailures = 0;
  private lastNotifiedBgErrorKey = "";

  async onload(): Promise<void> {
    await this.loadPluginData();

    this.engine = new ObsidianSyncEngine(
      this.app,
      this.manifest.id,
      () => this.data.settings,
      () => this.data.state,
      () => this.savePluginData()
    );
    this.watcher = new ChangeWatcher({
      waitSeconds: () => this.watchSeconds(),
      baseRev: () => this.data.state.baseRev,
      isSyncing: () => this.engine.isSyncing(),
      targetKey: () => this.engine.currentTargetKey(),
      waitForRev: (knownRev, seconds) => this.engine.waitForRemoteRev(knownRev, seconds),
      sync: () => this.triggerSync(false)
    });

    this.addSettingTab(new SelfSyncSettingTab(this.app, this));

    // Native Obsidian Deep Link handler across Windows / macOS / Linux / iOS / Android:
    // obsidian://self-devices-sync-pair?ticket=sdspair://v1/...
    // or obsidian://self-devices-sync-pair?url=https://...&code=482915
    this.registerObsidianProtocolHandler("self-devices-sync-pair", async (params) => {
      await this.handleDeepLinkPair(params);
    });

    this.addRibbonIcon("refresh-cw", "Self Devices Sync: Sync Now", () => {
      void this.triggerSync(true);
    });

    this.addCommand({
      id: "sync-now",
      name: "Sync vault now",
      callback: () => {
        void this.triggerSync(true);
      }
    });

    this.addCommand({
      id: "view-current-file-history",
      name: "View current file version history",
      callback: () => {
        const active = this.app.workspace.getActiveFile();
        if (!active) {
          new Notice("Open a note first to view its version history.");
          return;
        }
        new FileHistoryModal(this.app, this, active.path).open();
      }
    });

    if (!Platform.isMobile) {
      this.statusBarEl = this.addStatusBarItem();
      this.statusBarEl.addClass("self-sync-status");
      this.statusBarEl.addEventListener("click", () => {
        void this.triggerSync(true);
      });
      this.setStatus(
        this.data.settings.vaultId
          ? `Sync (${this.data.settings.vaultId}): rev ${this.data.state.baseRev}`
          : "Sync: no vault selected"
      );
    }

    const onVaultChange = (file: TAbstractFile) => {
      if (this.engine.shouldIgnoreVaultEvent(file.path)) return;
      this.engine.markLocalDirty();
      if (!this.data.settings.autoSyncOnEdit) return;
      this.scheduleDebouncedSync();
    };

    this.registerEvent(this.app.vault.on("create", onVaultChange));
    this.registerEvent(this.app.vault.on("modify", onVaultChange));
    this.registerEvent(this.app.vault.on("delete", onVaultChange));
    this.registerEvent(this.app.vault.on("rename", (file) => onVaultChange(file)));

    this.resetPollTimer();

    // Auto-pull when returning to Obsidian from background (mobile & desktop)
    this.registerDomEvent(document, "visibilitychange", () => {
      if (document.visibilityState !== "visible") return;
      if (!this.isConfigured()) return;
      this.watcher.kick();
      if (this.engine.isSyncing()) return;
      const now = Date.now();
      if (now - this.lastResumeSyncAt < 5000) return;
      this.lastResumeSyncAt = now;
      void this.triggerSync(false);
    });

    // Initial pull after workspace layout is ready
    this.app.workspace.onLayoutReady(() => {
      if (this.isConfigured()) {
        void this.triggerSync(false);
      }
    });
  }

  async handleDeepLinkPair(params: Record<string, string>): Promise<void> {
    try {
      let targetUrl = "";
      let code = "";

      if (params.ticket) {
        const rawTicket = params.ticket.startsWith(PAIR_TICKET_PREFIX)
          ? params.ticket
          : PAIR_TICKET_PREFIX + params.ticket;
        const decoded = decodePairTicket(rawTicket);
        targetUrl = decoded.url;
        code = decoded.code;
      } else if (params.url && params.code) {
        targetUrl = params.url.trim().replace(/\/+$/, "");
        code = normalizePairingCode(params.code);
      }

      if (!targetUrl || !isValidPairingCode(code)) {
        new Notice("Invalid pairing link or missing pairing code.", 6000);
        return;
      }

      new Notice("Registering device via pairing link...");
      const platform = Platform.isIosApp
        ? "ios"
        : Platform.isAndroidApp
          ? "android"
          : Platform.isWin
            ? "win"
            : Platform.isMacOS
              ? "mac"
              : "linux";

      const claimed = await claimPairingCode(
        targetUrl,
        code,
        this.data.settings.deviceId || `${platform}-device`,
        platform,
        createObsidianTransport()
      );

      this.data.settings.serverUrl = targetUrl;
      this.data.settings.authToken = claimed.auth_token;
      this.data.settings.deviceId = claimed.device.id;
      if (claimed.require_e2ee) {
        this.data.settings.encryptionMode = "aes-256-gcm";
      }
      await this.savePluginData();

      new Notice(`Device registered (${claimed.device.name}). Select a vault in Settings to start syncing.`, 7000);

      const appWithSetting = this.app as unknown as {
        setting?: { open?: () => void; openTabById?: (id: string) => void };
      };
      appWithSetting.setting?.open?.();
      appWithSetting.setting?.openTabById?.(this.manifest.id);
    } catch (err) {
      new Notice(
        `Device registration failed: ${err instanceof Error ? err.message : String(err)}`,
        8000
      );
    }
  }

  isConfigured(): boolean {
    const s = this.data.settings;
    return Boolean(s.serverUrl && s.authToken && s.vaultId);
  }

  onunload(): void {
    this.watcher?.stop();
    if (this.debounceTimer !== null) {
      window.clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.followUpTimer !== null) {
      window.clearTimeout(this.followUpTimer);
      this.followUpTimer = null;
    }
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  async loadPluginData(): Promise<void> {
    const raw = (await this.loadData()) as Partial<PersistedPluginData> | null;
    const settings: PluginSettings = {
      ...DEFAULT_SETTINGS,
      ...(raw?.settings ?? {})
    };
    if (!settings.deviceId) {
      settings.deviceId = defaultDeviceId();
    }
    const state: SyncState = {
      ...DEFAULT_STATE,
      ...(raw?.state ?? {}),
      baseManifest: raw?.state?.baseManifest ?? {},
      hashCache: raw?.state?.hashCache ?? {}
    };
    this.data = { settings, state };
  }

  async savePluginData(): Promise<void> {
    await this.saveData(this.data);
  }

  /** Restarts the long-poll watcher after switching vaults, changing servers, or toggling settings. */
  restartWatcher(): void {
    this.syncHalted = false;
    this.watcher?.restart();
  }

  /** Seconds a request may wait for remote changes, or 0 while this device should not be waiting. */
  private watchSeconds(): number {
    const s = this.data.settings;
    if (this.syncHalted || !s.instantUpdates || s.pollIntervalSeconds <= 0 || !this.isConfigured()) return 0;
    // Mobile systems suspend hidden apps anyway; returning to the app triggers a sync.
    if (Platform.isMobile && document.visibilityState !== "visible") return 0;
    return this.engine.longPollSeconds;
  }

  resetPollTimer(): void {
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    const sec = this.data.settings.pollIntervalSeconds;
    if (sec > 0) {
      this.pollTimer = window.setInterval(() => {
        if (!this.isConfigured() || this.engine.isSyncing()) return;
        this.watcher.kick();
        if (!this.engine.isLocalDirty() && this.watcher.coversPoll(this.lastSuccessfulSyncAt)) return;
        void this.triggerSync(false);
      }, sec * 1000);
      this.registerInterval(this.pollTimer);
      this.watcher?.kick();
    } else {
      this.watcher?.restart();
    }
  }

  private scheduleDebouncedSync(): void {
    if (!this.isConfigured()) return;
    if (this.debounceTimer !== null) {
      window.clearTimeout(this.debounceTimer);
    }
    const ms = Math.max(1, this.data.settings.debounceSeconds) * 1000;
    this.debounceTimer = window.setTimeout(() => {
      this.debounceTimer = null;
      void this.triggerSync(false);
    }, ms);
  }

  private setStatus(text: string, isError = false): void {
    if (!this.statusBarEl) return;
    this.statusBarEl.setText(text);
    this.statusBarEl.toggleClass("is-error", isError);
  }

  private notifyBackgroundError(err: unknown): void {
    const msg = err instanceof Error ? err.message : String(err);
    const lower = msg.toLowerCase();

    let key: string | null = null;
    let noticeText = "";
    let immediate = false;

    if (err instanceof WrongPassphraseError) {
      key = "wrong-passphrase";
      noticeText = `Sync paused: ${msg}`;
      immediate = true;
    } else if (err instanceof QuotaExceededError) {
      key = "quota-exceeded";
      noticeText = `Sync failed (storage quota exceeded): ${msg}`;
      immediate = true;
    } else if (
      lower.includes("http 401") ||
      lower.includes("http 403") ||
      lower.includes("revoked") ||
      lower.includes("account is disabled")
    ) {
      key = "auth-error";
      noticeText = `Sync authentication error (check Settings): ${msg}`;
      immediate = true;
    } else {
      this.consecutiveBgFailures++;
      if (this.consecutiveBgFailures >= 3) {
        key = `transient:${msg.slice(0, 80)}`;
        noticeText = `Background sync failed ${this.consecutiveBgFailures} times in a row: ${msg}`;
        immediate = true;
      }
    }

    if (immediate && key && this.lastNotifiedBgErrorKey !== key) {
      this.lastNotifiedBgErrorKey = key;
      new Notice(noticeText, 8000);
    }
  }

  private scheduleFollowUpSync(delayMs: number): void {
    if (this.followUpTimer !== null) {
      window.clearTimeout(this.followUpTimer);
    }
    this.followUpTimer = window.setTimeout(() => {
      this.followUpTimer = null;
      if (this.isConfigured() && !this.engine.isSyncing()) {
        void this.triggerSync(false);
      }
    }, delayMs);
  }

  async triggerSync(manual: boolean): Promise<void> {
    if (!this.data.settings.serverUrl || !this.data.settings.authToken) {
      if (manual) {
        new Notice("Configure Server URL and register this device in Self Devices Sync settings first.");
      }
      return;
    }
    if (!this.data.settings.vaultId) {
      if (manual) {
        new Notice("Select or register a vault under Remote Vaults in Self Devices Sync settings.");
      }
      return;
    }
    if (this.engine.isSyncing()) {
      if (manual) {
        new Notice("Sync is already in progress.");
      } else {
        this.pendingBackgroundSync = true;
      }
      return;
    }

    this.pendingBackgroundSync = false;
    this.setStatus("Sync: syncing...");
    let succeeded = false;
    try {
      const summary = await this.engine.syncNow(manual);
      succeeded = true;
      this.syncHalted = false;
      this.lastSuccessfulSyncAt = Date.now();
      this.consecutiveBgFailures = 0;
      this.lastNotifiedBgErrorKey = "";
      this.consecutiveDeferredSyncs = summary.deferredLocalEdits > 0 ? this.consecutiveDeferredSyncs + 1 : 0;
      this.setStatus(`Sync (${this.data.settings.vaultId}): rev ${summary.rev}`);
      if (summary.conflicts > 0) {
        new Notice(
          `Sync complete (rev ${summary.rev}). ${summary.conflicts} conflict(s) detected and saved as separate conflict copies.`,
          8000
        );
      } else if (manual) {
        if (summary.noop) {
          new Notice(
            `Up to date (rev ${summary.rev} | local: ${summary.localScanned}, skipped: ${summary.localSkipped}, remote: ${summary.remoteActive})`,
            5000
          );
        } else {
          new Notice(
            `Sync complete (rev ${summary.rev}): uploaded ${summary.uploaded}, downloaded ${summary.downloaded}, deleted local ${summary.deletedLocal} / remote ${summary.deletedRemote}`
          );
        }
      }
      if (manual && summary.oversizedRemoteFiles.length > 0) {
        new Notice(
          `${summary.oversizedRemoteFiles.length} remote file(s) exceed this device's size limit and were not downloaded: ${summary.oversizedRemoteFiles.slice(0, 3).join(", ")}`,
          8000
        );
      }
      if (manual && summary.oversizedFiles.length > 0) {
        const sample = summary.oversizedFiles.slice(0, 3).join(", ");
        const extra = summary.oversizedFiles.length > 3 ? ` (+${summary.oversizedFiles.length - 3} more)` : "";
        const serverLimitMB = summary.serverMaxBlobBytes
          ? Math.round((summary.serverMaxBlobBytes / (1024 * 1024)) * 10) / 10
          : undefined;
        const limitHint = serverLimitMB
          ? `${this.data.settings.maxNonTextMB} MB attachment / ${serverLimitMB} MB server limit`
          : `${this.data.settings.maxNonTextMB} MB limit`;
        new Notice(
          `Skipped ${summary.oversizedFiles.length} file(s) over ${limitHint} (kept locally, not deleted): ${sample}${extra}`,
          8000
        );
      }
    } catch (err) {
      if (err instanceof VaultDisconnectedError) {
        this.setStatus("Sync: disconnected");
        new Notice(
          `Sync for vault "${err.vaultId}" was disconnected on the server. Local files remain intact.`,
          8000
        );
        return;
      }
      if (err instanceof ServerRollbackError) {
        this.syncHalted = true;
        this.setStatus("Sync: rollback halted", true);
        if (this.lastNotifiedBgErrorKey !== "server-rollback" || manual) {
          this.lastNotifiedBgErrorKey = "server-rollback";
          new Notice(
            `${err.message} Open Self Devices Sync settings to reset baseline and merge safely.`,
            10000
          );
        }
        return;
      }
      if (err instanceof SyncSecurityError) {
        this.syncHalted = true;
        this.setStatus("Sync: security halt", true);
        if (this.lastNotifiedBgErrorKey !== `security:${err.message}` || manual) {
          this.lastNotifiedBgErrorKey = `security:${err.message}`;
          new Notice(err.message, 10000);
        }
        return;
      }
      if (err instanceof WrongPassphraseError) {
        this.syncHalted = true;
      }
      const msg = err instanceof Error ? err.message : String(err);
      this.setStatus("Sync: error", true);
      if (manual) {
        new Notice(`Sync failed: ${msg}`, 6000);
      } else {
        console.error(`[${this.manifest.id}] background sync error:`, err);
        this.notifyBackgroundError(err);
      }
    } finally {
      if (succeeded) {
        this.watcher.wake();
      } else if (!this.syncHalted) {
        this.watcher.kick();
      }
      if (succeeded && (this.pendingBackgroundSync || this.engine.isLocalDirty())) {
        this.pendingBackgroundSync = false;
        this.scheduleFollowUpSync(followUpDelayMs(this.consecutiveDeferredSyncs));
      }
    }
  }
}
