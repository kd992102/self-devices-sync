import { App, Notice, Platform, PluginSettingTab, Setting } from "obsidian";
import { claimPairingCode } from "../core/client";
import { createNewVaultCryptoParamsAsync } from "../core/crypto";
import {
  buildPairingPayload,
  decodePairingCode,
  decodePairTicket,
  encodePairingCode,
  isValidPairingCode,
  normalizePairingCode,
  PAIR_TICKET_PREFIX,
  sanitizeVaultName
} from "../core/pairing";
import { EncryptionMode, VaultSummary } from "../core/types";
import type SelfHostedSyncPlugin from "../main";
import { createObsidianTransport } from "../obsidian/syncEngine";
import { ConfirmMergeModal, ConfirmPlaintextModal } from "./confirmModal";

export class SelfSyncSettingTab extends PluginSettingTab {
  private remoteVaults: VaultSummary[] = [];
  private serverRequiresE2EE = false;
  private loadingVaults = false;
  private loadError = "";
  private exportedCode = "";
  private pendingDeleteVault: string | null = null;
  private hasAutoLoaded = false;

  constructor(app: App, private readonly plugin: SelfHostedSyncPlugin) {
    super(app, plugin);
  }

  private async fetchRemoteVaults(silent = false): Promise<void> {
    const s = this.plugin.data.settings;
    if (!s.serverUrl.trim() || !s.authToken.trim()) {
      this.remoteVaults = [];
      this.loadError = "";
      return;
    }
    this.loadingVaults = true;
    this.loadError = "";
    try {
      const client = this.plugin.engine.buildClient();
      const res = await client.listVaultsWithPolicy();
      this.remoteVaults = res.vaults;
      this.serverRequiresE2EE = res.requireE2EE;
      if (res.requireE2EE && s.encryptionMode !== "aes-256-gcm") {
        s.encryptionMode = "aes-256-gcm";
        await this.plugin.savePluginData();
      }
    } catch (err) {
      this.loadError = err instanceof Error ? err.message : String(err);
      if (!silent) {
        new Notice(`Failed to load remote vaults: ${this.loadError}`, 6000);
      }
    } finally {
      this.loadingVaults = false;
    }
  }

  private async connectAndSyncVault(targetVaultId: string, allowPlaintext = false): Promise<void> {
    const s = this.plugin.data.settings;
    const switched = s.vaultId !== targetVaultId;
    s.vaultId = targetVaultId;
    if (switched) {
      this.plugin.data.state = {
        vaultUid: "",
        pinnedEncryptionMode: undefined,
        pinnedKdfSalt: undefined,
        pinnedKeyCheck: undefined,
        baseRev: 0,
        baseRevCreatedAt: undefined,
        baseManifest: {},
        hashCache: {},
        lastSyncAt: ""
      };
      this.plugin.engine.clearCryptoCache();
    }
    if (allowPlaintext) {
      this.plugin.data.state.allowPlaintext = true;
    }
    await this.plugin.savePluginData();
    this.plugin.restartWatcher();
    await this.plugin.triggerSync(true);
    await this.fetchRemoteVaults(true);
    this.display();
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();

    const s = this.plugin.data.settings;
    const localVaultName = sanitizeVaultName(this.app.vault.getName());

    if (!this.hasAutoLoaded && s.serverUrl.trim() && s.authToken.trim()) {
      this.hasAutoLoaded = true;
      void this.fetchRemoteVaults(true).then(() => this.display());
    }

    containerEl.createEl("h2", { text: "Self Devices Sync" });

    // =========================================================================
    // 1. Remote Vaults (Authoritative Server List)
    // =========================================================================
    containerEl.createEl("h3", { text: "Remote Vaults" });

    if (!s.serverUrl.trim() || !s.authToken.trim()) {
      containerEl.createEl("p", {
        cls: "self-sync-muted",
        text: "Register this device using a 6-digit code or pairing ticket below. Once connected, all remote vaults on the server will appear here."
      });
    } else {
      const lastSyncText = this.plugin.data.state.lastSyncAt
        ? ` | last synced ${this.plugin.data.state.lastSyncAt}`
        : "";
      const headerSetting = new Setting(containerEl)
        .setName(
          s.vaultId
            ? `Connected vault: ${s.vaultId} (rev ${this.plugin.data.state.baseRev})`
            : "No remote vault selected"
        )
        .setDesc(
          this.loadingVaults
            ? "Loading remote vault list from server..."
            : this.loadError
              ? `Connection error: ${this.loadError}`
              : `${this.remoteVaults.length} vault(s) available on server. Select one to sync with local folder "${localVaultName}".${lastSyncText}`
        )
        .addButton((btn) =>
          btn.setButtonText("Refresh").onClick(async () => {
            await this.fetchRemoteVaults(false);
            this.display();
          })
        );

      if (s.vaultId) {
        headerSetting.addButton((btn) =>
          btn.setButtonText("Disconnect").onClick(async () => {
            s.vaultId = "";
            this.plugin.data.state = {
              vaultUid: "",
              pinnedEncryptionMode: undefined,
              pinnedKdfSalt: undefined,
              pinnedKeyCheck: undefined,
              baseRev: 0,
              baseRevCreatedAt: undefined,
              baseManifest: {},
              hashCache: {},
              lastSyncAt: ""
            };
            this.plugin.engine.clearCryptoCache();
            await this.plugin.savePluginData();
            this.plugin.restartWatcher();
            new Notice("Disconnected from remote vault. Local files are untouched.");
            this.display();
          })
        );
      }

      if (s.vaultId && this.plugin.engine.lastError) {
        const errSetting = new Setting(containerEl)
          .setName("Last sync error")
          .setDesc(this.plugin.engine.lastError);
        if (this.plugin.engine.lastError.toLowerCase().includes("rollback") ||
            this.plugin.engine.lastError.toLowerCase().includes("diverged")) {
          const recover = async (preferLocal: boolean): Promise<void> => {
            this.plugin.engine.resetBaseline(preferLocal);
            await this.plugin.savePluginData();
            await this.plugin.triggerSync(true);
            this.display();
          };
          errSetting.setDesc(
            `${this.plugin.engine.lastError} After a server restore, first use "Keep This Device's Version" on the device with your newest notes, then "Merge With Server" on the others. Merging keeps the server version of diverging notes and saves yours as conflict copies.`
          );
          errSetting.addButton((btn) =>
            btn.setButtonText("Keep This Device's Version").setCta().onClick(() => recover(true))
          );
          errSetting.addButton((btn) =>
            btn.setButtonText("Merge With Server").setWarning().onClick(() => recover(false))
          );
        }
        if (this.plugin.engine.needsPlaintextConfirmation) {
          errSetting.addButton((btn) =>
            btn.setButtonText("Sync Unencrypted...").setWarning().onClick(() => {
              new ConfirmPlaintextModal(this.app, s.vaultId, () =>
                this.connectAndSyncVault(s.vaultId, true)
              ).open();
            })
          );
        }
      }

      const oversized = this.plugin.engine.lastSummary?.oversizedFiles ?? [];
      if (oversized.length > 0) {
        const srvBytes = this.plugin.engine.lastSummary?.serverMaxBlobBytes;
        const limitLabel = srvBytes
          ? `${s.maxNonTextMB} MB attachment / ${Math.round((srvBytes / (1024 * 1024)) * 10) / 10} MB server limit`
          : `${s.maxNonTextMB} MB limit`;
        new Setting(containerEl)
          .setName(`Skipped oversized files (${oversized.length})`)
          .setDesc(
            `Exceeded ${limitLabel} (kept locally, not deleted on server): ${oversized.slice(0, 5).join(", ")}${oversized.length > 5 ? ` (+${oversized.length - 5} more)` : ""}`
          );
      }

      const oversizedRemote = this.plugin.engine.lastSummary?.oversizedRemoteFiles ?? [];
      if (oversizedRemote.length > 0) {
        new Setting(containerEl)
          .setName(`Remote files too large for this device (${oversizedRemote.length})`)
          .setDesc(
            `Not downloaded, and any older local copy is left as is. Raise "Max non-text file size" to sync them: ${oversizedRemote.slice(0, 5).join(", ")}${oversizedRemote.length > 5 ? ` (+${oversizedRemote.length - 5} more)` : ""}`
          );
      }

      const listEl = containerEl.createDiv({ cls: "self-sync-vault-list" });
      const orderedVaults = [...this.remoteVaults].sort((a, b) => {
        const score = (v: VaultSummary) =>
          s.vaultId === v.vault_id ? 0 : v.vault_id === localVaultName ? 1 : 2;
        return score(a) - score(b);
      });
      for (const v of orderedVaults) {
        const isCurrent = s.vaultId === v.vault_id;
        const isNameMatch = v.vault_id === localVaultName;
        const row = listEl.createDiv({
          cls: `self-sync-vault-card${isCurrent ? " is-active" : ""}`
        });

        const info = row.createDiv();
        const titleRow = info.createDiv({ cls: "self-sync-vault-title" });
        titleRow.createEl("strong", { text: v.vault_id });
        if (v.encryption_mode === "aes-256-gcm") {
          titleRow.createSpan({ cls: "self-sync-badge is-subtle", text: "E2EE" });
        } else {
          titleRow.createSpan({ cls: "self-sync-badge is-subtle", text: "Plaintext" });
        }
        if (isCurrent) {
          titleRow.createSpan({ cls: "self-sync-badge", text: "Connected" });
        } else if (isNameMatch) {
          titleRow.createSpan({ cls: "self-sync-badge is-subtle", text: "Name Match" });
        }
        info.createDiv({
          cls: "self-sync-history-meta",
          text: `${v.file_count} files | rev ${v.latest_rev}${v.last_device_id ? ` | ${v.last_device_id}` : ""} | ${v.updated_at}`
        });

        const actions = row.createDiv({ cls: "self-sync-history-actions" });
        if (isCurrent) {
          const syncBtn = actions.createEl("button", { text: "Sync Now", cls: "mod-cta" });
          syncBtn.addEventListener("click", async () => {
            syncBtn.disabled = true;
            await this.plugin.triggerSync(true);
            await this.fetchRemoteVaults(true);
            this.display();
          });
        } else {
          const connectBtn = actions.createEl("button", { text: "Connect & Sync", cls: "mod-cta" });
          const connect = async (allowPlaintext: boolean): Promise<void> => {
            const localCount = this.app.vault.getFiles().length;
            const nameMismatch = !isNameMatch;
            if (nameMismatch || (localCount > 0 && v.file_count > 0)) {
              new ConfirmMergeModal(this.app, {
                localVaultName,
                localFileCount: localCount,
                remoteVaultId: v.vault_id,
                remoteFileCount: v.file_count,
                nameMismatch,
                onConfirm: async () => {
                  await this.connectAndSyncVault(v.vault_id, allowPlaintext);
                }
              }).open();
              return;
            }
            connectBtn.disabled = true;
            await this.connectAndSyncVault(v.vault_id, allowPlaintext);
          };
          connectBtn.addEventListener("click", async () => {
            const expectsE2EE = s.encryptionPassphrase !== "" || s.encryptionMode === "aes-256-gcm";
            if (v.encryption_mode !== "aes-256-gcm" && expectsE2EE) {
              new ConfirmPlaintextModal(this.app, v.vault_id, () => connect(true)).open();
              return;
            }
            await connect(false);
          });

          const isConfirming = this.pendingDeleteVault === v.vault_id;
          const delBtn = actions.createEl("button", {
            text: isConfirming ? "Confirm Disconnect" : "Disconnect",
            cls: isConfirming ? "mod-warning" : ""
          });
          delBtn.addEventListener("click", async () => {
            if (!isConfirming) {
              this.pendingDeleteVault = v.vault_id;
              this.display();
              return;
            }
            try {
              delBtn.disabled = true;
              await this.plugin.engine.buildClient().disconnectVault(v.vault_id);
              this.pendingDeleteVault = null;
              new Notice(`Disconnected sync for "${v.vault_id}" (Git history retained 30 days on server).`);
              await this.fetchRemoteVaults(true);
              this.display();
            } catch (err) {
              new Notice(`Disconnect failed: ${err instanceof Error ? err.message : String(err)}`, 6000);
              this.pendingDeleteVault = null;
              this.display();
            }
          });
        }
      }

      const localExistsOnServer = this.remoteVaults.some((v) => v.vault_id === localVaultName);
      if (!localExistsOnServer) {
        const useE2EE = this.serverRequiresE2EE || s.encryptionMode === "aes-256-gcm";
        new Setting(containerEl)
          .setName(`Register local vault "${localVaultName}"`)
          .setDesc(
            useE2EE
              ? "Registers this vault with zero-knowledge AES-256-GCM encryption (filenames + content encrypted locally). Set your Encryption Passphrase below first."
              : "Register this vault on the server using its local folder name (re-registering within 30 days of disconnect resumes its Git history)."
          )
          .addButton((btn) =>
            btn.setButtonText(`Add "${localVaultName}" and Upload`).setCta().onClick(async () => {
              try {
                btn.disabled = true;
                let regOpts = undefined;
                if (useE2EE) {
                  if (!s.encryptionPassphrase || s.encryptionPassphrase.length < 8) {
                    btn.disabled = false;
                    new Notice("Set an Encryption Passphrase (at least 8 characters) under Zero-Knowledge Encryption below first.", 6000);
                    return;
                  }
                  const params = await createNewVaultCryptoParamsAsync(s.encryptionPassphrase);
                  regOpts = {
                    encryption_mode: params.encryption_mode,
                    kdf_salt: params.kdf_salt,
                    key_check: params.key_check
                  };
                }
                const reg = await this.plugin.engine.buildClient().registerVault(localVaultName, regOpts);
                if (reg.resumed_git_archive) {
                  new Notice(`Resumed retained Git history for "${localVaultName}". Uploading current notes...`);
                }
                // Registering in plaintext here is the user's explicit choice of encryption mode.
                await this.connectAndSyncVault(localVaultName, !useE2EE);
              } catch (err) {
                btn.disabled = false;
                new Notice(`Register failed: ${err instanceof Error ? err.message : String(err)}`, 6000);
              }
            })
          );
      }
    }

    // =========================================================================
    // 1b. Zero-Knowledge End-to-End Encryption (E2EE)
    // =========================================================================
    containerEl.createEl("h3", { text: "Zero-Knowledge Encryption (E2EE)" });

    new Setting(containerEl)
      .setName("Encryption mode for new vaults")
      .setDesc(
        this.serverRequiresE2EE
          ? "Enforced by server policy (REQUIRE_E2EE=true): both file contents and filenames are encrypted locally with AES-256-GCM before upload."
          : "Choose aes-256-gcm to encrypt both file contents and filenames on your device before upload (server never sees plaintext)."
      )
      .addDropdown((dd) => {
        if (!this.serverRequiresE2EE) {
          dd.addOption("none", "none (transport encryption only)");
        }
        dd.addOption("aes-256-gcm", "aes-256-gcm (zero-knowledge E2EE)");
        dd.setValue(this.serverRequiresE2EE ? "aes-256-gcm" : s.encryptionMode);
        dd.setDisabled(this.serverRequiresE2EE);
        dd.onChange(async (val) => {
          s.encryptionMode = val as EncryptionMode;
          await this.plugin.savePluginData();
          this.display();
        });
      });

    new Setting(containerEl)
      .setName("Encryption passphrase")
      .setDesc(
        "Stays strictly on your devices (never sent to the server). Use a strong passphrase (12+ characters recommended, minimum 8) and enter the same passphrase on all your devices. Warning: lost passphrases cannot be recovered."
      )
      .addText((text) => {
        text.inputEl.type = "password";
        text
          .setPlaceholder("Minimum 8 characters")
          .setValue(s.encryptionPassphrase)
          .onChange(async (val) => {
            s.encryptionPassphrase = val;
            this.plugin.engine.clearCryptoCache();
            await this.plugin.savePluginData();
          });
      });

    // =========================================================================
    // 2. Device Registration (6-Digit Code / Pairing Ticket)
    // =========================================================================
    containerEl.createEl("h3", { text: "Device Registration" });

    const currentPlatform = Platform.isIosApp
      ? "ios"
      : Platform.isAndroidApp
        ? "android"
        : Platform.isWin
          ? "win"
          : Platform.isMacOS
            ? "mac"
            : "linux";

    let qrOrCodeInput = "";
    new Setting(containerEl)
      .setName("Register with pairing code or ticket")
      .setDesc(
        "Generate a code in the server Web Console (6-digit or 8-character). Paste a ticket (sdspair://v1/...) to auto-fill Server URL, or enter the code directly if Server URL is already set."
      )
      .addText((text) => {
        text.setPlaceholder("482915, ABCD-EFGH, or sdspair://v1/...");
        text.onChange((val) => {
          qrOrCodeInput = val;
        });
      })
      .addButton((btn) =>
        btn.setButtonText("Register Device").setCta().onClick(async () => {
          try {
            const raw = qrOrCodeInput.trim();
            if (!raw) {
              new Notice("Enter a pairing code or paste an sdspair://v1/... ticket.");
              return;
            }
            let targetUrl = s.serverUrl.trim();
            let code = "";
            if (raw.startsWith(PAIR_TICKET_PREFIX)) {
              const ticket = decodePairTicket(raw);
              targetUrl = ticket.url;
              code = ticket.code;
            } else {
              code = normalizePairingCode(raw);
              if (!isValidPairingCode(code)) {
                new Notice("Enter a valid 6-digit or 8-character pairing code, or an sdspair://v1/... ticket.", 5000);
                return;
              }
              if (!targetUrl) {
                new Notice("Set Server URL below before registering with a pairing code.", 5000);
                return;
              }
            }

            btn.disabled = true;
            const claimed = await claimPairingCode(
              targetUrl,
              code,
              s.deviceId || `${currentPlatform}-device`,
              currentPlatform,
              createObsidianTransport()
            );
            s.serverUrl = targetUrl;
            s.authToken = claimed.auth_token;
            s.deviceId = claimed.device.id;
            if (claimed.require_e2ee) {
              s.encryptionMode = "aes-256-gcm";
            }
            await this.plugin.savePluginData();

            await this.fetchRemoteVaults(false);
            new Notice(
              `Registered device "${claimed.device.name}". Select a vault under Remote Vaults above.`,
              6000
            );
            this.display();
          } catch (err) {
            new Notice(`Registration failed: ${err instanceof Error ? err.message : String(err)}`, 6000);
            btn.disabled = false;
          }
        })
      );

    let importCodeInput = "";
    new Setting(containerEl)
      .setName("Import configuration string")
      .setDesc("Reuse an exported obsync://v1/... string including server URL, token, and filter preferences.")
      .addText((text) => {
        text.setPlaceholder("obsync://v1/...");
        text.onChange((val) => {
          importCodeInput = val;
        });
      })
      .addButton((btn) =>
        btn.setButtonText("Apply").onClick(async () => {
          try {
            const payload = decodePairingCode(importCodeInput);
            s.serverUrl = payload.serverUrl;
            s.authToken = payload.authToken;
            s.syncNonTextFiles = payload.syncNonTextFiles;
            s.maxNonTextMB = payload.maxNonTextMB;
            s.syncObsidianConfig = payload.syncObsidianConfig;
            s.customIgnorePatterns = payload.customIgnorePatterns;
            await this.plugin.savePluginData();

            await this.fetchRemoteVaults(false);
            if (!this.loadError) {
              new Notice(`Connected to server (${this.remoteVaults.length} vault(s) available).`, 5000);
            }
            this.display();
          } catch (err) {
            new Notice(`Import failed: ${err instanceof Error ? err.message : String(err)}`, 5000);
          }
        })
      );

    new Setting(containerEl)
      .setName("Export current configuration string")
      .setDesc("Copies current server URL, token, and filter rules. For separate revocable tokens per device, use the server Web Console.")
      .addButton((btn) =>
        btn.setButtonText("Copy Config String").onClick(async () => {
          try {
            const code = encodePairingCode(buildPairingPayload(s));
            this.exportedCode = code;
            try {
              await navigator.clipboard.writeText(code);
              new Notice("Configuration string copied to clipboard.");
            } catch {
              new Notice("Configuration string generated below.");
            }
            this.display();
          } catch (err) {
            new Notice(err instanceof Error ? err.message : String(err), 5000);
          }
        })
      );

    if (this.exportedCode) {
      new Setting(containerEl)
        .setName("Exported configuration (keep private)")
        .addTextArea((area) => {
          area.setValue(this.exportedCode);
          area.inputEl.rows = 3;
          area.inputEl.readOnly = true;
          area.inputEl.style.width = "100%";
        });
    }

    // =========================================================================
    // 3. Server Connection
    // =========================================================================
    containerEl.createEl("h3", { text: "Server Connection" });

    new Setting(containerEl)
      .setName("Server URL")
      .setDesc("HTTPS endpoint of your sync server (e.g. https://self-devices-sync.your-tailnet.ts.net)")
      .addText((text) =>
        text
          .setPlaceholder("https://self-devices-sync.your-tailnet.ts.net")
          .setValue(s.serverUrl)
          .onChange(async (val) => {
            s.serverUrl = val.trim();
            await this.plugin.savePluginData();
          })
      );

    new Setting(containerEl)
      .setName("Bearer Auth Token")
      .setDesc("Device token (sds_dev_...) issued during registration, or server master token.")
      .addText((text) => {
        text.inputEl.type = "password";
        text
          .setPlaceholder("sds_dev_... or SYNC_AUTH_TOKEN")
          .setValue(s.authToken)
          .onChange(async (val) => {
            s.authToken = val.trim();
            await this.plugin.savePluginData();
          });
      });

    new Setting(containerEl)
      .setName("Test connection")
      .setDesc("Verify server reachability, authentication, and refresh the remote vault list.")
      .addButton((btn) =>
        btn.setButtonText("Test Connection").onClick(async () => {
          try {
            const client = this.plugin.engine.buildClient();
            const ping = await client.ping();
            this.remoteVaults = await client.listVaults();
            this.loadError = "";
            new Notice(
              `Connected to server v${ping.version} (git mirror: ${ping.git_mirror_enabled ? "enabled" : "disabled"}, vaults: ${this.remoteVaults.length})`
            );
            this.display();
          } catch (err) {
            new Notice(`Connection failed: ${err instanceof Error ? err.message : String(err)}`, 6000);
          }
        })
      );

    new Setting(containerEl)
      .setName("Device ID")
      .setDesc("Identifier recorded in commit history and conflict copy filenames.")
      .addText((text) =>
        text
          .setPlaceholder("win-laptop")
          .setValue(s.deviceId)
          .onChange(async (val) => {
            s.deviceId = val.trim() || "device";
            await this.plugin.savePluginData();
          })
      );

    // =========================================================================
    // 4. File Scope & Filters
    // =========================================================================
    containerEl.createEl("h3", { text: "File Scope & Filters" });

    new Setting(containerEl)
      .setName("Sync non-text files")
      .setDesc("Disabled by default (syncs .md, .canvas, .txt, and other plain-text files only). Enable to include images, PDFs, and binary attachments.")
      .addToggle((toggle) =>
        toggle.setValue(s.syncNonTextFiles).onChange(async (val) => {
          s.syncNonTextFiles = val;
          this.plugin.engine.markLocalDirty();
          await this.plugin.savePluginData();
          this.display();
        })
      );

    if (s.syncNonTextFiles) {
      new Setting(containerEl)
        .setName("Max non-text file size (MB)")
        .setDesc("Binary files larger than this limit are skipped.")
        .addText((text) =>
          text.setValue(String(s.maxNonTextMB)).onChange(async (val) => {
            const parsed = Number(val);
            if (!Number.isNaN(parsed) && parsed > 0) {
              s.maxNonTextMB = parsed;
              this.plugin.engine.markLocalDirty();
              await this.plugin.savePluginData();
            }
          })
        );
    }

    new Setting(containerEl)
      .setName("Sync .obsidian configuration directory")
      .setDesc("Disabled by default. When enabled, workspace*.json and this plugin's own state file remain excluded.")
      .addToggle((toggle) =>
        toggle.setValue(s.syncObsidianConfig).onChange(async (val) => {
          s.syncObsidianConfig = val;
          this.plugin.engine.markLocalDirty();
          await this.plugin.savePluginData();
        })
      );

    new Setting(containerEl)
      .setName("Custom ignore patterns")
      .setDesc("One pattern per line. Supports folder prefixes (e.g. Private/) and wildcards (e.g. *.tmp).")
      .addTextArea((area) => {
        area
          .setPlaceholder("Private/\n*.tmp")
          .setValue(s.customIgnorePatterns.join("\n"))
          .onChange(async (val) => {
            s.customIgnorePatterns = val
              .split(/\r?\n/)
              .map((line) => line.trim())
              .filter(Boolean);
            this.plugin.engine.markLocalDirty();
            await this.plugin.savePluginData();
          });
        area.inputEl.rows = 3;
      });

    // =========================================================================
    // 5. Sync Schedule & Diagnostics
    // =========================================================================
    containerEl.createEl("h3", { text: "Sync Schedule & Maintenance" });

    new Setting(containerEl)
      .setName("Auto-sync on edit")
      .setDesc("Automatically sync after local file changes settle.")
      .addToggle((toggle) =>
        toggle.setValue(s.autoSyncOnEdit).onChange(async (val) => {
          s.autoSyncOnEdit = val;
          await this.plugin.savePluginData();
        })
      );

    new Setting(containerEl)
      .setName("Edit debounce delay (seconds)")
      .addText((text) =>
        text.setValue(String(s.debounceSeconds)).onChange(async (val) => {
          const parsed = Number(val);
          if (!Number.isNaN(parsed) && parsed >= 1) {
            s.debounceSeconds = parsed;
            await this.plugin.savePluginData();
          }
        })
      );

    new Setting(containerEl)
      .setName("Background poll interval (seconds, 0 to disable)")
      .setDesc("Periodically check the server for updates from other devices.")
      .addText((text) =>
        text.setValue(String(s.pollIntervalSeconds)).onChange(async (val) => {
          const parsed = Number(val);
          if (!Number.isNaN(parsed) && parsed >= 0) {
            s.pollIntervalSeconds = parsed;
            await this.plugin.savePluginData();
            this.plugin.resetPollTimer();
          }
        })
      );

    new Setting(containerEl)
      .setName("Instant updates from other devices")
      .setDesc(
        "Keep a connection to the server open so changes arrive within seconds instead of at the next poll. Needs a server that supports it and a poll interval above 0. On mobile, only while Obsidian is on screen."
      )
      .addToggle((toggle) =>
        toggle.setValue(s.instantUpdates).onChange(async (val) => {
          s.instantUpdates = val;
          await this.plugin.savePluginData();
          this.plugin.restartWatcher();
        })
      );

    // Encryption mode is configured in the Zero-Knowledge Encryption section above.

    const diagLines: string[] = [
      `Base rev: ${this.plugin.data.state.baseRev}`,
      `Last sync: ${this.plugin.data.state.lastSyncAt || "never"}`
    ];
    if (this.plugin.engine.lastSummary) {
      const sum = this.plugin.engine.lastSummary;
      diagLines.push(
        `Scan: local ${sum.localScanned} (skipped ${sum.localSkipped}), remote ${sum.remoteActive}`
      );
    }
    if (this.plugin.engine.lastError) {
      diagLines.push(`Last error: ${this.plugin.engine.lastError}`);
    }

    new Setting(containerEl)
      .setName("Diagnostics & maintenance")
      .setDesc(diagLines.join(" | "))
      .addButton((btn) =>
        btn.setButtonText("Run Server GC").onClick(async () => {
          try {
            btn.disabled = true;
            const rep = await this.plugin.engine.buildClient().runGC(false);
            const kb = (rep.freed_bytes / 1024).toFixed(1);
            new Notice(`GC complete: scanned ${rep.scanned} blobs, removed ${rep.deleted} orphans (${kb} KB freed).`);
          } catch (err) {
            new Notice(`GC failed (requires admin token or Web Console): ${err instanceof Error ? err.message : String(err)}`, 6000);
          } finally {
            btn.disabled = false;
          }
        })
      )
      .addButton((btn) =>
        btn.setButtonText("Reset Local State").setWarning().onClick(async () => {
          this.plugin.data.state = {
            baseRev: 0,
            baseManifest: {},
            hashCache: {},
            lastSyncAt: ""
          };
          await this.plugin.savePluginData();
          new Notice("Local sync cache reset. Next sync will perform a full 3-way comparison.");
          this.display();
        })
      );
  }
}
