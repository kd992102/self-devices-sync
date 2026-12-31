import { App, Modal } from "obsidian";

export interface ConfirmMergeOptions {
  localVaultName: string;
  localFileCount: number;
  remoteVaultId: string;
  remoteFileCount: number;
  nameMismatch: boolean;
  onConfirm: () => Promise<void>;
}

/**
 * Shown before connecting to a remote vault when either:
 *  - local vault folder name differs from remote vault ID (prevents accidental sync of wrong vault)
 *  - both local and remote vaults already contain files (explicit 3-way merge confirmation)
 */
export class ConfirmMergeModal extends Modal {
  constructor(app: App, private readonly opts: ConfirmMergeOptions) {
    super(app);
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("h3", {
      text: this.opts.nameMismatch
        ? "Confirm Connection to Different Vault Name"
        : "Confirm Initial Vault Merge"
    });

    if (this.opts.nameMismatch) {
      const warn = contentEl.createDiv({ cls: "self-sync-warning-box" });
      warn.createEl("strong", { text: "Vault Name Mismatch" });
      warn.createEl("p", {
        text: `Local vault folder is "${this.opts.localVaultName}", but you selected remote vault "${this.opts.remoteVaultId}". Syncing will pull files from "${this.opts.remoteVaultId}" into "${this.opts.localVaultName}".`
      });
    }

    contentEl.createEl("p", {
      text: `Local folder "${this.opts.localVaultName}": ${this.opts.localFileCount} file(s) | Remote vault "${this.opts.remoteVaultId}": ${this.opts.remoteFileCount} file(s).`
    });

    const ul = contentEl.createEl("ul");
    if (this.opts.localFileCount === 0 && this.opts.remoteFileCount > 0) {
      ul.createEl("li", {
        text: `All ${this.opts.remoteFileCount} file(s) from "${this.opts.remoteVaultId}" will be downloaded into this local folder.`
      });
    } else {
      ul.createEl("li", { text: "Identical files converge automatically without duplicates." });
      ul.createEl("li", { text: "Files unique to either side are copied to the other." });
      ul.createEl("li", {
        text: "Conflicting edits are never overwritten silently; local versions are saved as separate (conflict-...) copies."
      });
    }

    const btnRow = contentEl.createDiv({ cls: "self-sync-history-actions" });
    btnRow.style.marginTop = "16px";
    btnRow.style.justifyContent = "flex-end";

    const cancelBtn = btnRow.createEl("button", { text: "Cancel" });
    cancelBtn.addEventListener("click", () => this.close());

    const confirmBtn = btnRow.createEl("button", {
      text: this.opts.nameMismatch ? "Confirm & Sync Anyway" : "Merge & Sync",
      cls: "mod-cta"
    });
    confirmBtn.addEventListener("click", async () => {
      confirmBtn.disabled = true;
      this.close();
      await this.opts.onConfirm();
    });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}

/** Shown before a device that is set up for E2EE syncs with a vault stored unencrypted on the server. */
export class ConfirmPlaintextModal extends Modal {
  constructor(
    app: App,
    private readonly vaultId: string,
    private readonly onConfirm: () => Promise<void>
  ) {
    super(app);
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: "Sync Without Encryption?" });

    const warn = contentEl.createDiv({ cls: "self-sync-warning-box" });
    warn.createEl("strong", { text: "This vault is not end-to-end encrypted" });
    warn.createEl("p", {
      text: `"${this.vaultId}" is stored as plaintext on the server, but this device is set up for end-to-end encryption. If you continue, the server can read your notes and filenames.`
    });
    contentEl.createEl("p", {
      text: "If this vault used to be encrypted, cancel and check the server first."
    });

    const btnRow = contentEl.createDiv({ cls: "self-sync-history-actions" });
    btnRow.style.marginTop = "16px";
    btnRow.style.justifyContent = "flex-end";
    btnRow.createEl("button", { text: "Cancel", cls: "mod-cta" }).addEventListener("click", () => this.close());
    btnRow.createEl("button", { text: "Sync Unencrypted", cls: "mod-warning" }).addEventListener("click", async () => {
      this.close();
      await this.onConfirm();
    });
  }

  onClose(): void {
    this.contentEl.empty();
  }
}
