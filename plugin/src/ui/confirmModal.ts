import { App, Modal } from "obsidian";

export interface ConfirmMergeOptions {
  localVaultName: string;
  localFileCount: number;
  remoteVaultId: string;
  remoteFileCount: number;
  onConfirm: () => Promise<void>;
}

/**
 * Shown when connecting a non-empty local vault to a non-empty remote vault
 * so users explicitly confirm the initial 3-way merge.
 */
export class ConfirmMergeModal extends Modal {
  constructor(app: App, private readonly opts: ConfirmMergeOptions) {
    super(app);
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("h3", { text: "Confirm Initial Vault Merge" });
    contentEl.createEl("p", {
      text: `Local folder "${this.opts.localVaultName}" has ${this.opts.localFileCount} file(s), and remote vault "${this.opts.remoteVaultId}" already has ${this.opts.remoteFileCount} file(s).`
    });

    const ul = contentEl.createEl("ul");
    ul.createEl("li", { text: "Identical files converge automatically without duplicates." });
    ul.createEl("li", { text: "Files unique to either side are copied to the other." });
    ul.createEl("li", { text: "Conflicting edits are never overwritten silently; local versions are saved as separate (conflict-...) copies." });

    const btnRow = contentEl.createDiv({ cls: "self-sync-history-actions" });
    btnRow.style.marginTop = "16px";
    btnRow.style.justifyContent = "flex-end";

    const cancelBtn = btnRow.createEl("button", { text: "Cancel" });
    cancelBtn.addEventListener("click", () => this.close());

    const confirmBtn = btnRow.createEl("button", { text: "Merge & Sync", cls: "mod-cta" });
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
