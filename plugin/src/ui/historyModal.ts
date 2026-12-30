import { App, Modal, Notice } from "obsidian";
import { FileHistoryEntry } from "../core/types";
import type SelfHostedSyncPlugin from "../main";

export class FileHistoryModal extends Modal {
  constructor(
    app: App,
    private readonly plugin: SelfHostedSyncPlugin,
    private readonly filePath: string
  ) {
    super(app);
  }

  async onOpen(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: `Version History: ${this.filePath}` });

    const statusEl = contentEl.createEl("p", {
      cls: "self-sync-muted",
      text: "Loading version history..."
    });
    const listEl = contentEl.createDiv({ cls: "self-sync-history-list" });
    const previewEl = contentEl.createDiv({ cls: "self-sync-preview" });
    previewEl.style.display = "none";

    try {
      const res = await this.plugin.engine.getFileHistoryForPath(this.filePath, 30);
      if (!res.entries || res.entries.length === 0) {
        statusEl.setText("No version history found on server for this file.");
        return;
      }
      statusEl.setText(`Found ${res.entries.length} revision(s):`);

      for (const entry of res.entries) {
        this.renderEntry(listEl, previewEl, entry);
      }
    } catch (err) {
      statusEl.setText(`Failed to load history: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private renderEntry(listEl: HTMLElement, previewEl: HTMLElement, entry: FileHistoryEntry): void {
    const row = listEl.createDiv({ cls: "self-sync-history-item" });
    const info = row.createDiv();
    const encLabel = entry.encryption === "aes-256-gcm" ? " | E2EE" : "";
    info.createEl("strong", {
      text: `Rev ${entry.rev} — ${entry.op === "delete" ? "Deleted" : `${entry.size} bytes${encLabel}`}`
    });
    info.createDiv({
      cls: "self-sync-history-meta",
      text: `${entry.created_at} | ${entry.device_id}${entry.message ? ` | ${entry.message}` : ""}`
    });

    const actions = row.createDiv({ cls: "self-sync-history-actions" });
    if (entry.op === "upsert" && entry.hash) {
      if (entry.is_text || entry.encryption === "aes-256-gcm") {
        const previewBtn = actions.createEl("button", { text: "Preview" });
        previewBtn.addEventListener("click", async () => {
          try {
            const plain = await this.plugin.engine.downloadAndDecryptBlob(entry.hash, entry.encryption);
            previewEl.setText(new TextDecoder("utf-8").decode(plain));
            previewEl.style.display = "block";
          } catch (err) {
            new Notice(`Preview failed: ${err instanceof Error ? err.message : String(err)}`);
          }
        });
      }

      const restoreBtn = actions.createEl("button", { text: "Restore", cls: "mod-cta" });
      restoreBtn.addEventListener("click", async () => {
        try {
          restoreBtn.disabled = true;
          await this.plugin.engine.restoreFileVersion(this.filePath, entry.hash, entry.encryption);
          new Notice(`Restored ${this.filePath} to rev ${entry.rev} and synced.`);
          this.close();
        } catch (err) {
          restoreBtn.disabled = false;
          new Notice(`Restore failed: ${err instanceof Error ? err.message : String(err)}`, 6000);
        }
      });
    }
  }

  onClose(): void {
    this.contentEl.empty();
  }
}
