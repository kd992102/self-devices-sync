import { describe, expect, it } from "vitest";
import { evaluateSyncFilter, isTextExtension, normalizePath } from "./filter";
import { SyncFilterOptions } from "./types";

const defaultOpts: SyncFilterOptions = {
  syncNonTextFiles: false,
  syncObsidianConfig: false,
  maxNonTextBytes: 20 * 1024 * 1024,
  customIgnorePatterns: ["Private/", "*.tmp"]
};

describe("SyncFilter", () => {
  it("normalizes Windows paths and detects text extensions", () => {
    expect(normalizePath("Notes\\daily\\2026.md")).toBe("Notes/daily/2026.md");
    expect(isTextExtension("Notes/hello.MD")).toBe(true);
    expect(isTextExtension("board.canvas")).toBe(true);
    expect(isTextExtension("Assets/pic.png")).toBe(false);
    expect(isTextExtension("Docs/paper.pdf")).toBe(false);
  });

  it("includes plain text notes by default and excludes non-text files", () => {
    expect(evaluateSyncFilter("Notes/hello.md", 120, defaultOpts).include).toBe(true);
    expect(evaluateSyncFilter("Assets/pic.png", 1200, defaultOpts)).toEqual({
      include: false,
      isText: false,
      reason: "non-text-disabled"
    });
  });

  it("allows non-text files when syncNonTextFiles is enabled and within size limit", () => {
    const opts: SyncFilterOptions = {
      ...defaultOpts,
      syncNonTextFiles: true,
      maxNonTextBytes: 1024
    };
    expect(evaluateSyncFilter("Assets/pic.png", 512, opts)).toEqual({
      include: true,
      isText: false
    });
    expect(evaluateSyncFilter("Assets/huge.pdf", 2048, opts)).toEqual({
      include: false,
      isText: false,
      reason: "non-text-too-large"
    });
  });

  it("excludes .obsidian by default, and still protects workspace & own plugin state when enabled", () => {
    expect(evaluateSyncFilter(".obsidian/app.json", 50, defaultOpts).include).toBe(false);

    const enabledOpts: SyncFilterOptions = { ...defaultOpts, syncObsidianConfig: true };
    expect(evaluateSyncFilter(".obsidian/app.json", 50, enabledOpts).include).toBe(true);
    expect(evaluateSyncFilter(".obsidian/workspace.json", 50, enabledOpts).include).toBe(false);
    expect(evaluateSyncFilter(".obsidian/workspace-mobile.json", 50, enabledOpts).include).toBe(false);
    expect(evaluateSyncFilter(".obsidian/plugins/self-devices-sync/data.json", 50, enabledOpts).include).toBe(false);
    expect(
      evaluateSyncFilter(".obsidian/plugins/custom-sync-id/data.json", 50, {
        ...enabledOpts,
        pluginId: "custom-sync-id"
      }).include
    ).toBe(false);
  });

  it("always excludes .git, .trash, system junk, and custom ignore patterns", () => {
    expect(evaluateSyncFilter(".git/HEAD", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter(".GIT/config", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter("sub/.git/config", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter(".trash/old.md", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter("Notes/.DS_Store", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter("Private/diary.md", 20, defaultOpts).include).toBe(false);
    expect(evaluateSyncFilter("Notes/draft.tmp", 20, defaultOpts).include).toBe(false);
  });

  it("protects plugin data.json and workspace files when using a custom Obsidian configDir", () => {
    const customDisabled: SyncFilterOptions = {
      ...defaultOpts,
      syncObsidianConfig: false,
      configDir: ".obsidian-mobile"
    };
    expect(evaluateSyncFilter(".obsidian-mobile/app.json", 50, customDisabled).include).toBe(false);

    const customEnabled: SyncFilterOptions = {
      ...defaultOpts,
      syncObsidianConfig: true,
      configDir: ".obsidian-mobile"
    };
    expect(evaluateSyncFilter(".obsidian-mobile/app.json", 50, customEnabled).include).toBe(true);
    expect(evaluateSyncFilter(".obsidian-mobile/workspace.json", 50, customEnabled).include).toBe(false);
    expect(evaluateSyncFilter(".obsidian-mobile/workspace-mobile.json", 50, customEnabled).include).toBe(false);
    expect(
      evaluateSyncFilter(".obsidian-mobile/plugins/self-devices-sync/data.json", 50, customEnabled).include
    ).toBe(false);
    // Defense-in-depth: protects data.json even if configDir is not explicitly passed
    expect(
      evaluateSyncFilter(".other-config/plugins/self-devices-sync/data.json", 50, {
        ...defaultOpts,
        syncObsidianConfig: true
      }).include
    ).toBe(false);
  });
});
