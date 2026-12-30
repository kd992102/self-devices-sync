import { describe, expect, it } from "vitest";
import { buildConflictPath, planSync } from "./planner";
import { BaseFileRecord, LocalFileSnapshot, RemoteFileEntry } from "./types";

const fixedDate = new Date("2026-12-29T02:30:45Z");

function baseRec(path: string, hash: string): BaseFileRecord {
  return { path, hash, size: 10, mtimeMs: 1000, isText: true, encryption: "none" };
}

function localRec(path: string, hash: string): LocalFileSnapshot {
  return { path, hash, size: 10, mtimeMs: 2000, isText: true };
}

function remoteRec(path: string, hash: string, deleted = false): RemoteFileEntry {
  return {
    path,
    hash: deleted ? "" : hash,
    size: deleted ? 0 : 10,
    mtime_ms: 2000,
    deleted,
    encryption: "none",
    is_text: true,
    updated_rev: 2
  };
}

describe("planSync (3-way sync planner)", () => {
  it("uploads local-only additions and modifications", () => {
    const base = { "a.md": baseRec("a.md", "h1") };
    const local = {
      "a.md": localRec("a.md", "h2"),
      "new.md": localRec("new.md", "hNew")
    };
    const remote = { "a.md": remoteRec("a.md", "h1") };

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.uploads.map((u) => u.path)).toEqual(["a.md", "new.md"]);
    expect(plan.downloads).toEqual([]);
    expect(plan.conflicts).toEqual([]);
  });

  it("downloads remote-only additions and modifications", () => {
    const base = { "a.md": baseRec("a.md", "h1") };
    const local = { "a.md": localRec("a.md", "h1") };
    const remote = {
      "a.md": remoteRec("a.md", "h2"),
      "from-phone.md": remoteRec("from-phone.md", "hPhone")
    };

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.downloads.map((d) => d.path)).toEqual(["a.md", "from-phone.md"]);
    expect(plan.uploads).toEqual([]);
    expect(plan.conflicts).toEqual([]);
  });

  it("propagates deletions cleanly when the other side is unchanged", () => {
    const base = {
      "del-local.md": baseRec("del-local.md", "h1"),
      "del-remote.md": baseRec("del-remote.md", "h2")
    };
    const local = {
      "del-remote.md": localRec("del-remote.md", "h2")
    };
    const remote = {
      "del-local.md": remoteRec("del-local.md", "h1"),
      "del-remote.md": remoteRec("del-remote.md", "", true)
    };

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.deleteRemote).toEqual(["del-local.md"]);
    expect(plan.deleteLocal).toEqual(["del-remote.md"]);
    expect(plan.conflicts).toEqual([]);
  });

  it("converges without conflict when both sides make identical edits", () => {
    const base = { "same.md": baseRec("same.md", "h1") };
    const local = { "same.md": localRec("same.md", "hSame") };
    const remote = { "same.md": remoteRec("same.md", "hSame") };

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.conflicts).toEqual([]);
    expect(plan.uploads).toEqual([]);
    expect(plan.downloads).toEqual([]);
    expect(plan.converged.map((c) => c.path)).toEqual(["same.md"]);
  });

  it("creates conflict copy when both sides modify the same file differently", () => {
    const base = { "Notes/doc.md": baseRec("Notes/doc.md", "hBase") };
    const local = { "Notes/doc.md": localRec("Notes/doc.md", "hLocal") };
    const remote = { "Notes/doc.md": remoteRec("Notes/doc.md", "hRemote") };

    const plan = planSync(base, local, remote, "android-phone", fixedDate);
    expect(plan.conflicts).toHaveLength(1);
    expect(plan.conflicts[0].path).toBe("Notes/doc.md");
    expect(plan.conflicts[0].conflictCopyPath).toBe("Notes/doc (conflict-android-phone-20261229-023045).md");
  });

  it("never loses data on edit-vs-delete conflicts", () => {
    const base = {
      "local-edited-remote-deleted.md": baseRec("local-edited-remote-deleted.md", "h1"),
      "local-deleted-remote-edited.md": baseRec("local-deleted-remote-edited.md", "h2")
    };
    const local = {
      "local-edited-remote-deleted.md": localRec("local-edited-remote-deleted.md", "h1-new")
    };
    const remote = {
      "local-edited-remote-deleted.md": remoteRec("local-edited-remote-deleted.md", "", true),
      "local-deleted-remote-edited.md": remoteRec("local-deleted-remote-edited.md", "h2-new")
    };

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.uploads.map((u) => u.path)).toEqual(["local-edited-remote-deleted.md"]);
    expect(plan.downloads.map((d) => d.path)).toEqual(["local-deleted-remote-edited.md"]);
    expect(plan.deleteLocal).toEqual([]);
    expect(plan.deleteRemote).toEqual([]);
  });

  it("formats conflict path for files without extension", () => {
    expect(buildConflictPath("folder/LICENSE", "mac_1", fixedDate)).toBe(
      "folder/LICENSE (conflict-mac_1-20261229-023045)"
    );
  });

  it("re-uploads instead of deleting local file when remote lacks both record and deletion tombstone", () => {
    const base = { "new-after-backup.md": baseRec("new-after-backup.md", "h1") };
    const local = { "new-after-backup.md": localRec("new-after-backup.md", "h1") };
    const remote = {};

    const plan = planSync(base, local, remote, "win-1", fixedDate);
    expect(plan.deleteLocal).toEqual([]);
    expect(plan.uploads.map((u) => u.path)).toEqual(["new-after-backup.md"]);
  });

  it("never deletes oversized attachments that exist locally in excludedLocalPaths", () => {
    const base = { "Assets/report.pdf": baseRec("Assets/report.pdf", "hOld") };
    const local = {}; // excluded during local scan because it grew over maxNonTextMB
    const remote = { "Assets/report.pdf": remoteRec("Assets/report.pdf", "hOld") };

    const plan = planSync(base, local, remote, "win-1", fixedDate, new Set(["Assets/report.pdf"]));
    expect(plan.deleteRemote).toEqual([]);
    expect(plan.deleteLocal).toEqual([]);
    expect(plan.downloads).toEqual([]);
    expect(plan.uploads).toEqual([]);
  });
});
