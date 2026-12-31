import { BaseFileRecord, LocalFileSnapshot, RemoteFileEntry } from "./types";

export interface ConflictAction {
  path: string;
  conflictCopyPath: string;
  local: LocalFileSnapshot;
  remote: RemoteFileEntry;
}

export interface SyncPlan {
  uploads: LocalFileSnapshot[];
  downloads: RemoteFileEntry[];
  deleteLocal: string[];
  deleteRemote: string[];
  conflicts: ConflictAction[];
  /** Paths already identical on both sides that only need local baseManifest updated */
  converged: RemoteFileEntry[];
}

export function buildConflictPath(filePath: string, deviceId: string, now: Date = new Date()): string {
  const safeDevice = (deviceId || "device").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 20) || "device";
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}-${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;

  const slashIdx = filePath.lastIndexOf("/");
  const dir = slashIdx >= 0 ? filePath.slice(0, slashIdx + 1) : "";
  const fileName = slashIdx >= 0 ? filePath.slice(slashIdx + 1) : filePath;
  const dotIdx = fileName.lastIndexOf(".");

  if (dotIdx > 0) {
    const stem = fileName.slice(0, dotIdx);
    const ext = fileName.slice(dotIdx);
    return `${dir}${stem} (conflict-${safeDevice}-${stamp})${ext}`;
  }
  return `${dir}${fileName} (conflict-${safeDevice}-${stamp})`;
}

/**
 * Pure 3-way sync planner comparing:
 *  - base:   last successfully synced manifest on this device
 *  - local:  current filtered files in local vault
 *  - remote: current filtered files from server manifest (including deleted tombstones)
 *
 * Safety invariant: NEVER silently discards a modification on either side.
 */
export function planSync(
  base: Record<string, BaseFileRecord>,
  local: Record<string, LocalFileSnapshot>,
  remote: Record<string, RemoteFileEntry>,
  deviceId: string,
  now: Date = new Date(),
  excludedPaths?: ReadonlySet<string>
): SyncPlan {
  const plan: SyncPlan = {
    uploads: [],
    downloads: [],
    deleteLocal: [],
    deleteRemote: [],
    conflicts: [],
    converged: []
  };

  const allPaths = new Set<string>([
    ...Object.keys(base),
    ...Object.keys(local),
    ...Object.keys(remote)
  ]);

  const sortedPaths = Array.from(allPaths).sort();

  for (const path of sortedPaths) {
    // Files that exist but are currently excluded on EITHER side (e.g. exceeded this device's
    // maxNonTextMB) must never be treated as deleted or missing: a remote version that is merely
    // too large for this device would otherwise be overwritten by the older local copy.
    if (excludedPaths?.has(path)) {
      continue;
    }

    const b = base[path];
    const l = local[path];
    const r = remote[path];
    const rActive = r && !r.deleted ? r : undefined;
    const rDeleted = Boolean(r && r.deleted);

    const localChanged = b
      ? (!l || l.hash !== b.hash)
      : Boolean(l);

    const remoteChanged = b
      ? (!rActive || rActive.hash !== b.hash)
      : Boolean(rActive);

    // 1. Neither changed
    if (!localChanged && !remoteChanged) {
      continue;
    }

    // 2. Only local changed
    if (localChanged && !remoteChanged) {
      if (l) {
        plan.uploads.push(l);
      } else if (b && rActive) {
        plan.deleteRemote.push(path);
      }
      continue;
    }

    // 3. Only remote changed
    if (!localChanged && remoteChanged) {
      if (rActive) {
        plan.downloads.push(rActive);
      } else if (b && l && rDeleted) {
        // Only delete locally when the server explicitly carries a deletion tombstone.
        plan.deleteLocal.push(path);
      } else if (b && l && !r) {
        // Missing record without tombstone (e.g. DB rollback/missing entry): preserve & re-upload.
        plan.uploads.push(l);
      }
      continue;
    }

    // 4. Both changed
    if (l && rActive) {
      if (l.hash === rActive.hash) {
        // Identical content on both sides -> converged cleanly
        plan.converged.push(rActive);
      } else {
        plan.conflicts.push({
          path,
          conflictCopyPath: buildConflictPath(path, deviceId, now),
          local: l,
          remote: rActive
        });
      }
      continue;
    }

    // Local modified while remote deleted -> preserve local modification (re-upload)
    if (l && !rActive) {
      plan.uploads.push(l);
      continue;
    }

    // Local deleted while remote modified -> preserve remote modification (download)
    if (!l && rActive) {
      plan.downloads.push(rActive);
      continue;
    }

    // Both deleted -> nothing to do
  }

  return plan;
}
