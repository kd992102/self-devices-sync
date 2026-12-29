import { SyncFilterOptions } from "./types";

export const DEFAULT_TEXT_EXTENSIONS: readonly string[] = [
  ".md",
  ".markdown",
  ".txt",
  ".canvas",
  ".json",
  ".yaml",
  ".yml",
  ".css",
  ".csv",
  ".tsv",
  ".xml",
  ".html",
  ".htm",
  ".svg",
  ".ini",
  ".toml",
  ".js",
  ".ts",
  ".py",
  ".sh",
  ".sql",
  ".syncignore"
];

const ALWAYS_IGNORED_NAMES = new Set([
  ".ds_store",
  "thumbs.db",
  "desktop.ini"
]);

const ALWAYS_IGNORED_PREFIXES = [
  ".git/",
  ".trash/"
];

const ALWAYS_IGNORED_EXACT = new Set([
  ".obsidian/workspace.json",
  ".obsidian/workspace-mobile.json"
]);

export const DEFAULT_PLUGIN_ID = "self-devices-sync";

export function normalizePath(rawPath: string): string {
  const replaced = rawPath.replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/+$/, "");
  return replaced.normalize("NFC");
}

export function isTextExtension(path: string, customList?: string[]): boolean {
  const normalized = normalizePath(path).toLowerCase();
  const base = normalized.split("/").pop() ?? normalized;
  if (base === ".syncignore") {
    return true;
  }
  const dotIdx = base.lastIndexOf(".");
  if (dotIdx <= 0) {
    return false;
  }
  const ext = base.slice(dotIdx);
  const list = customList && customList.length > 0 ? customList : DEFAULT_TEXT_EXTENSIONS;
  return list.includes(ext);
}

function globToRegex(pattern: string): RegExp {
  const clean = normalizePath(pattern).trim();
  const escaped = clean
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/__DOUBLE_STAR__/g, ".*")
    .replace(/\?/g, "[^/]");
  return new RegExp(`^${escaped}$`, "i");
}

function matchesCustomIgnore(path: string, patterns: string[]): boolean {
  for (const raw of patterns) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const clean = normalizePath(trimmed);
    if (trimmed.endsWith("/")) {
      if (path.toLowerCase().startsWith((clean + "/").toLowerCase())) {
        return true;
      }
      continue;
    }
    if (!clean.includes("/") && !clean.includes("*")) {
      const segments = path.toLowerCase().split("/");
      if (segments.includes(clean.toLowerCase())) {
        return true;
      }
      continue;
    }
    if (globToRegex(clean).test(path)) {
      return true;
    }
  }
  return false;
}

export interface FilterDecision {
  include: boolean;
  isText: boolean;
  reason?: string;
}

export function evaluateSyncFilter(
  rawPath: string,
  sizeBytes: number | undefined,
  opts: SyncFilterOptions
): FilterDecision {
  const path = normalizePath(rawPath);
  const lower = path.toLowerCase();
  const isText = isTextExtension(path, opts.textExtensions);

  if (!path || path.includes("..")) {
    return { include: false, isText, reason: "invalid-path" };
  }

  for (const prefix of ALWAYS_IGNORED_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return { include: false, isText, reason: "always-ignored-dir" };
    }
  }

  const ownPluginDataPath = `.obsidian/plugins/${(opts.pluginId || DEFAULT_PLUGIN_ID).toLowerCase()}/data.json`;
  if (ALWAYS_IGNORED_EXACT.has(lower) || lower === ownPluginDataPath) {
    return { include: false, isText, reason: "always-ignored-file" };
  }

  const fileName = lower.split("/").pop() ?? lower;
  if (ALWAYS_IGNORED_NAMES.has(fileName)) {
    return { include: false, isText, reason: "system-junk" };
  }

  if (lower === ".obsidian" || lower.startsWith(".obsidian/")) {
    if (!opts.syncObsidianConfig) {
      return { include: false, isText, reason: "obsidian-config-disabled" };
    }
  }

  if (matchesCustomIgnore(path, opts.customIgnorePatterns)) {
    return { include: false, isText, reason: "custom-ignore" };
  }

  if (!isText) {
    if (!opts.syncNonTextFiles) {
      return { include: false, isText, reason: "non-text-disabled" };
    }
    if (sizeBytes !== undefined && opts.maxNonTextBytes > 0 && sizeBytes > opts.maxNonTextBytes) {
      return { include: false, isText, reason: "non-text-too-large" };
    }
  }

  return { include: true, isText };
}
