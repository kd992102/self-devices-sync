import { PluginSettings } from "./types";

export const PAIRING_PREFIX = "obsync://v1/";
export const PAIR_TICKET_PREFIX = "sdspair://v1/";

export interface PairTicketPayload {
  v: 1;
  url: string;
  code: string;
}

export function normalizePairingCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]+/g, "");
}

export function isValidPairingCode(code: string): boolean {
  return code.length === 6 || code.length === 8;
}

export function normalizeSixDigitCode(raw: string): string {
  return normalizePairingCode(raw);
}

export function decodePairTicket(raw: string): PairTicketPayload {
  const trimmed = raw.trim();
  if (!trimmed.startsWith(PAIR_TICKET_PREFIX)) {
    throw new Error("Invalid pairing ticket format (expected sdspair://v1/ prefix)");
  }
  const encoded = trimmed.slice(PAIR_TICKET_PREFIX.length).replace(/\s+/g, "");
  if (!encoded) {
    throw new Error("Pairing ticket payload is empty");
  }
  let parsed: Partial<PairTicketPayload>;
  try {
    const bytes = base64UrlToBytes(encoded);
    const json = new TextDecoder("utf-8").decode(bytes);
    parsed = JSON.parse(json) as Partial<PairTicketPayload>;
  } catch {
    throw new Error("Unable to decode pairing ticket");
  }
  const code = normalizePairingCode(typeof parsed.code === "string" ? parsed.code : "");
  if (parsed.v !== 1 || typeof parsed.url !== "string" || !parsed.url.trim() || !isValidPairingCode(code)) {
    throw new Error("Pairing ticket is missing server URL or valid pairing code");
  }
  return {
    v: 1,
    url: parsed.url.trim().replace(/\/+$/, ""),
    code
  };
}

/**
 * Universal server pairing payload: shares server connection & default filter preferences
 * across all devices and vaults without locking to a single vaultId.
 */
export interface PairingPayload {
  v: 1;
  serverUrl: string;
  authToken: string;
  vaultId?: string;
  syncNonTextFiles: boolean;
  maxNonTextMB: number;
  syncObsidianConfig: boolean;
  customIgnorePatterns: string[];
}

export function sanitizeVaultName(name: string): string {
  const cleaned = name
    .normalize("NFC")
    .replace(/[/\\\0]+/g, "-")
    .replace(/\.\.+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^\.+/, "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .trim()
    .slice(0, 100)
    .trim();
  return cleaned || "default";
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(input: string): Uint8Array {
  let b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) {
    b64 += "=";
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function buildPairingPayload(settings: PluginSettings): PairingPayload {
  return {
    v: 1,
    serverUrl: settings.serverUrl.trim(),
    authToken: settings.authToken.trim(),
    syncNonTextFiles: Boolean(settings.syncNonTextFiles),
    maxNonTextMB: Number(settings.maxNonTextMB) > 0 ? Number(settings.maxNonTextMB) : 20,
    syncObsidianConfig: Boolean(settings.syncObsidianConfig),
    customIgnorePatterns: Array.isArray(settings.customIgnorePatterns)
      ? settings.customIgnorePatterns.filter(Boolean)
      : []
  };
}

export function encodePairingCode(payload: PairingPayload): string {
  if (!payload.serverUrl || !payload.authToken) {
    throw new Error("Configure Server URL and Auth Token before exporting settings");
  }
  const json = JSON.stringify(payload);
  const bytes = new TextEncoder().encode(json);
  return PAIRING_PREFIX + bytesToBase64Url(bytes);
}

export function decodePairingCode(raw: string): PairingPayload {
  const trimmed = raw.trim();
  if (!trimmed.startsWith(PAIRING_PREFIX)) {
    throw new Error("Invalid config string format (expected obsync://v1/ prefix)");
  }
  const encoded = trimmed.slice(PAIRING_PREFIX.length).replace(/\s+/g, "");
  if (!encoded) {
    throw new Error("Config string payload is empty");
  }

  let parsed: Partial<PairingPayload>;
  try {
    const bytes = base64UrlToBytes(encoded);
    const json = new TextDecoder("utf-8").decode(bytes);
    parsed = JSON.parse(json) as Partial<PairingPayload>;
  } catch {
    throw new Error("Unable to parse config string; ensure it was copied completely");
  }

  if (parsed.v !== 1 || typeof parsed.serverUrl !== "string" || typeof parsed.authToken !== "string") {
    throw new Error("Unsupported config version or missing required fields");
  }

  const out: PairingPayload = {
    v: 1,
    serverUrl: parsed.serverUrl.trim(),
    authToken: parsed.authToken.trim(),
    syncNonTextFiles: Boolean(parsed.syncNonTextFiles),
    maxNonTextMB: typeof parsed.maxNonTextMB === "number" && parsed.maxNonTextMB > 0 ? parsed.maxNonTextMB : 20,
    syncObsidianConfig: Boolean(parsed.syncObsidianConfig),
    customIgnorePatterns: Array.isArray(parsed.customIgnorePatterns)
      ? parsed.customIgnorePatterns.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
      : []
  };
  if (typeof parsed.vaultId === "string" && parsed.vaultId.trim()) {
    out.vaultId = sanitizeVaultName(parsed.vaultId);
  }
  return out;
}
