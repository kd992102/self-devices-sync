import { describe, expect, it } from "vitest";
import {
  decodePairingCode,
  decodePairTicket,
  encodePairingCode,
  normalizeSixDigitCode,
  PAIR_TICKET_PREFIX,
  sanitizeVaultName
} from "./pairing";

describe("Pairing code & vault name sanitization", () => {
  it("round-trips universal server pairing payload without binding a single vaultId", () => {
    const code = encodePairingCode({
      v: 1,
      serverUrl: "https://self-devices-sync.your-tailnet.ts.net",
      authToken: "secret-token-123",
      syncNonTextFiles: true,
      maxNonTextMB: 15,
      syncObsidianConfig: false,
      customIgnorePatterns: ["Private/", "*.tmp"]
    });

    expect(code.startsWith("obsync://v1/")).toBe(true);
    const decoded = decodePairingCode(`  ${code}\n`);
    expect(decoded).toEqual({
      v: 1,
      serverUrl: "https://self-devices-sync.your-tailnet.ts.net",
      authToken: "secret-token-123",
      syncNonTextFiles: true,
      maxNonTextMB: 15,
      syncObsidianConfig: false,
      customIgnorePatterns: ["Private/", "*.tmp"]
    });
  });

  it("sanitizes unsafe characters in vault folder names", () => {
    expect(sanitizeVaultName("我的筆記")).toBe("我的筆記");
    expect(sanitizeVaultName("Work Notes")).toBe("Work Notes");
    expect(sanitizeVaultName("../bad/name")).toBe("-bad-name");
    expect(sanitizeVaultName("   ")).toBe("default");
  });

  it("rejects malformed pairing codes", () => {
    expect(() => decodePairingCode("invalid")).toThrow();
    expect(() => decodePairingCode("obsync://v1/not-valid-json")).toThrow();
  });

  it("decodes QR pair tickets (sdspair://v1/...) and normalizes 6-digit codes", () => {
    const json = JSON.stringify({
      v: 1,
      url: "https://self-devices-sync.your-tailnet.ts.net/",
      code: "482 915"
    });
    const b64 = btoa(json).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const ticket = decodePairTicket(PAIR_TICKET_PREFIX + b64);
    expect(ticket).toEqual({
      v: 1,
      url: "https://self-devices-sync.your-tailnet.ts.net",
      code: "482915"
    });
    expect(normalizeSixDigitCode("482-915")).toBe("482915");
    expect(() => decodePairTicket("wrong://123")).toThrow();

    // Also supports high-entropy 8-character alphanumeric codes (Cloudflare Access multi-user mode)
    const json8 = JSON.stringify({
      v: 1,
      url: "https://sync.example.com/",
      code: "ABCD-EF23"
    });
    const b648 = btoa(json8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const ticket8 = decodePairTicket(PAIR_TICKET_PREFIX + b648);
    expect(ticket8).toEqual({
      v: 1,
      url: "https://sync.example.com",
      code: "ABCDEF23"
    });
  });
});
