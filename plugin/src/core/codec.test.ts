import { describe, expect, it } from "vitest";
import { sha256Hex, sha256HexPure } from "./codec";

describe("SHA-256 pure JS fallback", () => {
  it("matches Web Crypto SHA-256 for empty, ASCII, UTF-8, and multi-block payloads", async () => {
    const encoder = new TextEncoder();
    const cases = [
      "",
      "abc",
      "# 測試筆記\n跨裝置同步測試！\n",
      "a".repeat(1000)
    ];
    for (const text of cases) {
      const bytes = encoder.encode(text);
      const expected = await sha256Hex(bytes);
      expect(sha256HexPure(bytes)).toBe(expected);
    }
  });
});
