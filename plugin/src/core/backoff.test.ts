import { describe, expect, it } from "vitest";
import { FOLLOW_UP_BASE_MS, FOLLOW_UP_MAX_MS, followUpDelayMs } from "./backoff";

describe("followUpDelayMs", () => {
  it("stays short after a normal sync and backs off while paths keep being deferred", () => {
    expect(followUpDelayMs(0)).toBe(FOLLOW_UP_BASE_MS);
    expect(followUpDelayMs(1)).toBe(FOLLOW_UP_BASE_MS);
    expect(followUpDelayMs(4)).toBe(FOLLOW_UP_BASE_MS * 8);
    expect(followUpDelayMs(1000)).toBe(FOLLOW_UP_MAX_MS);
  });
});
