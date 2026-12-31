import path from "path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      obsidian: path.resolve(__dirname, "src/test/obsidianMock.ts")
    }
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts", "versions.test.ts"]
  }
});
