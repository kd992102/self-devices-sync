// Lives outside src/ on purpose: the Docker plugin stage type-checks src/ without the repo root files.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import rootManifest from "../manifest.json";
import versions from "../versions.json";
import pluginManifest from "./manifest.json";
import lock from "./package-lock.json";
import pkg from "./package.json";

function versionIn(relativePath: string, pattern: RegExp): string | undefined {
  return readFileSync(new URL(relativePath, import.meta.url), "utf8").match(pattern)?.[1];
}

describe("release metadata", () => {
  it("keeps the plugin manifests, lockfile and versions.json on the same version", () => {
    expect(pluginManifest.version).toBe(pkg.version);
    expect(rootManifest).toEqual(pluginManifest);
    expect(lock.version).toBe(pkg.version);
    expect(lock.packages[""].version).toBe(pkg.version);
    expect((versions as Record<string, string>)[pkg.version]).toBe(pluginManifest.minAppVersion);
  });

  it("keeps the server's default version in step with the plugin", () => {
    expect(versionIn("../server/main.go", /^var serverVersion = "([^"]+)"/m)).toBe(pkg.version);
    expect(versionIn("../server/Dockerfile", /^ARG APP_VERSION=(\S+)/m)).toBe(pkg.version);
  });
});
