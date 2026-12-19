// @vitest-environment node
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, expect, test } from "vitest";

const out = mkdtempSync(join(tmpdir(), "tervon-ext-"));
afterAll(() => rmSync(out, { recursive: true, force: true }));

function build(origin: string): void {
  execFileSync(process.execPath, ["build.mjs"], {
    cwd: join(import.meta.dirname, ".."),
    env: { ...process.env, TERVON_ORIGIN: origin, TERVON_OUTDIR: out },
    stdio: "pipe",
  });
}

test("the built manifest allows only the TERVON origin, in host_permissions and the CSP", () => {
  build("https://tervon.example");
  const manifest = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8"));
  expect(manifest.host_permissions).toEqual(["https://tervon.example/*"]);
  expect(manifest.content_security_policy).toEqual({
    extension_pages: "script-src 'self'; object-src 'none'; connect-src https://tervon.example",
  });
  const popup = readFileSync(join(out, "popup.js"), "utf8");
  expect(popup).toContain('"https://tervon.example"');
  // The Public Suffix List is bundled from the backend's file.
  expect(popup).toContain("===BEGIN ICANN DOMAINS===");
  expect(popup).toContain("github.io");
});

test("the build refuses an origin that is not a bare http(s) origin", () => {
  expect(() => build("https://tervon.example/path")).toThrow();
  expect(() => build("chrome-extension://abc")).toThrow();
});
