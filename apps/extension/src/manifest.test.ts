import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";

// jsdom replaces the global URL, which node:fs does not accept: use plain paths.
const root = join(import.meta.dirname, "..");
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

test("test_no_content_scripts_or_all_urls_in_manifest", () => {
  expect(manifest.manifest_version).toBe(3);
  expect(manifest.content_scripts).toBeUndefined();
  expect(manifest.optional_host_permissions).toBeUndefined();
  expect(manifest.optional_permissions).toBeUndefined();
  expect(manifest.web_accessible_resources).toBeUndefined();
  expect(manifest.permissions).toEqual(["activeTab", "contextMenus", "scripting"]);
  expect(manifest.host_permissions).toEqual(["http://localhost:3000/*"]);
  const text = JSON.stringify(manifest);
  expect(text).not.toContain("<all_urls>");
  expect(text).not.toContain("*://");
});

test("fixed key gives the extension ID documented in the README", () => {
  // Chrome's ID: the first 128 bits of sha256(public key DER), hex digits mapped to a-p.
  const hex = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex").slice(0, 32);
  const id = [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
  const readme = readFileSync(join(root, "README.md"), "utf8");
  expect(readme).toContain(`chrome-extension://${id}`);
  expect(manifest.key).not.toMatch(/PRIVATE/);
});
