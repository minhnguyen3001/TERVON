// Bundles the MV3 extension into dist/. TERVON_ORIGIN (default http://localhost:3000) is the only
// server the extension may talk to: it goes into the code,
// host_permissions and the pages' connect-src.
import { build } from "esbuild";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

process.chdir(import.meta.dirname);
const origin = process.env.TERVON_ORIGIN ?? "http://localhost:3000";
const parsed = new URL(origin);
if (!["http:", "https:"].includes(parsed.protocol) || parsed.origin !== origin) {
  throw new Error("TERVON_ORIGIN must be a bare http(s) origin such as https://tervon.example");
}

const outdir = process.env.TERVON_OUTDIR ?? "dist"; // tests build elsewhere

// `?raw` imports (the backend's Public Suffix List) become strings, as in vitest.
const raw = {
  name: "raw",
  setup(b) {
    b.onResolve({ filter: /\?raw$/ }, (args) => ({
      path: resolve(args.resolveDir, args.path.slice(0, -"?raw".length)),
      namespace: "raw",
    }));
    b.onLoad({ filter: /.*/, namespace: "raw" }, async (args) => ({
      contents: await readFile(args.path, "utf8"),
      loader: "text",
    }));
  },
};

await rm(outdir, { recursive: true, force: true });
await mkdir(outdir, { recursive: true });
await build({
  entryPoints: ["src/background.ts", "src/popup.ts"],
  outdir,
  plugins: [raw],
  bundle: true,
  format: "esm",
  target: "chrome127",
  define: { __TERVON_ORIGIN__: JSON.stringify(origin) },
  logLevel: "warning",
});
const manifest = JSON.parse(await readFile("manifest.json", "utf8"));
manifest.host_permissions = [`${origin}/*`];
manifest.content_security_policy = {
  extension_pages: `script-src 'self'; object-src 'none'; connect-src ${origin}`,
};
await writeFile(join(outdir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
await copyFile("src/popup.html", join(outdir, "popup.html"));
