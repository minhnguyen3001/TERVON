// Bundles the MV3 extension into dist/. TERVON_ORIGIN (default http://localhost:3000) is the only
// server the extension may talk to: it goes into the code and into host_permissions.
import { build } from "esbuild";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";

process.chdir(import.meta.dirname);
const origin = process.env.TERVON_ORIGIN ?? "http://localhost:3000";
const parsed = new URL(origin);
if (!["http:", "https:"].includes(parsed.protocol) || parsed.origin !== origin) {
  throw new Error("TERVON_ORIGIN must be a bare http(s) origin such as https://tervon.example");
}

await rm("dist", { recursive: true, force: true });
await mkdir("dist");
await build({
  entryPoints: ["src/background.ts", "src/popup.ts"],
  outdir: "dist",
  bundle: true,
  format: "esm",
  target: "chrome127",
  define: { __TERVON_ORIGIN__: JSON.stringify(origin) },
  logLevel: "warning",
});
const manifest = JSON.parse(await readFile("manifest.json", "utf8"));
manifest.host_permissions = [`${origin}/*`];
await writeFile("dist/manifest.json", JSON.stringify(manifest, null, 2) + "\n");
await copyFile("src/popup.html", "dist/popup.html");
