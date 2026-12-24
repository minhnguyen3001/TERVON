// Bundles the extension into dist/extension.cjs (VS Code loads extensions as CommonJS).
import { build } from "esbuild";
import { rm } from "node:fs/promises";

process.chdir(import.meta.dirname);
const outdir = process.env.TERVON_OUTDIR ?? "dist"; // tests build elsewhere
await rm(outdir, { recursive: true, force: true });
await build({
  entryPoints: ["src/extension.ts"],
  outfile: `${outdir}/extension.cjs`,
  bundle: true,
  format: "cjs",
  platform: "node",
  target: "node22",
  external: ["vscode"],
  // pow.ts also has a Web Worker path (import.meta.url) that the extension never calls.
  logOverride: { "empty-import-meta": "silent" },
  logLevel: "warning",
});
