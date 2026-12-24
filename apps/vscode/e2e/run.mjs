// End-to-end: the built extension (../dist) in a real VS Code against a running TERVON stack
// (TERVON_E2E_ORIGIN, default http://localhost:3000). The workspace is SYNTHETIC and written to a
// temporary folder; the only download is VS Code itself from Microsoft's update server.
import { downloadAndUnzipVSCode, runTests } from "@vscode/test-electron";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Exact build (released 2026-12-09, satisfies engines.vscode ^1.146.0) so runs are reproducible.
const VSCODE_VERSION = "1.150.0";
const here = import.meta.dirname;

const tmp = await mkdtemp(join(tmpdir(), "tervon-vscode-e2e-"));
const workspace = join(tmp, "workspace");
// SYNTHETIC workspace: one py.eval_exec line and the fake AWS documentation key the samples use.
const FILES = {
  "jobs.py": '"""SYNTHETIC SAMPLE: a deliberately vulnerable line. Not real code."""\n\n\ndef run(expression):\n    return eval(expression)\n',
  "config.py": '# SYNTHETIC SAMPLE: the credential below is fake and obviously invalid.\nCLOUD_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE-NOT-REAL"\n',
};
await mkdir(workspace);
for (const [name, text] of Object.entries(FILES)) await writeFile(join(workspace, name), text);

let code = 1;
try {
  const vscodeExecutablePath = await downloadAndUnzipVSCode({ version: VSCODE_VERSION, cachePath: join(here, ".vscode-test") });
  await runTests({
    vscodeExecutablePath,
    extensionDevelopmentPath: join(here, ".."),
    extensionTestsPath: join(here, "suite.cjs"),
    extensionTestsEnv: { TERVON_E2E_ORIGIN: process.env.TERVON_E2E_ORIGIN ?? "http://localhost:3000" },
    launchArgs: [
      workspace,
      "--disable-extensions", // no other extension in the host
      `--user-data-dir=${join(tmp, "user")}`,
      `--extensions-dir=${join(tmp, "extensions")}`,
    ],
  });
  code = 0;
} catch (e) {
  console.error("VS Code e2e failed:", e instanceof Error ? e.message : e);
} finally {
  await rm(tmp, { recursive: true, force: true });
}
process.exit(code);
