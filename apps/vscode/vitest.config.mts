import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  // No real VS Code in unit tests: `vscode` is a small stub (Task 15 runs the real one).
  resolve: { alias: { vscode: fileURLToPath(new URL("src/test/vscode.ts", import.meta.url)) } },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
