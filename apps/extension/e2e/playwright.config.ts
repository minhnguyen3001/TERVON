import { defineConfig } from "@playwright/test";

// One worker, tests in file order sharing one browser and so one demo session (the server allows
// 10 demo sessions an hour per client); after a failure the worker restarts with a fresh browser.
export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  workers: 1,
  retries: 0,
  timeout: 120_000,
  reporter: [["list"]],
});
