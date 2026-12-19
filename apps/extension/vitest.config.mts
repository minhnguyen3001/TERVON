import { defineConfig } from "vitest/config";

export default defineConfig({
  define: { __TERVON_ORIGIN__: JSON.stringify("http://tervon.test") },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.ts"],
  },
});
