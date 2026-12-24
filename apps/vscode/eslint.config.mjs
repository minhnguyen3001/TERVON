import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**", "e2e/node_modules/**", "e2e/.vscode-test/**"] },
  ...tseslint.configs.recommended,
  // The e2e suite is CommonJS: VS Code loads extensionTestsPath with require().
  { files: ["e2e/**/*.cjs"], rules: { "@typescript-eslint/no-require-imports": "off" } },
  {
    rules: {
      // Nothing is kept between runs: the session cookie lives in memory for one check only.
      "no-restricted-properties": [
        "error",
        { object: "context", property: "globalState", message: "Keep nothing between runs." },
        { object: "context", property: "workspaceState", message: "Keep nothing between runs." },
        { object: "context", property: "secrets", message: "Keep nothing between runs." },
      ],
    },
  },
);
