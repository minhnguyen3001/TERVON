import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**"] },
  ...tseslint.configs.recommended,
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
