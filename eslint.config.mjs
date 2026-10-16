import tseslint from "typescript-eslint";
import aiGuard from "eslint-plugin-ai-guard";

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "eslint.config.mjs"],
  },
  {
    files: ["src/**/*.ts", "src/**/*.tsx"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  ...tseslint.configs.strictTypeChecked.map((config) => ({
    ...config,
    files: ["src/**/*.ts", "src/**/*.tsx"],
  })),
  {
    files: ["src/**/*.ts", "src/**/*.tsx"],
    plugins: {
      "ai-guard": aiGuard,
    },
    rules: aiGuard.configs.strict.rules,
  },
  {
    files: ["src/**/*.ts", "src/**/*.tsx"],
    ignores: ["src/capabilities/**"], // Only human-audited capability adapters may touch host I/O
    rules: {
      // 1. BAN TYPE ESCAPE HATCHES (Including the `as unknown as T` double-cast loophole)
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-unsafe-argument": "error",
      "@typescript-eslint/no-unsafe-assignment": "error",
      "@typescript-eslint/no-unsafe-call": "error",
      "@typescript-eslint/no-unsafe-member-access": "error",
      "@typescript-eslint/no-unsafe-return": "error",
      "@typescript-eslint/consistent-type-assertions": [
        "error",
        { assertionStyle: "never" },
      ],
      "@typescript-eslint/ban-ts-comment": [
        "error",
        {
          "ts-expect-error": true,
          "ts-ignore": true,
          "ts-nocheck": true,
          "ts-check": false,
        },
      ],
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
        },
      ],

      // 2. BAN EVAL, IMPLIED EVAL & FUNCTION CONSTRUCTORS
      "no-eval": "error",
      "no-new-func": "error",
      "no-implied-eval": "off",
      "@typescript-eslint/no-implied-eval": "error",
      "@typescript-eslint/no-require-imports": "error",

      // 3. BAN AMBIENT GLOBALS (Force explicit Effect-TS Capability Tokens)
      "no-restricted-globals": [
        "error",
        { name: "fetch", message: "Use an Effect HttpClient capability instead of global fetch." },
        { name: "process", message: "Use an Effect Config/Env capability instead of global process." },
        { name: "globalThis", message: "Direct globalThis access is banned to prevent sandbox escapes." },
        { name: "Function", message: "Dynamic Function construction is banned." },
        { name: "Reflect", message: "Reflect API is banned to prevent capability bypass." },
      ],

      // 4. BAN HOST I/O IMPORTS OUTSIDE `src/capabilities/`
      "no-restricted-imports": [
        "error",
        {
          paths: [
            "fs", "node:fs", "fs/promises", "node:fs/promises",
            "child_process", "node:child_process",
            "net", "node:net", "http", "node:http", "https", "node:https",
            "vm", "node:vm", "worker_threads", "node:worker_threads",
          ],
        },
      ],

      // 5. AST SELECTORS: BLOCK DYNAMIC IMPORT(), RAW TRY/CATCH & BRACKET GLOBAL BYPASSES
      "no-restricted-syntax": [
        "error",
        {
          selector: "ImportExpression",
          message: "Dynamic import() is banned. All dependencies must be statically analyzable.",
        },
        {
          selector: "TryStatement",
          message: "Raw try/catch is banned. Use Effect.try / Effect.tryPromise with typed errors.",
        },
        {
          selector: "MemberExpression[computed=true][object.name=/^(window|global|globalThis|self|process)$/]",
          message: "Computed bracket access on global objects is banned (anti-obfuscation rule).",
        },
      ],

      // 6. BAN DIRECT ACCESS TO CLASSIFIED VALUES
      "no-restricted-properties": [
        "error",
        {
          property: "__classifiedValue",
          message: "Direct access to __classifiedValue is banned. Use declassify(box, { purpose }) instead.",
        },
      ],
    },
  },
  {
    files: ["src/security/pii.ts"],
    rules: {
      // Permit declassify() in pii.ts to extract __classifiedValue
      "no-restricted-properties": "off",
    },
  }
);
