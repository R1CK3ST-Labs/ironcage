import tseslint from "typescript-eslint";
import aiGuard from "eslint-plugin-ai-guard";
import {
  AGENT_GLOBAL_NAMES,
  CLASSIFIED_PROPERTY,
  hostImportGroups,
  SYNTAX_DYNAMIC_IMPORT,
  SYNTAX_GLOBAL_COMPUTED,
  SYNTAX_GLOBAL_MEMBER,
  SYNTAX_REQUIRE,
  SYNTAX_TRY,
} from "./scripts/fence-policy.mjs";

// Fence rules live in this file. Inline suppression is disabled.
// Update fence.lock.json when this file or the policy/verifier changes.
// See docs/fence-lock.md.

const tsFiles = ["src/**/*.ts", "src/**/*.tsx", "tests/**/*.ts"];

const globalMessage = (name) => {
  switch (name) {
    case "console":
      return "Route logging through the Logger capability. console can leak classified values.";
    case "eval":
      return "eval is banned.";
    case "fetch":
      return "Use an Effect HttpClient capability instead of global fetch.";
    case "Function":
      return "Dynamic Function construction is banned.";
    case "global":
      return "Direct global access is banned. It aliases globalThis.";
    case "globalThis":
      return "Direct globalThis access is banned. It can reach process and console.";
    case "process":
      return "Use an Effect capability instead of the process global.";
    case "Reflect":
      return "Reflect is banned to prevent capability bypass.";
    case "self":
      return "Direct self access is banned.";
    case "window":
      return "Direct window access is banned.";
    default:
      return "This global is banned inside the fence.";
  }
};

const globalBan = (names) => [
  "error",
  ...names.map((name) => ({ name, message: globalMessage(name) })),
];

const syntaxBan = [
  "error",
  {
    selector: SYNTAX_DYNAMIC_IMPORT,
    message: "Dynamic import() is banned. All dependencies must be statically analyzable.",
  },
  {
    selector: SYNTAX_TRY,
    message: "Raw try/catch is banned. Use Effect.try / Effect.tryPromise with typed errors.",
  },
  {
    selector: SYNTAX_REQUIRE,
    message: "CommonJS require() is banned.",
  },
  {
    selector: SYNTAX_GLOBAL_MEMBER,
    message: "Member access on global aliases is banned. This blocks globalThis.process and globalThis.console.",
  },
  {
    selector: SYNTAX_GLOBAL_COMPUTED,
    message: "Computed access on global objects is banned.",
  },
];

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "coverage/**"],
  },
  {
    files: ["**/*.{ts,tsx,mjs,cjs,js}"],
    linterOptions: {
      noInlineConfig: true,
      reportUnusedDisableDirectives: "error",
    },
  },
  {
    files: tsFiles,
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  ...tseslint.configs.strictTypeChecked.map((config) => ({
    ...config,
    files: tsFiles,
  })),
  {
    files: tsFiles,
    plugins: {
      "ai-guard": aiGuard,
    },
    rules: aiGuard.configs.strict.rules,
  },
  {
    files: tsFiles,
    rules: {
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
      "no-eval": "error",
      "no-new-func": "error",
      "no-implied-eval": "off",
      "@typescript-eslint/no-implied-eval": "error",
      "@typescript-eslint/no-require-imports": "error",
      "no-console": "error",
      "no-warning-comments": [
        "error",
        {
          terms: [
            "eslint-disable",
            "eslint-enable",
            "eslint-env",
            "@ts-ignore",
            "@ts-expect-error",
            "@ts-nocheck",
            "ai-guard-disable",
          ],
          location: "anywhere",
        },
      ],
      "no-restricted-globals": globalBan(AGENT_GLOBAL_NAMES),
      "no-restricted-syntax": syntaxBan,
      "no-restricted-properties": [
        "error",
        {
          property: CLASSIFIED_PROPERTY,
          message:
            "Direct access to __classifiedValue is banned. Use declassify(box, { purpose, actor }) instead.",
        },
      ],
    },
  },
  {
    files: ["src/**/*.ts", "src/**/*.tsx", "tests/**/*.ts"],
    ignores: ["src/capabilities/**"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: [...hostImportGroups],
              message:
                "Host module imports are banned outside src/capabilities/. Use an Effect capability.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/capabilities/logger.ts"],
    rules: {
      "no-console": "off",
      "no-restricted-globals": globalBan(
        AGENT_GLOBAL_NAMES.filter((name) => name !== "console"),
      ),
    },
  },
  {
    files: ["eslint.config.mjs", "scripts/**/*.mjs", "vitest.config.mjs"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
    },
    rules: {
      "no-eval": "error",
      "no-new-func": "error",
      "no-implied-eval": "error",
      "no-console": "error",
      "no-unused-vars": "error",
      "no-restricted-syntax": [
        "error",
        {
          selector: SYNTAX_DYNAMIC_IMPORT,
          message: "Dynamic import() is banned.",
        },
      ],
    },
  },
);
