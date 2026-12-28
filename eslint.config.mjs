import { builtinModules, createRequire } from "node:module";
import tseslint from "typescript-eslint";
const rawAiGuard = createRequire(import.meta.url)("eslint-plugin-ai-guard");
const aiGuard = rawAiGuard?.default ?? rawAiGuard;
import {
  AGENT_GLOBAL_NAMES,
  ALLOWED_SRC_PACKAGE_IMPORTS,
  ALLOWED_SRC_PACKAGES,
  AUDITED_TEST_HARNESS_FILES,
  AUDITED_TYPE_GUARD_FILES,
  CAPABILITY_RUNNER_RESTRICTIONS,
  CLASSIFIED_PROPERTY,
  CONSTRUCTOR_PROPERTY,
  fencePlugin,
  HTTP_TRANSPORT_WIRING_FILES,
  hostImportGroups,
  LEGACY_OBJECT_ACCESSOR_PROPERTIES,
  NODE_BUILTIN_DEFAULT_DENY,
  PROTO_PROPERTY,
  SYNTAX_AMBIENT_DECLARATIONS,
  SYNTAX_CONSTRUCTOR_LITERAL,
  SYNTAX_CONSTRUCTOR_SELECTORS,
  SYNTAX_CONSTRUCTOR_TEMPLATE_LITERAL,
  SYNTAX_DYNAMIC_IMPORT,
  SYNTAX_EFFECT_LOG_SELECTORS,
  SYNTAX_GLOBAL_COMPUTED,
  SYNTAX_GLOBAL_MEMBER,
  SYNTAX_OVERLOAD_AND_IMPORT_EQUALS_SELECTORS,
  SYNTAX_REFLECTION_SELECTORS,
  SYNTAX_REQUIRE,
  SYNTAX_SCHEMA_LAUNDERING_SELECTORS,
  SYNTAX_SRC_JAVASCRIPT,
  SYNTAX_TRY,
  SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS,
  SYNTAX_TYPE_PREDICATE,
  SYNTAX_UNSAFE_MEMBER_SELECTORS,
} from "./scripts/fence-policy.mjs";

// Fence rules live in this file. Inline suppression is disabled.
// Update fence.lock.json when this file or the policy/verifier changes.
// See docs/fence-lock.md.

const srcTsFiles = ["src/**/*.{ts,tsx,mts,cts}"];
const tsFiles = ["src/**/*.{ts,tsx,mts,cts}", "tests/**/*.{ts,tsx,mts,cts}"];
const tsIgnores = [
  "scripts/bootstrap-codegen.d.mts", "scripts/bootstrap-harden.d.mts",
  "scripts/cli-gate.d.mts", "scripts/cli-review.d.mts", "scripts/cli-runtime.d.mts",
  "scripts/effect-containment.d.mts", "scripts/fence-constants.d.mts",
  "scripts/fence-invariants.d.mts", "scripts/fence-policy.d.mts",
  "scripts/harden-intrinsics.d.mts", "scripts/load-checklist.d.mts",
  "tests/review/cli-harness.d.mts",
];

const globalMessage = (name) => {
  switch (name) {
    case "Buffer":
      return "Buffer is banned outside src/capabilities/. Use Uint8Array/TextEncoder or an audited capability.";
    case "console":
      return "Route logging through the Logger capability. console can leak classified values.";
    case "eval":
      return "eval is banned.";
    case "EventSource":
    case "WebSocket":
    case "XMLHttpRequest":
      return "Network globals are banned. Use an Effect capability in src/capabilities/.";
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

const constructorSelectorMessage = (selector) => {
  if (selector.includes("getPrototypeOf")) {
    return "Property access on Object.getPrototypeOf / Reflect.getPrototypeOf is banned.";
  }
  if (selector.includes("__proto__")) {
    return "Access to .__proto__ and __proto__ keys is banned.";
  }
  if (selector.includes("define|lookup")) {
    return "Access to legacy Object.prototype accessors (__defineGetter__/__defineSetter__/__lookupGetter__/__lookupSetter__) is banned.";
  }
  return "Access to .constructor is banned. It can reach the Function constructor.";
};

const syntaxBanEntries = [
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
  ...SYNTAX_CONSTRUCTOR_SELECTORS.map((selector) => ({
    selector,
    message: constructorSelectorMessage(selector),
  })),
];

const ambientDeclarationEntries = SYNTAX_AMBIENT_DECLARATIONS.map((selector) => ({
  selector,
  message:
    "Ambient declare statements are banned in agent code. They can shadow banned globals such as globalThis, process, and Function.",
}));

const typePredicateEntry = {
  selector: SYNTAX_TYPE_PREDICATE,
  message:
    "User-defined type predicates are banned outside src/shared/type-guards.ts.",
};

const restrictedPropertiesRule = [
  "error",
  {
    property: CLASSIFIED_PROPERTY,
    message:
      "Direct access to __classifiedValue is banned. Use declassify(box, { purpose, actor }) instead.",
  },
  {
    property: CONSTRUCTOR_PROPERTY,
    message: "Access to .constructor is banned. It can reach the Function constructor.",
  },
  {
    property: PROTO_PROPERTY,
    message: "Access to .__proto__ is banned.",
  },
  ...LEGACY_OBJECT_ACCESSOR_PROPERTIES.map((property) => ({
    property,
    message: `Access to legacy Object.prototype accessor .${property} is banned.`,
  })),
];

const constructorLiteralEntries = [
  {
    selector: SYNTAX_CONSTRUCTOR_LITERAL,
    message:
      "The literal 'constructor' is banned outside src/shared/type-guards.ts. It can reach the Function constructor.",
  },
  {
    selector: SYNTAX_CONSTRUCTOR_TEMPLATE_LITERAL,
    message:
      "The literal 'constructor' is banned outside src/shared/type-guards.ts. It can reach the Function constructor.",
  },
];

const reflectionEntries = SYNTAX_REFLECTION_SELECTORS.map((selector) => ({
  selector,
  message:
    "Reflection APIs (Object.getOwnPropertyDescriptor(s)/Names/Symbols, Object.getPrototypeOf, Reflect.get*) are banned outside src/shared/type-guards.ts.",
}));

const schemaLaunderingEntries = SYNTAX_SCHEMA_LAUNDERING_SELECTORS.map((selector) => ({
  selector,
  message:
    "Type-laundering schema hooks and Zod global state accessors (z.custom, z.instanceof, Schema.instanceOf, z.function, z.config, z.globalRegistry, z.core, z.regexes, z.locales, Schema.declare*) are banned in src/.",
}));

const unsafeMemberEntries = SYNTAX_UNSAFE_MEMBER_SELECTORS.map((selector) => ({
  selector,
  message: "Unchecked cast and unsafe* members are banned in src/.",
}));

const effectLogEntries = SYNTAX_EFFECT_LOG_SELECTORS.map((selector) => ({
  selector,
  message: "Effect.log* is banned in src/. Route logging through the Logger capability.",
}));

const overloadAndImportEqualsEntries = SYNTAX_OVERLOAD_AND_IMPORT_EQUALS_SELECTORS.map((selector) => ({
  selector,
  message: "TypeScript function/method overload signatures and import-equals declarations are banned in src/.",
}));

const srcStrictEntries = [
  ...syntaxBanEntries,
  typePredicateEntry,
  ...constructorLiteralEntries,
  ...reflectionEntries,
  ...schemaLaunderingEntries,
  ...unsafeMemberEntries,
  ...effectLogEntries,
  ...ambientDeclarationEntries,
  ...overloadAndImportEqualsEntries,
];

const syntaxBan = ["error", ...syntaxBanEntries];
const srcSyntaxBan = ["error", ...srcStrictEntries];
const srcSyntaxBanForTypeGuards = [
  "error",
  ...srcStrictEntries.filter(
    (entry) => !SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS.includes(entry.selector),
  ),
];
const srcJsSyntaxBanEntries = srcStrictEntries.filter(
  (entry) => entry.selector !== SYNTAX_TYPE_PREDICATE,
);

const srcHostImportGroup = [
  ...new Set([
    ...hostImportGroups,
    ...NODE_BUILTIN_DEFAULT_DENY,
    ...builtinModules.flatMap((moduleName) => [moduleName, `${moduleName}/*`]),
  ]),
];

const makeSrcRestrictedImports = (allowedImports = []) => [
  "error",
  {
    patterns: [
      {
        group: srcHostImportGroup,
        message:
          "Host module imports are banned outside src/capabilities/. Use an Effect capability.",
      },
      ...[
        ...CAPABILITY_RUNNER_RESTRICTIONS,
        {
          regex: "(^|/)decision(/index)?(\\.[cm]?[jt]sx?)?$",
          importNames: ["makeDecisionLayer"],
          message: "makeDecisionLayer wires live HttpTransportLive; depend on DecisionProvider instead.",
        },
      ].flatMap((restriction) => {
        const importNames = restriction.importNames.filter((name) => !allowedImports.includes(name));
        return importNames.length === 0
          ? []
          : [{ regex: restriction.regex, importNames, message: restriction.message }];
      }),
    ],
  },
];

const srcRestrictedImports = makeSrcRestrictedImports();
const httpWiringRestrictedImports = makeSrcRestrictedImports(["HttpTransportLive"]);

const makeModuleBoundaryRule = (
  allowHttpTransportLiveImport = false,
  mode = "src-allowlist",
  forbidHttpTransportLiveReexport = true,
) => [
  "error",
  {
    mode,
    allowedPackages: [...ALLOWED_SRC_PACKAGES],
    allowedPackageImports: ALLOWED_SRC_PACKAGE_IMPORTS,
    allowHttpTransportLiveImport,
    forbidHttpTransportLiveReexport,
  },
];

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "coverage/**"],
  },
  {
    files: ["**/*.{ts,tsx,mts,cts,mjs,cjs,js,jsx}"],
    ignores: tsIgnores,
    linterOptions: {
      noInlineConfig: true,
      reportUnusedDisableDirectives: "error",
    },
  },
  {
    files: tsFiles,
    ignores: tsIgnores,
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
    ignores: tsIgnores,
  })),
  {
    files: tsFiles,
    ignores: tsIgnores,
    plugins: {
      "ai-guard": aiGuard,
    },
    rules: aiGuard.configs.strict.rules,
  },
  {
    files: tsFiles,
    ignores: tsIgnores,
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
      "no-restricted-properties": restrictedPropertiesRule,
    },
  },
  {
    files: srcTsFiles,
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "@typescript-eslint/method-signature-style": ["error", "property"],
      "no-restricted-syntax": srcSyntaxBan,
      "fence/no-dynamic-computed-key": "error",
      "fence/no-builtin-mutation": "error",
      "fence/no-effect-escape": "error",
      "fence/no-imported-member-mutation": "error",
      "fence/no-regexp-legacy-statics": "error",
    },
  },
  {
    files: [...AUDITED_TYPE_GUARD_FILES],
    rules: {
      "no-restricted-syntax": srcSyntaxBanForTypeGuards,
    },
  },
  {
    files: ["src/**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}"],
    ignores: ["src/capabilities/**"],
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "no-restricted-globals": globalBan([...AGENT_GLOBAL_NAMES, "Buffer"]),
      "no-restricted-imports": srcRestrictedImports,
      "fence/module-boundary": makeModuleBoundaryRule(false),
      "fence/no-dynamic-computed-key": "error",
      "fence/no-builtin-mutation": "error",
      "fence/no-effect-escape": "error",
      "fence/no-imported-member-mutation": "error",
      "fence/no-regexp-legacy-statics": "error",
    },
  },
  {
    files: ["src/capabilities/**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}"],
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "fence/module-boundary": makeModuleBoundaryRule(false, "capabilities-allowlist", false),
      "fence/no-regexp-legacy-statics": "error",
    },
  },
  {
    files: [...HTTP_TRANSPORT_WIRING_FILES],
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "no-restricted-imports": httpWiringRestrictedImports,
      "fence/module-boundary": makeModuleBoundaryRule(true),
    },
  },
  {
    files: ["src/decision/index.ts"],
    rules: {
      "no-restricted-imports": makeSrcRestrictedImports(["makeDecisionLayer"]),
    },
  },
  {
    files: ["tests/**/*.{ts,tsx,mts,cts}"],
    ignores: tsIgnores,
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
    files: ["src/**/*.{js,mjs,cjs,jsx}"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
    },
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "no-console": "error",
      "no-eval": "error",
      "no-new-func": "error",
      "no-implied-eval": "error",
      "no-restricted-globals": globalBan([...AGENT_GLOBAL_NAMES, "Buffer"]),
      "no-restricted-properties": restrictedPropertiesRule,
      "no-restricted-syntax": [
        "error",
        ...srcJsSyntaxBanEntries,
        {
          selector: SYNTAX_SRC_JAVASCRIPT,
          message:
            "JavaScript files are not allowed under src/. Write TypeScript so the type-aware fence applies.",
        },
      ],
      "no-restricted-imports": srcRestrictedImports,
      "fence/module-boundary": makeModuleBoundaryRule(false),
      "fence/no-dynamic-computed-key": "error",
      "fence/no-builtin-mutation": "error",
      "fence/no-effect-escape": "error",
      "fence/no-imported-member-mutation": "error",
      "fence/no-regexp-legacy-statics": "error",
    },
  },
  {
    files: ["src/capabilities/**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}"],
    plugins: {
      fence: fencePlugin,
    },
    rules: {
      "no-restricted-globals": globalBan(AGENT_GLOBAL_NAMES),
      "fence/module-boundary": makeModuleBoundaryRule(false, "capabilities-allowlist", false),
      "fence/no-regexp-legacy-statics": "error",
    },
  },
  {
    files: ["tests/**/*.{js,mjs,cjs,jsx}"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
    },
    rules: {
      "no-eval": "error",
      "no-new-func": "error",
      "no-implied-eval": "error",
      "no-console": "error",
      "no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
        },
      ],
      "no-restricted-globals": globalBan(AGENT_GLOBAL_NAMES),
      "no-restricted-properties": restrictedPropertiesRule,
      "no-restricted-syntax": syntaxBan,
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
    files: [...AUDITED_TEST_HARNESS_FILES],
    rules: {
      "no-restricted-imports": "off",
      "no-restricted-globals": globalBan(
        AGENT_GLOBAL_NAMES.filter((name) => name !== "process"),
      ),
      "no-restricted-syntax": [
        "error",
        ...syntaxBanEntries.filter((entry) => entry.selector !== SYNTAX_TRY),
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
  {
    files: ["scripts/ironcage.mjs"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: `${SYNTAX_DYNAMIC_IMPORT}:not([source.type="Literal"][source.value=/^\\.\\/(bootstrap-harden|ironcage-cli-main)\\.mjs$/])`,
          message:
            "Dynamic import() is banned except for ./bootstrap-harden.mjs and ./ironcage-cli-main.mjs.",
        },
      ],
    },
  },
  {
    files: ["scripts/ironcage-cli-main.mjs"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: `${SYNTAX_DYNAMIC_IMPORT}:not([source.type="Literal"][source.value=/^(\\.\\.\\/dist\\/capabilities\\/(reachability|secret-exec)\\.js|\\.\\.\\/dist\\/review\\/(author-manifest|cli|doctor|env-names|errors|key-sources|llm-request)\\.js|\\.\\/cli-(gate|review)\\.mjs|\\.\\/bootstrap-harden\\.mjs)$/])`,
          message:
            "Dynamic import() in scripts/ironcage-cli-main.mjs is restricted to exact allowlisted CLI modules.",
        },
      ],
    },
  },
  {
    files: ["scripts/cli-review.mjs"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: `${SYNTAX_DYNAMIC_IMPORT}:not([source.type="Literal"][source.value=/^(\\.\\.\\/dist\\/review\\/(author-manifest|credentials|env-names|errors|identity|llm-provider|llm-request|run)\\.js|\\.\\.\\/dist\\/security\\/audit\\.js)$/])`,
          message:
            "Dynamic import() in scripts/cli-review.mjs is restricted to exact allowlisted CLI modules.",
        },
      ],
    },
  },
  {
    files: ["scripts/cli-gate.mjs"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: `${SYNTAX_DYNAMIC_IMPORT}:not([source.type="Literal"][source.value=/^(\\.\\.\\/dist\\/decision\\/index\\.js|\\.\\.\\/dist\\/review\\/(checklist|credentials|diff|errors|key-sources)\\.js|\\.\\.\\/dist\\/security\\/audit\\.js)$/])`,
          message:
            "Dynamic import() in scripts/cli-gate.mjs is restricted to exact allowlisted CLI modules.",
        },
      ],
    },
  },
);
